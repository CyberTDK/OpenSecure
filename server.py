"""Dashboard backend. Python stdlib only -- nothing to install, nothing to break.

    python3 server.py            # http://localhost:8800

Endpoints:
    GET  /                          the dashboard
    GET  /api/state                 triaged alert queue + what is cached
    POST /api/triage                re-run the noise filter (Part B)
    POST /api/investigate?id=&mode= start an investigation (mode=live|replay)
    GET  /api/run?id=               current state of a run, polled while it works
    GET  /api/context?source=&line= raw log lines around a citation
    POST /api/promote?id=           pull a likely_noise alert back into the queue
"""
import copy
import json
import sys
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import config
from agent import get_alert, investigate, load_alerts
from report import attach_report
from tools import read_context

STATE_LOCK = threading.Lock()
RUNS = {}          # alert_id -> latest snapshot of a run
VERDICTS = {}      # alert_id -> {"bucket", "reason", "promoted"}
CACHE = {}

UNTRIAGED = {
    "bucket": "investigate",
    "reason": "New since the last triage pass. Unclassified alerts stay in the queue.",
    "promoted": False,
}


def load_cache():
    """Seed the triage verdicts. The alert list itself is always read live."""
    global CACHE, VERDICTS
    path = config.CACHE_FILE
    if path.exists():
        CACHE = json.loads(path.read_text(encoding="utf-8"))
        VERDICTS = {a["id"]: {"bucket": a.get("bucket", "investigate"),
                              "reason": a.get("reason", ""),
                              "promoted": a.get("promoted", False)}
                    for a in CACHE.get("triage", [])}
        print(f"loaded cached demo run ({len(CACHE.get('runs', {}))} investigations, "
              f"generated {CACHE.get('generated_at')})")
    else:
        VERDICTS = {}
        print("no cache found -- queue starts untriaged (run: python3 run_demo.py)")


def current_queue():
    """Read data/alerts.json on every request and apply the verdicts we hold.

    Alerts added to the file while the server runs appear immediately, in the
    investigate bucket, rather than waiting for a rebuild of the demo cache.
    """
    return [{**a, **VERDICTS.get(a["id"], UNTRIAGED)} for a in load_alerts()]


def snapshot(run):
    return copy.deepcopy(run)


def _worker_live(alert_id):
    try:
        def on_step(_step, run):
            with STATE_LOCK:
                RUNS[alert_id] = snapshot(run)

        run = investigate(get_alert(alert_id), on_step=on_step)
        with STATE_LOCK:
            RUNS[alert_id] = snapshot(run)
        run["status"] = "reporting"
        with STATE_LOCK:
            RUNS[alert_id] = snapshot(run)
        attach_report(run)
        run["status"] = "done"
        with STATE_LOCK:
            RUNS[alert_id] = snapshot(run)
    except Exception as e:                                       # noqa: BLE001
        traceback.print_exc()
        cached = CACHE.get("runs", {}).get(alert_id)
        with STATE_LOCK:
            if cached:
                # Live path died mid-demo: fall back to the frozen run and say so.
                RUNS[alert_id] = {**copy.deepcopy(cached), "status": "done",
                                  "replayed": True,
                                  "replay_note": f"Live run failed ({type(e).__name__}); "
                                                 "replayed the cached investigation."}
            else:
                RUNS[alert_id] = {"status": "error", "error": str(e),
                                  "alert": {"id": alert_id}, "steps": []}


def _worker_replay(alert_id):
    """Replay a cached run one step at a time so the UI behaves identically."""
    import time
    cached = CACHE.get("runs", {}).get(alert_id)
    if not cached:
        with STATE_LOCK:
            RUNS[alert_id] = {"status": "error", "steps": [], "alert": {"id": alert_id},
                              "error": "nothing cached for this alert"}
        return
    full = copy.deepcopy(cached)
    partial = {**full, "steps": [], "status": "running", "report": None,
               "replayed": True, "replay_note": "Replayed from cache."}
    with STATE_LOCK:
        RUNS[alert_id] = snapshot(partial)
    for step in full["steps"]:
        time.sleep(0.7)
        partial["steps"].append(step)
        with STATE_LOCK:
            RUNS[alert_id] = snapshot(partial)
    time.sleep(0.5)
    partial["status"] = "reporting"
    with STATE_LOCK:
        RUNS[alert_id] = snapshot(partial)
    time.sleep(0.8)
    partial["report"] = full.get("report")
    partial["status"] = "done"
    with STATE_LOCK:
        RUNS[alert_id] = snapshot(partial)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        if "/api/run" not in self.path:            # polling would drown the log
            print(f"  {self.command} {self.path}")

    # -- plumbing ----------------------------------------------------------
    def _send(self, body: bytes, ctype="application/json", code=200):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(json.dumps(obj).encode(), code=code)

    def _query(self):
        return {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}

    # -- routes ------------------------------------------------------------
    def do_GET(self):
        path = urlparse(self.path).path
        try:
            if path in ("/", "/index.html"):
                html = (config.WEB_DIR / "index.html").read_bytes()
                return self._send(html, "text/html; charset=utf-8")

            if path == "/api/state":
                with STATE_LOCK:
                    return self._json({
                        "alerts": current_queue(),
                        "dataset": config.DATASET,
                        "dataset_label": config.DATASET_LABEL,
                        "data_dir": config.DATA_DIR.name,
                        "provider": "scripted (offline)" if config.is_scripted() else config.MODEL_NAME,
                        "model_url": config.MODEL_URL,
                        "live_model": not config.is_scripted(),
                        "cached_runs": sorted(CACHE.get("runs", {})),
                        "cache_generated_at": CACHE.get("generated_at"),
                        "max_steps": config.MAX_STEPS,
                        "running": {k: v.get("status") for k, v in RUNS.items()},
                    })

            if path == "/api/run":
                aid = self._query().get("id", "")
                with STATE_LOCK:
                    run = RUNS.get(aid)
                if run is None:
                    return self._json({"status": "idle", "steps": [], "alert": {"id": aid}})
                return self._json(run)

            if path == "/api/context":
                q = self._query()
                return self._json(read_context(q.get("source", ""),
                                               int(q.get("line", 1)),
                                               int(q.get("radius", 6))))
            return self._json({"error": "not found"}, 404)
        except Exception as e:                                   # noqa: BLE001
            traceback.print_exc()
            return self._json({"error": f"{type(e).__name__}: {e}"}, 500)

    def do_POST(self):
        path = urlparse(self.path).path
        q = self._query()
        try:
            if path == "/api/investigate":
                aid = q.get("id", "")
                mode = q.get("mode", "live")
                with STATE_LOCK:
                    busy = RUNS.get(aid, {}).get("status") in ("running", "reporting")
                if busy:
                    return self._json({"started": False, "reason": "already running"})
                if mode == "replay" or (config.is_scripted() and q.get("prefer_cache") == "1"):
                    target = _worker_replay
                else:
                    target = _worker_live
                with STATE_LOCK:
                    RUNS[aid] = {"status": "running", "steps": [], "alert": get_alert(aid),
                                 "report": None}
                threading.Thread(target=target, args=(aid,), daemon=True).start()
                return self._json({"started": True, "mode": mode})

            if path == "/api/promote":
                aid = q.get("id", "")
                with STATE_LOCK:
                    prev = VERDICTS.get(aid, UNTRIAGED)
                    VERDICTS[aid] = {
                        "bucket": "investigate",
                        "promoted": True,
                        "reason": ("Promoted by the analyst. Original filter reason: "
                                   + prev.get("reason", "")),
                    }
                return self._json({"ok": True})

            if path == "/api/triage":
                from noise_filter import load_and_triage
                fresh = load_and_triage()
                with STATE_LOCK:
                    for a in fresh:
                        VERDICTS[a["id"]] = {"bucket": a["bucket"], "reason": a["reason"],
                                             "promoted": a.get("promoted", False)}
                return self._json({"ok": True, "alerts": current_queue()})

            return self._json({"error": "not found"}, 404)
        except Exception as e:                                   # noqa: BLE001
            traceback.print_exc()
            return self._json({"error": f"{type(e).__name__}: {e}"}, 500)


def main():
    # Python block-buffers stdout when it is redirected to a file, which silently
    # swallows the raw model output we log before every parse -- exactly what you
    # need when a run misbehaves. Force line buffering so `server.py > log` works.
    sys.stdout.reconfigure(line_buffering=True)
    sys.stderr.reconfigure(line_buffering=True)
    load_cache()
    srv = ThreadingHTTPServer(("127.0.0.1", config.SERVER_PORT), Handler)
    print(f"\n  Post-Alert IR Copilot -> http://localhost:{config.SERVER_PORT}")
    print(f"  model: {'scripted (offline)' if config.is_scripted() else config.MODEL_URL}\n")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nbye")


if __name__ == "__main__":
    main()
