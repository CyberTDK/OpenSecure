"""Pre-demo smoke test. Run this before you present.

    python3 selftest.py

Checks the things that would actually ruin the demo: tools return real line
numbers, the loop terminates, the hallucination filter drops fabrications, MITRE
IDs are validated, and the cache is present and consistent with the log files.
"""
import json
import sys

import config
import tools
from model import extract_json

PASS, FAIL = "  ok  ", " FAIL "
failures = []


def check(name, cond, detail=""):
    print(f"[{PASS if cond else FAIL}] {name}" + (f" -- {detail}" if detail and not cond else ""))
    if not cond:
        failures.append(name)
    return cond


def main():
    print("=== log corpus ===")
    for name in config.LOG_FILES:
        lines = tools.read_lines(name)
        check(f"{name} readable ({len(lines)} lines)", len(lines) > 5)

    print("\n=== tools ===")
    web = tools.query_web_logs(src_ip="203.0.113.66")
    check("attacker traffic found", web["matched"] >= 10, f"got {web['matched']}")
    check("rows carry source+line", all(
        r.get("source") and isinstance(r.get("line"), int) for r in web["rows"]))
    check("line numbers point at the real text", all(
        tools.get_line(r["source"], r["line"]) == r["raw"] for r in web["rows"]))

    auth = tools.query_auth_logs(user="svc_deploy")
    check("svc_deploy spans both hosts",
          len({r["raw"].split()[3] for r in auth["rows"]}) >= 2)
    fw = tools.query_firewall(ip="203.0.113.66")
    check("attacker IP appears inbound and outbound in firewall", fw["matched"] >= 4)
    check("bad tool name is handled", "error" in tools.run_tool("nope", {}))
    check("bad args are handled", "error" in tools.run_tool("query_web_logs", {"zzz": 1}))
    check("garbage time bound does not crash",
          tools.query_web_logs(start="not a time")["matched"] > 0)

    print("\n=== JSON parsing ===")
    check("fenced json", extract_json('```json\n{"tool":"finish"}\n```') == {"tool": "finish"})
    check("preamble json", extract_json('Sure:\n{"tool":"a"} ok') == {"tool": "a"})
    check("unparseable returns None", extract_json("nothing here") is None)

    print("\n=== agent loop ===")
    from agent import get_alert, investigate
    run = investigate(get_alert("ALRT-1041"))
    check("loop terminated within the cap", len(run["steps"]) <= config.MAX_STEPS,
          f"{len(run['steps'])} steps")
    check("agent called finish", run["stop_reason"] == "finish", run["stop_reason"])
    check("verdict produced", bool(run["verdict"]))
    check("agent read more than one source",
          len({r["source"] for s in run["steps"] for r in s["rows"]}) >= 2)

    print("\n=== report + safety rails ===")
    from report import MITRE, build_report
    rpt = build_report(run)
    check("timeline is non-empty", len(rpt["timeline"]) >= 5, str(len(rpt["timeline"])))
    check("every entry verified against disk", all(
        tools.get_line(e["source"], e["line"]) == e["raw"] for e in rpt["timeline"]))
    check("every MITRE id is in the validated set", all(
        e.get("mitre_id") in MITRE for e in rpt["timeline"] if e.get("mitre_id")))
    check("kill chain covers access through exfil",
          {"T1190", "T1041"} <= {e.get("mitre_id") for e in rpt["timeline"]})

    poisoned = build_report(run, inject_hallucination=True)
    audit = poisoned["filter_audit"]
    check("fabricated entry was dropped", audit["entries_dropped"] >= 1)
    check("fabricated text never reaches the timeline", all(
        "wtmp" not in e["raw"] for e in poisoned["timeline"]))

    print("\n=== demo cache ===")
    cache_path = config.CACHE_DIR / "demo.json"
    if check("cache/demo.json exists", cache_path.exists(), "run: python3 run_demo.py"):
        demo = json.loads(cache_path.read_text())
        check("cache holds both investigations", len(demo["runs"]) == 2)
        check("cached triage demoted noise",
              sum(1 for a in demo["triage"] if a["bucket"] == "likely_noise") >= 8)
        stale = [f"{e['source']}:{e['line']}"
                 for r in demo["runs"].values()
                 for e in (r.get("report", {}).get("timeline") or [])
                 if tools.get_line(e["source"], e["line"]) != e["raw"]]
        check("cached citations still match the log files", not stale, str(stale[:3]))

    print()
    if failures:
        print(f"{len(failures)} check(s) FAILED: {', '.join(failures)}")
        sys.exit(1)
    print("All checks passed. Demo is ready.")


if __name__ == "__main__":
    main()
