"""Replay the Northwind incident into the live log files, event by event.

    OPENSECURE_DATASET=northwind python3 feed_live.py --reset
    OPENSECURE_DATASET=northwind python3 feed_live.py

--reset rewinds to the pre-incident state: the log files keep only the benign
background traffic and the alert queue keeps only the benign alerts. Then each
run appends the 56 incident events back in timestamp order, and pushes the
matching alert into data_northwind/alerts.json at the moment its event lands.

The dashboard re-reads both on every request, so alerts appear in the queue and
new lines become citable without restarting anything.

The pristine converted copy lives in data_northwind/_full/ and is never written
to by this script -- rerun convert_northwind.py to rebuild it.
"""
import argparse
import json
import shutil
import sys
import time

import config

DATA = config.DATASETS["northwind"]["dir"]
FULL = DATA / "_full"
LOGS = config.DATASETS["northwind"]["logs"]


def _require_full():
    if not FULL.exists():
        sys.exit("no data_northwind/_full -- run: python3 convert_northwind.py")


def is_background(line: str) -> bool:
    parts = line.split(" ", 3)
    return len(parts) > 2 and parts[2].startswith("BG-")


def reset():
    """Rewind to before the incident: background only, in logs and in the queue."""
    _require_full()
    for name in LOGS:
        full = (FULL / name).read_text(encoding="utf-8").splitlines()
        kept = [ln for ln in full if is_background(ln)]
        (DATA / name).write_text(("\n".join(kept) + "\n") if kept else "", encoding="utf-8")
        print(f"  {name:>20}  {len(kept)} background lines kept, "
              f"{len(full) - len(kept)} incident lines held back")

    alerts = json.loads((FULL / "alerts.json").read_text(encoding="utf-8"))
    kept = [a for a in alerts if str(a["id"]).startswith("BG-")]
    (DATA / "alerts.json").write_text(json.dumps(kept, indent=2) + "\n", encoding="utf-8")
    print(f"  {'alerts.json':>20}  {len(kept)} benign alerts kept, "
          f"{len(alerts) - len(kept)} held back")
    print("\nRewound to the pre-incident state. Reload the dashboard: the queue is quiet.")


def restore():
    """Put every converted file back to its complete state."""
    _require_full()
    for name in LOGS + ["alerts.json"]:
        shutil.copyfile(FULL / name, DATA / name)
    print("Restored the complete converted dataset.")


def feed(delay: float):
    _require_full()
    events = []          # (timestamp, log file, line)
    for name in LOGS:
        for line in (FULL / name).read_text(encoding="utf-8").splitlines():
            if is_background(line):
                continue
            events.append((line.split(" ", 1)[0], name, line))
    events.sort(key=lambda e: e[0])

    all_alerts = {a["id"]: a for a in
                  json.loads((FULL / "alerts.json").read_text(encoding="utf-8"))}
    live_alerts = json.loads((DATA / "alerts.json").read_text(encoding="utf-8"))
    present = {a["id"] for a in live_alerts}
    already = {ln for name in LOGS
               for ln in (DATA / name).read_text(encoding="utf-8").splitlines()}

    print(f"feeding {len(events)} incident events at {delay}s intervals "
          f"(~{len(events) * delay / 60:.1f} min)\n")

    fired = 0
    for i, (ts, name, line) in enumerate(events, start=1):
        if line in already:
            continue
        with (DATA / name).open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")

        event_id = line.split(" ", 3)[2]
        tag = ""
        if event_id in all_alerts and event_id not in present:
            live_alerts.append(all_alerts[event_id])
            live_alerts.sort(key=lambda a: a["time"])
            (DATA / "alerts.json").write_text(json.dumps(live_alerts, indent=2) + "\n",
                                              encoding="utf-8")
            present.add(event_id)
            fired += 1
            tag = f"   *** ALERT: {all_alerts[event_id]['title'][:58]}"

        print(f"[{i:>2}/{len(events)}] {ts}  {name:<18} {event_id:<11}{tag}")
        time.sleep(delay)

    print(f"\nDone. {len(events)} events fed, {fired} alerts raised.")
    print("Pick one in the dashboard and hit Investigate.")


def main():
    if config.DATASET != "northwind":
        sys.exit("run with OPENSECURE_DATASET=northwind")
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--reset", action="store_true", help="rewind to the pre-incident state")
    ap.add_argument("--restore", action="store_true", help="put the full dataset back")
    ap.add_argument("--delay", type=float, default=1.2, help="seconds between events")
    args = ap.parse_args()

    if args.restore:
        return restore()
    if args.reset:
        return reset()
    feed(args.delay)


if __name__ == "__main__":
    main()
