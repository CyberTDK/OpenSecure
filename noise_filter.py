"""Part B: triage the alert queue with one model call.

Two buckets: `investigate` and `likely_noise`. Nothing is ever deleted --
likely_noise alerts stay on screen, collapsed, each with a one-line reason, and
the analyst can promote any of them back with one click. An alert the filter
demotes silently is an alert nobody ever looks at again, which is how filters
become the incident.
"""
import json

import config
from model import call_json

TRIAGE_PROMPT = """You are triaging an alert queue for a web-facing Linux estate:
web-01 (10.0.1.10, public nginx) and db-01 (10.0.2.20, internal database).

Sort each alert into one of two buckets:
- "investigate"  : plausibly a real incident, or part of a chain with other alerts
- "likely_noise" : there is a concrete benign explanation

Use ordinary analyst false-positive logic:
- Is there a benign explanation -- a scheduled job, a known scanner, an admin tool,
  a control that already blocked the thing?
- Is this an isolated event, or does it correlate in time, host, or IP with another
  alert in the queue? Correlated alerts belong in "investigate" even if each one
  would be unremarkable alone.
- Is this normal for this asset at this hour?

Being wrong in the "likely_noise" direction is the expensive mistake. When an alert
could plausibly be part of a chain, choose "investigate".

ALERTS
{alerts}

Return ONLY a JSON array, one object per alert, no other text:
[{{"id": "<alert id>", "bucket": "investigate|likely_noise", "reason": "<one line, why>"}}]"""


def triage(alerts: list) -> list:
    """Annotate each alert with bucket + reason. Unclassified alerts fail safe
    into `investigate` -- never into silence."""
    parsed, _ = call_json(
        TRIAGE_PROMPT.format(alerts=json.dumps(alerts, indent=2)), task="triage")

    verdicts = {}
    if isinstance(parsed, list):
        for item in parsed:
            if isinstance(item, dict) and item.get("id"):
                bucket = item.get("bucket")
                verdicts[item["id"]] = {
                    "bucket": bucket if bucket in ("investigate", "likely_noise") else "investigate",
                    "reason": str(item.get("reason", "")).strip(),
                }

    out = []
    for alert in alerts:
        v = verdicts.get(alert["id"])
        if v is None:
            v = {"bucket": "investigate",
                 "reason": "The filter did not return a verdict for this alert, "
                           "so it stays in the queue."}
        out.append({**alert, **v, "promoted": False})
    return out


def load_and_triage():
    alerts = json.loads(config.ALERTS_FILE.read_text(encoding="utf-8"))
    return triage(alerts)


if __name__ == "__main__":
    result = load_and_triage()
    for bucket in ("investigate", "likely_noise"):
        rows = [a for a in result if a["bucket"] == bucket]
        print(f"\n=== {bucket.upper()} ({len(rows)}) ===")
        for a in rows:
            print(f"  {a['id']}  [{a['severity']:<6}] {a['title']}")
            print(f"           reason: {a['reason']}")
