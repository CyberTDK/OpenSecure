"""Run the whole pipeline once and freeze the result to cache/demo.json.

This is the demo's insurance policy. If the model endpoint, the network, or the
venue wifi dies during judging, the UI replays this file and the demo still
runs. Regenerate it any time the logs or prompts change:

    python3 run_demo.py
"""
import json
from datetime import datetime, timezone

import config
from agent import get_alert, investigate
from noise_filter import load_and_triage
from report import attach_report

DEMO_ALERTS = {
    "default": ["ALRT-1041", "ALRT-1042"],
    # Entry point (the Okta login) and end point (the exfil threat) of the same
    # incident: the agent should converge on one story from either direction.
    "northwind": ["FW-0014", "GD-0007"],
}[config.DATASET]


def main():
    config.CACHE_DIR.mkdir(parents=True, exist_ok=True)
    print(f"model: {'scripted (offline)' if config.is_scripted() else config.MODEL_URL}\n")

    print("=== Part B: triaging the alert queue ===")
    triaged = load_and_triage()
    n_noise = sum(1 for a in triaged if a["bucket"] == "likely_noise")
    print(f"  {len(triaged) - n_noise} to investigate, {n_noise} demoted to likely_noise\n")

    runs = {}
    for alert_id in DEMO_ALERTS:
        print(f"=== Part A: investigating {alert_id} ===")
        run = investigate(get_alert(alert_id))
        print(f"=== Part C: building the report for {alert_id} ===")
        attach_report(run)
        audit = run["report"]["filter_audit"]
        print(f"  timeline: {audit['entries_verified']} verified, "
              f"{audit['entries_dropped']} dropped by the hallucination filter, "
              f"{audit['citations_repaired']} citations repaired\n")
        runs[alert_id] = run

    demo = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "provider": "scripted" if config.is_scripted() else config.MODEL_NAME,
        "model_url": config.MODEL_URL,
        "triage": triaged,
        "runs": runs,
    }
    path = config.CACHE_FILE
    path.write_text(json.dumps(demo, indent=2), encoding="utf-8")

    size = path.stat().st_size / 1024
    print(f"cached -> {path}  ({size:.0f} KB)")
    print("\nSanity check of the cached run:")
    for alert_id, run in runs.items():
        rpt = run["report"]
        print(f"  {alert_id}: {len(run['steps'])} agent steps, "
              f"{len(rpt['timeline'])} timeline entries, "
              f"verdict={rpt.get('verdict')}, severity={rpt.get('severity')}")
        unverified = [e for e in rpt["timeline"] if not e.get("verified")]
        assert not unverified, f"unverified entry leaked into the timeline: {unverified}"
    print("\nAll timeline entries trace back to a real line in data/. Cache is demo-ready.")


if __name__ == "__main__":
    main()
