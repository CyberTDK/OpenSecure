"""Part C: turn a finished investigation into a cited timeline and a narrative.

Two safety rails live here, and they are the reason an analyst can trust the
output enough to act on it:

1. Hallucination filter -- every timeline entry claims a raw log line at a
   file+line. We open the file and check. Claims that are not in the corpus are
   dropped, not shown. The text displayed in the UI is always the bytes on disk,
   never the model's copy of them.
2. MITRE validation -- technique IDs are looked up in a fixed dictionary.
   Models invent plausible-looking IDs; anything not in the dictionary is
   dropped rather than displayed.
"""
import json
import re

import config
from model import call_json
from tools import get_line, read_lines

# The only techniques this scoped tool will ever display. Freely generated IDs
# are the single easiest thing for a model to hallucinate convincingly.
CLASSIC_MITRE = {
    "T1190":     {"name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    "T1505.003": {"name": "Server Software Component: Web Shell", "tactic": "Persistence"},
    "T1059":     {"name": "Command and Scripting Interpreter", "tactic": "Execution"},
    "T1003":     {"name": "OS Credential Dumping", "tactic": "Credential Access"},
    "T1021":     {"name": "Remote Services", "tactic": "Lateral Movement"},
    "T1041":     {"name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration"},
}

# Identity-and-cloud techniques for INC-2026-0731-001. Same rule as above: the
# model may only label an entry with an ID that appears here.
NORTHWIND_MITRE = {
    "T1078.004": {"name": "Valid Accounts: Cloud Accounts", "tactic": "Initial Access"},
    "T1621":     {"name": "Multi-Factor Authentication Request Generation", "tactic": "Credential Access"},
    "T1556.006": {"name": "Modify Authentication Process: Multi-Factor Authentication", "tactic": "Persistence"},
    "T1098":     {"name": "Account Manipulation", "tactic": "Persistence"},
    "T1098.001": {"name": "Account Manipulation: Additional Cloud Credentials", "tactic": "Persistence"},
    "T1098.003": {"name": "Account Manipulation: Additional Cloud Roles", "tactic": "Privilege Escalation"},
    "T1087.004": {"name": "Account Discovery: Cloud Account", "tactic": "Discovery"},
    "T1580":     {"name": "Cloud Infrastructure Discovery", "tactic": "Discovery"},
    "T1619":     {"name": "Cloud Storage Object Discovery", "tactic": "Discovery"},
    "T1530":     {"name": "Data from Cloud Storage", "tactic": "Collection"},
    "T1213":     {"name": "Data from Information Repositories", "tactic": "Collection"},
    "T1555.006": {"name": "Credentials from Password Stores: Cloud Secrets Management Stores", "tactic": "Credential Access"},
    "T1562.008": {"name": "Impair Defenses: Disable or Modify Cloud Logs", "tactic": "Defense Evasion"},
    "T1071.001": {"name": "Application Layer Protocol: Web Protocols", "tactic": "Command and Control"},
    "T1071.004": {"name": "Application Layer Protocol: DNS", "tactic": "Command and Control"},
    "T1041":     {"name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration"},
}

MITRE = NORTHWIND_MITRE if config.DATASET == "northwind" else CLASSIC_MITRE

REPORT_PROMPT = """You have finished investigating this alert. Write the incident report.

ALERT
{alert}

EVIDENCE GATHERED (every line is quoted as source:line: raw text)
{evidence}

YOUR VERDICT
{verdict}

Return ONLY this JSON object:

{{
  "timeline": [
    {{"time": "HH:MM:SS", "host": "web-01|db-01", "event": "<what happened, one sentence>",
      "mitre_id": "<one of: {mitre_ids}>",
      "source": "<log file name>", "line": <line number>, "raw": "<the log line, copied EXACTLY>"}}
  ],
  "summary": "<plain-English kill-chain narrative: initial access, execution, credential access, lateral movement, exfiltration. Several short paragraphs.>",
  "reasoning": "<how you reached the verdict, and which pivot mattered most>",
  "verdict": "true_positive|false_positive|inconclusive",
  "severity": "critical|high|medium|low",
  "recommendations": ["<action for the human analyst>", "..."]
}}

Rules:
- Only include timeline entries backed by a line above. Every raw value must be
  copied character for character from the evidence, with its real source and line
  number. Entries whose raw text is not found at that exact location are deleted
  automatically before an analyst sees them, so inventing one costs you the entry.
- Use only the listed MITRE IDs. Do not invent technique IDs.
- Recommend actions for a human to take. You never remediate anything yourself.
- No markdown, no code fences, no text outside the JSON object."""


def _evidence_block(run: dict, limit: int = 120) -> str:
    """Every distinct line the agent actually retrieved, deduplicated."""
    seen, out = set(), []
    for step in run["steps"]:
        for row in step.get("rows", []):
            key = (row["source"], row["line"])
            if key in seen:
                continue
            seen.add(key)
            out.append(f"{row['source']}:{row['line']}: {row['raw']}")
    return "\n".join(out[:limit]) or "(no evidence rows were retrieved)"


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", str(s or "")).strip()


def verify_entry(entry: dict) -> tuple[str, str | None]:
    """Check an entry's raw text against the file on disk.

    Returns (status, true_raw) where status is "verified", "repaired" (the text
    exists but at a different line, which we correct), or "hallucinated".
    """
    source, claimed = entry.get("source"), _norm(entry.get("raw"))
    if not source or not claimed:
        return "hallucinated", None
    try:
        actual = get_line(source, entry.get("line"))
    except Exception:                                            # noqa: BLE001
        return "hallucinated", None

    if actual is not None:
        a = _norm(actual)
        if a == claimed or claimed in a or a in claimed:
            return "verified", actual

    # Right text, wrong line number: locate it and correct the citation.
    try:
        for n, raw in enumerate(read_lines(source), start=1):
            if _norm(raw) == claimed or claimed in _norm(raw):
                entry["line"] = n
                return "repaired", raw
    except Exception:                                            # noqa: BLE001
        pass
    return "hallucinated", None


def validate(report: dict) -> dict:
    """Apply both rails. Returns the report with a filter audit attached."""
    entries = report.get("timeline") or []
    kept, dropped = [], []

    for entry in entries:
        if not isinstance(entry, dict):
            dropped.append({"reason": "malformed entry", "entry": str(entry)[:200]})
            continue

        status, true_raw = verify_entry(entry)
        if status == "hallucinated":
            dropped.append({
                "reason": "raw log text not found in the source file",
                "claimed": f"{entry.get('source')}:{entry.get('line')}",
                "entry": _norm(entry.get("raw"))[:200],
                "event": entry.get("event", ""),
            })
            continue

        mid = str(entry.get("mitre_id") or "").strip().upper()
        if mid and mid not in MITRE:
            dropped.append({
                "reason": f"MITRE technique {mid} is not in the validated set",
                "claimed": f"{entry.get('source')}:{entry.get('line')}",
                "event": entry.get("event", ""),
            })
            continue

        # Displayed text is always the bytes on disk, not the model's copy.
        entry["raw"] = true_raw
        entry["verified"] = True
        entry["citation_repaired"] = (status == "repaired")
        if mid:
            entry["mitre_id"] = mid
            entry["mitre_name"] = MITRE[mid]["name"]
            entry["mitre_tactic"] = MITRE[mid]["tactic"]
        kept.append(entry)

    kept.sort(key=lambda e: str(e.get("time", "")))
    report["timeline"] = kept
    report["filter_audit"] = {
        "entries_proposed": len(entries),
        "entries_verified": len(kept),
        "entries_dropped": len(dropped),
        "citations_repaired": sum(1 for e in kept if e.get("citation_repaired")),
        "dropped": dropped,
    }

    ids = [e.get("mitre_id") for e in kept if e.get("mitre_id")]
    report["mitre_coverage"] = [
        {"id": i, **MITRE[i]} for i in dict.fromkeys(ids) if i in MITRE
    ]
    return report


def build_report(run: dict, inject_hallucination: bool = False) -> dict:
    """One model call over the whole investigation, then both safety rails."""
    prompt = REPORT_PROMPT.format(
        alert=json.dumps(run["alert"], indent=2),
        evidence=_evidence_block(run),
        verdict=run.get("verdict") or "(none recorded)",
        mitre_ids=", ".join(MITRE),
    )
    parsed, raw = call_json(prompt, task="report")
    if not isinstance(parsed, dict):
        parsed = {"timeline": [], "summary": "Report generation failed to parse.",
                  "reasoning": "", "verdict": "inconclusive", "severity": "unknown",
                  "recommendations": [], "parse_failed": True, "raw_output": raw[:2000]}

    if inject_hallucination:
        # Demo/test only: a fabricated-but-plausible entry, to show the filter
        # catching something rather than just claiming that it would.
        parsed.setdefault("timeline", []).append({
            "time": "02:28:00", "host": "db-01",
            "event": "Attacker cleared /var/log/wtmp to cover their tracks",
            "mitre_id": "T1070.002",
            "source": "auth.log", "line": 15,
            "raw": "Jul 31 02:28:00 db-01 root: log file /var/log/wtmp truncated",
        })

    report = validate(parsed)
    report["evidence_lines_available"] = len(_evidence_block(run).splitlines())
    return report


def attach_report(run: dict, inject_hallucination: bool = False) -> dict:
    from agent import persist
    run["report"] = build_report(run, inject_hallucination=inject_hallucination)
    persist(run)
    return run


if __name__ == "__main__":
    import sys
    from agent import run_path

    aid = sys.argv[1] if len(sys.argv) > 1 else "ALRT-1041"
    inject = "--inject-hallucination" in sys.argv
    run = json.loads(run_path(aid).read_text(encoding="utf-8"))
    rpt = attach_report(run, inject_hallucination=inject)["report"]

    print("\n=== TIMELINE ===")
    for e in rpt["timeline"]:
        tag = f"{e.get('mitre_id','-'):>9}"
        flag = " (citation repaired)" if e.get("citation_repaired") else ""
        print(f"{e['time']}  {e['host']:<7} {tag}  {e['event']}")
        print(f"           {e['source']}:{e['line']}{flag}")
    print("\n=== FILTER AUDIT ===")
    print(json.dumps(rpt["filter_audit"], indent=2))
    print("\n=== SUMMARY ===")
    print(rpt["summary"])
