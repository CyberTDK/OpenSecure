"""The agent: a for-loop around a stateless text function.

Each turn we hand the model the alert plus a summarised transcript of what it
has already looked at, it replies with one JSON tool call, we run that tool and
append the result. No agent framework -- this is the whole thing.
"""
import json
import time
import traceback
from datetime import datetime, timezone

import config
from model import call_json
from tools import TOOL_SPEC, run_tool, summarise_result

SYSTEM = """You are a senior incident responder working a live alert.

The estate: {estate}
You can only read logs. You cannot run commands on hosts and you never remediate.

You investigate by calling ONE tool at a time. Available tools:

{tools}

Reply with ONLY this JSON object and nothing else:
{{"tool": "<tool name>", "args": {{...}}, "reasoning": "<why this pivot, one sentence>"}}

No markdown, no code fences, no preamble, no explanation outside the JSON.

How to investigate well:
- Start from what the alert names, then pivot on what you actually find.
- Follow identifiers across log sources: an IP, a username, a hostname seen in
  one source is a lead in another.
- Prefer a new pivot over re-running a query you already ran.
- Call finish as soon as you can explain initial access, what the attacker did,
  and whether data left the network. Do not pad the investigation."""

# The template above carries {estate}/{tools} placeholders; resolve them once at
# import against the active dataset.
SYSTEM = SYSTEM.format(estate=config.ESTATE, tools=TOOL_SPEC)


def build_prompt(alert: dict, history: list) -> str:
    parts = [
        "ALERT UNDER INVESTIGATION",
        json.dumps(alert, indent=2),
        "",
        f"You have taken {len(history)} of a maximum {config.MAX_STEPS} steps.",
    ]
    if not history:
        parts += ["", "Nothing has been investigated yet. Make your first tool call."]
    else:
        parts += ["", "INVESTIGATION SO FAR", ""]
        for step in history:
            parts.append(f"[step {step['n']}] {step['tool']}({_fmt_args(step['args'])})")
            parts.append(f"  why: {step['reasoning']}")
            parts.append(f"  result: {step['result_summary']}")
            parts.append("")
        remaining = config.MAX_STEPS - len(history)
        if remaining <= 1:
            # Open models will happily keep pivoting until the cap and never
            # call finish, which loses the verdict entirely. Make the last step
            # mandatory rather than suggested.
            parts.append(
                "THIS IS YOUR FINAL STEP. You may not call any query tool now. "
                'Reply with the finish tool and a complete verdict:\n'
                '{"tool": "finish", "args": {"verdict": "<what happened, in full>"}, '
                '"reasoning": "<how you got there>"}')
        elif remaining <= 3:
            parts.append(f"Make your next tool call. Only {remaining} steps remain. "
                         "If you can already explain initial access, what the attacker did, "
                         "and whether data left, call finish now instead of pivoting again.")
        else:
            parts.append(f"Make your next tool call. {remaining} step(s) remain; "
                         "call finish before you run out.")
    return "\n".join(parts)


def _fmt_args(args: dict) -> str:
    return ", ".join(f"{k}={v!r}" for k, v in (args or {}).items())


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def run_path(alert_id: str):
    config.CACHE_DIR.mkdir(parents=True, exist_ok=True)
    return config.CACHE_DIR / f"run_{alert_id}.json"


def persist(run: dict):
    """Write after every step so the UI can watch the investigation unfold."""
    path = run_path(run["alert"]["id"])
    path.write_text(json.dumps(run, indent=2), encoding="utf-8")
    return path


def investigate(alert: dict, on_step=None) -> dict:
    """Run the loop to a verdict. Never raises -- a bad step is recorded, not fatal."""
    run = {
        "alert": alert,
        "provider": "scripted" if config.is_scripted() else config.MODEL_NAME,
        "model_url": config.MODEL_URL,
        "started_at": _now(),
        "finished_at": None,
        "status": "running",
        "steps": [],
        "verdict": None,
        "stop_reason": None,
        "report": None,
    }
    persist(run)
    history = []
    seen_calls = {}

    for n in range(1, config.MAX_STEPS + 1):
        print(f"\n--- step {n}/{config.MAX_STEPS} -----------------------------------")
        t0 = time.time()
        step = {"n": n, "tool": None, "args": {}, "reasoning": "", "raw_model_output": "",
                "result_summary": "", "rows": [], "matched": 0, "error": None,
                "at": _now(), "seconds": 0.0}
        try:
            decision, raw = call_json(build_prompt(alert, history), task="agent", system=SYSTEM)
            step["raw_model_output"] = raw
            if not isinstance(decision, dict) or not decision.get("tool"):
                step["error"] = "unparseable decision after retry"
                step["tool"] = "(none)"
                step["result_summary"] = ("ERROR: your last reply was not a JSON object with a "
                                          "\"tool\" field. Reply with only the JSON object.")
            else:
                step["tool"] = str(decision.get("tool"))
                step["args"] = decision.get("args") or {}
                step["reasoning"] = str(decision.get("reasoning", "")).strip()
                print(f"  -> {step['tool']}({_fmt_args(step['args'])})")

                if step["tool"] == "finish":
                    run["verdict"] = (step["args"].get("verdict")
                                      or decision.get("verdict")
                                      or step["reasoning"])
                    step["result_summary"] = run["verdict"]
                    step["seconds"] = round(time.time() - t0, 2)
                    run["steps"].append(step)
                    run["stop_reason"] = "finish"
                    if on_step:
                        on_step(step, run)
                    persist(run)
                    break

                sig = f"{step['tool']}({_fmt_args(step['args'])})"
                if sig in seen_calls:
                    # Open models get stuck re-running a query that told them
                    # nothing. Spend the step on a correction, not a repeat.
                    step["error"] = "duplicate query"
                    step["result_summary"] = (
                        f"You already ran {sig} at step {seen_calls[sig]} and got the result "
                        "above. Running it again cannot tell you anything new -- pivot to a "
                        "different log source, identifier, or time window, or call finish.")
                    print(f"  !! duplicate of step {seen_calls[sig]}; nudging the model to pivot")
                    step["seconds"] = round(time.time() - t0, 2)
                    run["steps"].append(step)
                    history.append(step)
                    if on_step:
                        on_step(step, run)
                    persist(run)
                    continue
                seen_calls[sig] = n

                result = run_tool(step["tool"], step["args"])
                if "error" in result:
                    step["error"] = result["error"]
                step["rows"] = result.get("rows", [])
                step["matched"] = result.get("matched", 0)
                step["result_summary"] = summarise_result(
                    step["tool"], result, config.HISTORY_SUMMARY_ROWS)
                print(f"  <- {step['result_summary'].splitlines()[0]}")
        except Exception as e:                                   # noqa: BLE001
            step["error"] = f"{type(e).__name__}: {e}"
            step["result_summary"] = f"ERROR: {step['error']}"
            traceback.print_exc()

        step["seconds"] = round(time.time() - t0, 2)
        run["steps"].append(step)
        history.append(step)
        if on_step:
            on_step(step, run)
        persist(run)
    else:
        run["stop_reason"] = "step_cap"
        run["verdict"] = ("Step cap reached before the agent called finish. "
                          "Findings below are partial.")

    run["status"] = "done"
    run["finished_at"] = _now()
    run["evidence_lines"] = sum(len(s["rows"]) for s in run["steps"])
    persist(run)
    print(f"\n=== investigation complete: {len(run['steps'])} steps, "
          f"stop_reason={run['stop_reason']} ===")
    return run


def load_alerts():
    return json.loads(config.ALERTS_FILE.read_text(encoding="utf-8"))


def get_alert(alert_id: str):
    for a in load_alerts():
        if a["id"] == alert_id:
            return a
    raise KeyError(f"no alert {alert_id!r}")


if __name__ == "__main__":
    import sys
    aid = sys.argv[1] if len(sys.argv) > 1 else "ALRT-1041"
    r = investigate(get_alert(aid))
    print("\nVERDICT:\n", r["verdict"])
    print("\npersisted ->", run_path(aid))
