# Post-Alert IR Copilot

An incident-response copilot that takes over **after** the detection engine fires.
It filters alert noise, then runs an autonomous investigation agent that pivots
across log sources to reconstruct what happened — and presents the result as a
cited timeline where every AI claim is one click from its raw evidence.

The thesis: an analyst manually pivots across many tools to investigate one alert.
This collapses that into one autonomous investigation. And because we assume the
analyst does not trust the AI, **every conclusion is verifiable in one click**.

Scope is deliberately narrow: web-facing server compromise.

## Quickstart

```bash
./run.sh
```

That is the whole thing: it uses `./.venv/bin/python`, points the app at the
deployed model, wakes the endpoint, and serves <http://localhost:8800>.

```bash
./run.sh default        # the original web-compromise dataset
./run.sh northwind off  # force the offline scripted model
```

Use `run.sh` rather than launching `server.py` by hand. The two ways to get a
confusing result are both environment mistakes: running under macOS system
Python, and forgetting `OPENSECURE_MODEL_URL` — which leaves the dashboard
silently on the scripted model.

### First-time setup

The app itself has **no dependencies** and is standard library only, but it
needs **Python 3.10+** (macOS `/usr/bin/python3` is 3.8 and cannot parse this
code — you get a clear error, not a `TypeError`). Only `modal` needs installing,
and only if you are deploying the model.

```bash
python3 -m venv .venv && ./.venv/bin/python -m pip install modal
```

To regenerate the data and the cached fallback run:

```bash
./.venv/bin/python gen_data.py && ./.venv/bin/python run_demo.py
```

Then open <http://localhost:8800>.

`gen_data.py` writes the log corpus, `run_demo.py` runs the whole pipeline once and
freezes it to `cache/demo.json`, and `server.py` serves the dashboard.

Before presenting, run the smoke test:

```bash
python3 selftest.py
```

It checks the things that would actually ruin a demo: line numbers point at real
text, the loop terminates, the hallucination filter drops fabrications, MITRE IDs
validate, and the cached run still matches the log files on disk.

## Two datasets

Switch with one environment variable. Everything else — tools, prompts, MITRE
validation, cache — follows automatically.

| `OPENSECURE_DATASET` | Incident | Sources |
|---|---|---|
| `default` (unset) | Web shell on web-01, SSH pivot to db-01, 2.8 GB exfil | nginx, auth.log, firewall |
| `northwind` | INC-2026-0731-001: credential theft → MFA fatigue → AWS priv-esc → 4.18M record export | Okta, GuardDuty, admin portal, Palo Alto NGFW, Overmind |

```bash
export OPENSECURE_DATASET=northwind
python3 convert_northwind.py && python3 run_demo.py && python3 server.py
```

### The Northwind dataset

`convert_northwind.py` reads the five JSON exports from
`~/Downloads/incident_demo_dataset` and renders each event as **one
self-contained text line** in `data_northwind/`. That conversion is required,
not cosmetic: the citation guarantee is "file + line number, re-read from
disk", and a JSON array has no stable line identity.

Every converted line keeps its original `event_id`, and `provenance.json` maps
each one back to the source file so you can prove nothing was invented. All 56
events convert, matching the `event_count` in their `event_index.json`.

**One thing is added, not converted:** benign background traffic with `BG-`
event ids. Their export contains only the incident, so the noise filter had
nothing to demote. The 14 background events are marked in the converter, in
`provenance.json`, and in the triage reasons.

The agent gets five tools for this dataset — `query_okta`, `query_guardduty`,
`query_portal_logs`, `query_ngfw`, `query_asset_context` — and a separate
16-technique MITRE dictionary covering identity and cloud
(`T1078.004`, `T1621`, `T1556.006`, `T1098.003`, `T1530`, `T1562.008`, `T1041`, …).
A typical run pivots GuardDuty → Okta → portal → firewall → Overmind, produces
28 verified timeline entries, and cites all five sources.

### Feeding the incident in live

```bash
OPENSECURE_DATASET=northwind python3 feed_live.py --reset
```

Rewinds to the pre-incident state: logs keep only background traffic, the queue
keeps 5 benign alerts.

```bash
OPENSECURE_DATASET=northwind python3 feed_live.py
```

Appends the 56 incident events in timestamp order, roughly one per second, and
pushes each alert into the queue as its event lands. The dashboard polls every
4 seconds, so alerts appear on their own and new lines become citable
immediately — no restart. `--delay` changes the pace, `--restore` puts the full
dataset back.

Good demo order: `--reset`, show a quiet queue, start the feed, let the queue
fill, hit `POST /api/triage` to sort it, then investigate `FW-0014`.

## What "live" means here

The dashboard reads its data from disk on every request, so the demo is not a
frozen snapshot:

- **Logs.** `data/*.log` are re-read whenever their mtime or size changes. Append
  a line to a log file and the next tool query or citation click sees it, with no
  restart. Unchanged files are served from memory, so this costs nothing.
- **Alerts.** `data/alerts.json` is re-read on every `/api/state` call, and the
  dashboard polls it every 4 seconds. Drop a new alert into the file and it
  appears in the queue on its own, in the investigate bucket, marked as new since
  the last triage pass. Run the noise filter over it with
  `curl -X POST localhost:8800/api/triage`.
- **Triage verdicts and promotions** are held in memory and re-seeded from
  `cache/demo.json` on restart — so a restart always gives you a clean queue for
  the next run-through.

What is *not* live: the model (see below), and `cache/demo.json`, which is a
deliberately frozen fallback you regenerate with `run_demo.py`.

## How it works

**Part A — the agent loop** (`agent.py`, `model.py`, `tools.py`)

The model is a stateless text function: string in, string out. It cannot run code.
It emits JSON naming a tool; our Python runs the tool and feeds the result into the
next prompt. The "agent" is a `for` loop doing that, capped at 10 steps.

Tools are plain Python over the log files — no LLM inside them:

| tool | source |
|---|---|
| `query_web_logs(src_ip, start, end, contains)` | nginx access log |
| `query_auth_logs(host, user, start, end)` | Linux auth.log, both hosts |
| `query_firewall(host, ip, start, end)` | perimeter firewall flows |
| `finish(verdict)` | ends the investigation |

Every row returned carries `{"raw", "source", "line"}`. The line number is
mandatory — it is what makes a claim checkable later.

**Part B — the noise filter** (`noise_filter.py`)

One model call sorts the queue into `investigate` and `likely_noise`. Nothing is
ever deleted: demoted alerts stay on screen, collapsed, each with a one-line
reason, and any of them can be promoted back with one click. An alert that gets
demoted silently is an alert nobody ever looks at again — that is how a filter
becomes the incident. Unclassified alerts fail *open*, into `investigate`.

**Part C — timeline and narrative** (`report.py`)

One call over the finished investigation produces the ordered timeline, the
kill-chain summary, the agent's reasoning, and recommended actions. Two rails run
before an analyst sees any of it:

- **Hallucination filter.** Every entry claims a raw log line at a file and line
  number. We open the file and check. Text that isn't in the corpus is dropped and
  reported in the UI, not displayed as fact. Text that exists at a *different* line
  has its citation corrected. What the UI renders is always the bytes on disk, never
  the model's copy of them. Prove it: `python3 report.py ALRT-1041 --inject-hallucination`
  adds a plausible fabricated entry and you can watch the filter delete it.
- **MITRE validation.** Technique IDs are looked up in a fixed dictionary of the six
  techniques relevant to web compromise. Models invent convincing-looking IDs, so
  anything not in the dictionary is dropped rather than shown.

**Part D — the dashboard** (`server.py`, `web/index.html`)

Alert queue, live agent pivots, timeline with MITRE tags, and the citation drawer.
`http.server` and one HTML file — nothing to install, nothing to build.

## The scenario

One clean intrusion planted across three logs, buried in ordinary traffic:

```
203.0.113.66 probes web-01
  → POSTs a web shell to /portal/upload.php            02:17:33  T1190
  → runs commands via /uploads/status.php              02:17:58  T1505.003
  → reads /etc/shadow and svc_deploy's SSH key         02:19:20  T1003
  → fails to escalate to root on web-01                02:22:41
  → SSHes to db-01 with the stolen key                 02:24:51  T1021
  → mysqldump --all-databases as root                  02:25:30  T1059
  → 2.75 GiB out to 203.0.113.66:443                   02:31:07  T1041
```

Two cross-log correlations make the chain discoverable: the exfil destination is
the same IP that served the payload, and `svc_deploy` appears on both hosts (it
legitimately runs releases on web-01, which is why its key was there to steal).

Alert `ALRT-1041` enters from the web-01 end and `ALRT-1042` from the exfil end;
the agent reaches the same conclusion from either direction.

## Three-minute demo script

1. **The queue.** 12 alerts in, 2 flagged for investigation, 10 demoted with reasons.
   Expand "Likely noise" — nothing was deleted, and one click promotes any of them back.
2. **Click ALRT-1041 → Investigate.** The agent's pivots appear with its reasoning at
   each step: web log → auth log on web-01 → follow `svc_deploy` across hosts →
   firewall on db-01 → confirm the egress IP matches the entry IP → finish.
3. **The timeline.** Ten events, MITRE-tagged, initial access through exfiltration,
   plus the plain-English narrative. Point at the filter bar: *N of N claims verified
   against the raw log files.*
4. **Click any row.** The raw log line, highlighted in its surrounding context, with
   file and line number, re-read from disk at that moment. This is the point: you
   never have to take the AI's word for anything.
5. **Recommended actions** — and say it out loud: the tool recommends, a human acts.
   Nothing is executed, no host isolated, no key revoked.

Use **Replay cached run** for the staged version if the model endpoint is slow or
the venue wifi dies. It reveals the same investigation step by step and labels
itself as replayed.

## Swapping in the real model

The model URL is one config var. `config.py` reads it from the environment:

```bash
export OPENSECURE_MODEL_URL=https://<you>--opensecure-vllm-serve.modal.run/v1
```

```bash
export OPENSECURE_MODEL_URL=http://localhost:8000/v1
```

`modal_app.py` serves `fdtn-ai/Foundation-Sec-8B-Instruct` on Modal via vLLM, with
weights loaded into a Modal Volume at deploy time rather than per request:

```bash
modal run modal_app.py::download && modal deploy modal_app.py
```

### Verified working configuration

Deployed and driven end to end on 2026-08-01 (Modal workspace `algoroad`, L40S):

| | |
|---|---|
| Base image | `nvidia/cuda:13.0.2-devel-ubuntu22.04` |
| vLLM | `0.26.0` (pulls torch 2.11 / CUDA 13) |
| Cold start | ~4 min: image pull, 16 GB load, `init engine … took 110.73 s` |
| Warm latency | 1.5–3 s per agent step |

Two things that will bite if you change them. The base **must** be a CUDA
`devel` image — vLLM's flashinfer sampler JIT-compiles a kernel at engine
startup and needs `nvcc`; on `debian_slim` it dies *after* loading the weights,
so it looks like a startup timeout. And the CUDA major version must match what
torch pulls — vLLM 0.26 installs torch 2.11 built against CUDA 13, so a 12.x
base gives you an `nvcc` that disagrees with torch's headers.

### What the live model actually does

Honest notes from the first real run, against `FW-0014` on the Northwind data:

- **It does not volunteer `finish`.** The first run pivoted for all 10 steps and
  hit the cap with no verdict. `build_prompt` now makes the final step mandatory
  ("you may not call any query tool now"), after which it closed properly.
- **It wraps JSON in code fences and adds an "as an AI…" postamble.** The
  extractor strips both; no parse failures across a full run.
- **It repeats queries.** The duplicate-query nudge fired once and moved it on.
- **The hallucination filter earns its place: 8 of 10 entries verified, 2
  dropped.** One invented a MITRE ID outside the validated set. The other
  labelled an entry "Privilege escalation attempt" — correct for
  `guardduty.log:4` — but pasted a *different* finding's text as the evidence.
  Claim and evidence disagreed, so it never reached the analyst.

That last point is the demo. The scripted model scores 28/28 because it copies
text programmatically and cannot hallucinate; the real model scores 8/10, and
the two it got wrong are exactly the kind of error an analyst would otherwise
have to catch by hand.

**Unset, the project runs a scripted offline model.** It returns hand-written but
structurally identical JSON, so the loop, the filters, the cache and the UI all work
with no GPU attached. It is labelled "scripted (offline)" in the header badge and in
every persisted run — a scripted run is never presented as a model run. `modal_app.py`
itself has not been executed here (no Modal account or GPU in this environment);
expect to re-pin the vLLM version when you deploy.

Note that with the scripted model a live investigation completes instantly, which
undersells the autonomy. Against a real endpoint each step takes a few seconds and
the pivots are visible as they happen; offline, use **Replay cached run** to show
that pacing.

## Safety and responsible AI

- **No auto-remediation.** The tool recommends; the human acts. Nothing is executed.
- **Nothing is deleted by the noise filter**, and unclassifiable alerts fail into the
  queue rather than into silence.
- **No unverified claim reaches the analyst.** Timeline text is re-read from disk;
  fabrications are dropped and the drop is shown, not hidden.
- **MITRE IDs come from a fixed dictionary**, never from free generation.
- **Hard step cap** on the loop, `try/except` around every tool call, and raw model
  output logged before every parse.

## Non-goals

No detection engine (assumed upstream). No Windows, AD, cloud, or email sources.
No auto-remediation. No auth, no multi-user. No agent framework — a hand-written
loop was faster to build and easier to debug than LangChain.

## Files

```
config.py        every knob, including the swappable model URL
gen_data.py      generates the log corpus and alert queue
tools.py         log-query tools + citation context reader
model.py         OpenAI-compatible client, JSON extraction, scripted fallback
agent.py         the investigation loop
noise_filter.py  Part B
report.py        timeline, narrative, hallucination filter, MITRE validation
run_demo.py      runs everything once and caches it
selftest.py      pre-demo smoke test (runs against whichever dataset is active)
server.py        stdlib HTTP API + static serving
web/index.html   the dashboard
modal_app.py     vLLM on Modal

convert_northwind.py  turns the teammate's JSON exports into citable log lines
feed_live.py          replays the Northwind incident into the logs in real time
data/                 web-compromise dataset
data_northwind/       converted identity-compromise dataset (+ _full/ pristine copy)
```
