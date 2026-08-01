"""Single place for every knob. Model endpoint is swappable in one line."""
import os
import sys
from pathlib import Path

# macOS still ships /usr/bin/python3 as 3.8, which dies on `str | None` deep
# inside tools.py with an unhelpful TypeError. Fail here with the fix instead.
if sys.version_info < (3, 10):
    sys.exit(
        f"OpenSecure needs Python 3.10+, but this is {sys.version.split()[0]} "
        f"({sys.executable}).\n"
        "On macOS, /usr/bin/python3 is Apple's old system Python. Use your "
        "conda/homebrew one, e.g.:\n"
        "    ~/miniconda3/bin/python3 server.py"
    )

ROOT = Path(__file__).resolve().parent
CACHE_DIR = ROOT / "cache"
WEB_DIR = ROOT / "web"

# --- Datasets ----------------------------------------------------------------
# Two incidents live side by side. Switch with:
#   export OPENSECURE_DATASET=northwind
DATASETS = {
    "default": {
        "label": "Web compromise (web-01 / db-01)",
        "dir": ROOT / "data",
        "logs": ["web_access.log", "auth.log", "firewall.log"],
        "date": "2026-07-31",
        "estate": ("web-01 (10.0.1.10, public nginx) and db-01 (10.0.2.20, internal database)."),
    },
    "northwind": {
        "label": "Identity compromise INC-2026-0731-001 (Northwind)",
        "dir": ROOT / "data_northwind",
        "logs": ["okta.log", "guardduty.log", "portal_access.log", "ngfw.log",
                 "asset_context.log"],
        "date": "2026-07-31",
        "estate": (
            "Northwind Corp. Identity is Okta (northwind-corp.okta.com). Cloud is AWS account "
            "419277312840 in eu-west-2, monitored by GuardDuty. The Northwind Admin Portal runs "
            "on webapp-prod-02 (private 10.42.7.19, public NAT 198.51.100.20, EC2 "
            "i-0a37fd91c4b8e2705). Perimeter is a Palo Alto NGFW, fw-lon-edge-01. Overmind "
            "provides infrastructure context: asset ownership, IAM drift, data classification, "
            "blast radius and control state -- it is context, not telemetry."),
    },
}

DATASET = os.environ.get("OPENSECURE_DATASET", "default")
if DATASET not in DATASETS:
    raise SystemExit(f"unknown dataset {DATASET!r}; choose from {sorted(DATASETS)}")

_ACTIVE = DATASETS[DATASET]
DATA_DIR = _ACTIVE["dir"]
ESTATE = _ACTIVE["estate"]
DATASET_LABEL = _ACTIVE["label"]

# Each dataset caches its own frozen run so they never clobber each other.
CACHE_FILE = CACHE_DIR / ("demo.json" if DATASET == "default" else f"demo_{DATASET}.json")

# --- Model serving -----------------------------------------------------------
# Point this at Modal (see modal_app.py) or any local OpenAI-compatible server:
#   export OPENSECURE_MODEL_URL=https://<user>--opensecure-vllm-serve.modal.run/v1
#   export OPENSECURE_MODEL_URL=http://localhost:8000/v1      # local vLLM / llama.cpp
# Leave unset (or "scripted") to run the offline scripted model, which returns
# hand-written but structurally identical JSON so the pipeline is demoable with
# no GPU attached.
MODEL_URL = os.environ.get("OPENSECURE_MODEL_URL", "scripted").rstrip("/")
MODEL_NAME = os.environ.get("OPENSECURE_MODEL_NAME", "fdtn-ai/Foundation-Sec-8B-Instruct")
MODEL_API_KEY = os.environ.get("OPENSECURE_MODEL_KEY", "not-needed")
MODEL_TIMEOUT = float(os.environ.get("OPENSECURE_MODEL_TIMEOUT", "120"))
MODEL_TEMPERATURE = float(os.environ.get("OPENSECURE_MODEL_TEMP", "0.1"))
MODEL_MAX_TOKENS = int(os.environ.get("OPENSECURE_MODEL_MAX_TOKENS", "1024"))

# Output budget per task. One agent step is a single small JSON object, but the
# report is a full timeline plus a multi-paragraph narrative -- at 1024 tokens it
# truncates mid-JSON and fails to parse, which looks like the model being bad at
# JSON when it is really just being cut off.
MAX_TOKENS_BY_TASK = {
    "agent": MODEL_MAX_TOKENS,
    "triage": int(os.environ.get("OPENSECURE_MAX_TOKENS_TRIAGE", "4096")),
    "report": int(os.environ.get("OPENSECURE_MAX_TOKENS_REPORT", "8192")),
}

# --- Agent loop --------------------------------------------------------------
MAX_STEPS = 10           # hard cap: open models loop forever otherwise
MAX_TOOL_ROWS = 40       # rows a single tool call may return
HISTORY_SUMMARY_ROWS = 8 # rows of a tool result kept in the prompt history

# --- Log sources -------------------------------------------------------------
LOG_FILES = {name: DATA_DIR / name for name in _ACTIVE["logs"]}
ALERTS_FILE = DATA_DIR / "alerts.json"

# Every log line in the demo datasets falls on this day.
DEFAULT_DATE = _ACTIVE["date"]

SERVER_PORT = int(os.environ.get("OPENSECURE_PORT", "8800"))


def is_scripted() -> bool:
    return MODEL_URL in ("scripted", "", "mock")
