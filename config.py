"""Single place for every knob. Model endpoint is swappable in one line."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA_DIR = ROOT / "data"
CACHE_DIR = ROOT / "cache"
WEB_DIR = ROOT / "web"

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

# --- Agent loop --------------------------------------------------------------
MAX_STEPS = 10           # hard cap: open models loop forever otherwise
MAX_TOOL_ROWS = 40       # rows a single tool call may return
HISTORY_SUMMARY_ROWS = 8 # rows of a tool result kept in the prompt history

# --- Log sources -------------------------------------------------------------
LOG_FILES = {
    "web_access.log": DATA_DIR / "web_access.log",
    "auth.log": DATA_DIR / "auth.log",
    "firewall.log": DATA_DIR / "firewall.log",
}
ALERTS_FILE = DATA_DIR / "alerts.json"

# Every log line in the demo dataset falls on this day.
DEFAULT_DATE = "2026-07-31"

SERVER_PORT = int(os.environ.get("OPENSECURE_PORT", "8800"))


def is_scripted() -> bool:
    return MODEL_URL in ("scripted", "", "mock")
