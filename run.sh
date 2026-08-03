#!/usr/bin/env bash
# Start the dashboard with the right interpreter and the right environment.
#
#   ./run.sh                 Northwind incident, live model on Modal
#   ./run.sh default         the original web-compromise dataset
#   ./run.sh northwind off   force the offline scripted model
#
# This exists because the two ways to get a confusing result are both
# environment mistakes, not code mistakes: running under macOS system Python
# (3.8, which cannot parse this code) and forgetting OPENSECURE_MODEL_URL, which
# silently leaves the dashboard on the scripted model while the badge quietly
# says so and nobody notices.
set -euo pipefail
cd "$(dirname "$0")"

PY="./.venv/bin/python"
[ -x "$PY" ] || { echo "no ./.venv -- create it with:"; \
  echo "    python3 -m venv .venv && ./.venv/bin/python -m pip install modal"; exit 1; }

export OPENSECURE_DATASET="${1:-northwind}"
export OPENSECURE_MODEL_TIMEOUT="${OPENSECURE_MODEL_TIMEOUT:-300}"

if [ "${2:-on}" = "off" ]; then
  unset OPENSECURE_MODEL_URL || true
  echo "model:   scripted (offline)"
else
  export OPENSECURE_MODEL_URL="${OPENSECURE_MODEL_URL:-https://algoroad--opensecure-vllm-serve.modal.run/v1}"
  echo "model:   $OPENSECURE_MODEL_URL"
  printf 'waking:  '
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 600 \
         "${OPENSECURE_MODEL_URL}/models" || echo 000)
  if [ "$code" = "200" ]; then echo "endpoint is warm"
  else echo "endpoint returned $code -- it will fall back to scripted per call, and say so"; fi
fi

echo "dataset: $OPENSECURE_DATASET"
echo "python:  $($PY -V)"
exec "$PY" server.py
