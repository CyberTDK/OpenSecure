"""Serve fdtn-ai/Foundation-Sec-8B-Instruct on Modal as an OpenAI-compatible API.

    pip install modal && modal setup
    modal run   modal_app.py::download     # one-off: weights -> Modal Volume
    modal deploy modal_app.py              # get the https URL
    export OPENSECURE_MODEL_URL=https://<you>--opensecure-vllm-serve.modal.run/v1

Weights live in a Volume and are pulled once at deploy time, never per request --
a cold start that downloads 16 GB of weights is how a live demo dies.

NOTE: this file has not been executed in this repo (no Modal account or GPU in
the dev environment). Expect to pin vllm to whatever version is current when you
deploy. Everything else in the project runs without it.
"""
import subprocess

import modal

MODEL_NAME = "fdtn-ai/Foundation-Sec-8B-Instruct"
CACHE_DIR = "/weights"
GPU = "A100-40GB"        # an L40S or A10G also works for an 8B at bf16

weights = modal.Volume.from_name("opensecure-weights", create_if_missing=True)

image = (
    modal.Image.debian_slim(python_version="3.11")
    .pip_install(
        "vllm==0.6.3.post1",
        "huggingface_hub[hf_transfer]==0.26.2",
        "hf-transfer==0.1.8",
    )
    .env({"HF_HUB_ENABLE_HF_TRANSFER": "1", "HF_HOME": CACHE_DIR})
)

app = modal.App("opensecure-vllm", image=image)


@app.function(volumes={CACHE_DIR: weights}, timeout=60 * 60)
def download():
    """Run once. Populates the Volume so serve() starts without a download."""
    from huggingface_hub import snapshot_download
    snapshot_download(MODEL_NAME, ignore_patterns=["*.pt", "*.bin"])
    weights.commit()
    print(f"{MODEL_NAME} cached in the volume")


@app.function(
    gpu=GPU,
    volumes={CACHE_DIR: weights},
    timeout=60 * 60,
    scaledown_window=60 * 10,     # keep it warm through the demo
    max_containers=1,
)
@modal.concurrent(max_inputs=16)
@modal.web_server(port=8000, startup_timeout=60 * 12)
def serve():
    subprocess.Popen(" ".join([
        "vllm", "serve", MODEL_NAME,
        "--served-model-name", MODEL_NAME,
        "--host", "0.0.0.0",
        "--port", "8000",
        "--max-model-len", "8192",
        "--gpu-memory-utilization", "0.90",
        "--disable-log-requests",
    ]), shell=True)
