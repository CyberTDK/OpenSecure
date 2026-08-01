"""Serve fdtn-ai/Foundation-Sec-8B-Instruct on Modal as an OpenAI-compatible API.

    pip install modal && modal setup
    modal run    modal_app.py::download    # one-off, CPU only: weights -> Volume
    modal deploy modal_app.py              # starts the GPU server, prints the URL
    export OPENSECURE_MODEL_URL=https://<workspace>--opensecure-vllm-serve.modal.run/v1

Weights live in a Modal Volume and are pulled once by `download`, never per
request -- a cold start that fetches 16 GB is how a live demo dies.

The download step deliberately uses a small CPU-only image so you do not have to
build the multi-gigabyte vLLM image before you are ready to spend GPU seconds.
"""
import subprocess

import modal

MODEL_NAME = "fdtn-ai/Foundation-Sec-8B-Instruct"
CACHE_DIR = "/weights"
GPU = "L40S"                  # 48 GB: 8B at bf16 leaves plenty for KV cache
VLLM_VERSION = "0.26.0"

weights = modal.Volume.from_name("opensecure-weights", create_if_missing=True)

# Light image: just enough to pull the weights down. No torch, no vLLM.
download_image = (
    modal.Image.debian_slim(python_version="3.12")
    .pip_install("huggingface_hub[hf_xet]")
    .env({"HF_XET_HIGH_PERFORMANCE": "1", "HF_HOME": CACHE_DIR})
)

# Heavy image: only built when you actually deploy the server.
vllm_image = (
    modal.Image.debian_slim(python_version="3.12")
    .pip_install(f"vllm=={VLLM_VERSION}", "huggingface_hub")
    .env({"HF_XET_HIGH_PERFORMANCE": "1", "HF_HOME": CACHE_DIR,
          "VLLM_USE_V1": "1"})
)

app = modal.App("opensecure-vllm")


@app.function(image=download_image, volumes={CACHE_DIR: weights}, timeout=60 * 60)
def download():
    """Run once. Populates the Volume so serve() starts without a download."""
    from huggingface_hub import snapshot_download

    path = snapshot_download(
        MODEL_NAME,
        ignore_patterns=["*.pt", "*.bin", "*.pth", "original/*"],
    )
    weights.commit()

    import os
    total = sum(os.path.getsize(os.path.join(r, f))
                for r, _, fs in os.walk(path) for f in fs)
    print(f"cached {MODEL_NAME} -> {path} ({total / 1e9:.1f} GB)")
    return total


@app.function(
    image=vllm_image,
    gpu=GPU,
    volumes={CACHE_DIR: weights},
    timeout=60 * 60,
    scaledown_window=60 * 10,     # stay warm through the demo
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
        "--max-model-len", "16384",
        "--gpu-memory-utilization", "0.90",
    ]), shell=True)
