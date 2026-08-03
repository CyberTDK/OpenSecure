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
CUDA_TAG = "13.0.2-devel-ubuntu22.04"   # "devel" ships nvcc; "runtime" does not.
# Must track the CUDA that torch pulls: vllm 0.26 installs torch 2.11, which is
# built against CUDA 13 (nvidia-cudnn-cu13, nvrtc 13.0.x). A 12.x base gives you
# an nvcc that disagrees with torch's headers when flashinfer JIT-compiles.

weights = modal.Volume.from_name("opensecure-weights", create_if_missing=True)

# Light image: just enough to pull the weights down. No torch, no vLLM.
download_image = (
    modal.Image.debian_slim(python_version="3.12")
    .pip_install("huggingface_hub[hf_xet]")
    .env({"HF_XET_HIGH_PERFORMANCE": "1", "HF_HOME": CACHE_DIR})
)

# Heavy image: only built when you actually deploy the server.
#
# This MUST be a CUDA "devel" base, not debian_slim. vLLM's flashinfer sampler
# JIT-compiles a CUDA kernel during engine startup and needs nvcc on the box;
# on debian_slim it dies with "Could not find nvcc and default
# cuda_home='/usr/local/cuda' doesn't exist" after the weights have already
# loaded, so the failure looks like a timeout rather than a missing toolchain.
vllm_image = (
    modal.Image.from_registry(
        f"nvidia/cuda:{CUDA_TAG}", add_python="3.12"
    )
    .entrypoint([])
    .apt_install("git")
    .pip_install(f"vllm=={VLLM_VERSION}", "huggingface_hub")
    .env({"HF_XET_HIGH_PERFORMANCE": "1", "HF_HOME": CACHE_DIR,
          "VLLM_USE_V1": "1", "CUDA_HOME": "/usr/local/cuda"})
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
