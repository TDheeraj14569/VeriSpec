#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

if [[ "$(id -u)" -eq 0 ]]; then
  echo "VeriSpec must run as a non-root user for sandbox isolation." >&2
  exit 2
fi
if [[ ! -x .venv/bin/python ]]; then
  echo "Offline environment is not installed. Run ./scripts/install-offline-linux.sh first." >&2
  exit 2
fi
for command in bwrap systemd-run clang++ cmake; do
  if ! command -v "$command" >/dev/null 2>&1; then
    echo "Required Ubuntu host tool '$command' is missing." >&2
    exit 2
  fi
done

mkdir -p data artifacts
export PYTHONPATH="$repo_root/src${PYTHONPATH:+:$PYTHONPATH}"
export PYTHON_DOTENV_DISABLED=1
export VERISPEC_DB_PATH="${VERISPEC_DB_PATH:-$repo_root/data/verispec.sqlite3}"
export VERISPEC_MODEL_PATH="${VERISPEC_MODEL_PATH:-$repo_root/models/Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf}"
export VERISPEC_MODEL_SHA256="${VERISPEC_MODEL_SHA256:-1664fccab734674a50763490a8c6931b70e3f2f8ec10031b54806d30e5f956b6}"
export VERISPEC_LLAMA_SERVER="${VERISPEC_LLAMA_SERVER:-$repo_root/runtime/llama-server}"
export VERISPEC_FRONTEND_DIST="${VERISPEC_FRONTEND_DIST:-$repo_root/frontend/dist}"
export VERISPEC_MODEL_CONTEXT="${VERISPEC_MODEL_CONTEXT:-4096}"
export VERISPEC_MODEL_THREADS="${VERISPEC_MODEL_THREADS:-8}"
export VERISPEC_MODEL_GPU_LAYERS="${VERISPEC_MODEL_GPU_LAYERS:-0}"
export VERISPEC_MODEL_BATCH_SIZE="${VERISPEC_MODEL_BATCH_SIZE:-128}"
export VERISPEC_CPP_COMPILER="${VERISPEC_CPP_COMPILER:-$(command -v clang++ || command -v g++)}"
export VERISPEC_CLANGXX="${VERISPEC_CLANGXX:-$(command -v clang++ || true)}"

exec .venv/bin/python -m verispec
