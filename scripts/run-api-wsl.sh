#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

if [[ "$(id -u)" -eq 0 ]]; then
  echo "VeriSpec's sandboxed API must run as a non-root WSL user." >&2
  exit 2
fi
if ! command -v bwrap >/dev/null 2>&1; then
  echo "bubblewrap is required; install it with: sudo apt install bubblewrap" >&2
  exit 2
fi
if ! command -v systemd-run >/dev/null 2>&1; then
  echo "systemd user scopes are required for memory and swap limits." >&2
  exit 2
fi

if [[ -n "${VERISPEC_WSL_PYTHON_ENV:-}" ]]; then
  python_env="$VERISPEC_WSL_PYTHON_ENV"
elif [[ -x "$repo_root/.venv/bin/python" ]]; then
  python_env="$repo_root/.venv"
else
  python_env="$HOME/.venvs/verispec"
fi
python="$python_env/bin/python"
if [[ ! -x "$python" ]]; then
  echo "WSL Python environment not found at $python_env (.venv or VERISPEC_WSL_PYTHON_ENV). Follow docs/INSTALLATION.md first." >&2
  exit 2
fi

if [[ -n "${VERISPEC_MODEL_PATH:-}" && -f "${VERISPEC_MODEL_PATH}" ]]; then
  model_path="$(realpath "${VERISPEC_MODEL_PATH}")"
else
  dotenv_model=""
  if [[ -f .env ]]; then
    dotenv_model="$(sed -n 's/^VERISPEC_MODEL_PATH=//p' .env | head -n 1 | tr -d '\r"' | tr '\\' '/')"
  fi
  if [[ -n "$dotenv_model" && -f "$dotenv_model" ]]; then
    model_path="$(realpath "$dotenv_model")"
  elif [[ -f "$repo_root/models/Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf" ]]; then
    model_path="$(realpath "$repo_root/models/Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf")"
  else
    mapfile -t model_files < <(find "$repo_root/models" -maxdepth 1 -type f -name '*.gguf' -print | sort)
    if [[ "${#model_files[@]}" -ne 1 ]]; then
      echo "Set VERISPEC_MODEL_PATH to one local GGUF file; found ${#model_files[@]} model files in models/." >&2
      exit 2
    fi
    model_path="${model_files[0]}"
  fi
fi

server_path="${VERISPEC_LLAMA_SERVER:-/usr/bin/llama-server}"
if [[ ! -x "$server_path" ]]; then
  server_path=/usr/bin/llama-server
fi
if [[ ! -x "$server_path" ]]; then
  echo "Install the local llama.cpp server in WSL and set VERISPEC_LLAMA_SERVER if it is elsewhere." >&2
  exit 2
fi

model_sha="${VERISPEC_MODEL_SHA256:-}"
if [[ -z "$model_sha" && -f .env ]]; then
  model_sha="$(sed -n 's/^VERISPEC_MODEL_SHA256=//p' .env | head -n 1)"
fi

export PYTHONPATH="$repo_root/src${PYTHONPATH:+:$PYTHONPATH}"
export PYTHON_DOTENV_DISABLED=1
export VERISPEC_MODEL_PATH="$model_path"
export VERISPEC_MODEL_SHA256="$model_sha"
export VERISPEC_LLAMA_SERVER="$server_path"
export VERISPEC_MODEL_CONTEXT="${VERISPEC_MODEL_CONTEXT:-4096}"
export VERISPEC_MODEL_THREADS="${VERISPEC_MODEL_THREADS:-8}"
export VERISPEC_MODEL_GPU_LAYERS="${VERISPEC_MODEL_GPU_LAYERS:-0}"
export VERISPEC_MODEL_BATCH_SIZE="${VERISPEC_MODEL_BATCH_SIZE:-128}"
export VERISPEC_CPP_COMPILER="${VERISPEC_CPP_COMPILER:-/usr/bin/clang++}"
export VERISPEC_CLANGXX="${VERISPEC_CLANGXX:-/usr/bin/clang++}"

exec "$python" -m verispec
