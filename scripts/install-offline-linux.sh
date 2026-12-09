#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

if [[ "$(uname -s)" != Linux || "$(uname -m)" != x86_64 ]]; then
  echo "This bundle targets x86_64 Linux (validated on Ubuntu 26.04 / WSL2)." >&2
  exit 2
fi
if [[ ! -d wheelhouse || ! -s wheelhouse ]]; then
  echo "The bundled Python wheelhouse is missing or empty." >&2
  exit 2
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3.11 or newer is required on the host." >&2
  exit 2
fi
python3 - <<'PY'
import sys
if sys.version_info < (3, 11):
    raise SystemExit("Python 3.11 or newer is required on the host.")
PY

if [[ ! -x runtime/llama-server ]]; then
  echo "The bundled llama.cpp server is missing or not executable." >&2
  exit 2
fi
if [[ ! -f models/Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf ]]; then
  echo "The bundled checksum-pinned GGUF model is missing." >&2
  exit 2
fi
if [[ ! -f frontend/dist/index.html ]]; then
  echo "The built frontend is missing; this is not a complete application bundle." >&2
  exit 2
fi
for command in bwrap systemd-run clang++ cmake; do
  if ! command -v "$command" >/dev/null 2>&1; then
    echo "Required Ubuntu host tool '$command' is missing. Install host prerequisites before using this bundle." >&2
    exit 2
  fi
done
if [[ "$(id -u)" -eq 0 ]]; then
  echo "Run VeriSpec as a non-root user so bubblewrap can apply its isolation." >&2
  exit 2
fi

if [[ ! -x .venv/bin/python ]]; then
  python3 -m venv .venv
fi
export PIP_NO_INDEX=1
.venv/bin/python -m pip install --no-index --find-links "$repo_root/wheelhouse" -r requirements.lock
.venv/bin/python -m pip install --no-index --no-build-isolation -e "$repo_root" --no-deps
.venv/bin/python -m pip check

echo "Offline VeriSpec environment installed. Run ./scripts/verify-offline-linux.sh for the full Linux acceptance suite, or ./scripts/run-offline-linux.sh to start the application."
