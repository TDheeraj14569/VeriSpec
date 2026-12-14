#!/usr/bin/env bash
set -euo pipefail
PY="${VERISPEC_PYTHON:-}"
if [ -z "$PY" ] && [ -x ".venv/bin/python" ]; then
  PY=".venv/bin/python"
elif [ -z "$PY" ] && [ -x "$HOME/.venvs/verispec/bin/python" ]; then
  PY="$HOME/.venvs/verispec/bin/python"
elif [ -z "$PY" ]; then
  PY="$(command -v python3)"
fi
if [ ! -f build/linux/CMakeCache.txt ]; then
  cmake -S . -B build/linux
fi
cmake --build build/linux -j4
ctest --test-dir build/linux --output-on-failure
PYTHON_DOTENV_DISABLED=1 "$PY" -m pytest -q tests
PYTHON_DOTENV_DISABLED=1 "$PY" -m verispec.benchmark_validation
PYTHON_DOTENV_DISABLED=1 "$PY" -m verispec config >/dev/null
PYTHON_DOTENV_DISABLED=1 "$PY" -m verispec hardware >/dev/null
(cd frontend && npm run build)
echo "VeriSpec release verification passed."
