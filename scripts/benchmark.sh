#!/usr/bin/env bash
set -euo pipefail
PY="${VERISPEC_PYTHON:-}"
if [ -z "$PY" ] && [ -x "$HOME/.venvs/verispec/bin/python" ]; then
  PY="$HOME/.venvs/verispec/bin/python"
elif [ -z "$PY" ] && [ -x ".venv/bin/python" ]; then
  PY=".venv/bin/python"
elif [ -z "$PY" ]; then
  PY="$(command -v python3)"
fi
PYTHON_DOTENV_DISABLED=1 "$PY" -m verispec bench-oracletrust
PYTHON_DOTENV_DISABLED=1 "$PY" -m verispec.benchmark_validation
PYTHON_DOTENV_DISABLED=1 "$PY" scripts/run-veribench-experiments.py --export-only
echo "To run live local LLM benchmarks across validation/held-out splits: $PY scripts/run-veribench-experiments.py --splits validation,held_out"
