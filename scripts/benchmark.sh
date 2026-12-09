#!/usr/bin/env bash
set -euo pipefail
PYTHON_DOTENV_DISABLED=1 /home/dheeraj/.venvs/verispec/bin/python -m verispec bench-oracletrust
PYTHON_DOTENV_DISABLED=1 /home/dheeraj/.venvs/verispec/bin/python -m verispec.benchmark_validation
PYTHON_DOTENV_DISABLED=1 /home/dheeraj/.venvs/verispec/bin/python scripts/run-veribench-experiments.py --export-only
echo "To run live local LLM benchmarks across validation/held-out splits: python scripts/run-veribench-experiments.py --splits validation,held_out"
