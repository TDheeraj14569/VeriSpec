#!/usr/bin/env bash
set -euo pipefail
cmake --build build/linux -j4
ctest --test-dir build/linux --output-on-failure
PYTHON_DOTENV_DISABLED=1 /home/dheeraj/.venvs/verispec/bin/python -m pytest -q tests
PYTHON_DOTENV_DISABLED=1 /home/dheeraj/.venvs/verispec/bin/python -m verispec.benchmark_validation
PYTHON_DOTENV_DISABLED=1 /home/dheeraj/.venvs/verispec/bin/python -m verispec config >/dev/null
PYTHON_DOTENV_DISABLED=1 /home/dheeraj/.venvs/verispec/bin/python -m verispec hardware >/dev/null
(cd frontend && npx tsc --noEmit && npm run build)
echo "VeriSpec release verification passed."
