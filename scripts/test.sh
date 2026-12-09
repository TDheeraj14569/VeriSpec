#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
export PYTHONPATH="$repo_root/src${PYTHONPATH:+:$PYTHONPATH}"
export PYTHON_DOTENV_DISABLED=1

python -m pip check
bash -n scripts/run-api-wsl.sh
python -m py_compile scripts/run-veribench-trial.py
python -m pytest -q tests
python -m verispec.benchmark_validation

cmake -S . -B build/linux -DCMAKE_BUILD_TYPE=Release -DVERISPEC_BUILD_AST_LOCK=ON
cmake --build build/linux --parallel "$(nproc)"
ctest --test-dir build/linux --output-on-failure

cat <<'EOF'
Linux backend and native checks passed. Run scripts/test.ps1 on Windows for the
Windows regression suite, frontend production build, and production npm audit.
EOF
