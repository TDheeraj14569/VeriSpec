#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
export PYTHONPATH="$repo_root/src${PYTHONPATH:+:$PYTHONPATH}"
export PYTHON_DOTENV_DISABLED=1

python -m pip check
bash -n scripts/*.sh
python -m py_compile scripts/run-veribench-trial.py

cmake -S . -B build/linux -DCMAKE_BUILD_TYPE=Release -DVERISPEC_BUILD_AST_LOCK=ON
cmake --build build/linux --parallel "$(nproc)"
ctest --test-dir build/linux --output-on-failure

export VERISPEC_NATIVE_INDEXER="$repo_root/build/linux/native/indexer/verispec-indexer"
export VERISPEC_AST_LOCK_BIN="$repo_root/build/linux/native/ast_lock/verispec-ast-lock"
export VERISPEC_REQUIRE_NATIVE_TESTS=1
python -m pytest -q -rs tests
python -m verispec.benchmark_validation

cat <<'EOF'
Linux backend and native checks passed. Run scripts/test.ps1 on Windows for the
Windows regression suite, frontend production build, and production npm audit.
EOF
