#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

if [[ -f SHA256SUMS ]]; then
  sha256sum --check SHA256SUMS
fi
if [[ ! -x .venv/bin/python ]]; then
  ./scripts/install-offline-linux.sh
fi
. .venv/bin/activate
export PIP_NO_INDEX=1
export PYTHONPATH="$repo_root/src${PYTHONPATH:+:$PYTHONPATH}"
export PYTHON_DOTENV_DISABLED=1
python -m pip check
./scripts/test.sh
