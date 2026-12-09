# Testing & Quality Verification Guide

## 1. Windows Host Suite (Core, Schema, OracleTrust, AST-Lock, ProofCraft, API)
```powershell
.\scripts\test.ps1
```
Runs:
- `python -m unittest discover -s tests -q` (core engine, OracleTrust 50-scenario eval, AST-Lock/RepoGraph, API, repair/receipts; Linux-only `bubblewrap` isolation tests automatically skip on Windows).
- `python -m verispec config` and `python -m verispec hardware` CLI smoke checks.
- `cd frontend && npm run build` offline bundle check.

## 2. WSL2 Ubuntu Full Suite (Including Live Sandbox, ASan/UBSan, RapidCheck, LibFuzzer, Security)
```bash
wsl --distribution Ubuntu -- bash -lc './scripts/test.sh'
```
Or run directly:
```bash
PYTHON_DOTENV_DISABLED=1 /home/dheeraj/.venvs/verispec/bin/python -m pytest -v tests
PYTHON_DOTENV_DISABLED=1 /home/dheeraj/.venvs/verispec/bin/python -m verispec.benchmark_validation
```
Covers all **96 automated tests** including:
- Path traversal (`..` rejected with 403), outbound network denial inside `bwrap`, fork-bomb `TasksMax=64` containment, excessive stdout/stderr truncation, runtime file growth caps (`RLIMIT_FSIZE`), wall-timeout process-tree reaping, `systemd-run` 2 GB `MemoryMax` enforcement, AddressSanitizer finding capture, seeded `libFuzzer` crash reproduction, native C++17 RapidCheck shrinking, and fail-closed checks.
- `verispec.benchmark_validation`: builds and validates all **40 C++17 VeriBench tasks** (20 dev + 10 validation + 10 held-out references passing, 40/40 seeded faults detected).
