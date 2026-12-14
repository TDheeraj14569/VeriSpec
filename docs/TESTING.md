# Testing & Quality Verification Guide

## 1. Windows Host Suite (Core, Schema, OracleTrust, AST-Lock, ProofCraft, API, Audit Regressions)
```powershell
.\scripts\test.ps1
```
Runs:
- `python -m unittest discover -s tests -q` (core engine, OracleTrust 50-scenario eval, AST-Lock/RepoGraph, API, ProofCraft, minimizer/repair, StrataRoute, ProofReceipt, and audit regression checks; Linux-only `bubblewrap` isolation tests automatically skip on Windows).
- `python -m verispec config` and `python -m verispec hardware` CLI smoke checks.
- `cd frontend && npm run build` offline TypeScript + Vite production bundle check.

## 2. WSL2 / Linux Full Suite (Including Live Sandbox, ASan/UBSan, RapidCheck, LibFuzzer, Security)
```bash
wsl --distribution Ubuntu -- bash -lc './scripts/test.sh'
```
Or run directly with your project Python interpreter (`python3` or `$HOME/.venvs/verispec/bin/python`):
```bash
export PYTHON_DOTENV_DISABLED=1
python3 -m pytest -q tests
python3 -m verispec.benchmark_validation
```
Covers all cross-platform and Linux-only automated tests, including:
- Path traversal (`..` rejected), outbound network denial inside `bubblewrap`, `--info-fd` anti-spoofing, runtime harness isolation, fork-bomb `TasksMax=64` containment, excessive stdout/stderr truncation, runtime file growth caps (`RLIMIT_FSIZE`), wall-timeout process-tree reaping, `systemd-run` resident memory limits, AddressSanitizer finding capture, seeded `libFuzzer` crash reproduction, native C++17 RapidCheck shrinking, and ProofCraft/Repair/OracleTrust fail-closed checks.
- `verispec.benchmark_validation`: compiles and validates all **40 C++17 VeriBench tasks** (`20` development + `10` validation + `10` held-out references passing, `40/40` seeded faults detected).
- Supported Linux test environments include Ubuntu **24.04 LTS** and **26.04 LTS** with non-root execution, `bubblewrap`, `clang++`, LLVM/Clang LibTooling headers, and user-namespace capability (`kernel.apparmor_restrict_unprivileged_userns=0` where AppArmor restricts unprivileged userns).
