# Release audit record

The three machine-readable audit records in this directory are:
- `pass_1_functional.json` — Functional, logical, and end-to-end integration audit
- `pass_2_security.json` — Security, sandboxing, network isolation, and static check audit
- `pass_3_release.json` — Clean-room offline verification, reproducibility, and release audit

The deterministic `source_hash` (SHA-256) covers sorted POSIX relative paths and raw bytes across `src`, `native`, `tests`, `scripts`, `frontend` source/configuration, and root build/package metadata (`CMakeLists.txt`, `CMakePresets.json`, `pyproject.toml`, `requirements.lock`, `.env.example`), excluding generated caches, virtual environments, model weights, `artifacts`, `data`, `docs`, and `audit`. No Git repository is initialized in the workspace.

## Summary of Latest Consecutive Audit Results

- **Total unique Python unit/integration/security tests**: `99` across Windows and WSL2 Linux (`81 passed, 18 Linux-only skipped` on Windows `unittest`; `98 passed, 1 skipped` on Ubuntu WSL2 `pytest`, 0 warnings, 0 failures).
- **Native C++17 CTest suites**: `2/2` passed on Linux (`verispec-indexer` + Clang LibTooling `verispec-ast-lock`); `1/1` passed on Windows (`verispec-indexer`).
- **Linux sandbox isolation tests (`tests/test_sandbox_integration.py`)**: `17/17` passed under non-root WSL2 `bubblewrap` 0.11.1 + `systemd-run --user`.
- **VeriBench 40-task trusted validation**: `40/40` references passed; `40/40` seeded faults detected; `80/80` corpus syntax checks passed.
- **Empirical VeriBench & OracleTrust runs**: 50-scenario OracleTrust suite (`0.90` acc, `1.00` fault-detection F1) and 20-task real `Qwen2.5-Coder-7B` baselines `A–G` + 5 ablations exported to `artifacts/veribench/`.
- **Offline Linux release bundle**: `artifacts/release/verispec-offline-linux-v1.tar.gz` verified with `sha256sum -c` and clean-room `PIP_NO_INDEX=1` test execution inside `/tmp`.
- **Frontend**: `tsc --noEmit` + Vite production build passed with `0` external runtime URLs and `0` production `npm audit` vulnerabilities.

Refresh timestamps, source hashes, and audit JSON files cleanly with:

```powershell
powershell -ExecutionPolicy Bypass -File .\audit\refresh_records.ps1 -AuditTimestamp "2026-12-10T01:00:00+05:30"
```
