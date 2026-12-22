# VeriSpec — Independent Agent Verification & Architecture Guide

This guide explains how an engineer or autonomous verification agent can inspect, build, test, and verify the **VeriSpec** repository (`main` branch or release tag `v0.1.0`). (For offline distribution archives generated optionally by `./scripts/package-offline-linux.sh`, check that tarball's bundled `SHA256SUMS` independently.)

---

## 1. End-to-End Architecture & Subsystem Map

VeriSpec is a modular monolith in Python + C++17 + React/TypeScript:

1. **Specification Extraction** (`src/verispec/specification.py`, `src/verispec/schemas.py`): strict `C++17` schema, explicit/evidence-supported/model-inferred separation, validated `source_references` checking, contradiction detection, and human-review gate.
2. **OracleTrust Evidence Provenance (Principal Research Contribution)** (`src/verispec/oracletrust.py`, `src/verispec/oracletrust_engine.py`, `src/verispec/oracletrust_eval.py`): 9 typed nodes, 8 typed edges in SQLite, authority-preserving conflict resolution, cycle-safe transitive invalidation propagation, subject-scoped contradiction extraction, per-ambiguity counterfactual challenges, and sandboxed fault-contamination experiments.
3. **AST-Lock & RepoGraph** (`src/verispec/ast_lock.py`, `src/verispec/repograph.py`, `native/`): Clang LibTooling `verispec-ast-lock` + `verispec-indexer` fallback, `compile_commands.json` flag sanitization, header-hashed incremental cache, relative include resolution, and line-numbered impact/context retrieval.
4. **Offline Local LLM Inference** (`src/verispec/inference.py`, `src/verispec/gguf_meta.py`, `src/verispec/hardware.py`): loopback `llama.cpp` server adapter, GGUF metadata & RAM-fit checks, CPU baseline + Vulkan probe, cancellation cleanup, optional disabled-by-default speculative decoding.
5. **Fail-Closed Linux Sandbox** (`src/verispec/sandbox.py`): non-root `bubblewrap`, `--cap-drop ALL`, `--info-fd` anti-spoofing, network isolation, isolated runtime binary directories, `/usr/bin/prlimit`, and `systemd-run --user` resource caps (`BLOCKED` on Windows).
6. **TestOracle, Minimizer, ProofCraft, StrataRoute, Bounded Repair & ProofReceipt**: multi-mode testing, Zeller `ddmin` + value shrinking, contradiction-safe Z3 `RestrictedIntegerAndBoundsIR-v1`, preflight-safe risk/cost adaptive planner with real tool benchmark, fail-closed allowlisted bounded repair, and SHA-256 tamper-evident `ProofReceipt`.
7. **VeriBench 40-Task Corpus & Experiments** (`src/verispec/veribench*.py`, `benchmarks/`): `20` dev / `10` validation / `10` held-out tasks with leak-free blind OracleTrust filtering, real StrataRoute execution, and independent per-config verification (`artifacts/veribench/`).
8. **Offline Studio UI** (`frontend/`): React 19 + TypeScript + Vite single-screen workspace with highlighted pipeline spotlight (`Obsidian #0a0a0a`, Sky Blue `#58a6ff`, Violet `#8b5cf6` dark mode & Ice White `#f8fafc`, Royal Blue `#2563eb`, Royal Violet `#7c3aed` light mode), C++17 syntax-highlighted editor, lazy-loaded Cytoscape provenance graph, Dark & Light modes, zero external runtime URLs.

---

## 2. Reproducible Verification Commands

Verify dynamically using live exit codes rather than static audit summaries:

### A. Linux / Ubuntu (24.04 LTS / 26.04 LTS / WSL2) Full Verification
```bash
export PYTHONPATH="$PWD/src"
export PYTHON_DOTENV_DISABLED=1
cmake -S . -B build/linux -DCMAKE_BUILD_TYPE=Release -DVERISPEC_BUILD_AST_LOCK=ON
cmake --build build/linux --parallel "$(nproc)"
ctest --test-dir build/linux --output-on-failure
python3 -m pytest -v tests
python3 -m verispec.benchmark_validation
python3 -m verispec bench-oracletrust
python3 -m verispec config > /dev/null
python3 -m verispec hardware > /dev/null
```

### B. Windows Host Verification (`unittest` + CTest + Offline Frontend Build)
```powershell
.\scripts\test.ps1
powershell -ExecutionPolicy Bypass -File .\audit\refresh_records.ps1
```
Linux-only `bubblewrap` tests skip cleanly with explicit reasons on Windows hosts while all unit, API, OracleTrust, ProofCraft, RepoGraph, Repair, and ProofReceipt suites execute live.

### C. Frontend Production Build & Security Audit
```bash
cd frontend
npm ci
npm run build
npm audit --omit=dev
```
Verify chunk sizes stay `< 500 kB`, zero external CDN URLs are emitted in `frontend/dist/`, and the CI brand-and-class hygiene scan across `frontend/src` and `docs` returns no matches.
