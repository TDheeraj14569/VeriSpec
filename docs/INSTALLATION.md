# Installation & Offline Setup Guide (Windows 11 + WSL2 / Linux Ubuntu)

## 1. Prerequisites
- **Windows 11 (Host Orchestrator / UI / Inference)**: Python 3.12 (`py -3.12`), Node.js `^22.22.2 || ^24.15.0 || >=26.0.0`, CMake, MinGW-w64 `g++`/`clang++`, local `llama.cpp` (`llama-server.exe`), plus staged GGUF weights under `models/`.
- **Linux / WSL2 Ubuntu (24.04 LTS / 26.04 LTS — Recommended Execution Worker)**: Python `3.11+` (`.venv/` created by `./scripts/setup.sh`, with optional `VERISPEC_WSL_PYTHON_ENV` override), `clang++`, `clang` / `llvm-dev` / `libclang-dev` / `libclang-cpp-dev` (for `verispec-ast-lock`), `cmake`, `bubblewrap` (`bwrap`), `systemd-run` user scope, and `libfuzzer` runtime (`clang` compiler-rt).

## 2. Setup Steps
### Windows Virtualenv & Frontend
```powershell
.\scripts\setup.ps1
cd frontend
npm ci
npm run build
```

### Native Linux Build & Python Venv
```bash
./scripts/setup.sh && ./scripts/build.sh
```

### Windows Host Dispatching into WSL2 Ubuntu
```powershell
wsl --distribution Ubuntu -- bash -lc './scripts/setup.sh && ./scripts/build.sh'
```
`third_party/rapidcheck/` ships pre-staged BSD-2-Clause `rapidcheck.h` + `librapidcheck.a` (built offline inside Linux bubblewrap without runtime package network access).

## 3. Configuration Files & Model Licensing
1. Copy `.env.example` to `.env` and adjust paths (`VERISPEC_MODEL_PATH`, `VERISPEC_MODEL_SHA256`, `VERISPEC_LLAMA_SERVER`, `VERISPEC_CPP_COMPILER`, `VERISPEC_CLANGXX`).
2. Default runtime tuning is loaded and Pydantic-validated from `config/`:
   - `config/default.yaml`: DB, host/port, resource limits
   - `config/model.yaml`: context length, threads, temperature, speculative default (`false`)
   - `config/verification.yaml`: repair limit (`3`), budgets, timeouts
   - `config/sandbox.yaml`: fail-closed flags, `2 GB` limit, `TasksMax=64`, file size limits.
3. GGUF model weights are not redistributed inside Git; obtain Apache-2.0 licensed `Qwen2.5-Coder-7B-Instruct-Q4_K_M` weights independently and obey upstream license terms (`licenses/`).

## 4. Offline Linux Release Tarball
Build and verify a self-contained offline Linux deployment tarball (native Linux, or from Windows via `wsl --distribution Ubuntu`):
```bash
./scripts/package-offline-linux.sh
```
