# Installation & Offline Setup Guide (Windows 11 + WSL2 Ubuntu)

## 1. Prerequisites
- **Windows 11**: Python 3.12 (`py -3.12`), Node.js 24+, CMake, MinGW-w64 `g++`/`clang++`, local `llama.cpp` (`llama-server.exe`), plus staged GGUF weights under `models/`.
- **WSL2 Ubuntu (24.04+ / 26.04)**: `clang++`, `clang` / `llvm-dev` / `libclang-dev` (for `verispec-ast-lock`), `cmake`, `bubblewrap`, `systemd` user session (`systemd-run --user`), Python venv at `/home/dheeraj/.venvs/verispec`.

## 2. Setup Steps
### Windows Virtualenv & Frontend
```powershell
.\scripts\setup.ps1
cd frontend
npm ci
npm run build
```

### WSL2 Native Build & Python Venv
```bash
wsl --distribution Ubuntu -- bash -lc './scripts/setup.sh && ./scripts/build.sh'
```
Notice `third_party/rapidcheck/` ships pre-staged BSD-2-Clause `rapidcheck.h` + `librapidcheck.a` (built offline inside Linux bubblewrap without root package installs at runtime).

## 3. Configuration Files
1. Copy `.env.example` to `.env` and adjust paths (`VERISPEC_MODEL_PATH`, `VERISPEC_MODEL_SHA256`, `VERISPEC_LLAMA_SERVER`, `VERISPEC_CPP_COMPILER`, `VERISPEC_CLANGXX`).
2. Default runtime tuning is loaded and Pydantic-validated from `config/`:
   - `config/default.yaml`: DB, host/port, resource limits
   - `config/model.yaml`: context length, threads, temperature, speculative default (`false`)
   - `config/verification.yaml`: repair limit (`3`), budgets, timeouts
   - `config/sandbox.yaml`: fail-closed flags, `2 GB` limit, `TasksMax=64`, file size limits.

## 4. Offline Linux Release Tarball
Build and verify a self-contained offline Linux deployment tarball:
```bash
wsl --distribution Ubuntu -- bash -lc './scripts/package-offline-linux.sh'
```
