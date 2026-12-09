# VeriSpec Dependency & License Inventory

All runtime dependencies are pinned in `requirements.lock` (Python), `package-lock.json` (Frontend), and `third_party/` / system packages. VeriSpec runs completely offline once dependencies and local GGUF weights are staged.

## Python Runtime & Verification (`pyproject.toml` / `requirements.lock`)
- **FastAPI / Uvicorn / Starlette**: Local loopback HTTP/JSON API server (`127.0.0.1` default).
- **Pydantic >= 2**: Strict schema validation (`ConfigDict(extra="forbid")`, `ConfigModel`, `Specification`, `JobCreate`, `ProofCraftRequest`, etc.).
- **PyYAML >= 6, < 7**: Structured YAML configuration loading (`config/default.yaml`, `model.yaml`, `verification.yaml`, `sandbox.yaml`).
- **psutil**: Hardware RAM detection (`detect_hardware_capabilities`) and process-tree RSS measurement (`ResourceCoordinator` excluding background `llama-server` PID trees).
- **Hypothesis**: Deterministic seeded property-based input generation (`generate_integer_examples`, BSD/MPL-2.0).
- **z3-solver**: Bounded SMT property and array-index bounds checking (`proofcraft.py`, MIT).
- **python-dotenv**: Local `.env` loading without external secrets.

## Native C++17 & Verification Toolchain (WSL2 Ubuntu 26.04 / Windows MinGW)
- **llama.cpp (`llama-server`)**: Standalone local inference server (`MIT` license). Runs CPU baseline (Zen4/AVX2) or Windows Vulkan APU offload (`AMD Radeon 780M`).
- **Clang / LLVM 21 + Clang LibTooling (`verispec-ast-lock`)**: Semantic AST extraction (`functions`, `methods`, `records`, `fields`, `namespaces`, `calls`, `references`), C++17 compilation (`-Wall -Wextra -Wpedantic`), ASan, UBSan, TSan, and `libFuzzer`.
- **bubblewrap (`bwrap`) + `systemd-run`**: Fail-closed user-namespace, filesystem, network (`--unshare-all`), `MemoryMax`, `MemorySwapMax=0`, `TasksMax`, `RLIMIT_*`, and timeout isolation.
- **RapidCheck (`third_party/rapidcheck`)**: Bundled `librapidcheck.a` + `rapidcheck.h` (BSD-2-Clause; license recorded in `licenses/rapidcheck-copyright.txt`), mounted read-only into bubblewrap (`/opt/rapidcheck`) for C++17 property checking and native counterexample shrinking.
- **Mull compatibility note**: Upstream Mull does not support LLVM 21 on Ubuntu 26.04; VeriSpec implements an explicit 6-operator C++ fallback mutator (`relational`, `arithmetic`, `boolean`, `boundary`, `return_value`, `statement_deletion`) with suspected-equivalent token filtering (`testoracle.py`).

## Offline Local GGUF Models (`models/`, untracked in Git)
- **Target Model**: `Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf` (`4,683,074,336` bytes, SHA-256 `1664fccab734674a50763490a8c6931b70e3f2f8ec10031b54806d30e5f956b6`, License: **Apache-2.0**).
- **Optional Draft Model (Experimental / Disabled by Default)**: `Qwen2.5-Coder-0.5B-Instruct-Q4_K_M.gguf` (`397,808,288` bytes, SHA-256 `0128e77564e43d40682f82d7ebe8a9abdf0c24c8f55fa85629f8cc156b1b6560`, License: **Apache-2.0**).

## Offline Frontend Workspace (`frontend/`)
- **React 19 + TypeScript 5 + Vite 8**: Bundled locally into `frontend/dist/`.
- **lucide-react** (ISC) & **cytoscape** (MIT): Offline icon set and interactive OracleTrust provenance graph visualization, with zero external CDN fonts or scripts at runtime.
