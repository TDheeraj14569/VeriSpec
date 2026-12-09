# VeriSpec System Architecture

VeriSpec is designed as a **single modular monolithic application** (`src/verispec/`, `native/`, `frontend/`), avoiding microservices, cloud APIs, and distributed state while preserving clear module boundaries.

## Logical Architecture

```
+-------------------------------------------------------------------------+
| React 19 + TypeScript Offline Studio (frontend/dist served by FastAPI)  |
|  - Task & Spec Editor  - C++17 Code / LCS Diff   - Cytoscape Provenance |
|  - Ambiguities/Counterfactuals  - ProofReceipt   - VeriBench / Z3 Drawer|
+------------------------------------+------------------------------------+
                                     | Loopback HTTP+JSON (127.0.0.1:8000)
+------------------------------------v------------------------------------+
| FastAPI Control & Orchestration Layer (src/verispec/api.py + cli.py)    |
|  - YAML + Env Config (config/*.yaml, config.py)                         |
|  - SQLite Persistence (data/verispec.sqlite3) & Audit Trail             |
|  - ResourceCoordinator (bounded concurrency + RSS exclusion)            |
+--+-------------+---------------+--------------+--------------+----------+
   |             |               |              |              |
   v             v               v              v              v
Inference     Spec &          AST-Lock &     Verification &  Evaluation &
(inference.py OracleTrust     RepoGraph      Formal          Receipt
gguf_meta.py) (oracletrust_   (ast_lock.py   (testoracle.py  (receipt.py
               engine.py,     repograph.py   proofcraft.py   veribench_
               specification) native/)       strataroute.py  experiments)
                                             minimizer.py
                                             repair.py)
   |                                                |
   v                                                v
llama.cpp llama-server                     Fail-Closed Linux Sandbox
(CPU baseline / Windows Vulkan             (WSL2 bwrap --unshare-all +
127.0.0.1:8081, GGUF v2/v3)                 systemd-run MemoryMax + RLIMITs)
```

## Key Architectural Guarantees
1. **Fail-Closed Sandbox**: Untrusted generated C++17 is never executed natively without Linux `bubblewrap` namespace isolation (`--unshare-all`), `systemd-run` memory/task bounds (`MemoryMax=2G`, `MemorySwapMax=0`, `TasksMax=64`), `RLIMIT_*`, non-root UID, and strict process cleanup (`sandbox.py`).
2. **Evidence & Spec Separation**: User requirements, validated provenance evidence, and model-inferred assumptions are strictly separated at schema level (`schemas.py`, `specification.py`, `oracletrust_engine.py`). Ambiguities trigger explicit review rather than silent defaults.
3. **Offline First**: Zero external runtime calls; Python wheels (`requirements.lock`), C++ RapidCheck (`third_party/rapidcheck/`), Vite/React/Cytoscape bundles (`frontend/dist/`), and GGUF weights (`models/`) reside locally.
