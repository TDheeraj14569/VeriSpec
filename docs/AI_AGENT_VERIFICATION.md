# VeriSpec — AI Agent Verification & Architecture Briefing

This archive (`VeriSpec-complete-verifiable.zip`) contains the **complete, audit-verified codebase, native C++17 tooling, tests, configuration, empirical benchmark suite, prebuilt offline frontend, audit records, and documentation** for **VeriSpec**: an **Evidence-Aware Offline LLM Code Generation and Test-Oracle Auditing Engine** whose principal research contribution is **OracleTrust**.

At archive root you will also find:
- [`FILE_MANIFEST.json`](FILE_MANIFEST.json) — Complete machine-readable inventory (POSIX path, size in bytes, SHA-256, and category) for every file in this archive.
- [`ZIP_SHA256SUMS.txt`](ZIP_SHA256SUMS.txt) — Standard `sha256sum -c` manifest covering every packaged file (verifiable via `sha256sum -c ZIP_SHA256SUMS.txt` on Linux/WSL or Python `hashlib` cross-platform).

---

## 1. End-to-End Architecture & Dataflow

VeriSpec is structured as a modular monolith in Python + C++17 + React/TypeScript:

1. **Request & Strict Specification Extraction** (`src/verispec/specification.py`, `src/verispec/schemas.py`):
   - Parses task requirements into a Pydantic-validated JSON specification (`SpecificationSchema`), explicitly separating **explicit user requirements**, **evidence-supported requirements**, and **model-inferred assumptions**, with ambiguity/contradiction detection and a mandatory human-review gate before execution.
2. **OracleTrust Evidence Provenance & Auditing** (`src/verispec/oracletrust.py`, `src/verispec/oracletrust_engine.py`, `src/verispec/oracletrust_eval.py`):
   - Models `REQUIREMENT`, `DOCUMENTATION`, `TEST_ASSERTION`, `OBSERVATION`, `MODEL_INFERENCE`, `BUG_REPORT`, `IMPLEMENTATION_VERSION`, `REFERENCE_BEHAVIOR`, and `CONTRACT` nodes connected by typed edges (`SUPPORTS`, `CONTRADICTS`, `DERIVED_FROM`, `OBSERVED_ON`, `TESTS_VERSION`, `ASSUMES`, `REFINES`, `INVALIDATES`) in SQLite (`src/verispec/database.py`).
   - Uses contextual authority ordering, transitive staleness propagation, bug/fix counterfactual checks, and fault-contamination classification (`CONFIRMED_FAULT_ENFORCING`, `SUSPECTED_FAULT_ENFORCING`, `CONFLICTING`, `UNVERIFIED`, `NOT_FAULT_ENFORCING_IN_THE_TESTED_CASE`).
3. **AST-Lock & RepoGraph C++17 Semantics** (`src/verispec/ast_lock.py`, `src/verispec/repograph.py`, `native/ast_lock/main.cpp`, `native/indexer/main.cpp`):
   - Extracts functions, classes, methods, fields, namespaces, includes, references, and overload/call sites using Clang LibTooling (`verispec-ast-lock`, with `-ast-dump-filter` STL fallback and size/timeout guards) plus fast lexical fallback (`verispec-indexer`), feeding incremental dependency & impact analysis in `RepoGraph`.
4. **Offline Local Inference** (`src/verispec/inference.py`, `src/verispec/gguf_meta.py`, `src/verispec/hardware.py`, `config/model.yaml`):
   - Drives a local `llama.cpp` server (`llama-server`) with GGUF header/tokenizer/license validation and CPU baseline + optional Vulkan detection on Ryzen 7 8840HS + Radeon 780M (24 GB RAM).
5. **Fail-Closed Sandboxed Execution** (`src/verispec/sandbox.py`, `config/sandbox.yaml`):
   - Requires non-root Linux `bubblewrap` (`bwrap`) + `systemd-run --user` isolation (`shell=False`, argument arrays only, network unshared, private workspace, read-only system mounts, RLIMITs, wall-timeout child-tree cleanup). Refuses execution (`BLOCKED`) when isolation is unavailable (e.g., direct Windows-native execution).
6. **TestOracle, Minimizer, ProofCraft, StrataRoute & Bounded Repair**:
   - **TestOracle** (`src/verispec/testoracle.py`): unit, differential, RapidCheck property-based (`third_party/rapidcheck`), metamorphic, 6-operator mutation testing (excluding `#include` and template `< >` delimiters), libFuzzer crash-artifact harness, static analysis, ASan/UBSan/TSan.
   - **Minimizer & Bounded Repair** (`src/verispec/minimizer.py`, `src/verispec/repair.py`): delta debugging + structural input reduction + RapidCheck shrinking; up to 3 repair attempts with patch scope validation, regression re-verification, and rollback.
   - **ProofCraft & StrataRoute** (`src/verispec/proofcraft.py`, `src/verispec/strataroute.py`): Z3 restricted integer & array-bounds SMT proofs (`RestrictedIntegerAndBoundsIR-v1`) and deterministic cost-vs-risk verification planning with escalation.
   - **ProofReceipt** (`src/verispec/receipt.py`): immutable digest-linked reports + hash-checked compile/run replay.
7. **VeriBench 40-Task Benchmark** (`src/verispec/veribench.py`, `src/verispec/veribench_tasks.py`, `src/verispec/veribench_validation_split.py`, `src/verispec/veribench_experiments.py`):
   - 40 C++17 tasks partitioned into `20` dev, `10` validation, and `10` held-out tasks with public/hidden oracle separation under `benchmarks/tasks/` and `benchmarks/hidden/`.
8. **EchoTrace-Styled Single-Workspace UI** (`frontend/src/`, compiled in `frontend/dist/`):
   - React 19 + TypeScript + Vite + Cytoscape offline bundle (Light & Dark modes, specification review gate, Monaco-free lightweight diff viewer, evidence provenance graph, ProofReceipt inspector, and live diagnostics drawer). Served directly by FastAPI (`src/verispec/api.py`).

---

## 2. Repository Inventory Inside This Archive

| Path | Role & Contents |
| :--- | :--- |
| `src/verispec/*.py` | Complete backend & verification engine (`30` modules including `api.py`, `cli.py`, `oracletrust*.py`, `sandbox.py`, `veribench*.py`). |
| `native/indexer/`, `native/ast_lock/` | C++17 lexical indexer (`verispec-indexer`) & Clang LibTooling semantic AST tool (`verispec-ast-lock`). |
| `frontend/src/`, `frontend/dist/` | Complete React/TypeScript UI source + zero-external-URL production Vite build. |
| `tests/` | `8` test suites (`99` unique Python test cases across Windows/Linux, including `17` Linux `bwrap` isolation tests & `32` API tests). |
| `config/` | Validated YAML configs: `default.yaml`, `model.yaml`, `sandbox.yaml`, `verification.yaml`. |
| `benchmarks/` | `40` task descriptors (`tasks/`), `40` buggy (`buggy_versions/`), `40` corrected (`corrected_versions/`), `40` hidden (`hidden/`), and exported `results/`. |
| `artifacts/veribench/` | Observed real-model (`Qwen2.5-Coder-7B` + `bwrap`) reports (`veribench_full_report.json`, `veribench_summary.csv`, `oracletrust_baselines.csv`, `speculative_benchmark.json`, `*.svg`). |
| `audit/` | `pass_1_functional.json`, `pass_2_security.json`, `pass_3_release.json`, `refresh_records.ps1`, `README.md`. |
| `scripts/` | Build, test, release verification, benchmark runners, and offline Linux bundling scripts. |
| `docs/`, `licenses/`, `third_party/` | Full architecture/security/algorithm documentation, Apache-2.0 / BSD-2-Clause licenses, and bundled `third_party/rapidcheck`. |

---

## 3. Omitted Large/Environment-Specific Items (Why They Are Excluded)

To keep this archive compact, portable across OSes, and easy for an AI verifier to unpack and inspect without multi-gigabyte binary bloat:
- **`models/*.gguf` (`~4.85 GB`)**: Pinned local weights are excluded by `.gitignore`:
  - `Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf` (`4,683,074,336` bytes, SHA-256 `1664fccab734674a50763490a8c6931b70e3f2f8ec10031b54806d30e5f956b6`, Apache-2.0)
  - `Qwen2.5-Coder-0.5B-Instruct-Q4_K_M.gguf` (`397,808,288` bytes, SHA-256 `0128e77564e43d40682f82d7ebe8a9abdf0c24c8f55fa85629f8cc156b1b6560`, Apache-2.0)
- **`artifacts/release/verispec-offline-linux-v1*` (`~8.95 GB`)**: Full pre-packed Linux deployment tarball (`SHA-256 f623ed7265a98bbc4cb1e401af97bea266e43716fe43446dbb50445a904ad7c9`), which bundles the 7B model weights and 35 Linux wheels.
- **`.venv/`, `frontend/node_modules/`, `build/`, `build-mingw/`, `data/`, `.env`, caches**: Recreated reproducibly from `requirements.lock`, `frontend/package-lock.json`, `CMakeLists.txt`, and `.env.example`.

---

## 4. Step-by-Step Verification Instructions for the AI Agent

After unzipping into a working directory `<VERISPEC_ROOT>`:

### A. Integrity & Source Hash Verification (Works Offline Without Any Dependencies)
1. **Verify ZIP archive integrity (Linux / WSL / macOS):**
   ```bash
   sha256sum -c ZIP_SHA256SUMS.txt
   ```
2. **Verify deterministic `source_hash` matches `audit/pass_1_functional.json` (`919d50d9c35b450dfdfee1e0209c270c643a661d866139c43b3db33d0445bc75` over `85` source/config/build files):**
   - Run the quick inline Python verifier or on Windows run:
     ```powershell
     Get-Content .\audit\pass_1_functional.json | Select-String "919d50d9c35b450dfdfee1e0209c270c643a661d866139c43b3db33d0445bc75"
     ```
3. **Inspect audit records & empirical evidence:**
   - Read `audit/pass_1_functional.json`, `audit/pass_2_security.json`, `audit/pass_3_release.json`, `docs/RELEASE_CHECKLIST.md`, `artifacts/veribench/veribench_summary.csv`, `artifacts/veribench/oracletrust_baselines.csv`, and `artifacts/veribench/speculative_benchmark.json`.

### B. Full Python, C++17 & Sandbox Automated Verification
Requires Python `>=3.11` with packages from `requirements.lock`, CMake, a C++17 compiler (`clang++`/`g++`), and on Linux `bubblewrap`, `systemd-run`, and LLVM/Clang LibTooling dev libraries:

- **Linux / Ubuntu WSL2 (Full Suite + Sandbox Isolation):**
  ```bash
  export PYTHONPATH="$PWD/src"
  export PYTHON_DOTENV_DISABLED=1
  python3 -m pytest -q tests
  python3 -m verispec.benchmark_validation
  python3 -m verispec bench-oracletrust
  cmake -S . -B build/linux -DCMAKE_BUILD_TYPE=Release -DVERISPEC_BUILD_AST_LOCK=ON
  cmake --build build/linux --parallel "$(nproc)"
  ctest --test-dir build/linux --output-on-failure
  ```
  *Expected:* `98 passed, 1 skipped` (1 Windows-only test skipped), `0 warnings`, `40 references passed; 40 seeded faults detected`, `2/2` native CTests passing, `17/17` bubblewrap sandbox isolation tests passing.

- **Windows (`unittest` + Native Indexer + Frontend Build):**
  ```powershell
  $env:PYTHONPATH = "$PWD\src"
  $env:PYTHON_DOTENV_DISABLED = "1"
  python -m unittest discover -s tests -q
  python -m verispec.benchmark_validation
  python -m verispec bench-oracletrust
  cd frontend; npm ci; npx tsc --noEmit; npm run build; npm audit --omit=dev
  ```
  *Expected:* `81` passed / `18` Linux-only skipped (`Ran 99 tests ... OK`), `0` npm production vulnerabilities, clean Vite production build.

- **Static Security & Leak Audit (Zero Dependencies Needed):**
  - Confirm `shell=True` does not appear in `src/verispec/*.py`.
  - Confirm `frontend/dist/` contains `0` external runtime HTTP/CDN URLs.
  - Confirm no `held_out` task in `benchmarks/tasks/` exposes `reference_code`, `fixed_cases`, or `buggy_variants` (those reside exclusively in `benchmarks/hidden/`).
