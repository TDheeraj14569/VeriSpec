# VeriSpec

**Evidence-Aware Offline LLM C++17 Code Generation, Test-Oracle Auditing, Adaptive Verification, and Bounded Self-Repair.**

> [!IMPORTANT]
> **Execution & Hardware Scope:** Untrusted C++17 compilation, sanitizer runs, differential harnesses, fuzzing, and mutation tests fail closed as `BLOCKED` on native Windows unless routed through Linux/WSL2 `bubblewrap` isolation. Local CPU `llama.cpp` inference (`Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf`, `4.68 GB` disk, `~8.24–8.53 GiB` total benchmark process + model high-water RSS) is the primary baseline; experimental GPU acceleration (Vulkan/speculative decoding) is only used when hardware measurements fit cleanly within memory budgets.

![VeriSpec Studio — Obsidian, Sky-Blue & Violet Offline C++17 Verification Studio](docs/assets/verispec-workspace.png)

---

## Core Architecture

VeriSpec runs as a **local, modular monolithic** Python + C++17 engine (`llama.cpp` + FastAPI + Clang LibTooling + Z3 + Linux `bubblewrap` + React/TypeScript UI) with **zero external cloud LLM API calls** once local weights and compilers are installed.

1. **OracleTrust Evidence-Provenance Engine** — `src/verispec/oracletrust_engine.py` *(Principal Research Contribution)*
   - Typed SQLite-backed provenance graph (**9 node types**, **8 relationship types**).
   - Source-authority tiering without collapsing provenance validity and conflict participation into a single numeric score; transitive invalidation/stale propagation (cycle-safe); contradiction detection across intervals, booleans, and contract assertions; controlled buggy-vs-corrected fault-contamination trials (`CONFIRMED FAULT-ENFORCING` vs `SUSPECTED FAULT-ENFORCING` vs `CONFLICTING` vs `UNVERIFIED` vs `NOT FAULT-ENFORCING IN THE TESTED CASE`); and scoped per-ambiguity counterfactual contract challenges.
2. **AST-Lock & RepoGraph** — `native/ast_lock/`, `src/verispec/ast_lock.py`, `src/verispec/repograph.py`
   - Real C++17 Clang LibTooling semantic extractor (`verispec-ast-lock`) indexing functions, methods, classes, namespaces, parameters, overloads, includes, and call/reference locations; `compile_commands.json` parsing + header-hash incremental cache invalidation; bounded line-numbered context snippets; honest reduced-capability lexical fallback reporting when LibTooling or compilation databases are unavailable.
3. **Structured Specification Engine** — `src/verispec/specification.py`, `src/verispec/schemas.py`
   - Strict Pydantic schema rejecting malformed JSON or unsupported C++ standards (strict `C++17` scope in this release); separates `explicit_user_requirements`, verified `evidence_supported_requirements`, and `model_inferred_assumptions` per requirement; exposes unresolved ambiguities explicitly without auto-confirming them.
4. **TestOracle & Counterexample Minimizer** — `src/verispec/testoracle.py`, `src/verispec/minimizer.py`
   - Independent separate-translation-unit C++17 test harnesses for unit, boundary, NaN/Inf/ULP float, differential, metamorphic, RapidCheck property-based testing (`third_party/rapidcheck`), coverage-guided libFuzzer harnesses, and operator/statement mutation testing (with documented Mull compatibility diagnostics & C++ AST/source fallback mutator).
   - Shrinking + generalized `ddmin` delta debugging (`Counterexample Minimizer`), always rerunning the reduced input in the sandbox before reporting a minimized failing witness.
5. **ProofCraft & StrataRoute** — `src/verispec/proofcraft.py`, `src/verispec/strataroute.py`
   - Z3-backed restricted formal checker for integer arithmetic pre/postconditions, bounded loops, and symbolic array-index bounds (`VERIFIED_FOR_SPECIFIED_PROPERTY`, `COUNTEREXAMPLE_FOUND`, `UNKNOWN`, `TIMEOUT`, `UNSUPPORTED`); blocks unvalidated or contradictory assumptions so vacuous truth never returns `VERIFIED`.
   - Deterministic cost-vs-risk verification planner (`StrataRoute`) using AST-Lock semantic risk signals, strict mandatory-budget preflight (`BUDGET_INSUFFICIENT`), calibrated empirical timings, and failure-triggered escalation.
6. **Bounded Self-Repair & ProofReceipt** — `src/verispec/repair.py`, `src/verispec/receipt.py`
   - Configurable bounded repair loop (`max_attempts=2..3`) with fail-closed acceptance allowlists, regression preservation, AST-Lock validation, rollback on regression or budget exhaustion, and full reproducible JSON/SHA-256 verification receipts (receipt envelopes `VERIFIED_WITHIN_DECLARED_SCOPE`, `PARTIALLY_VERIFIED`, `FAILED`, `INCONCLUSIVE`, `BLOCKED`, `CANCELLED` backed by per-check `PASS`/`FAIL`/`NOT_RUN`/`UNSUPPORTED`/`INCONCLUSIVE`/`TIMEOUT` records — no synthetic "correctness %").
7. **Sandboxed C++17 Execution & Offline Studio** — `src/verispec/sandbox.py`, `frontend/`, [UI Design](docs/UI_DESIGN.md)
   - Fail-closed non-root Linux `bubblewrap` (`--unshare-user --unshare-net --ro-bind` runtime filesystem, compiler-only write scope, stripped host env), default-enabled `systemd-run --user` memory/task scopes + `prlimit` hard limits (`require_systemd_scope: true`), `shell=False` everywhere, and an offline C++17 syntax-highlighted developer workbench with dark/light theming, client-side vendor chunk splitting (< 500 kB), and zero external CDN requests.

---

## Empirical Verification & Benchmark Tiers

VeriSpec distinguishes three strictly separated levels of evidence (never conflating CI checks with real local LLM coding accuracy):

1. **Automated Engineering & CI Checks:** Windows/Linux Python unit + API + security regression suites, CMake/CTest native C++17 indexer & LibTooling AST-Lock checks, `40/40` fixed corpus smoke validation, Vitest + Testing Library unit/integration suites, offline Vite bundle verification (`0` CDN runtime URLs, `0` prod vulnerabilities).
2. **Controlled Component Evaluations:** `50`-scenario OracleTrust 5-baseline evaluation and `6`-class seeded-defect StrataRoute real-execution benchmark inside Linux `bubblewrap`.
3. **Single-Seed Local LLM Benchmark (`VeriBench`, `N = 20`):** Evaluated locally on **20 Validation (`VS-V01..VS-V10`) and Held-Out (`VS-021..VS-030`)** C++17 tasks (separate from `VS-001..VS-020` Development tasks) using **`Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf`** (`temperature=0.0`, `seed=42`, CPU `llama.cpp` inference in WSL2, real `bubblewrap` compilation, ASan/UBSan, Z3, and mutation scoring; **no leaked `probe["contaminated"]` oracle labels**, **no cross-configuration repair cache**, zero hidden-test leakage into StrataRoute planning, and real execution of StrataRoute verification plans). Given sample size `N = 20`, Wilson `95%` confidence intervals remain wide (`~[0.64, 0.95]` at `17/20`).

> [!WARNING]
> **Benchmark Status (`pre-redesign` Table Below):** The table below was generated before the contamination probes and formal Z3 fallback helper in `veribench_experiments.py` were redesigned. In that archived run, the 8 contaminated probes came from a fixed task ID list with explicit `INVALIDATES` edges, probes reused hidden cases, and `_task_formal_property()` emitted synthetic domain invariants rather than source-linked C++ properties. Consequently, the `8/8` probe score and Z3 column below do **not** validate current behavior; `_build_contamination_probe()` now derives probes strictly from public visible examples across four hash-assigned categories (`invalidated`, `disguised`, `clean`, `unreviewed`), and `_task_formal_property()` returns `None` (`UNSUPPORTED` in StrataRoute) until source-linked formal encodings exist. Regenerate metrics via `scripts/run-veribench-experiments.py` before citing updated numbers.

### Pipeline Baselines (`A–G`) and Component Ablations (`N = 20`)

| Configuration | Compile | 1st-Attempt | Post-Repair (Wilson 95% CI) | Repair (Ok/Need) | Fault Probes (Prec / Rec) | False-Accept | Med / P95 (s) | Verif (s) | Process High-Water RSS |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`A_raw_model`** | 15/20 (75.0%) | 14/20 (70.0%) | 14/20 (70.0%, `[0.4810, 0.8545]`) | 0/0 (`—`) | `n/a` / 0.0% (`0/8`) | 1/20 (5.0%) | 21.7 / 31.6 | 3.7 | 8.24 GiB |
| **`B_spec_extraction`** | 18/20 (90.0%) | 16/20 (80.0%) | 16/20 (80.0%, `[0.5840, 0.9193]`) | 0/0 (`—`) | `n/a` / 0.0% (`0/8`) | 2/20 (10.0%) | 36.8 / 53.8 | 11.7 | 8.24 GiB |
| **`C_compiler_feedback`** | 18/20 (90.0%) | 16/20 (80.0%) | 17/20 (85.0%, `[0.6396, 0.9476]`) | 1/2 (50.0%) | `n/a` / 0.0% (`0/8`) | 2/20 (10.0%) | 36.3 / 54.6 | 13.5 | 8.26 GiB |
| **`D_ordinary_tests`** | 18/20 (90.0%) | 16/20 (80.0%) | 17/20 (85.0%, `[0.6396, 0.9476]`) | 2/10 (20.0%) | `n/a` / 0.0% (`0/8`) | 1/20 (5.0%) | 45.0 / 195.0 | 36.1 | 8.53 GiB |
| **`E_oracletrust`** | 18/20 (90.0%) | 16/20 (80.0%) | 17/20 (85.0%, `[0.6396, 0.9476]`) | 1/2 (50.0%) | **100.0% / 100.0% (`8/8`)** | 2/20 (10.0%) | 37.2 / 55.5 | 13.1 | 8.53 GiB |
| **`F_adaptive_verification`** | 18/20 (90.0%) | 16/20 (80.0%) | 16/20 (80.0%, `[0.5840, 0.9193]`) | 0/0 (`—`) | **100.0% / 100.0% (`8/8`)** | 2/20 (10.0%) | 40.0 / 57.3 | 14.7 | 8.53 GiB |
| **`G_complete_system`** | 18/20 (90.0%) | 16/20 (80.0%) | **17/20 (85.0%, `[0.6396, 0.9476]`)** | **1/2 (50.0%)** | **100.0% / 100.0% (`8/8`)** | 2/20 (10.0%) | 41.1 / **59.5** | **18.2** | 8.53 GiB |
| `ablation_no_oracletrust` | 18/20 (90.0%) | 16/20 (80.0%) | 17/20 (85.0%, `[0.6396, 0.9476]`) | 2/10 (20.0%) | `n/a` / 0.0% (`0/8`) | 1/20 (5.0%) | 48.3 / 196.3 | 41.2 | 8.53 GiB |
| `ablation_no_ast_lock` | 18/20 (90.0%) | 16/20 (80.0%) | 17/20 (85.0%, `[0.6396, 0.9476]`) | 1/2 (50.0%) | 100.0% / 100.0% (`8/8`) | 2/20 (10.0%) | 40.2 / 58.9 | 16.5 | 8.53 GiB |
| `ablation_no_testoracle` | 18/20 (90.0%) | 16/20 (80.0%) | 17/20 (85.0%, `[0.6396, 0.9476]`) | 1/2 (50.0%) | 100.0% / 100.0% (`8/8`) | 2/20 (10.0%) | 41.6 / 59.7 | 18.2 | 8.53 GiB |
| `ablation_no_adaptive_verification` | 18/20 (90.0%) | 16/20 (80.0%) | 17/20 (85.0%, `[0.6396, 0.9476]`) | 1/2 (50.0%) | 100.0% / 100.0% (`8/8`) | 2/20 (10.0%) | 38.0 / 56.2 | 15.0 | 8.53 GiB |
| `ablation_no_repair` | 18/20 (90.0%) | 16/20 (80.0%) | 16/20 (80.0%, `[0.5840, 0.9193]`) | 0/0 (`—`) | 100.0% / 100.0% (`8/8`) | 2/20 (10.0%) | 40.8 / 58.1 | 15.4 | 8.53 GiB |

- **Configuration Legend:** `A_raw_model` (bare prompt, no repair), `B_spec_extraction` (structured C++17 contract prompt, no repair), `C_compiler_feedback` (+ compiler-guided repair), `D_ordinary_tests` (+ candidate assertions without OracleTrust filtering), `E_oracletrust` (+ blind OracleTrust graph contamination filtering), `F_adaptive_verification` (`E` + live StrataRoute ASan/UBSan/static/Z3 execution, no repair), `G_complete_system` (full pipeline + AST-Lock + TestOracle + Minimizer + Bounded Self-Repair). Stage-B spec baseline mean mutation score: `85.54%` (`0.8554`, computed once across `spec_eval`, not varied per config). Regression introduction rate: `0.0%` across all repair configs. Peak RSS reflects monotonic process high-water RSS (`8.24 -> 8.26 -> 8.53 GiB`), not isolated per-config memory. Measured WSL2 CPU throughput: `3.38–5.18 tok/s`.
- **Honest Takeaways:**
  1. **Specification extraction (single run, `N=20`, CIs overlap):** First-attempt compilation went from `15/20 (75.0%)` to `18/20 (90.0%)` (`B–G` share one Phase-1 generation per task, so `16/20 = 80.0%` first-attempt correctness is identical across `B–G` by construction; bounded repair recovered `1/2` failing compiles to `17/20 = 85.0%`). Because Wilson 95% intervals overlap (`A [0.4810, 0.8545]` vs `B [0.5840, 0.9193]` vs `G [0.6396, 0.9476]`), accuracy differences are **not statistically significant at `N=20`**.
  2. **Synthetic Injected Probe Findings (`E` & `G` vs `D` & `ablation_no_oracletrust`):** Across `8` synthetic injected bug-report-linked probes (`VS-V01, V05, V07, V09, V10, VS-021, 025, 027`), blinded graph analysis flagged `8/8` without seeing `probe["contaminated"]`, avoiding `8` repair triggers (`10 -> 2`), cutting P95 latency **`3.28x–3.30x`** (`195.0s / 196.3s -> 59.5s`), and reducing verification overhead **`1.98x–2.26x`** (`36.1s / 41.2s -> 18.2s`). Notably, post-repair correctness (`17/20 = 85.0%`) matched `D_ordinary_tests`, and false-acceptance rate on `N=20` was `2/20 (10.0%)` for `E`/`G` vs `1/20 (5.0%)` for `A`/`D`/`ablation_no_oracletrust` (one injected contaminated probe helped `D` detect an otherwise hidden mismatch during repair).
  3. **Honest `N=20` Scope & Ablation Note:** `G_complete_system` achieves the same `17/20 (85.0%)` post-repair pass rate as `C_compiler_feedback` at higher latency (`59.5s` vs `54.6s` P95) and higher false-acceptance (`2/20` vs `1/20` for raw model); all Wilson 95% intervals overlap (`[0.48, 0.85]` vs `[0.64, 0.95]`). On this slice, `ablation_no_ast_lock`, `ablation_no_testoracle`, and `ablation_no_adaptive_verification` also ended at `17/20 (85.0%)`; their value in the workspace is deterministic AST/sanitizer/boundary check coverage rather than an empirical `N=20` pass-rate gap.

### Authored Synthetic OracleTrust (`50` Scenarios) & Real-Execution StrataRoute (`6` Defect Classes)

- **OracleTrust 50-Scenario Synthetic Evaluation ([`oracletrust_baselines.csv`](artifacts/veribench/oracletrust_baselines.csv)):** *(Self-authored synthetic suite; characterizes behavior strictly on authored scenarios, not external repositories.)*
  - `existing_test_only`: `15/50` (`30.0%` exact), precision `n/a (0 positive predictions)`, recall `0.0%`, false-accept `83.3%`
  - `documentation_only`: `23/50` (`46.0%` exact), precision `n/a (0 positive predictions)`, recall `0.0%`, false-accept `40.5%`
  - `llm_only` *(deterministic frequency heuristic flag, not an actual LLM call)*: `8/50` (`16.0%` exact), precision `n/a (0 positive predictions)`, recall `0.0%`, false-accept `90.5%`
  - `evidence_rule_basic`: `36/50` (`72.0%` exact), `16/23` (`69.6%` precision), `16/16` (`100.0%` recall), false-accept `16.7%`
  - **`oracletrust_complete`**: **`45/50` (`90.0%` exact)**, **`16/16` (`100.0%` precision)**, **`16/16` (`100.0%` recall)**, false-accept **`11.9%`**
- **StrataRoute Real-Execution Defect Detection (`120s` per-case budget, `6` hand-built seeded C++17 programs, seed `42`, no held-out defect split):**
  - `fixed`: `1/6` (`16.7%`, `12.01s` real wall) · `all_available`: `5/6` (`83.3%`, `20.58s` real wall) · `randomized`: `4/6` (`66.7%`, `15.08s` real wall) · **`strataroute_adaptive`**: **`6/6` (`100.0%`, `16.58s` real wall)**
- **Experimental Speculative Decoding ([`speculative_benchmark.json`](artifacts/veribench/speculative_benchmark.json)):** `Qwen2.5-Coder-7B` + `0.5B` draft measured on AMD Radeon 780M Vulkan offload (`gpu_layers=99`) achieved only `1.0475x` (`12.5035 vs 11.9369 tok/s`, +224 MiB peak RSS), below threshold—therefore **disabled by default** while CPU `llama.cpp` inference remains the baseline.

Raw CSV/JSON reports and charts live under [benchmarks/results/](benchmarks/results/) and [artifacts/veribench/](artifacts/veribench/).

---

## Quick Start

### 1. Obtain Quantized Model Weights (`Qwen2.5-Coder-7B-Instruct-Q4_K_M`, Apache-2.0)

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\download-model.ps1
```

Expect first-time dependency installation and CMake/LLVM compilation to take several minutes depending on CPU cores and network speed.

### 2. Linux / WSL2 (Full Verification Sandbox + C++17 Toolchain)

Install required Ubuntu/Debian packages first (`libclang-rt-dev` is required for AddressSanitizer and libFuzzer, `util-linux` provides `prlimit`, and `systemd-run --user` provides transient memory/task scopes):

```bash
sudo apt-get install -y bubblewrap cmake ninja-build clang libclang-rt-dev llvm-dev libclang-dev libclang-cpp-dev libzstd-dev zlib1g-dev util-linux
```

> [!NOTE]
> **Ubuntu 24.04 & 26.04 AppArmor Note:** Modern Ubuntu/WSL2 kernels restrict unprivileged user namespaces for `bubblewrap` unless permitted via sysctl or an AppArmor profile (see [Sandbox Configuration](docs/SANDBOX_CONFIGURATION.md)).

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.lock && pip install -e . --no-deps
cmake -S . -B build/linux -DCMAKE_BUILD_TYPE=Release -DVERISPEC_BUILD_AST_LOCK=ON
cmake --build build/linux -j && ctest --test-dir build/linux --output-on-failure
python3 -m pytest -v tests
```

Run the frontend build & API workspace locally:

```bash
npm --prefix frontend ci && npm --prefix frontend run build
verispec serve   # opens offline UI + FastAPI backend on http://127.0.0.1:8000
```

### Windows Host + WSL2 Bridge

Windows hosts run Python unit/API/OracleTrust/ProofCraft suites natively and delegate untrusted C++17 compilation/sanitization/fuzzing to WSL2 or `scripts\verify_release.ps1`:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\verify_release.ps1
```

### Local Model & License Notice

- Recommended open-weight model: **`Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf`** (**Apache-2.0**; see [`licenses/THIRD_PARTY_NOTICES.md`](licenses/THIRD_PARTY_NOTICES.md) and [`docs/MODEL_SETUP.md`](docs/MODEL_SETUP.md)). Verify GGUF compatibility and RAM headroom before loading; external model endpoints remain disabled in core runtime.

---

## Key Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Monolithic runtime boundaries & data flows
- [`docs/ORACLETRUST_DESIGN.md`](docs/ORACLETRUST_DESIGN.md) & [`docs/ORACLETRUST_ALGORITHM.md`](docs/ORACLETRUST_ALGORITHM.md) — Formal provenance & decision algorithm
- [`docs/VERIBENCH_METHODOLOGY.md`](docs/VERIBENCH_METHODOLOGY.md) — Leak-free experimental protocol, formulas, & ablations
- [`docs/ADAPTIVE_VERIFICATION.md`](docs/ADAPTIVE_VERIFICATION.md) — StrataRoute risk/cost planning & ProofCraft bounds
- [`docs/SANDBOX_CONFIGURATION.md`](docs/SANDBOX_CONFIGURATION.md) & [`docs/SECURITY_THREAT_MODEL.md`](docs/SECURITY_THREAT_MODEL.md) — `bubblewrap` hardening & threat model
- [`docs/KNOWN_LIMITATIONS.md`](docs/KNOWN_LIMITATIONS.md) — Honest boundaries & open research limitations
- [`docs/AI_AGENT_VERIFICATION.md`](docs/AI_AGENT_VERIFICATION.md) & [`docs/RELEASE_CHECKLIST.md`](docs/RELEASE_CHECKLIST.md) — Reproducible offline QA & release audit protocol
