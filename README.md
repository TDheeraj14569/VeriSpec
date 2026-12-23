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
   - Source-authority tiering without collapsing provenance validity and conflict participation into a single numeric score; transitive invalidation/stale propagation (cycle-safe, authority-respecting across `DERIVED_FROM`); domain-scoped contradiction detection across intervals, booleans, and contract assertions; controlled buggy-vs-corrected fault-contamination trials (`CONFIRMED_FAULT_ENFORCING` vs `SUSPECTED_FAULT_ENFORCING` vs `CONFLICTING` vs `UNVERIFIED` vs `NOT_DEMONSTRATED`); and scoped per-ambiguity counterfactual contract challenges.
2. **AST-Lock & RepoGraph** — `native/ast_lock/`, `src/verispec/ast_lock.py`, `src/verispec/repograph.py`
   - Real C++17 Clang LibTooling semantic extractor (`verispec-ast-lock`, fail-closed `bubblewrap` confinement on POSIX unless opted out) indexing functions, methods, classes, namespaces, parameters, overloads, includes, and call/reference locations; `compile_commands.json` parsing (POSIX + Windows CRT quote rules) + header-hash incremental cache invalidation; bounded line-numbered context snippets; honest reduced-capability lexical fallback reporting when LibTooling or compilation databases are unavailable.
3. **Structured Specification Engine** — `src/verispec/specification.py`, `src/verispec/schemas.py`
   - Strict Pydantic schema rejecting malformed JSON or unsupported C++ standards (strict `C++17` scope in this release); separates `explicit_user_requirements`, verified `evidence_supported_requirements`, and `model_inferred_assumptions` per requirement; exposes unresolved ambiguities explicitly without auto-confirming them.
4. **TestOracle & Counterexample Minimizer** — `src/verispec/testoracle.py`, `src/verispec/minimizer.py`
   - Independent separate-translation-unit C++17 test harnesses compiled/linked in physically isolated temp directories with forked per-call worker separation for unit, domain-aware boundary, NaN/Inf/`atol`+`rtol` float, differential, metamorphic, RapidCheck property-based testing (`third_party/rapidcheck`), coverage-guided libFuzzer harnesses, and operator/statement mutation testing (with documented Mull compatibility diagnostics & C++ AST/source fallback mutator). Designed primarily for deterministic stateless pure C++ functions within declared scalar/string/vector types.
   - Shrinking + generalized `ddmin` delta debugging (`Counterexample Minimizer`), marking un-recomputed reduced witnesses explicitly as `expected_unknown` (`oracle_mode: expected_unknown_unrecomputed`) instead of assuming the original expected output still holds.
5. **ProofCraft & StrataRoute** — `src/verispec/proofcraft.py`, `src/verispec/strataroute.py`
   - Z3-backed restricted formal checker for scalar integer arithmetic pre/postconditions and symbolic array-index bounds (`RestrictedIntegerAndBoundsIR-v1`: `VERIFIED_FOR_SPECIFIED_PROPERTY`, `COUNTEREXAMPLE_FOUND`, `UNKNOWN`, `TIMEOUT`, `UNSUPPORTED`; arbitrary C++ loops and heap pointers remain out of scope and fail closed as `UNSUPPORTED`); blocks unvalidated or contradictory assumptions so vacuous truth never returns `VERIFIED`.
   - Deterministic cost-vs-risk verification planner (`StrataRoute`) using AST-Lock semantic risk signals, strict mandatory-tool/budget preflight (`UNAVAILABLE` / `BUDGET_INSUFFICIENT`), calibrated empirical timings, and failure-triggered escalation.
6. **Bounded Self-Repair & ProofReceipt** — `src/verispec/repair.py`, `src/verispec/receipt.py`
   - Configurable bounded repair loop (`max_attempts=2..3`) with fail-closed acceptance allowlists, regression preservation, AST-Lock validation, channel-specific re-verification bound to `final_source_sha256`, rollback on regression or budget exhaustion, and full reproducible JSON/SHA-256 verification receipts (receipt envelopes `VERIFIED_WITHIN_DECLARED_SCOPE`, `PARTIALLY_VERIFIED`, `FAILED`, `INCONCLUSIVE`, `BLOCKED`, `CANCELLED` backed by per-check `PASS`/`FAIL`/`NOT_RUN`/`UNSUPPORTED`/`INCONCLUSIVE`/`TIMEOUT` records — no synthetic "correctness %").
7. **Sandboxed C++17 Execution & Offline Studio** — `src/verispec/sandbox.py`, `frontend/`, [UI Design](docs/UI_DESIGN.md)
   - Fail-closed non-root Linux `bubblewrap` (`--unshare-all`, read-only `/usr` hiding unused `/usr/local`, compiler-only write scope, stripped host env), default-enabled `systemd-run --user` memory/task scopes + `prlimit` hard limits (`require_systemd_scope: true`), `shell=False` everywhere, and an offline C++17 syntax-highlighted developer workbench with dark/light theming, client-side vendor chunk splitting (< 500 kB), and zero external CDN requests.

---

## Empirical Verification & Benchmark Tiers

VeriSpec distinguishes three strictly separated levels of evidence (never conflating CI checks with real local LLM coding accuracy):

1. **Automated Engineering & CI Checks:** Windows/Linux Python unit + API + security regression suites, CMake/CTest native C++17 indexer & LibTooling AST-Lock checks, `40/40` fixed corpus smoke validation, Vitest + Testing Library unit/integration suites (`19/19`), headless Chromium CDP E2E tests, and offline Vite bundle verification (`0` CDN runtime URLs, `0` prod vulnerabilities).
2. **Controlled Component Evaluations:** `50`-scenario OracleTrust 5-baseline evaluation and `6`-class seeded-defect StrataRoute real-execution benchmark inside Linux `bubblewrap`.
3. **Single-Seed Local LLM Benchmark (`VeriBench`, `N = 20`):** Evaluated on **20 Validation (`VS-V01..VS-V10`) and Held-Out (`VS-021..VS-030`)** C++17 tasks (separate from `VS-001..VS-020` Development tasks) using **`Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf`** (`temperature=0.0`, `seed=42`, `v2_independent_seed` synthetic probes derived strictly from public inputs/generators without leaking hidden test cases or ground truth, source-linked Z3 check on `VS-V09`, Vulkan GPU-offloaded `llama.cpp` + WSL2 Linux `bubblewrap` compilation/sanitizers/mutation scoring, and zero cross-config repair cache). Given sample size `N = 20`, Wilson `95%` confidence intervals still overlap across adjacent configurations (`~[0.48, 0.85]` to `[0.76, 0.99]`).

### Pipeline Baselines (`A–G`) and Component Ablations (`N = 20`, Updated `2026-12-22`)

| Configuration | Compile | 1st-Attempt | Post-Repair (Wilson 95% CI) | Repair (Ok/Need) | Fault Probes (Prec / Rec) | False-Accept | Med / P95 (s) | Verif (s) | Peak RSS (Run) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`A_raw_model`** | 16/20 (80.0%) | 14/20 (70.0%) | 14/20 (70.0%, `[0.4810, 0.8545]`) | 0/0 (`—`) | `n/a` / 0.0% (`0/0` P, `0/9` R) | 2/20 (10.0%) | 16.2 / 22.6 | 6.0 | 3.71 GiB |
| **`B_spec_extraction`** | 19/20 (95.0%) | 17/20 (85.0%) | 17/20 (85.0%, `[0.6396, 0.9476]`) | 0/0 (`—`) | `n/a` / 0.0% (`0/0` P, `0/9` R) | 2/20 (10.0%) | 32.0 / 42.1 | 20.7 | 3.71 GiB |
| **`C_compiler_feedback`** | 19/20 (95.0%) | 17/20 (85.0%) | 18/20 (90.0%, `[0.6990, 0.9721]`) | 1/1 (100.0%) | `n/a` / 0.0% (`0/0` P, `0/9` R) | 2/20 (10.0%) | 31.1 / 40.3 | 19.3 | 3.74 GiB |
| **`D_ordinary_tests`** | 19/20 (95.0%) | 17/20 (85.0%) | 18/20 (90.0%, `[0.6990, 0.9721]`) | 2/9 (22.2%) | `n/a` / 0.0% (`0/0` P, `0/9` R) | 0/20 (0.0%) | 35.6 / 64.1 | 22.5 | 4.03 GiB |
| **`E_oracletrust`** | 19/20 (95.0%) | 17/20 (85.0%) | 18/20 (90.0%, `[0.6990, 0.9721]`) | 2/5 (40.0%) | 40.0% / 44.4% (`4/10` P, `4/9` R) | 1/20 (5.0%) | 34.9 / 44.7 | 22.1 | 4.03 GiB |
| **`F_adaptive_verification`** | 19/20 (95.0%) | 17/20 (85.0%) | 17/20 (85.0%, `[0.6396, 0.9476]`) | 0/0 (`—`) | 40.0% / 44.4% (`4/10` P, `4/9` R) | 1/20 (5.0%) | 38.0 / 47.7 | 26.0 | 4.03 GiB |
| **`G_complete_system`** | 19/20 (95.0%) | 17/20 (85.0%) | **19/20 (95.0%, `[0.7639, 0.9911]`)** | **3/5 (60.0%)** | 40.0% / 44.4% (`4/10` P, `4/9` R) | **1/20 (5.0%)** | 44.4 / **60.9** | 33.4 | 4.03 GiB |
| `ablation_no_oracletrust` | 19/20 (95.0%) | 17/20 (85.0%) | 19/20 (95.0%, `[0.7639, 0.9911]`) | 3/9 (33.3%) | `n/a` / 0.0% (`0/0` P, `0/9` R) | 0/20 (0.0%) | 50.0 / 79.4 | 34.9 | 4.03 GiB |
| `ablation_no_ast_lock` | 19/20 (95.0%) | 17/20 (85.0%) | 18/20 (90.0%, `[0.6990, 0.9721]`) | 2/5 (40.0%) | 40.0% / 44.4% (`4/10` P, `4/9` R) | 1/20 (5.0%) | 39.7 / 50.2 | 27.2 | 4.03 GiB |
| `ablation_no_testoracle` | 19/20 (95.0%) | 17/20 (85.0%) | 18/20 (90.0%, `[0.6990, 0.9721]`) | 1/5 (20.0%) | 40.0% / 44.4% (`4/10` P, `4/9` R) | 1/20 (5.0%) | 40.5 / 49.7 | 29.0 | 4.03 GiB |
| `ablation_no_adaptive_verification` | 19/20 (95.0%) | 17/20 (85.0%) | 18/20 (90.0%, `[0.6990, 0.9721]`) | 2/5 (40.0%) | 40.0% / 44.4% (`4/10` P, `4/9` R) | 1/20 (5.0%) | 37.2 / 55.4 | 26.5 | 4.03 GiB |
| `ablation_no_repair` | 19/20 (95.0%) | 17/20 (85.0%) | 17/20 (85.0%, `[0.6396, 0.9476]`) | 0/0 (`—`) | 40.0% / 44.4% (`4/10` P, `4/9` R) | 1/20 (5.0%) | 40.4 / 49.6 | 28.3 | 4.03 GiB |

- **Configuration Legend:** `A_raw_model` (bare prompt, no repair), `B_spec_extraction` (structured C++17 contract prompt, no repair), `C_compiler_feedback` (+ compiler-guided repair), `D_ordinary_tests` (+ candidate assertions without OracleTrust filtering), `E_oracletrust` (+ blind OracleTrust graph contamination filtering), `F_adaptive_verification` (`E` + live StrataRoute ASan/UBSan/static/Z3 execution, no repair), `G_complete_system` (full pipeline + AST-Lock + TestOracle + Minimizer + Bounded Self-Repair). Stage-B spec baseline mean mutation score: `85.48%` (`0.8548`). Regression introduction rate: `0.0%` across all repair configs. Host Python orchestrator high-water RSS reached `4.03 GiB` while `llama-server.exe` handled Vulkan model inference (`9.23–10.17 tok/s` measured throughput).
- **Honest Takeaways:**
  1. **End-to-end gain (`A_raw_model -> G_complete_system`):** Structured specification extraction raised compilation from `16/20 (80.0%)` to `19/20 (95.0%)` and 1st-attempt hidden correctness from `14/20 (70.0%)` to `17/20 (85.0%)`; AST-Lock + TestOracle + Minimizer + Bounded Repair brought **`G_complete_system`** to **`19/20 (95.0%, [0.7639, 0.9911])`**, improving over every ablation that drops AST-Lock (`18/20`), TestOracle (`18/20`), adaptive verification (`18/20`), or repair (`17/20`), though `N=20` Wilson intervals remain wide.
  2. **Honest Blind-Probe Tradeoffs (`E`/`G` vs `D`/`ablation_no_oracletrust`):** Across the 20 seed-42 synthetic probes (`4 invalidated`, `5 disguised`, `5 clean`, `6 unreviewed`), structure-only OracleTrust flagged all `4/4` invalidated probes while missing the `5` disguised probes (`FN = 5`, where provenance graph was intentionally fabricated as `SUPPORTED`) and conservatively rejecting the `6` unreviewed probes (`FP = 6`, fail-closed without human approval). Even with imperfect structural recall (`44.4%`), filtering out untrusted/unreviewed checks cut repair attempts nearly in half (`9 -> 5`) and reduced `P95` latency (`79.4s -> 60.9s` vs `ablation_no_oracletrust`; `64.1s -> 44.7s` vs `D_ordinary_tests`) at the same `19/20` (`95.0%`) post-repair pass rate as `ablation_no_oracletrust`.

### Authored Synthetic OracleTrust (`50` Scenarios) & Real-Execution StrataRoute (`6` Defect Classes)

- **OracleTrust 50-Scenario Synthetic Evaluation ([`oracletrust_baselines.csv`](artifacts/veribench/oracletrust_baselines.csv)):** *(Self-authored synthetic suite; characterizes behavior strictly on authored scenarios, not external repositories.)*
  - `existing_test_only`: `15/50` (`30.0%` exact), precision `n/a (0 positive predictions)`, recall `0.0%`, false-accept `83.3%`
  - `documentation_only`: `23/50` (`46.0%` exact), precision `n/a (0 positive predictions)`, recall `0.0%`, false-accept `40.5%`
  - `llm_only` *(deterministic frequency heuristic flag, not an actual LLM call)*: `8/50` (`16.0%` exact), precision `n/a (0 positive predictions)`, recall `0.0%`, false-accept `90.5%`
  - `evidence_rule_basic`: `36/50` (`72.0%` exact), `16/23` (`69.6%` precision), `16/16` (`100.0%` recall), false-accept `16.7%`
  - **`oracletrust_complete`**: **`45/50` (`90.0%` exact)**, **`16/16` (`100.0%` precision)**, **`16/16` (`100.0%` recall)**, false-accept **`11.9%`**
- **StrataRoute Real-Execution Defect Detection (`120s` per-case budget, `6` hand-built seeded C++17 programs, seed `42`, executed inside WSL2 `bubblewrap`):**
  - `fixed`: `4/6` (`66.7%`, `18.35s` real wall) · `all_available`: `5/6` (`83.3%`, `33.94s` real wall) · `randomized`: `4/6` (`66.7%`, `25.85s` real wall) · **`strataroute_adaptive`**: **`6/6` (`100.0%`, `27.78s` real wall)**
- **Experimental Speculative Decoding ([`speculative_benchmark.json`](artifacts/veribench/speculative_benchmark.json)):** `Qwen2.5-Coder-7B` + `0.5B` draft measured on AMD Radeon 780M Vulkan offload (`gpu_layers=99`) achieved only `1.0475x` (`12.5035 vs 11.9369 tok/s`, +224 MiB peak RSS), below threshold—therefore **disabled by default** while single-model inference remains the baseline.

Raw CSV/JSON reports and charts live under [benchmarks/results/](benchmarks/results/) and [artifacts/veribench/](artifacts/veribench/).

---

## Quick Start

### 1. Obtain Quantized Model Weights (`Qwen2.5-Coder-7B-Instruct-Q4_K_M`, Apache-2.0)

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\download-model.ps1
```

Or on Linux / macOS / WSL2:

```bash
bash scripts/download-model.sh
```

Expect first-time dependency installation and CMake/LLVM compilation to take several minutes depending on CPU cores and network speed.

### 2. Linux / WSL2 (Full Verification Sandbox + C++17 Toolchain)

Install required Ubuntu/Debian packages first (`libclang-rt-dev` is required for AddressSanitizer and libFuzzer, `util-linux` provides `prlimit`, and `systemd-run --user` provides transient memory/task scopes):

```bash
sudo apt-get install -y bubblewrap cmake ninja-build clang libclang-rt-dev llvm-dev libclang-dev libclang-cpp-dev libzstd-dev zlib1g-dev util-linux
```

> [!NOTE]
> **Ubuntu 24.04 & 26.04 AppArmor & Non-Root Note:** Modern Ubuntu/WSL2 kernels restrict unprivileged user namespaces for `bubblewrap` unless permitted via sysctl or an AppArmor profile (see [Sandbox Configuration](docs/SANDBOX_CONFIGURATION.md)). Run execution and POSIX AST-Lock sandboxing as a **non-root** user; root (`UID 0`) cannot safely enforce unprivileged user-namespace sandboxing and root runs skip POSIX sandbox/AST-Lock isolation checks.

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
