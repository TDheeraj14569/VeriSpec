# VeriSpec

**Evidence-Aware Offline LLM Code Generation, Test-Oracle Auditing, Adaptive Verification, and Bounded Self-Repair for C++17**

VeriSpec is a locally deployable C++17 verification workspace designed to run completely offline on resource-constrained developer machines (verified on Windows 11 + WSL2 Ubuntu 26.04, AMD Ryzen 7 8840HS, 24 GB RAM, Radeon 780M iGPU). Rather than trusting raw LLM output or unverified existing regression tests as infallible ground truth, **VeriSpec treats tests, traces, docs, and LLM claims as typed provenance evidence (`OracleTrust`)** before compiling and verifying untrusted C++17 code inside fail-closed Linux `bubblewrap` isolation.

---

## Core Subsystems

1. **Local Inference Adapter (`llama.cpp`)** — `src/verispec/inference.py`, `src/verispec/gguf_meta.py`
   - Direct loopback management of `llama-server` (CPU baseline or Vulkan APU offload); zero dependency on Ollama or external model APIs.
   - Startup GGUF v2/v3 header & tokenizer check, trained context limit verification, SHA-256 pinning, host memory budget check, request cancellation, and token/latency tracking.
   - Controlled speculative decoding (`Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf` + `0.5B-Instruct` draft) benchmarked at `1.0475x` (`12.50` vs `11.94 tok/s`), disabled by default in `config/model.yaml`.

2. **Structured Specification Engine** — `src/verispec/specification.py`, `src/verispec/schemas.py`
   - Strict Pydantic schemas enforcing separation between **explicit user requirements**, **evidence-supported constraints**, and **model-inferred assumptions**.
   - Deterministic interval (`low > high`), signature arity, and polarity contradiction detection plus ambiguity disclosure prior to code generation.

3. **OracleTrust (Principal Research Contribution)** — `src/verispec/oracletrust_engine.py`, `src/verispec/oracletrust_eval.py`
   - Typed 9-node / 8-edge provenance graph persisted in SQLite (`CONTRACT` > `REQUIREMENT` > `DOCUMENTATION`/`REFERENCE_BEHAVIOUR` > `BUG_REPORT` > `TEST_ASSERTION` > `IMPLEMENTATION_VERSION`/`OBSERVATION` > `MODEL_INFERENCE`).
   - Cycle-safe transitive `INVALIDATES`/`STALE` propagation (without allowing stale legacy assertions to poison newly `CONTRACT`-supported post-fix tests).
   - Structural claim conflict detection (disjoint numeric intervals, polarity contradictions, assertion conflicts), discriminating counterfactual challenge generation, and sandboxed buggy-vs-corrected **fault-contamination experiments**.

4. **AST-Lock & RepoGraph** — `native/ast_lock/`, `native/indexer/`, `src/verispec/ast_lock.py`, `src/verispec/repograph.py`
   - Clang LibTooling binary (`verispec-ast-lock`, LLVM 21) extracting namespaces, classes/fields, functions/methods, calls, and references cleanly without stdlib AST header bloat; portable `clang++ -ast-dump=json` with automatic `-ast-dump-filter` retry on Windows.
   - Incremental SHA-256 cached dependency graph (`RepoGraph`) with reverse call/include impact analysis and affected-test discovery.

5. **TestOracle, Counterexample Minimizer & Bounded Self-Repair** — `src/verispec/testoracle.py`, `src/verispec/minimizer.py`, `src/verispec/repair.py`
   - Independent C++17 unit/boundary harnesses, Hypothesis & bundled **RapidCheck** property suites with native shrinking, differential & metamorphic checks, `libFuzzer` crash capture, and a 6-operator fallback C++ mutator (`relational`, `arithmetic`, `boolean`, `boundary`, `return_value`, `statement_deletion`).
   - Delta debugging (`ddmin`) failure minimizer verifying failure preservation before diagnosis.
   - Bounded self-repair (up to 3 attempts) rejecting unsafe operations (`system`, `popen`, `exec*`, inline `asm`), target symbol deletion, AST signature mismatches, or any regression breaking previously passing tests (`REJECTED_REGRESSION`), with revision rollback.

6. **StrataRoute, ProofCraft & ProofReceipt** — `src/verispec/strataroute.py`, `src/verispec/proofcraft.py`, `src/verispec/receipt.py`
   - Transparent risk-weight-per-second verification planner with `ToolRunMetrics` history calibration, memory caps, and failure escalation.
   - Z3 (`v5.5.0`) formal checks over mathematical integers & bounded array-index safety (`RestrictedIntegerAndBoundsIR-v1` + SMT-LIB2 export).
   - Cryptographically hashed `ProofReceipt` records recording exact checks run, skipped checks, sanitizer/compiler/inference telemetry, and explicit `INCONCLUSIVE` states on compile-only artifacts.

7. **Fail-Closed Linux Sandbox (`WSL2 + bubblewrap + systemd-run`)** — `src/verispec/sandbox.py`
   - `--unshare-all`, restricted read-only mounts, `--clearenv`, non-root UID check, `systemd-run --user` `MemoryMax=2G`, `MemorySwapMax=0`, `TasksMax=64`, `RLIMIT_CPU`/`FSIZE`/`NOFILE`/`CORE`, `shell=False` subprocesses, and fail-closed refusal on unisolated hosts.

8. **Offline Workspace UI (EchoTrace-Styled Dark / Light Studio)** — `frontend/`
   - Single-workspace React 19 + TypeScript + Vite 8 application with interactive **Cytoscape** provenance graph, side-by-side **LCS code diff**, revision rollback, AST-Lock/RepoGraph inspector, ProofReceipt & StrataRoute cards, and collapsible Diagnostics/VeriBench/Z3 drawer — bundled 100% offline with zero CDN dependencies.

---

## Empirical Evaluation Summary (`VeriBench`)

Evaluated locally with `Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf` (`Vulkan`, `temperature=0.0`, `seed=42`) and WSL2 `bubblewrap` verification across all **20 unseen Validation (`VS-V01..VS-V10`) and Held-Out (`VS-021..VS-030`)** C++17 tasks (`40` total tasks verified in corpus including `VS-001..VS-020` Development split):

| Configuration | Compile% | 1st Hidden% | Post-Repair% | Fault Det. P/R | False Accept% | Med Latency | Peak RSS |
|---|---:|---:|---:|---:|---:|---:|---:|
| `A_raw_model` | 75.0% | 65.0% | 65.0% | 0.00 / 0.00 | 10.0% | 11.70s | 4.06 GiB |
| `B_spec_extraction` | 85.0% | 75.0% | 75.0% | 0.00 / 0.00 | 10.0% | 26.87s | 4.06 GiB |
| `C_compiler_feedback` | 85.0% | 75.0% | 80.0% | 0.00 / 0.00 | 10.0% | 27.34s | 4.08 GiB |
| `D_ordinary_tests` | 85.0% | 75.0% | 80.0% | 0.00 / 0.00 | 5.0% | 27.59s | 4.21 GiB |
| `E_oracletrust` | 85.0% | 75.0% | 80.0% | **1.00 / 1.00** | **0.0%** | 27.43s | 4.21 GiB |
| `G_complete_system` | **85.0%** | **75.0%** | **80.0%** | **1.00 / 1.00** | **0.0%** | 27.43s | 4.23 GiB |
| `ablation_no_oracletrust` | 85.0% | 75.0% | 80.0% | 0.00 / 0.00 | 5.0% | 27.59s | 4.27 GiB |
| `ablation_no_testoracle` | 85.0% | 75.0% | 80.0% | 1.00 / 1.00 | 10.0% | 27.34s | 4.27 GiB |
| `ablation_no_repair` | 85.0% | 75.0% | 75.0% | 1.00 / 1.00 | 0.0% | 26.87s | 4.27 GiB |

- **OracleTrust 50-Scenario Labeled Evaluation** (`src/verispec/oracletrust_eval.py`):
  `oracletrust_complete`: **90.0% exact accuracy**, **1.00 fault-contamination F1**, **11.9% false-acceptance rate** (vs `30.0%` / `83.3% FAR` for `existing_test_only`, `46.0%` / `40.5% FAR` for `documentation_only`, `16.0%` / `90.5% FAR` for `llm_only`, and `72.0%` / `16.7% FAR` for `evidence_rule_basic`).
- **StrataRoute 4-Strategy Cost Comparison** (`120s` budget, 6 defect classes): `strataroute_adaptive` matches randomized defect detection (**66.7%**) in **435s** vs `655s` (`-33.6%` verification time) and `630s` for exhaustive (`83.3%`), whereas fixed baseline detects only `16.7%` (`270s`).

Raw machine-readable reports, CSV summaries, and SVG charts live under `benchmarks/results/` and `artifacts/veribench/`.

---

## Quick Start

### 1. Run Complete Verification Suites
```powershell
# Windows (Core, OracleTrust, Spec Engine, AST-Lock, ProofCraft, API, CLI, Frontend build)
.\scripts\verify_release.ps1

# WSL2 Ubuntu (All 99+ tests including live bubblewrap, ASan/UBSan, RapidCheck, libFuzzer, 40-task corpus validation)
wsl --distribution Ubuntu -- bash -lc './scripts/verify_release.sh'
```

### 2. Launch Local Workspace (`http://127.0.0.1:8000`)
```powershell
.\scripts\run-api.ps1
```
Or launch inside WSL2 Ubuntu for combined UI + live Linux sandbox execution:
```bash
wsl --distribution Ubuntu -- bash -lc './scripts/run-api-wsl.sh'
```

### 3. Further Documentation
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [docs/ORACLETRUST_ALGORITHM.md](docs/ORACLETRUST_ALGORITHM.md)
- [docs/VERIBENCH_METHODOLOGY.md](docs/VERIBENCH_METHODOLOGY.md)
- [docs/ADAPTIVE_VERIFICATION.md](docs/ADAPTIVE_VERIFICATION.md)
- [docs/SECURITY_THREAT_MODEL.md](docs/SECURITY_THREAT_MODEL.md)
- [docs/MODEL_SETUP.md](docs/MODEL_SETUP.md)
- [docs/HARDWARE_COMPATIBILITY.md](docs/HARDWARE_COMPATIBILITY.md)
- [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md)
- [docs/INSTALLATION.md](docs/INSTALLATION.md)
- [docs/RUNNING.md](docs/RUNNING.md)
- [docs/TESTING.md](docs/TESTING.md)
- [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md)
