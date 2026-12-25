# VeriBench Experimental Methodology & Metric Formulas

VeriBench evaluates whether specification extraction, OracleTrust evidence provenance auditing, AST-Lock validation, adaptive verification (`StrataRoute`), and bounded self-repair measurably improve offline C++17 code reliability under fixed hardware (`AMD Ryzen 7 8840HS`, 24 GB RAM) and model constraints (`Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf`).

## 1. Corpus Splits (`40` Total Reviewed C++17 Tasks)

All tasks are validated via `python -m verispec.benchmark_validation` inside Linux `clang++` (40/40 references passing; 40/40 seeded faults detected):
- **Development Split (`VS-001`..`VS-020`, 20 tasks)**: Public prompts, visible examples, used for engineering development.
- **Validation Split (`VS-V01`..`VS-V10`, 10 tasks)**: Bounds safety, overflow-safe midpoint, decimal parsing, sliding window, lower-bound search, balanced parentheses, deduplication, interval overlap, mode frequency, plus OracleTrust evidence graphs (`src/verispec/veribench_validation_split.py`).
- **Held-Out Split (`VS-021`..`VS-030`, 10 tasks)**: Stored under `benchmarks/hidden/` inside the repository archive for local offline evaluation reproducibility; strictly withheld from public API routes (`/api/v1/benchmarks/tasks/*` returns `404`), prompt builders, and model repair context (not an inaccessible private external benchmark).

## 2. Baseline Configurations & Component Ablations (`src/verispec/veribench_experiments.py`)

Under identical base model weights, hardware, `temperature=0.0`, and fixed seed:
- **A (`A_raw_model`)**: Raw natural-language prompt -> single-pass LLM output -> sandbox check.
- **B (`B_spec_extraction`)**: Extracted & validated `Specification` JSON + constraints -> single-pass LLM output.
- **C (`C_compiler_feedback`)**: `B` + up to 2 bounded LLM repair iterations given compiler `-Wall -Wextra -Wpedantic` diagnostics only.
- **D (`D_ordinary_tests`)**: `B` + ordinary regression test assertions (including unreviewed/contaminated assertions) without OracleTrust filtering.
- **E (`E_oracletrust`)**: `B` + OracleTrust transitive invalidation + structural conflict & fault-contamination filtering before acceptance/repair.
- **F (`F_adaptive_verification`)**: `E` + StrataRoute deterministic risk-aware verification (static diagnostics, ASan, UBSan, mutation testing).
- **G (`G_complete_system`)**: Complete pipeline: Spec Extraction + OracleTrust + AST-Lock + TestOracle + StrataRoute + Counterexample Minimizer + ProofCraft Z3 + Bounded Self-Repair.
- **Ablations**: `ablation_no_oracletrust`, `ablation_no_ast_lock`, `ablation_no_testoracle`, `ablation_no_adaptive_verification`, `ablation_no_repair`.

## 3. Exact Mathematical Definitions of All 17 Reported Metrics

Let $N$ be the number of evaluated tasks, $T_i$ be task $i$:

1. **First-attempt compilation rate**:
   $$\text{CR}_1 = \frac{1}{N}\sum_{i=1}^{N} \mathbf{1}[\text{init\_compiled}(T_i)]$$
2. **First-attempt hidden-test correctness**:
   $$\text{Pass@1}_{\text{hidden}} = \frac{1}{N}\sum_{i=1}^{N} \mathbf{1}[\text{init\_hidden\_pass}(T_i)]$$
3. **Post-repair correctness**:
   $$\text{Pass}_{\text{final}} = \frac{1}{N}\sum_{i=1}^{N} \mathbf{1}[\text{final\_hidden\_pass}(T_i)]$$
4. **Repair success rate**: Let $R_{\text{req}}$ be the count of tasks entering repair ($\neg\text{init\_compiled}$ or failing active checks under a repair-enabled configuration):
   $$\text{RepairRate} = \frac{\sum_{i \in R_{\text{req}}} \mathbf{1}[\neg\text{init\_hidden\_pass}(T_i) \land \text{final\_hidden\_pass}(T_i)]}{|R_{\text{req}}|}$$
5. **Regression introduction rate**:
   $$\text{RegRate} = \frac{\sum_{i \in R_{\text{req}}} \mathbf{1}[\text{init\_hidden\_pass}(T_i) \land \neg\text{final\_hidden\_pass}(T_i)]}{|R_{\text{req}}|}$$
6. **Fault-contaminating test detection precision**:
   $$\text{Prec}_{\text{FC}} = \frac{\text{TP}_{\text{FC}}}{\text{TP}_{\text{FC}} + \text{FP}_{\text{FC}}}$$
7. **Fault-contaminating test detection recall**:
   $$\text{Rec}_{\text{FC}} = \frac{\text{TP}_{\text{FC}}}{\text{TP}_{\text{FC}} + \text{FN}_{\text{FC}}}$$
8. **False-positive rate (fault detection)**:
   $$\text{FPR} = \frac{\text{FP}_{\text{FC}}}{\text{FP}_{\text{FC}} + \text{TN}_{\text{FC}}}$$
9. **False-negative rate (fault detection)**:
   $$\text{FNR} = \frac{\text{FN}_{\text{FC}}}{\text{FN}_{\text{FC}} + \text{TP}_{\text{FC}}} = 1 - \text{Rec}_{\text{FC}}$$
10. **False-acceptance rate**: Fraction of tasks accepted as passing by the configuration's gate while actually failing hidden ground-truth tests:
    $$\text{FAR} = \frac{1}{N}\sum_{i=1}^{N} \mathbf{1}[\text{cfg\_accepted}(T_i) \land \neg\text{final\_hidden\_pass}(T_i)]$$
11. **Test mutation statistics**: For non-equivalent compilable mutants $M_{\text{killed}} + M_{\text{survived}}$:
    $$\text{MutationScore} = \frac{M_{\text{killed}}}{M_{\text{killed}} + M_{\text{survived}}}$$
12. **Oracle disagreement rate**: Fraction of tasks where naive/unreviewed test suite claims contradict OracleTrust / reviewed ground truth.
13. **Median latency**: $\text{Median}(\{\ell_i\}_{i=1}^N)$ where $\ell_i = t_{\text{gen}, i} + t_{\text{verif}, i}$.
14. **P95 latency**: 95th percentile (nearest-rank $\lceil 0.95 N \rceil$-th sorted value) of total per-task latency $\ell_i$.
15. **Tokens per second**: Arithmetic mean of real measured $\text{generated\_tokens} / t_{\text{gen}}$ across all LLM calls in that configuration.
16. **Verification overhead**: Mean per-task sandbox compilation, AST-Lock, test execution, sanitizer, and repair orchestration duration excluding LLM inference time.
17. **Peak RAM consumption**: Maximum measured host `llama-server` RSS / child sandbox RSS in bytes (`psutil`).

## 4. Authored Synthetic OracleTrust 50-Scenario Evaluation (`src/verispec/oracletrust_eval.py`)

Evaluates 5 baselines (`existing_test_only`, `documentation_only`, `llm_only`, `evidence_rule_basic`, `oracletrust_complete`) across an authored synthetic 50-scenario benchmark suite (`dataset_provenance = "authored_synthetic_scenario_suite"`) covering all 8 Section 14.3 categories (`correct`, `fault_enforcing`, `agrees_with_buggy`, `contradictory`, `ambiguous`, `unsupported_llm`, `rejects_corrected_stale`, `incomplete_evidence`) plus 5 intentional natural-language paraphrase boundary cases (`OT-HARD-01..05`). Reported exact-match accuracy (`45/50 = 90.0%`) characterizes behavior strictly on this authored synthetic scenario suite, not an independently sampled external repository corpus. Whenever a baseline produces `0` positive fault predictions (`tp + fp == 0`), precision is explicitly reported as `"n/a (0 positive predictions)"` rather than `0.0`, and binary correctness proportions include Wilson 95% score intervals alongside exact numerators and denominators (`k/N`).

## 5. Observed Empirical Results (`Qwen2.5-Coder-7B-Instruct-Q4_K_M`, 20 Validation + Held-Out Tasks, Updated `2026-12-25`)

Measured locally from clean commit `79db9ad` (`git_dirty = false`, `source_hash = a5dec881bc039160e7c7557a6699ea423ae503ad72b7ce046571d437cd7557e1`, `seed=42`, `temperature=0.0`, Vulkan GPU offload `gpu_layers=99` on `llama-server.exe` at `9.84–10.41 tok/s` across configurations, zero leaked `probe["contaminated"]` ground-truth labels in selection, zero hidden-test leakage into StrataRoute planning, zero shared cross-config repair caching, `20/20` oracle-verified `v2_independent_seed` contamination probes via WSL2 `bubblewrap`, real execution of StrataRoute verification plans including source-linked Z3 checks on scalar tasks and strict allowlisted gating, and real WSL2 `bubblewrap` compilation/sanitizers/mutation without standby interruptions):

| Configuration | Compile | First-Attempt | Post-Repair (Wilson 95% CI) | Repairs (Ok/Need) | Fault Probes (Prec / Rec) | False-Accept | Med / P95 (s) | Verif (s) | Peak RSS (Run) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `A_raw_model` | 16/20 (80.0%) | 14/20 (70.0%) | 14/20 (70.0%, `[0.4810, 0.8545]`) | 0/0 (`—`) | `n/a` / 0.0% (`0/0` P, `0/9` R) | 2/20 (10.0%) | 18.0 / 24.2 | 8.2 | 2.51 GiB |
| `B_spec_extraction` | 19/20 (95.0%) | 17/20 (85.0%) | 17/20 (85.0%, `[0.6396, 0.9476]`) | 0/0 (`—`) | `n/a` / 0.0% (`0/0` P, `0/9` R) | 2/20 (10.0%) | 44.9 / 53.0 | 30.4 | 2.51 GiB |
| `C_compiler_feedback` | 19/20 (95.0%) | 17/20 (85.0%) | 18/20 (90.0%, `[0.6990, 0.9721]`) | 1/1 (100.0%) | `n/a` / 0.0% (`0/0` P, `0/9` R) | 2/20 (10.0%) | 42.5 / 50.7 | 28.4 | 2.51 GiB |
| `D_ordinary_tests` | 19/20 (95.0%) | 17/20 (85.0%) | 18/20 (90.0%, `[0.6990, 0.9721]`) | 2/10 (20.0%) | `n/a` / 0.0% (`0/0` P, `0/9` R) | 0/20 (0.0%) | 46.0 / 73.6 | 32.6 | 2.51 GiB |
| `E_oracletrust` | 19/20 (95.0%) | 17/20 (85.0%) | 18/20 (90.0%, `[0.6990, 0.9721]`) | 2/6 (33.3%) | 40.0% / 44.4% (`4/10` P, `4/9` R) | 1/20 (5.0%) | 45.4 / 62.0 | 32.0 | 2.51 GiB |
| `F_adaptive_verification` | 19/20 (95.0%) | 17/20 (85.0%) | 17/20 (85.0%, `[0.6396, 0.9476]`) | 0/0 (`—`) | 40.0% / 44.4% (`4/10` P, `4/9` R) | 1/20 (5.0%) | 50.6 / 60.5 | 36.8 | 2.51 GiB |
| `G_complete_system` | 19/20 (95.0%) | 17/20 (85.0%) | 19/20 (95.0%, `[0.7639, 0.9911]`) | 3/6 (50.0%) | 40.0% / 44.4% (`4/10` P, `4/9` R) | 1/20 (5.0%) | 53.3 / 80.1 | 43.0 | 2.51 GiB |
| `ablation_no_oracletrust` | 19/20 (95.0%) | 17/20 (85.0%) | 19/20 (95.0%, `[0.7639, 0.9911]`) | 3/10 (30.0%) | `n/a` / 0.0% (`0/0` P, `0/9` R) | 0/20 (0.0%) | 59.6 / 89.2 | 45.6 | 2.51 GiB |
| `ablation_no_ast_lock` | 19/20 (95.0%) | 17/20 (85.0%) | 18/20 (90.0%, `[0.6990, 0.9721]`) | 2/6 (33.3%) | 40.0% / 44.4% (`4/10` P, `4/9` R) | 1/20 (5.0%) | 52.0 / 69.6 | 39.5 | 2.51 GiB |
| `ablation_no_testoracle` | 19/20 (95.0%) | 17/20 (85.0%) | 18/20 (90.0%, `[0.6990, 0.9721]`) | 1/6 (16.7%) | 40.0% / 44.4% (`4/10` P, `4/9` R) | 1/20 (5.0%) | 50.9 / 60.2 | 37.3 | 2.51 GiB |
| `ablation_no_adaptive_verification` | 19/20 (95.0%) | 17/20 (85.0%) | 19/20 (95.0%, `[0.7639, 0.9911]`) | 3/6 (50.0%) | 40.0% / 44.4% (`4/10` P, `4/9` R) | 1/20 (5.0%) | 45.9 / 72.9 | 36.0 | 2.51 GiB |
| `ablation_no_repair` | 19/20 (95.0%) | 17/20 (85.0%) | 17/20 (85.0%, `[0.6396, 0.9476]`) | 0/0 (`—`) | 40.0% / 44.4% (`4/10` P, `4/9` R) | 1/20 (5.0%) | 50.6 / 59.9 | 36.6 | 2.51 GiB |

- **Structured specification extraction** raised first-attempt compilation from `16/20 (80.0%)` (`A_raw_model`) to `19/20 (95.0%)` (`B_spec_extraction`) and first-attempt hidden-test correctness from `14/20 (70.0%)` to `17/20 (85.0%)`.
- **Bounded self-repair + complete pipeline** recovered `3/6 (50.0%)` failing checks to reach `19/20 (95.0%, CI [0.7639, 0.9911])` (`G_complete_system`), outperforming `A_raw_model` (`14/20`), `B_spec_extraction`/`F`/`ablation_no_repair` (`17/20`), and `C`/`D`/`E`/`ablation_no_ast_lock`/`ablation_no_testoracle` (`18/20`), while matching `ablation_no_oracletrust` and `ablation_no_adaptive_verification` at `19/20`. Comparing `G` with `E_oracletrust` (`19/20` vs `18/20`) isolates the post-repair improvement from added AST-Lock + TestOracle diagnostics (`3/6` vs `2/6` repairs).
- **Blind OracleTrust provenance evaluation on `20` oracle-verified synthetic probes (`E`/`G` vs `D`/`ablation_no_oracletrust`):** Across the `seed=42` cohort (`4 invalidated`, `5 disguised`, `5 clean`, `6 unreviewed`), structure-only OracleTrust flagged `4/4` invalidated probes while missing the `5` disguised probes (`FN = 5`, where provenance graph was intentionally fabricated as `SUPPORTED`) and conservatively rejecting the `6` unreviewed probes (`FP = 6`, `40.0%` precision, `44.4%` recall). Compared with `ablation_no_oracletrust`, filtering untrusted checks allowed `G_complete_system` to match `19/20` correctness with fewer repair loops (`6` vs `10`, `50.0%` vs `30.0%` repair efficiency) and lower latency (median `53.3s` vs `59.6s`, P95 `80.1s` vs `89.2s`). `E_oracletrust` similarly lowered P95 latency vs `D` (`62.0s` vs `73.6s`), while false-acceptance was `1/20 (5.0%)` for `E`/`F`/`G` vs `0/20` for `D`/`ablation_no_oracletrust` and `2/20` for `A`/`B`/`C`. Across the authored synthetic 50-scenario OracleTrust suite ([`oracletrust_baselines.csv`](../benchmarks/results/oracletrust_baselines.csv)), `oracletrust_complete` reached `45/50` (`90.0%` exact accuracy, `16/16` contamination precision/recall, `11.9%` false acceptance) vs `36/50` (`72.0%`, `69.6%` prec) for `evidence_rule_basic` and `15/50` / `23/50` / `8/50` (`n/a` prec) for `existing_test_only` / `documentation_only` / deterministic `llm_only` heuristic flag.
- **StrataRoute real-execution strategy comparison (`120s` per-case budget, `6` hand-built seeded-defect C++17 programs, seed `42`, no held-out defect split):** `fixed` `4/6 (66.7%, 25.16s)`, `all_available` `5/6 (83.3%, 42.22s)`, `randomized` `4/6 (66.7%, 33.61s)`, **`strataroute_adaptive` `6/6 (100.0%, 34.34s)`**.
- **Honest ablation, timing & statistical notes (`N=20`, single run, shared Phase-1 generation):** Because `B–G` share one Phase-1 generation per task, first-attempt correctness (`17/20 = 85.0%`) is identical by construction. Wilson 95% confidence intervals overlap across configurations (`A [0.4810, 0.8545]` vs `B [0.6396, 0.9476]` vs `G [0.7639, 0.9911]`), so single-seed differences at `N=20` are not statistically significant. Held-out specs (`VS-021..VS-030`) live in the repository under `benchmarks/hidden/` for reproducibility (never exposed via prompts or public API routes) rather than a private external dataset. Maximum single-task verification overhead was `80.38s` (`ablation_no_oracletrust` on `VS-027`). Recorded high-water RSS (`2.51 GiB` / `2697461760` bytes) reflects Windows-host runner peak RSS under Vulkan APU offload rather than isolated per-config process sums, and the mean 6-operator fallback mutation score (`86.02%` / `0.8602`) was computed once on Stage-B `spec_eval`. Raw artifacts live under [benchmarks/results/](../benchmarks/results/) and [artifacts/veribench/](../artifacts/veribench/).
- **Scope Notes on Boundary Crash Probes & Speculative Decoding:** `run_boundary_suite()` tests synthesized empty/extreme-value inputs to confirm non-crashing execution without UB rather than replacing a semantic oracle; semantic correctness still relies on unit, differential, and property suites. Controlled speculative decoding measurement (`Qwen2.5-Coder-7B` + `0.5B` draft in [`speculative_benchmark.json`](../artifacts/veribench/speculative_benchmark.json)) ran with Vulkan GPU offload (`gpu_layers=99`, AMD Radeon 780M APU) and yielded `1.0475x` (`12.5035 vs 11.9369 tok/s`), remaining **disabled by default** relative to the CPU baseline.

