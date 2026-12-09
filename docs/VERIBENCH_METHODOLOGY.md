# VeriBench Experimental Methodology & Metric Formulas

VeriBench evaluates whether specification extraction, OracleTrust evidence provenance auditing, AST-Lock validation, adaptive verification (`StrataRoute`), and bounded self-repair measurably improve offline C++17 code reliability under fixed hardware (`AMD Ryzen 7 8840HS`, 24 GB RAM) and model constraints (`Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf`).

## 1. Corpus Splits (`40` Total Reviewed C++17 Tasks)

All tasks are validated via `python -m verispec.benchmark_validation` inside Linux `clang++` (40/40 references passing; 40/40 seeded faults detected):
- **Development Split (`VS-001`..`VS-020`, 20 tasks)**: Public prompts, visible examples, used for engineering development.
- **Validation Split (`VS-V01`..`VS-V10`, 10 tasks)**: Bounds safety, overflow-safe midpoint, decimal parsing, sliding window, lower-bound search, balanced parentheses, deduplication, interval overlap, mode frequency, plus OracleTrust evidence graphs (`src/verispec/veribench_validation_split.py`).
- **Held-Out Split (`VS-021`..`VS-030`, 10 tasks)**: Never exposed to public routes (`/api/v1/benchmarks/tasks/*` returns `404`), prompt builders, or model repair context (`benchmarks/hidden/`).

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

## 4. OracleTrust 50-Scenario Evaluation (`src/verispec/oracletrust_eval.py`)

Evaluates 5 baselines (`existing_test_only`, `documentation_only`, `llm_only`, `evidence_rule_basic`, `oracletrust_complete`) across 50 independently labeled scenarios covering all 8 Section 14.3 categories (`correct`, `fault_enforcing`, `agrees_with_buggy`, `contradictory`, `ambiguous`, `unsupported_llm`, `rejects_corrected_stale`, `incomplete_evidence`) plus 5 intentional natural-language paraphrase boundary cases (`OT-HARD-01..05`).

## 5. Observed Empirical Results (`Qwen2.5-Coder-7B-Instruct-Q4_K_M`, 20 Validation + Held-Out Tasks)

Measured locally (`seed=42`, `temperature=0.0`, real Vulkan LLM generation at ~`11.2 tok/s`, real WSL2 `bubblewrap` compilation/sanitizers/mutation):
- **Structured specification extraction** raised first-attempt compilation from `75.0%` (`A_raw_model`) to `85.0%` (`B_spec_extraction`) and first-attempt hidden-test correctness from `65.0%` to `75.0%`.
- **Bounded self-repair** raised hidden-test correctness to `80.0%` (`G_complete_system`) with `0.0%` regressions introduced (`ablation_no_repair`: `75.0%`).
- **OracleTrust** dropped fault-acceptance rate on faulty/contaminated probes from `5.0%` (`D_ordinary_tests` / `ablation_no_oracletrust`) and `10.0%` (`ablation_no_testoracle`) down to **`0.0%`**, while achieving **`1.00` Precision / `1.00` Recall** on live fault-contamination probes and **`90.0%` exact accuracy (`1.00` fault F1)** across the 50-scenario OracleTrust benchmark.
- **Honest AST-Lock ablation finding**: On these isolated single-function tasks, `ablation_no_ast_lock` matched `G_complete_system` (`80.0%`, `0.0%` FAR) because full compiler diagnostics (`g++`/`clang++`) already catch signature/type mismatches within one translation unit. AST-Lock contributes deterministic pre-execution signature gating and cross-file repository symbol indexing (`RepoGraph`) rather than raising single-function pass rate beyond compiler feedback alone.
- **Mean fallback 6-operator mutation score** on passing Stage-B suites: `85.54%` (`0.8554`).

