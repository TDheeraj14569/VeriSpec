# StrataRoute Adaptive Verification Planner

StrataRoute (`src/verispec/strataroute.py`) is an explicit, deterministic, resource-aware verification planner. Rather than masking heuristics behind "AI learning" terminology, it selects checks using transparent risk-weight-per-second prioritization under strict wall-clock and RAM budgets.

## 1. Risk Categories (`detect_risks`, `analyze_risk_signals`)
Uses structural AST features from `AST-Lock` (`ast_summary`, reporting `risk_signal_source: "ast_plus_structural"`) plus lexical fallback (`"lexical_structural_fallback"`), distinguishing pointer declarations/allocations/dereferences, array/container subscripts, signed arithmetic/division/shifts, loop bounds, concurrency primitives, input parsing, incomplete specifications, and `OracleTrust` status.

## 2. Preflight & Action Selection (`plan_verification`)
1. **Strict Mandatory Budget Preflight**: Baseline checks (`compile`, `static`, `unit`, `boundary`) are validated upfront against `time_budget_seconds`. If the budget cannot cover all mandatory checks, `plan_status` returns `BUDGET_INSUFFICIENT`, `mandatory_checks_satisfied` is `False`, and `remaining_budget_seconds` never turns negative.
2. **Risk-Weight / Cost Prioritization**: Optional checks (`asan`, `ubsan`, `tsan`, `property`, `differential`, `z3`, `fuzz`, `mutation`) are ranked by newly covered risk utility divided by measured median cost (`historical_costs` from `tool_run_metrics`) or prior estimate.
3. **Hard Resource & Environment Gating**: Checks exceeding available memory (`insufficient_memory_budget`) or remaining budget (`exceeds_remaining_time_budget`) are recorded explicitly in `skipped`.
4. **Honest Statuses & Escalation**: `plan_status` distinguishes `PLAN_CREATED`, `PLAN_PARTIAL`, and `BUDGET_INSUFFICIENT`, with `verification_completed: False`. `escalate_on_failure` recommends `ubsan`, `asan`, `property`, `z3`, and `minimizer` on failure.

## 3. Strategy Comparison (`compare_planner_strategies` vs `simulate_planner_selection`)
- On hosts with a live Linux `bubblewrap` sandbox (`execution_status: "EXECUTED"`, `mode: "real_sandbox_tool_execution"`), `compare_planner_strategies` genuinely executes selected verification tools (`verify_cpp`, `run_cpp_static_analysis`, unit/boundary harnesses, ASan, UBSan, RapidCheck property/differential suites, libFuzzer, and Z3) against 6 seeded-defect C++17 programs under shared `120s` budgets and measures true defect detections and wall-clock duration.
- When no Linux sandbox is available (e.g., Windows hosts), it reports `execution_status: "BLOCKED"` (`defects_detected: 0`) alongside transparent selection overlap simulation (`simulate_planner_selection`).
