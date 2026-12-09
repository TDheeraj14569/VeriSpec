# StrataRoute Adaptive Verification Planner

StrataRoute (`src/verispec/strataroute.py`) is an explicit, deterministic, resource-aware verification planner. Rather than masking heuristics behind "AI learning" terminology, it selects checks using transparent risk-weight-per-second prioritization under strict wall-clock and RAM budgets.

## 1. Risk Categories (`detect_risks`)
Inspects candidate C++17 source, specification completeness, `OracleTrust` status, and prior failures to detect:
`memory`, `bounds`, `integer`, `concurrency`, `input`, `contract`, `syntax`, `test-quality`.

## 2. Action Selection & Budgets (`plan_verification`)
1. **Mandatory baseline**: `compile`, `static`, `unit`, and `boundary` execute first whenever tools are available.
2. **Risk-weight / cost prioritization**: Additional checks (`asan`, `ubsan`, `tsan`, `property`, `differential`, `metamorphic`, `fuzz`, `mutation`, `z3`) are ranked by newly covered risk weight divided by measured local median duration (from `tool_run_metrics` in SQLite) or configured prior.
3. **Hard resource & environment gating**: Checks whose estimated peak RAM exceeds `psutil.virtual_memory().available` or whose runtime cost exceeds remaining time budget are explicitly recorded in `unavailable_actions` with their skip reason.
4. **Failure Escalation (`escalate_on_failure`)**: When initial sandbox verification reports `COMPILE_FAILED`, `RUN_FAILED`, `FAILED`, `FAILED_RUNTIME`, or `SANITIZER_FINDING`, StrataRoute schedules escalated follow-up diagnostics (`static` -> `ubsan` -> `asan` -> `minimizer` -> `repair`) inside the remaining job budget.

## 3. 4-Strategy Empirical Comparison (`compare_planner_strategies`)
Evaluates `fixed`, `all_available`, `randomized`, and `strataroute_adaptive` under matching time budgets (`POST /api/v1/strataroute/compare`), measuring defect detection rate, total cost in seconds, and detections per 100 verification seconds across canonical C++17 defect classes (heap OOB, signed overflow, data race, untrusted input crash, empty container UB, unreviewed contract).
