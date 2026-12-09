# Counterexample Minimization & Bounded Self-Repair

## Counterexample Minimizer (`src/verispec/minimizer.py`)
When a generated unit suite fails inside the sandbox:
1. Captures initial failing test case, failure class (`assertion_failure` vs `runtime_failure`), source SHA-256, and verified specification.
2. Applies deterministic structural reduction (`ddmin` list/string delta debugging and binary integer shrinking toward zero) capped by `attempt_budget` (default `80`).
3. **Preservation Guarantee**: Every candidate reduction is executed inside the sandbox (`failure_probe`); a minimized input is accepted (`status: "REDUCED"`) **only** if re-execution reproduces the exact same failure class.
4. For randomized property suites (`run_rapidcheck_suite`), C++17 RapidCheck performs native shrinking and VeriSpec captures both the minimal `shrunk_counterexample` and deterministic `RC_PARAMS` `reproduce_token`.

## Bounded Self-Repair (`src/verispec/repair.py`)
1. Preserves Revision 0 (`initial_source`) and every candidate revision with its SHA-256 hash and verification summary.
2. Runs baseline tests, optional counterexample minimization, and sends structured failure diagnostics (`stderr`, failing case IDs, minimized counterexample) to the local LLM up to `max_attempts <= 3`.
3. **Structural & Scope Guardrails (`validate_patch_structure`)**:
   - Rejects identical or empty/oversized patches (`> 100 KB`)
   - Blocks forbidden unsafe operations (`std::system`, `popen`, `exec*`, `gets`, inline `asm`)
   - Rejects patches that rename/delete the approved specification symbol or fail AST-Lock signature checks
4. **Regression Gate (`REJECTED_REGRESSION`)**:
   - Compares every passing case ID from Revision 0 (`passing_baseline_ids`) against the candidate revision; any patch breaking an already-passing test is rejected and does **not** advance `current` / `final_revision`.
   - When additional checks (`ASan` / `UBSan`) are enabled via `additional_verify`, sanitizer findings block acceptance.
5. **Immutable Specifications & Rollback**: The repair loop never alters the approved specification or oracle assertions; callers can inspect patch diffs and invoke `POST /api/v1/repair/{id}/rollback` cleanly at any revision.
