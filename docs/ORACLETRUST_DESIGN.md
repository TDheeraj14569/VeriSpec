# OracleTrust Design (Consolidated Summary)

OracleTrust is VeriSpec's principal research contribution: a deterministic, contextual evidence-provenance and test-oracle auditing engine stored in local SQLite (`evidence_nodes` + `evidence_relationships`) and implemented in `src/verispec/oracletrust.py`, `src/verispec/oracletrust_engine.py`, and `src/verispec/oracletrust_eval.py`.

Rather than trusting existing tests, runtime observations, or LLM guesses as ground truth, OracleTrust:
- Evaluates 9 typed evidence nodes (`CONTRACT`, `REQUIREMENT`, `DOCUMENTATION`, `REFERENCE_BEHAVIOUR`, `BUG_REPORT`, `TEST_ASSERTION`, `IMPLEMENTATION_VERSION`, `OBSERVATION`, `MODEL_INFERENCE`) and 8 directed relationships (`SUPPORTS`, `CONTRADICTS`, `DERIVED_FROM`, `OBSERVED_ON`, `TESTS_VERSION`, `ASSUMES`, `REFINES`, `INVALIDATES`).
- Preserves authority precedence: validated high-authority human contracts are not silently downgraded when contradicted only by unverified `MODEL_INFERENCE` hypotheses (`HIGH_AUTHORITY_PRESERVED_LOW_REJECTED`).
- Enforces cycle-safe transitive invalidation/staleness propagation, subject/specification scoping, per-ambiguity resolution tracking, and source-reference validation.
- Classifies fault-contamination experiments (`CONFIRMED_FAULT_ENFORCING`, `SUSPECTED_FAULT_ENFORCING`, `CONFLICTING`, `UNVERIFIED`, `NOT_FAULT_ENFORCING_IN_TESTED_CASE`) over sandboxed buggy vs independently corrected variants.

For the full formal specification, decision tables, complexity analysis, 50-scenario evaluation, and documented failure boundaries, see the canonical document: [ORACLETRUST_ALGORITHM.md](ORACLETRUST_ALGORITHM.md) and [EVIDENCE_MODEL.md](EVIDENCE_MODEL.md).
