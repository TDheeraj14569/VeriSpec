# Development Guide

## 1. Architecture & Code Layout
- **Python Backend (`src/verispec/`)**:
  - `api.py`: FastAPI REST endpoints, SQLite persistence routing, job lifecycle management, and static frontend serving.
  - `job_pipeline.py`: Central job verification orchestrator, canonical tool-status mapping, single authoritative fail-closed acceptance evaluator (`evaluate_job_acceptance`) separating behavioral suites from non-behavioral `mutation`/`minimizer` tools, mandatory vs lower-tier AST-Lock policy (`require_ast_lock`), dual `source_sha256`+`specification_sha256` check stamping, strict ProofCraft contract authorization, specification-scoped counterfactual loading, and local-operator review boundary checks (`enforce_local_review_boundary`).
  - `schemas.py`: Strict Pydantic models enforcing `C++17` scope, bounded lengths, >= 8 char review rationales matching UI validation, unique `evidence_ids`, and `require_ast_lock`.
  - `oracletrust.py`, `oracletrust_engine.py`, `oracletrust_eval.py`: Core research contribution — 9-node / 8-edge provenance graph, `COMPATIBLE`/`INCOMPATIBLE`/`UNKNOWN_SCOPE` subject scoping, authority-preserving conflict resolution, cycle-safe invalidation propagation, fault-contamination analysis, and 50-scenario evaluation.
  - `ast_lock.py`, `repograph.py`: Clang LibTooling symbol/call extraction, comment/keyword-filtered lexical fallback (`noexcept`/`override`/trailing returns), strict workspace-confined `sanitize_compile_flags`, parent-relative `#include` resolution, `.cc`/`.cxx`/`.hpp` test detection, and incremental dependency caching.
  - `testoracle.py`, `minimizer.py`, `proofcraft.py`, `repair.py`, `strataroute.py`: Independent C++17 test harnesses (unit, boundary crash probes, Hypothesis/RapidCheck properties, differential, metamorphic, 6-operator fallback mutation with zero-valid-mutant warning), delta debugging + shrinking, restricted Z3 integer/array-bounds SMT prover, failure-preserving bounded 3-attempt self-repair, and greedy risk-coverage verification planning.
  - `sandbox.py`: Non-root Linux `bubblewrap` (`bwrap`) + `systemd-run --user` memory/task scopes + `/usr/bin/prlimit` execution wrapper. Fails closed (`BLOCKED`) when Linux isolation is unavailable.
- **Native C++17 Tooling (`native/`)**:
  - `native/indexer/`: Standalone C++17 structural indexer + CTest target.
  - `native/ast_lock/`: Clang LibTooling semantic AST/overload/reference extractor (built automatically when LLVM/Clang dev headers exist).
- **Frontend (`frontend/src/`) & Browser Verification (`scripts/verify_browser_e2e.mjs`)**:
  - React 19 + TypeScript + Vite workbench with Obsidian Dark (`#0a0a0a`/`#58a6ff`/`#8b5cf6`) and Ice Light (`#f8fafc`/`#2563eb`/`#7c3aed`) design tokens, stateful C++17 syntax highlighter (`CppCodeEditor`), dual-edge Cytoscape provenance graph (`EvidenceGraph`), collapsible `DiagnosticsDrawer`, `ProofReceiptPanel`, `HardwareModal` (`Escape` close + focus restoration), storage-resilient theme persistence, and zero-dependency Chromium DevTools Protocol E2E suite.

## 2. Explicit Scope Boundaries & Trust Model
- **Supported C++ Subset in TestOracle**: `void` return functions are excluded from expression-based unit/property suites; parameter and return types are intentionally restricted to signed/unsigned scalar integers, `bool`, `float`/`double`, `std::string`, and flat 1D `std::vector<T>` of those scalar/string types.
- **Ambiguity vs Semantic Parsing**: `specification.py` and `oracletrust_engine.py` surface conservative lexical patterns for ambiguity review; only Clang LibTooling (`verispec-ast-lock`) and compiler diagnostics perform full C++17 parsing/overload resolution.
- **Human Review Trust Boundary**: Specification, evidence, and relationship validation endpoints accept local-operator loopback requests (`127.0.0.1`, `::1`, `localhost`). Setting `VERISPEC_OPERATOR_TOKEN` enforces matching `X-VeriSpec-Operator-Token` headers (`HTTP 403` on mismatch).
- **Verification Discipline**: Every change affecting verification claims must preserve strict fail-closed acceptance rules, never silently turn unverified model inferences into confirmed requirements, and keep unit + regression suites under `tests/` and `frontend/src/__tests__/` synchronized.
