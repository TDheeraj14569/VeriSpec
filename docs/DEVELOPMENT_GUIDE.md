# Development Guide

## 1. Architecture & Code Layout
- **Python Backend (`src/verispec/`)**:
  - `api.py`: FastAPI REST endpoints, SQLite persistence routing, job lifecycle management, and static frontend serving.
  - `job_pipeline.py`: Central job verification orchestrator, canonical tool-status mapping, single authoritative fail-closed acceptance evaluator (`evaluate_job_acceptance`), strict ProofCraft contract authorization, specification-scoped counterfactual loading, and local-operator review boundary checks (`enforce_local_review_boundary`).
  - `schemas.py`: Strict Pydantic models enforcing `C++17` scope, bounded lengths, unique `evidence_ids`, and structured schemas.
  - `oracletrust.py`, `oracletrust_engine.py`, `oracletrust_eval.py`: Core research contribution — 9-node / 8-edge provenance graph, `COMPATIBLE`/`INCOMPATIBLE`/`UNKNOWN_SCOPE` subject scoping, authority-preserving conflict resolution, cycle-safe invalidation propagation, fault-contamination analysis, and 50-scenario evaluation.
  - `ast_lock.py`, `repograph.py`: Clang LibTooling symbol/call extraction, lexical fallback boundaries, and parent-relative `#include` resolution + incremental dependency caching.
  - `testoracle.py`, `minimizer.py`, `proofcraft.py`, `repair.py`, `strataroute.py`: Independent C++17 test harnesses (unit, Hypothesis/RapidCheck properties, differential, metamorphic, 6-operator fallback mutation), delta debugging + shrinking, restricted Z3 integer/array-bounds SMT prover, bounded 3-attempt self-repair, and greedy risk-coverage verification planning.
  - `sandbox.py`: Non-root Linux `bubblewrap` (`bwrap`) + `systemd-run --user` memory/task scopes + `/usr/bin/prlimit` execution wrapper. Fails closed (`BLOCKED`) when Linux isolation is unavailable.
- **Native C++17 Tooling (`native/`)**:
  - `native/indexer/`: Standalone C++17 structural indexer + CTest target.
  - `native/ast_lock/`: Clang LibTooling semantic AST/overload/reference extractor (built automatically when LLVM/Clang dev headers exist).
- **Frontend (`frontend/src/`)**:
  - React 19 + TypeScript + Vite workbench with bespoke Obsidian/Ice EchoTrace color tokens, stateful C++17 syntax highlighter (`CppCodeEditor`), dual-edge Cytoscape provenance graph (`EvidenceGraph`), collapsible `DiagnosticsDrawer`, and `ProofReceiptPanel`.

## 2. Explicit Scope Boundaries & Trust Model
- **Supported C++ Subset in TestOracle**: `void` return functions are excluded from expression-based unit/property suites; parameter and return types are intentionally restricted to signed/unsigned scalar integers, `bool`, `float`/`double`, `std::string`, and flat 1D `std::vector<T>` of those scalar/string types.
- **Ambiguity vs Semantic Parsing**: `specification.py` and `oracletrust_engine.py` surface conservative lexical patterns for ambiguity review; only Clang LibTooling (`verispec-ast-lock`) and compiler diagnostics perform full C++17 parsing/overload resolution.
- **Human Review Trust Boundary**: Specification, evidence, and relationship validation endpoints accept local-operator loopback requests (`127.0.0.1`, `::1`, `localhost`). Setting `VERISPEC_OPERATOR_TOKEN` enforces matching `X-VeriSpec-Operator-Token` headers (`HTTP 403` on mismatch).
- **Verification Discipline**: Every change affecting verification claims must preserve strict fail-closed acceptance rules, never silently turn unverified model inferences into confirmed requirements, and keep unit + regression suites under `tests/` and `frontend/src/__tests__/` synchronized.
