# ProofCraft: Restricted Formal Verification (`z3-solver`)

ProofCraft (`src/verispec/proofcraft.py`) verifies explicitly supported mathematical integer arithmetic, preconditions/postconditions, and abstract array-index bounds (`0 <= index < length`) using Z3 (`z3-solver v5.5.0`).

## Intermediate Representation (`RestrictedIntegerAndBoundsIR-v1`)
Input expressions pass through the AST allow-list in `src/verispec/expressions.py` (supporting signed 64-bit integers, Booleans, `+`, `-`, `*`, comparisons, chained inequalities, `and`/`or`/`not`; rejecting arbitrary calls, attributes, subscripts, and lambdas) and compile to SMT-LIB2 (`solver.to_smt2()`).

## Honest Result Statuses
Every formal check attaches its output strictly to the property expression and variables checked:
- `VERIFIED_FOR_SPECIFIED_PROPERTY`: Negated property + bounds goal is `unsat` under stated assumptions.
- `COUNTEREXAMPLE_FOUND`: Z3 produced a concrete assignment (`model`) falsifying the property or bounds constraint.
- `INCONCLUSIVE`: Assumptions or array bounds were supplied without an independently human-reviewed `CONTRACT` node (`assumptions_validated=False`).
- `UNKNOWN` / `TIMEOUT`: Solver timed out (`timeout_ms`, default `1000 ms`, cap `30000 ms`).
- `UNSUPPORTED` / `INVALID_SPECIFICATION`: Expression uses unsupported constructs (e.g., floating point, pointers, heap mutation, loops).

**Critical Boundary**: ProofCraft never claims that verifying an arithmetic or index formula in Z3 proves an entire C++17 translation unit memory-safe or functionally equivalent.
