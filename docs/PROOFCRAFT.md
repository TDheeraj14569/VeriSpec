# ProofCraft: Restricted Formal Verification (`z3-solver`)

ProofCraft (`src/verispec/proofcraft.py`) verifies explicitly supported mathematical integer arithmetic, preconditions/postconditions, and abstract array-index bounds (`0 <= index < length`) using Z3 (`z3-solver v5.5.0.0`).

## Intermediate Representation (`RestrictedIntegerAndBoundsIR-v1`)
Input expressions pass through the AST allow-list in `src/verispec/expressions.py` (supporting mathematical integers, Booleans, `+`, `-`, `*`, comparisons, chained inequalities, `and`/`or`/`not`, with strict scalar-vs-boolean typing; rejecting arbitrary calls, attributes, subscripts, and lambdas) and compile to SMT-LIB2 (`solver.to_smt2()`).

## Honest Result Statuses
Every formal check attaches its output strictly to the property expression and variables checked:
- `VERIFIED_FOR_SPECIFIED_PROPERTY`: Negated property + bounds goal is `unsat` under stated assumptions.
- `COUNTEREXAMPLE_FOUND`: Z3 produced a concrete assignment (`model`) falsifying the property or bounds constraint.
- `INCONCLUSIVE`: Assumptions or array bounds were supplied without an independently human-reviewed `CONTRACT` node (`assumptions_validated=False`).
- `UNKNOWN` / `TIMEOUT`: Solver timed out or returned Z3 `unknown` (fail-closed; default `1000 ms`, cap `30000 ms`).
- `UNSUPPORTED` / `INVALID_SPECIFICATION`: Expression uses unsupported constructs (e.g., floating point, pointers, heap mutation, loops, or ill-typed scalar/boolean mixing).

**Critical Boundary**: ProofCraft models mathematical unbounded integers (`z3.Int`), NOT fixed-width C++ signed/unsigned wraparound or signed overflow UB (`int32_t`/`int64_t`). It never claims that verifying an arithmetic or index formula in Z3 proves an entire C++17 translation unit overflow-safe, memory-safe, or functionally equivalent.
