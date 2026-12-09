# TestOracle Independent Verification (`src/verispec/testoracle.py`)

TestOracle separates test construction and oracle evaluation from the code-generating LLM:

1. **Unit & Boundary Suites (`run_unit_suite`, `generate_standard_boundary_inputs`)**: Generates nonce-isolated `main()` harnesses validating normal, empty, duplicate, negative, boundary, and error inputs (`std::vector`, `std::string`, integral, Boolean, float/double). Isolates any `main()` in candidate code via macro/translation-unit renaming (`verispec_candidate_entry_*`).
2. **Seeded Property-Based Testing (`run_generated_property_suite` & `run_rapidcheck_suite`)**:
   - Python Hypothesis (`seed` configurable) checks bounded scalar arithmetic properties inside `bwrap`.
   - Bundled C++17 **RapidCheck** (`third_party/rapidcheck`, BSD-2-Clause) executes native property testing and counterexample shrinking inside `bwrap` (supporting scalars, `std::vector<int/bool>`, and `std::string`), capturing shrunk counterexamples and deterministic `reproduce=` tokens.
3. **Differential & Metamorphic Testing**: Executes candidate functions against trusted `contract`-backed reference expressions or documented input-output metamorphic relations (`add` / `multiply` parameter transforms) inside sandboxed binaries.
4. **Coverage-Guided Fuzzing (`run_libfuzzer` in `sandbox.py`)**: Compiles `-fsanitize=fuzzer,address` harnesses with deterministic seed corpora (`seed_corpus_sha256`), bounded duration/max length, `-rss_limit_mb=2048`, and SHA-256 crash artifact persistence (`artifacts/fuzz/`).
5. **Mutation Testing (`run_mutation_suite`, 6 Operators)**:
   - Because upstream Mull is incompatible with Clang/LLVM 21 on Ubuntu 26.04, TestOracle runs a documented 6-operator C++ fallback mutator: **relational**, **arithmetic**, **boolean**, **boundary** (`0`/`1`/`++`/`--`), **return_value**, and **statement_deletion** — skipping preprocessor lines and template `< >` delimiters, flagging suspected-equivalent token-identical mutants cleanly, and recording `killed`, `survived`, `invalid`, and `mutation_score`.
   - High mutation scores are never presented as sufficient proof of specification correctness.
