# RepoGraph Dependency & Impact Analysis (`src/verispec/repograph.py` + `native/indexer/`)

RepoGraph constructs a bounded local C++ repository graph supporting incremental SHA-256 hash caching and impact retrieval:

- **Indexed Entities**: Files (`.cc`, `.cpp`, `.cxx`, `.h`, `.hh`, `.hpp`, `.hxx`), functions, classes/structs, methods, `#include` headers, resolvable call edges, test-file flags (`is_test`), and compilation database detection (`compile_commands.json`).
- **Incremental Caching**: Passes `previous_index` and reuses cached AST/symbol records whenever a file's SHA-256 matches (`incremental_cache_hits`).
- **Operations**:
  - `index_repository(root)`: Uses `clang++` semantic AST up to `max_ast_files`/`ast_time_budget_seconds`, falling back cleanly to the native C++ indexer (`verispec-indexer`) or bounded Python regex extraction when compiler/DB is incomplete (labeling mode explicitly as `clang_ast_json`, `reduced_lexical_native`, or `reduced_lexical`, plus explicit `limitations`).
  - `detect_changed_symbols(prev, curr)`: Lists added/removed/modified files and affected symbol names.
  - `analyze_impact(index, target_symbols)`: Traverses reverse symbol references and transitive `INCLUDES` edges to list `impacted_files` and `affected_tests`.
  - `retrieve_relevant_context(index, query)`: Scores files matching task/symbol query tokens (`POST /api/v1/repositories/{id}/context`).
