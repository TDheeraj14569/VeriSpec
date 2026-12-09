# AST-Lock Semantic Analysis (`native/ast_lock` + `src/verispec/ast_lock.py`)

AST-Lock extracts C++17 semantic symbols without executing untrusted source code:

## 1. Two-Tier Compiler AST Extraction
1. **Primary (`verispec-ast-lock` Clang LibTooling Binary)**: Built cleanly against LLVM/Clang 21 (`build/linux/native/ast_lock/verispec-ast-lock`). Filters AST traversal via `SourceManager::isWrittenInMainFile`, extracting:
   - Namespaces (`NamespaceDecl`)
   - Free functions and member methods (`FunctionDecl`, `CXXMethodDecl`), return types, parameter types, definitions vs forward declarations
   - Classes & structs (`CXXRecordDecl`) with typed member fields (`FieldDecl`)
   - Direct call expressions (`CallExpr`) and member/decl references (`DeclRefExpr`, `MemberExpr`)
   Because standard library headers are skipped at traversal time, translation units with `#include <vector>` or `<unordered_map>` parse in `< 0.5s` with compact JSONL output instead of dumping >50 MB of system STL AST.
2. **Portable Driver Fallback (`clang++ -fsyntax-only -Xclang -ast-dump=json`)**: Used when LibTooling headers are unavailable (e.g., Windows MinGW `clang++.exe`). If STL headers push full AST JSON past the 32 MB safety limit (`OUTPUT_LIMIT`), VeriSpec automatically extracts top-level user symbols and re-runs targeted `-ast-dump-filter` queries parsed via incremental `json.JSONDecoder.raw_decode`, with full process-group tree reaping (`taskkill /F /T` / `os.killpg`) on timeout or limit breach.

## 2. Interface & Symbol Validation (`validate_generated_against_index`)
Verifies generated C++17 code against the approved `Specification` signature (normalized parameter types and return type) and any indexed repository symbol table, detecting:
- Missing target function definition (`SIGNATURE_MISMATCH`)
- Parameter count/type or return type mismatch (`SIGNATURE_MISMATCH`)
- Compilation or unknown identifier errors (`PARSE_FAILED`)
- Cross-file calls outside local/repository symbols (`unknown_symbol_references`).

## 3. Documented Scope Limitations
- AST-Lock validates syntax, types, and declared repository symbols post-generation; full dynamic token-level semantic logit masking for arbitrary C++17 during token sampling is explicitly out of scope for this release.
- Lexical fallbacks inside RepoGraph are never claimed to provide complete C++ overload resolution when `clang++` or `compile_commands.json` is unavailable.
