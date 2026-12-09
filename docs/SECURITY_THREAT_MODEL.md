# Security threat model

## Assets and trust boundaries

Protected assets include user source, model weights/configuration, host files, SQLite state, local artifacts, and process availability. User requests, evidence text, model output, generated code, compiler diagnostics, and fuzz inputs are untrusted. The API is intended for loopback use. llama.cpp runs as a separate local process and accepts requests only over `127.0.0.1`.

## Implemented controls

- The documented entry point binds Uvicorn to `127.0.0.1`; CORS allows only the local Vite origins.
- API inputs use bounded Pydantic schemas and strict extra-field rejection for specifications and test requests.
- Generated JSON is validated before use and receives a single schema correction attempt. System-owned provenance cannot be overridden by model text.
- Prompt text and evidence are not evaluated as Python. TestOracle expressions pass a narrow AST whitelist; C++ literals are type/range checked and string escaped.
- Subprocess commands use argument arrays with `shell=False`. RepoGraph rejects paths outside the workspace and applies file/time/output bounds.
- The source verifier is fail-closed unless Linux bubblewrap and a non-root worker are available. The host workspace is not mounted into the sandbox; network/other namespaces are unshared, system mounts are read-only, and process, memory, file, CPU, and time limits are applied.
- Review states prevent model-generated specifications from authorizing TestOracle or repair until a named reviewer and note are recorded.
- Repair is capped at three candidate revisions and exports code rather than writing project files. The local verification coordinator limits parallel operations and checks available memory.
- SQLite foreign keys and transaction boundaries are enabled. Model logs are local; routine job logs do not print generated source.

## Limits and tested boundary

Ubuntu 26.04.1 under WSL2 now passes fifteen focused non-root integration tests for bubblewrap mount and network isolation, private workspace behavior, process/memory/file-size bounds, bounded stdout/stderr capture, timeout child cleanup, AddressSanitizer, libFuzzer artifact capture, candidate/oracle translation-unit isolation, and artifact replay. Those tests establish only the exercised conditions; no broad escape or hostile-code campaign has been completed. `scripts/run-api.ps1` starts the WSL backend by default; a directly launched Windows-native API remains fail-closed for source execution. The model server and compiler are not themselves sandboxed by VeriSpec. Authentication/CSRF protections, durable job recovery, log/artifact retention controls, multi-process coordination, and long-running tool cancellation are incomplete. Do not expose this API to a network or use it as a hostile-code service. Use a disposable VM for adversarial sources even after enabling Linux isolation.
