# Security Threat Model

## Assets and Trust Boundaries
Protected assets include user source, model weights/configuration, host files, SQLite state, local artifacts, and host availability. User requests, evidence text, model outputs, generated code, compiler diagnostics, and fuzz inputs are untrusted. The FastAPI service binds to `127.0.0.1` only; `llama.cpp` runs as a dedicated local loopback subprocess (`127.0.0.1`). Local operator confirmation/review endpoints operate without network authentication and record an explicit `"review_trust_boundary": "local_operator_confirmation_unauthenticated"` audit marker.

## Implemented Controls
- **Loopback Isolation**: Uvicorn binds `127.0.0.1`; CORS is restricted to local development/preview origins.
- **Strict Input Schemas**: Pydantic `extra="forbid"` schemas reject unknown fields, restrict C++ language standard to `C++17`, validate integer bounds, and enforce one bounded schema-correction retry on LLM JSON.
- **Safe Expression & Subprocess Execution**: TestOracle property/Z3 expressions pass a narrow Python `ast` whitelist (no arbitrary `eval`); every subprocess uses argument lists with `shell=False`.
- **Fail-Closed Linux Sandbox**: Compilation and execution return `BLOCKED` unless non-root Linux `bubblewrap`, `--cap-drop ALL`, network unsharing, read-only system mounts, `/usr/bin/prlimit` bounds, `--info-fd` anti-spoofing, and `systemd-run --user` resident memory limits are active. Candidate binaries execute inside isolated read-only run directories without `harness.cpp`.
- **Human Review & Repair Scope Guards**: Unreviewed model specifications cannot authorize TestOracle checks or bounded repair; Z3 array-bounds checks verify contract binding (`specification_id`, `function_name`, approved assumption digest); repair enforces AST-Lock structure checks, explicit extra-verification allowlists (`ACCEPTED_EXTRA_STATUSES`), regression guards, and max 3 revisions.
- **Lifecycle Recovery & Resource Integrity**: Server startup recovers orphaned background jobs as `FAILED`; SQLite enforces foreign keys and explicit transaction boundaries.

## Limits and Tested Boundary
Focus tests under Ubuntu WSL2 verify 17 bubblewrap isolation controls (workspace/host-file invisibility, read-only system mounts, unshared net, process/memory/file-size caps, output truncation, timeout child reaping, ASan, libFuzzer crash capture, runtime harness isolation, and hash-checked replay) plus anti-spoof `--info-fd` regression checks. These focused checks verify tested failure modes only; hostile kernel/compiler exploits require disposable VM isolation, and network exposure is unsupported.
