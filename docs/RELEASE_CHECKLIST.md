# Release checklist

Current state: 2026-12-10.

- [x] Host/runtime inventory recorded (`verispec hardware`: Ryzen 7 8840HS, 24 GB RAM, Radeon 780M APU, CPU baseline + Vulkan detection).
- [x] Strict C++17 specification schema, ambiguity prompts, provenance evidence graph, SQLite migration, and human-review gate implemented and verified.
- [x] OracleTrust provenance engine implemented with contextual precedence, transitive invalidation, active vs stale-superseded conflict tracking, fault-contamination analysis, counterfactual contract challenges, and 50-scenario evaluation (`0.90` accuracy, `1.00` F1 fault-contamination detection).
- [x] Local `llama.cpp` runtime and SHA-256-pinned `Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf` configured (`0128...` optional `0.5B` draft evaluated at `1.0475x`, disabled by default).
- [x] Job progress, streamed cancellation, bounded output retries, and structured ProofReceipt reporting implemented.
- [x] Clang LibTooling AST-Lock executable (`verispec-ast-lock` with `-ast-dump-filter` fallback), lexical indexer (`verispec-indexer`), and RepoGraph incremental dependency indexing verified via CTest (`2/2` Linux, `1/1` Windows).
- [x] TestOracle unit, RapidCheck property + shrinking, differential, metamorphic, 6-operator mutation (with `#include`/template guard), libFuzzer, static, ASan/UBSan/TSan paths implemented behind fail-closed Linux `bwrap` + `systemd-run`.
- [x] Restricted Z3 ProofCraft (`RestrictedIntegerAndBoundsIR-v1`), bounded 3-attempt repair with rollback, deterministic counterexample minimization, and StrataRoute adaptive verification planner implemented and evaluated across all 4 strategies.
- [x] EchoTrace-inspired React/TypeScript/Vite single-workspace UI redesigned (Dark & Light modes, Cytoscape provenance graph, code diff viewer, ProofReceipt inspector, live diagnostics drawer) with 0 external runtime URLs and 0 production `npm audit` vulnerabilities; live browser verification completed.
- [x] 40-task VeriBench suite (`20 dev`, `10 validation`, `10 held_out`) created with strict `benchmarks/hidden/` isolation; `40/40` references passed and `40/40` seeded faults detected.
- [x] Full empirical VeriBench study completed using live `Qwen2.5-Coder-7B` + WSL2 `bwrap` across all 20 Validation + Held-out tasks covering baselines `A–G` and all 5 ablations (`veribench_full_report.json`, CSVs, and 4 SVGs).
- [x] Clean-room offline Linux application bundle (`verispec-offline-linux-v1.tar.gz`) built, SHA-256 verified, and cleanly tested under `PIP_NO_INDEX=1`.
- [x] Three consecutive audit verification passes completed cleanly with matching `source_hash` and zero failures across all 99 unique Python tests (`81` Windows + `98` WSL2) and native CTests (`2/2` Linux, `1/1` Windows).

Remaining external-scope caveat (documented transparently in `docs/KNOWN_LIMITATIONS.md`):
- Independent external expert peer review of the task corpus and adversarial kernel/compiler sandbox escape testing beyond the `17/17` focused `bwrap` isolation suite remain outside local automated tooling; disposable VM isolation is recommended for untrusted hostile workloads.

Release assessment: **RELEASE_READY_PASSED_ALL_3_AUDITS**.
