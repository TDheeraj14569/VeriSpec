# ProofReceipt Specification (`src/verispec/receipt.py`)

Every generation, replay, or verification job produces a persisted, SQLite-backed `ProofReceipt` record (`receipts` table, accessible via `GET /api/v1/receipts`, `GET /api/v1/receipts/{id}`, and `GET /api/v1/jobs/{id}/receipt`).

## Required Recorded Fields
- `receipt_id`, `request_id`, `task_id`, `created_at`, `status`, `scope`, `reason`
- **Cryptographic Hashes**: `specification_hash`, `initial_code_hash`, `final_code_hash`, `model_sha256`, `fuzzing_seed_corpus_sha256`
- **Model & Generation**: `model_identity`, `model_version`, `model_sha256`, `model_configuration`, `prompt_version`, `token_count` (`prompt_tokens`, `generated_tokens`), `inference_latency_seconds`, `tokens_per_second`, `model_peak_rss_bytes`
- **Compiler & Checks**: `compiler_version`, `compiler_path`, `compiler_flags`, `cpp_standard`, `target_platform`, `compilation_status`, `warnings`, `errors`, `warnings_and_errors`, `compile_and_run`, `static_analysis`, `static_analysis_results`, `ast_lock_summary`, `sanitizer_results` (ASan, UBSan in job pipelines; TSan also available via sandbox endpoint), `test_results`, `test_provenance`, `mutation_statistics`, `fuzzing_duration_seconds`, `fuzzing_seed`, `fuzzing_seed_corpus_sha256`, `formal_properties_checked`, `verification_plan_summary`, `repair_history`, `source_revision_binding`, `check_records`
- **Accounting**: `executed_checks`, `skipped_checks`, `skipped_verification`, `timeouts`, `execution_time`, `stage_timings_seconds`, `peak_memory_bytes`, `known_limitations`, `receipt_sha256`.

## Honest Status Semantics
Overall `ReceiptStatus` values in `src/verispec/schemas.py` are strictly `VERIFIED_WITHIN_DECLARED_SCOPE`, `PARTIALLY_VERIFIED`, `FAILED`, `INCONCLUSIVE`, `BLOCKED`, and `CANCELLED`. Underlying check records report per-check statuses (`PASS`, `FAIL`, `NOT_RUN`, `UNSUPPORTED`, `INCONCLUSIVE`, `TIMEOUT`, plus `COMPLETED`/`PARTIAL` for mutation analysis and `VERIFIED_FOR_SPECIFIED_PROPERTY`/`COUNTEREXAMPLE_FOUND`/`UNKNOWN` for ProofCraft). Compile-only runs (`COMPILE_ONLY` when no `main()` entry point exists) are mapped cleanly to `INCONCLUSIVE` rather than falsely claiming behavioural correctness. Every receipt includes a canonical SHA-256 tamper-evidence digest (`receipt_sha256` verified by `verify_receipt_digest()` on replay), and VeriSpec **never** aggregates disparate checks into a synthetic "correctness percentage".
