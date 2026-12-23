# ProofReceipt Specification (`src/verispec/receipt.py`)

Every generation, replay, or verification job produces a persisted, SQLite-backed `ProofReceipt` record (`receipts` table, accessible via `GET /api/v1/receipts`, `GET /api/v1/receipts/{id}`, and `GET /api/v1/jobs/{id}/receipt`).

## Required Recorded Fields
- `receipt_id`, `request_id`, `task_id`, `created_at`, `status`, `scope`, `reason`
- **Cryptographic Hashes**: `specification_hash`, `initial_code_hash`, `final_code_hash`, `model_sha256`, `fuzzing_seed_corpus_sha256`
- **Model & Generation**: `model_identity`, `model_version`, `model_configuration`, `prompt_version`, `generation_attempts`, `token_count` (`prompt_tokens`, `generated_tokens`), `inference_latency` (`time_to_first_token_seconds`, `total_elapsed_seconds`, `tokens_per_second`)
- **Compiler & Checks**: `compiler_version`, `compiler_flags`, `compilation_status`, `warnings_and_errors`, `compile_and_run`, `ast_lock_summary`, `static_analysis_results`, `sanitizer_results` (ASan, UBSan in job pipelines; TSan also available via sandbox endpoint), `test_results`, `test_provenance`, `mutation_statistics`, `fuzzing_duration_seconds`, `formal_properties_checked`, `verification_plan_summary`, `repair_history`
- **Accounting**: `executed_checks`, `skipped_checks`, `timeouts`, `execution_time`, `peak_memory_bytes`, `environment`, `known_limitations`.

## Honest Status Semantics
Overall `ReceiptStatus` values in `src/verispec/schemas.py` are strictly `VERIFIED_WITHIN_DECLARED_SCOPE`, `PARTIALLY_VERIFIED`, `FAILED`, `INCONCLUSIVE`, `BLOCKED`, and `CANCELLED`. Underlying check records report per-check statuses (`PASS`, `FAIL`, `NOT_RUN`, `UNSUPPORTED`, `INCONCLUSIVE`, `TIMEOUT`, plus `COMPLETED`/`PARTIAL` for mutation analysis and `VERIFIED_FOR_SPECIFIED_PROPERTY`/`COUNTEREXAMPLE_FOUND`/`UNKNOWN` for ProofCraft). Compile-only runs (`COMPILE_ONLY` when no `main()` entry point exists) are mapped cleanly to `INCONCLUSIVE` rather than falsely claiming behavioural correctness. Every receipt includes a canonical SHA-256 tamper-evidence digest (`receipt_sha256` verified by `verify_receipt_digest()` on replay), and VeriSpec **never** aggregates disparate checks into a synthetic "correctness percentage".
