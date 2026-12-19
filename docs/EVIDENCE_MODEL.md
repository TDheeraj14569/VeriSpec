# Evidence Model & Trust Boundaries

## 1. Provenance Graph Schema
VeriSpec stores provenance artifacts locally in SQLite (`data/verispec.sqlite3`, schema v6):
- **Evidence Nodes (`evidence_nodes`)**: `id`, `node_type` (`REQUIREMENT`, `DOCUMENTATION`, `TEST_ASSERTION`, `OBSERVATION`, `MODEL_INFERENCE`, `BUG_REPORT`, `IMPLEMENTATION_VERSION`, `REFERENCE_BEHAVIOUR`, `CONTRACT`), `content`, `source`, optional `source_path` / `line_reference`, `content_hash` (SHA-256), `version`, UTC timestamp, `origin`, `validation_state` (`UNVERIFIED`, `VALIDATED`, `STALE`, `INCONCLUSIVE`), and `metadata_json` (including `specification_id`, `function_name`, and reviewed `approved_assumptions` / `approved_array_bounds`).
- **Evidence Relationships (`evidence_relationships`)**: `id`, `source_node`, `target_node` (foreign-key cascade), `relationship_type` (`SUPPORTS`, `CONTRADICTS`, `DERIVED_FROM`, `OBSERVED_ON`, `TESTS_VERSION`, `ASSUMES`, `REFINES`, `INVALIDATES`), `justification`, `evidence_reference`, `validation_state`, and human-review metadata.

## 2. Lifecycle, Review Gating & Scope Isolation
1. **Default Unverified Origin**: All created specifications, evidence items, and relationships begin unverified (`REQUIRES_REVIEW` / `UNVERIFIED`). Model-generated outputs always receive `origin = "model"` regardless of any model self-claim.
2. **Authoritative Human Confirmation**: Validation endpoints verify local-operator loopback origin (plus `X-VeriSpec-Operator-Token` when `VERISPEC_OPERATOR_TOKEN` is set) and record reviewer name, note, and UTC timestamp.
3. **Subject & Specification Scoping**:
   - Contradiction analysis classifies node pairs into `COMPATIBLE`, `INCOMPATIBLE`, or `UNKNOWN_SCOPE`. Only `COMPATIBLE` pairs (matching `specification_id` and/or matching non-empty function/parameter subject) can emit blocking structural contradictions or downgrade evidence; `UNKNOWN_SCOPE` pairs emit non-blocking `UNSCOPED_POTENTIAL_DISAGREEMENT` advisories and never invalidate reviewed contracts.
   - Authority precedence ensures unverified `MODEL_INFERENCE` claims never downgrade validated high-authority contracts (`HIGH_AUTHORITY_PRESERVED_LOW_REJECTED`).
   - Counterfactual generation strictly enforces both `specification_id` and `function_name` matching on backend SQLite queries and rejects cross-specification selections (`HTTP 422`).
4. **ProofCraft Reviewed-Contract Authorization**: Any ProofCraft request carrying assumptions or array bounds requires a validated `CONTRACT` node whose metadata explicitly binds matching `specification_id`, `function_name`, and exact normalized `approved_array_bounds` (`index` and `length` expressions). Missing bindings fail closed (`INCONCLUSIVE`).
5. **Dual Revision Digest & Contract Drift Binding**:
   - `detect_contract_drift()` rejects both altered signatures/contracts and omitted (`null`/empty) approved fields (`return_type`, `interface`, `output_contract`, `input_domain`, `preconditions`).
   - Every executed verification record in `ProofReceipt` binds BOTH `source_sha256` and `specification_sha256`; missing or mixed digests fail closed as `INCONCLUSIVE`.
   - `mutation` (`COMPLETED` / `PARTIAL` / `BASELINE_NOT_PASSING`, with explicit `INSUFFICIENT_NO_VALID_MUTANTS` warning when 0 valid mutants exist) and `minimizer` (`REDUCED` / `NO_REDUCTION`, never recorded as executed unless a failure actually triggered minimization) are tracked separately from behavioral pass/fail assertions.
   - Semantic AST-Lock validation is required for `VERIFIED_WITHIN_DECLARED_SCOPE` on callable C++ specifications unless the caller explicitly selects the lower verification tier (`require_ast_lock=False`), which is transparently recorded in `ProofReceipt`.
