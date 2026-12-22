# OracleTrust: Evidence-Provenance and Test-Oracle Auditing Algorithm

**OracleTrust is VeriSpec's principal research contribution.** Instead of treating existing regression tests, runtime traces, or LLM-generated expected outputs as authoritative ground truth, OracleTrust models expected behaviour claims in a typed provenance graph (`SQLite` + `oracletrust_engine.py`) and evaluates trustworthiness contextually before verification or repair accepts any oracle.

## 1. Input Representation & Normalization

- **9 Typed Evidence Nodes (`EvidenceType`)**:
  `CONTRACT`, `REQUIREMENT`, `DOCUMENTATION`, `REFERENCE_BEHAVIOUR`, `BUG_REPORT`, `TEST_ASSERTION`, `IMPLEMENTATION_VERSION`, `OBSERVATION`, `MODEL_INFERENCE`.
- **8 Directed Relationships (`RelationType`)**:
  `SUPPORTS`, `CONTRADICTS`, `DERIVED_FROM`, `OBSERVED_ON`, `TESTS_VERSION`, `ASSUMES`, `REFINES`, `INVALIDATES`.
- Every item stores: `id`, `source`, `source_path`, `line_reference`, canonical SHA-256 `content_hash`, `version`, `origin` (`user`, `human_review`, `model`, `imported`), `collection_timestamp`, and `validation_state` (`VALIDATED` vs `UNVERIFIED` / `STALE`).
- **Contextual Authority Ordering (`AUTHORITY_TIER`)** (not a universal scalar "truth score"):
  1. Human-reviewed `CONTRACT` (tier 1) and `REQUIREMENT` (tier 2) outrank `DOCUMENTATION` / `REFERENCE_BEHAVIOUR` (tier 3) and `BUG_REPORT` (tier 4).
  2. `TEST_ASSERTION` (tier 5) is treated strictly as evidence, never automatically ground truth.
  3. `IMPLEMENTATION_VERSION` and runtime `OBSERVATION` (tier 6) describe observed legacy behaviour.
  4. `MODEL_INFERENCE` (tier 7) is classified strictly as a hypothesis (`INFERRED`).

## 2. Provenance Traversal & Decision Rules (`analyze_provenance_graph`)

1. **Cycle-Safe Transitive Staleness & Invalidation Propagation**:
   - Seed `transitively_stale` with all nodes marked `STALE` and all targets of `VALIDATED` `INVALIDATES` edges.
   - Perform bounded BFS across `DERIVED_FROM` and `REFINES` edges (`visited` set prevents infinite loops on cycles) so any observation or test derived from an invalidated legacy version or bug becomes `STALE`.
2. **Stale Exclusion from Active Conflict Poisoning**:
   - Contradictions involving already-`STALE` legacy artifacts are preserved in `stale_superseded_conflicts` for auditability, preventing invalidated legacy tests from poisoning freshly `CONTRACT`-supported post-fix tests as `CONTRADICTED`.
3. **Authority-Anchored Support Propagation (`supported_via_chain`)**:
   - Only `VALIDATED`, non-stale authoritative roots (`CONTRACT`, `REQUIREMENT`, `DOCUMENTATION`, `REFERENCE_BEHAVIOUR`) propagate `SUPPORTS`/`REFINES` over `VALIDATED` edges to `VALIDATED` target claims.
4. **Subject-Scoped & Authority-Preserving Contradiction Detection (`detect_claim_contradictions`)**:
   - Claims are scoped by explicit `specification_id`, function/symbol subject (`_extract_subject`), and parameter-labeled numeric intervals (`Parameter width values in [1, 100]` vs `height in [200, 500]` do not collide).
   - Beyond explicit `CONTRADICTS` edges, extracts canonical `ClaimSignature` features:
     - **Domain intervals `[low, high]`**: flags disjoint numeric bounds (`DISJOINT_DOMAIN_INTERVALS` / `DOMAIN_INTERVAL_CONFLICT`).
     - **Polarity pairs**: detects conflicting empty-input semantics (`returns 0` vs `returns -1` vs `throws` vs `invalid`), case sensitivity, strict vs non-decreasing ordering, duplicate preservation vs deduplication, negative domain support, floor vs truncating division, and no-throw vs exception rules (`STRUCTURAL_CLAIM_CONFLICT`).
     - **Assertion conflicts**: extracts `fn(args) == expected` claims across nodes and flags differing expected values for identical `(fn, args)` (`ORACLE_ASSERTION_CONFLICT` / `ORACLE_ASSERTION_MISMATCH`).
   - **Authority Preservation (`_authority_conflict_resolution`)**: Validated high-authority evidence (`CONTRACT`, `REQUIREMENT`, `DOCUMENTATION`) is never downgraded to `CONTRADICTED` solely by an unverified `MODEL_INFERENCE` guess (`HIGH_AUTHORITY_PRESERVED_LOW_REJECTED`, `has_any_disagreements: True`, `has_conflicts: False`); only competing validated or peer-authority claims block generation until resolved (`REQUIRES_HUMAN_DECISION`).
5. **Explicit 6-Label Node Classification (`EvidenceClass`)**:
   `STALE` → `CONTRADICTED` → `INFERRED` → `SUPPORTED` → `INCONCLUSIVE` → `UNVERIFIED`. Ambiguous or tied conflicts are never resolved by majority vote; generation is gated (`BLOCKED_CONTRADICTION`) until human review resolves them.

## 3. Fault-Contamination Detection (`classify_fault_contamination`, `run_fault_contamination_experiment`)

Given an unchanged test harness executed inside the Linux sandbox on a known buggy version $P_{\text{bug}}$ and an independently corrected version $P_{\text{fix}}$:

- **CONFIRMED_FAULT_ENFORCING**: $P_{\text{bug}}$ compiles, $P_{\text{fix}}$ compiles, test passes on $P_{\text{bug}}$, fails on $P_{\text{fix}}$, exercises relevant differing behaviour, **and** a human-reviewed `CONTRACT` node supports $P_{\text{fix}}$.
- **SUSPECTED_FAULT_ENFORCING**: Passes $P_{\text{bug}}$ and fails $P_{\text{fix}}$ on relevant differing behaviour, but lacks an independently reviewed contract node.
- **CONFLICTING**: Fails $P_{\text{bug}}$ and passes $P_{\text{fix}}$ without clean contract alignment, or assertions disagree without validated ground truth.
- **UNVERIFIED**: Non-compiling variant, non-exercising harness, or sandbox blocked.
- **NOT_DEMONSTRATED**: Fails buggy and passes independently corrected under a reviewed contract (no fault contamination demonstrated).

## 4. Counterfactual Contract Challenges (`generate_counterfactual_challenges`)

Identifies unresolved semantic axes from types and specification text (`empty_container_behavior`, `negative_input_semantics`, `duplicate_element_handling`, `signed_overflow_boundary`), tracks confirmations per individual `ambiguity_id` (confirming one axis leaves remaining axes unresolved), filters `supporting_evidence_ids` strictly to validated non-stale non-model-inferred evidence matching the specific interpretation, and constructs concrete C++ discriminating calls (`fn([])`, `fn(-7)`, `fn([2, 2, 1])`, `fn(INT_MAX)`). Leaves specification `UNRESOLVED` until all surfaced ambiguities have explicit confirmation or authoritative support.

## 5. Complexity & Documented Limitations

- **Complexity**: Cycle-safe BFS invalidation & support propagation run in $O(|V| + |E|)$; pairwise structural conflict detection runs in $O(|V|^2 \cdot L)$ where $|V| \le 500$ per workspace context query (`api.py`) and $L$ is bounded claim text length.
- **Documented Failure Cases**: Verified via the 50-scenario empirical evaluation (`oracletrust_eval.py`, including scenarios `OT-HARD-01..OT-HARD-05`), regex/signature extraction catches formal polarity, interval, and assertion conflicts deterministically, while arbitrary unseen natural-language paraphrases remain outside rule-based syntactic extraction unless linked by explicit `CONTRADICTS` / `INVALIDATES` provenance edges.
