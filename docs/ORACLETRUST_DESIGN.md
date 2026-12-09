# OracleTrust design

OracleTrust stores evidence provenance separately from claims. Evidence kinds follow the VeriSpec specification: requirements, documentation, test assertions, observations, model inferences, bug reports, implementation versions, reference behavior, and contracts. Relationships are explicit `SUPPORTS`, `CONTRADICTS`, `DERIVED_FROM`, `OBSERVED_ON`, `TESTS_VERSION`, `ASSUMES`, `REFINES`, or `INVALIDATES` edges.

Current implementation persists nodes and edges in SQLite and reports provenance, content hashes, validation state, and explicit contradiction edges. The analyzer does not use an LLM or infer semantic conflicts from similar text. This avoids treating lexical similarity, repeated claims, or model agreement as authority.

`classify_fault_contamination` implements the buggy/corrected version table. It checks compilation, test outcomes, relevant behavior exercise, and whether the corrected contract is independently reviewed. A `PASS`/`FAIL` difference without that contract yields at most `SUSPECTED_FAULT_ENFORCING`.

Current research status: deterministic classifier and seven-case unit microbenchmark implemented. There is no labeled corpus, precision/recall evaluation, evidence authority calibration, or empirically validated NLP contradiction model. See [algorithm](ORACLETRUST_ALGORITHM.md) and [evidence model](EVIDENCE_MODEL.md).
