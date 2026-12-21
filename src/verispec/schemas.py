from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class SpecCreate(StrictModel):
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=20_000)
    language: str = "C++"
    language_standard: str = "C++17"
    function_name: str | None = None
    interface: str | None = None
    parameter_types: list[str] = Field(default_factory=list, max_length=64)
    return_type: str | None = None
    input_domain: str | None = None
    output_contract: str | None = None
    preconditions: list[str] = Field(default_factory=list, max_length=100)
    postconditions: list[str] = Field(default_factory=list, max_length=100)
    invariants: list[str] = Field(default_factory=list, max_length=100)
    edge_cases: list[str] = Field(default_factory=list, max_length=100)
    error_conditions: list[str] = Field(default_factory=list, max_length=100)
    memory_constraints: str | None = None
    time_constraints: str | None = None
    performance_requirements: str | None = None
    complexity_constraints: str | None = None
    concurrency_constraints: str | None = None
    existing_api_constraints: list[str] = Field(default_factory=list, max_length=100)
    user_assumptions: list[str] = Field(default_factory=list, max_length=100)
    model_assumptions: list[str] = Field(default_factory=list, max_length=100)
    unspecified_requirements: list[str] = Field(default_factory=list, max_length=100)
    ambiguity_items: list[str] = Field(default_factory=list, max_length=100)
    source_references: list[str] = Field(default_factory=list, max_length=200)
    user_confirmed_decisions: list[str | dict[str, Any]] = Field(default_factory=list, max_length=100)
    origin: str = "user"

    @field_validator("origin")
    @classmethod
    def known_origin(cls, value: str) -> str:
        if value not in {"user", "model", "imported"}:
            raise ValueError("origin must be user, model, or imported")
        return value

    @field_validator("language_standard")
    @classmethod
    def known_cpp_standard(cls, value: str) -> str:
        if value != "C++17":
            raise ValueError("Only C++17 language_standard is supported in this release.")
        return value


class Specification(StrictModel):
    specification_id: str = Field(default_factory=lambda: str(uuid4()))
    title: str
    description: str
    language: str
    language_standard: str
    function_name: str | None = None
    interface: str | None = None
    parameter_types: list[str]
    return_type: str | None = None
    input_domain: str | None = None
    output_contract: str | None = None
    preconditions: list[str]
    postconditions: list[str]
    invariants: list[str]
    edge_cases: list[str]
    error_conditions: list[str]
    memory_constraints: str | None = None
    time_constraints: str | None = None
    performance_requirements: str | None = None
    complexity_constraints: str | None = None
    concurrency_constraints: str | None = None
    existing_api_constraints: list[str] = Field(default_factory=list)
    user_assumptions: list[str]
    model_assumptions: list[str]
    unspecified_requirements: list[str] = Field(default_factory=list)
    ambiguity_items: list[str]
    source_references: list[str]
    user_confirmed_decisions: list[str | dict[str, Any]] = Field(default_factory=list)
    origin: str
    version: int = 1
    content_hash: str
    creation_timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class EvidenceType(StrEnum):
    REQUIREMENT = "REQUIREMENT"
    DOCUMENTATION = "DOCUMENTATION"
    TEST_ASSERTION = "TEST_ASSERTION"
    OBSERVATION = "OBSERVATION"
    MODEL_INFERENCE = "MODEL_INFERENCE"
    BUG_REPORT = "BUG_REPORT"
    IMPLEMENTATION_VERSION = "IMPLEMENTATION_VERSION"
    REFERENCE_BEHAVIOUR = "REFERENCE_BEHAVIOUR"
    CONTRACT = "CONTRACT"


class RelationType(StrEnum):
    SUPPORTS = "SUPPORTS"
    CONTRADICTS = "CONTRADICTS"
    DERIVED_FROM = "DERIVED_FROM"
    OBSERVED_ON = "OBSERVED_ON"
    TESTS_VERSION = "TESTS_VERSION"
    ASSUMES = "ASSUMES"
    REFINES = "REFINES"
    INVALIDATES = "INVALIDATES"


class EvidenceCreate(StrictModel):
    node_type: EvidenceType
    content: str = Field(min_length=1, max_length=20_000)
    source: str = Field(min_length=1, max_length=1000)
    source_path: str | None = None
    line_reference: str | None = None
    version: str | None = None
    origin: str
    validation_state: str = "UNVERIFIED"
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("metadata")
    @classmethod
    def bounded_metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        import json

        if len(value) > 64:
            raise ValueError("Evidence metadata may contain at most 64 top-level keys.")

        def _check_depth(obj: Any, depth: int = 0) -> None:
            if depth > 6:
                raise ValueError("Evidence metadata nesting exceeds maximum depth of 6.")
            if isinstance(obj, dict):
                if len(obj) > 64:
                    raise ValueError("Evidence metadata nested object exceeds 64 keys.")
                for v in obj.values():
                    _check_depth(v, depth + 1)
            elif isinstance(obj, list):
                if len(obj) > 256:
                    raise ValueError("Evidence metadata list exceeds 256 items.")
                for v in obj:
                    _check_depth(v, depth + 1)

        _check_depth(value)
        encoded = json.dumps(value, ensure_ascii=False, allow_nan=False)
        if len(encoded.encode("utf-8")) > 32_768:
            raise ValueError("Evidence metadata exceeds 32 KB serialized limit.")
        return value

    @field_validator("validation_state")
    @classmethod
    def new_evidence_is_unverified(cls, value: str) -> str:
        if value not in {"UNVERIFIED", "STALE", "INCONCLUSIVE"}:
            raise ValueError("new evidence must start unverified; validate it through the human review endpoint")
        return value


class EvidenceValidationRequest(StrictModel):
    reviewer: str = Field(min_length=1, max_length=200)
    review_note: str = Field(min_length=8, max_length=4000)


class RelationshipCreate(StrictModel):
    source_node: str
    target_node: str
    relationship_type: RelationType
    justification: str = Field(min_length=1, max_length=4000)
    evidence_reference: str | None = None
    validation_state: str = "UNVERIFIED"

    @field_validator("validation_state")
    @classmethod
    def new_relationship_is_unverified(cls, value: str) -> str:
        if value != "UNVERIFIED":
            raise ValueError("new relationships must start UNVERIFIED; validate them through the human review endpoint")
        return value


class FaultContaminationRequest(StrictModel):
    buggy_compile: bool
    corrected_compile: bool
    test_on_buggy: str
    test_on_corrected: str
    exercises_relevant_behavior: bool
    independent_contract_node_id: str | None = None
    specification_id: str | None = None


class UnitTestCase(StrictModel):
    case_id: str = Field(min_length=1, max_length=120)
    arguments: list[Any] = Field(default_factory=list, max_length=32)
    expected: Any
    atol: float | None = Field(default=None, ge=0.0, allow_inf_nan=False)
    rtol: float | None = Field(default=None, ge=0.0, allow_inf_nan=False)


class UnitSuiteRequest(StrictModel):
    specification_id: str
    source: str = Field(min_length=1, max_length=100_000)
    cases: list[UnitTestCase] = Field(min_length=1, max_length=500)
    timeout_seconds: int = Field(default=30, ge=1, le=120)
    minimize_failures: bool = True
    minimization_budget: int = Field(default=80, ge=1, le=500)


class IntegerRange(StrictModel):
    minimum: int = Field(ge=-(2**63), le=2**64 - 1)
    maximum: int = Field(ge=-(2**63), le=2**64 - 1)

    @model_validator(mode="after")
    def ordered_bounds(self) -> IntegerRange:
        if self.minimum > self.maximum:
            raise ValueError("IntegerRange minimum must be <= maximum.")
        return self


class PropertySuiteRequest(StrictModel):
    specification_id: str
    source: str = Field(min_length=1, max_length=100_000)
    parameter_ranges: list[IntegerRange] = Field(min_length=1, max_length=32)
    property_expression: str = Field(min_length=1, max_length=1024)
    examples: int = Field(default=100, ge=1, le=2000)
    seed: int = Field(default=0, ge=-(2**31), le=2**31 - 1)
    timeout_seconds: int = Field(default=30, ge=1, le=120)


class DifferentialSuiteRequest(StrictModel):
    specification_id: str
    source: str = Field(min_length=1, max_length=100_000)
    parameter_ranges: list[IntegerRange] = Field(min_length=1, max_length=32)
    reference_expression: str = Field(min_length=1, max_length=1024)
    reference_provenance: str = Field(min_length=10, max_length=2000)
    examples: int = Field(default=100, ge=1, le=2000)
    seed: int = Field(default=0, ge=-(2**31), le=2**31 - 1)
    timeout_seconds: int = Field(default=30, ge=1, le=120)


class InputTransformation(StrictModel):
    parameter_index: int = Field(ge=0, le=31)
    operator: Literal["add", "multiply"]
    value: int = Field(ge=-(2**31), le=2**31 - 1)


class MetamorphicSuiteRequest(PropertySuiteRequest):
    transformations: list[InputTransformation] = Field(min_length=1, max_length=32)
    relation_expression: str = Field(min_length=1, max_length=1024)
    justification: str = Field(min_length=20, max_length=4000)


class MutationSuiteRequest(UnitSuiteRequest):
    limit: int = Field(default=25, ge=1, le=100)
    time_budget_seconds: int = Field(default=120, ge=1, le=600)


class FuzzSuiteRequest(StrictModel):
    source: str = Field(min_length=1, max_length=100_000)
    duration_seconds: int = Field(default=30, ge=1, le=300)
    max_input_length: int = Field(default=1024, ge=1, le=4096)
    seed_inputs_hex: list[str] = Field(default_factory=list, max_length=100)
    timeout_seconds: int = Field(default=60, ge=1, le=360)

    @model_validator(mode="after")
    def bounded_valid_hex_seeds(self) -> FuzzSuiteRequest:
        max_hex_chars = 2 * self.max_input_length
        total_chars = 0
        for idx, raw in enumerate(self.seed_inputs_hex):
            cleaned = raw.strip()
            if len(cleaned) > max_hex_chars:
                raise ValueError(
                    f"Seed input #{idx + 1} exceeds 2 * max_input_length ({max_hex_chars}) hex characters."
                )
            if len(cleaned) % 2 != 0:
                raise ValueError(f"Seed input #{idx + 1} must have an even number of hexadecimal digits.")
            if cleaned and any(ch not in "0123456789abcdefABCDEF" for ch in cleaned):
                raise ValueError(f"Seed input #{idx + 1} contains invalid hexadecimal characters.")
            total_chars += len(cleaned)
            if total_chars > 200_000:
                raise ValueError("Total seed_inputs_hex payload exceeds 200,000 hexadecimal characters.")
        return self


class ProofCraftRequest(StrictModel):
    requirement: str = Field(min_length=1, max_length=4000)
    property_expression: str = Field(min_length=1, max_length=1024)
    variable_names: list[str] = Field(min_length=1, max_length=32)
    assumptions: list[str] = Field(default_factory=list, max_length=64)
    array_bounds: dict[str, dict[str, str]] = Field(default_factory=dict)
    independent_contract_node_id: str | None = None
    specification_id: str | None = None
    timeout_ms: int = Field(default=1000, ge=1, le=30_000)

    @model_validator(mode="after")
    def bounded_array_bounds(self) -> ProofCraftRequest:
        if len(self.array_bounds) > 16:
            raise ValueError("array_bounds may contain at most 16 array entries.")
        total_expr_chars = len(self.property_expression) + sum(len(a) for a in self.assumptions)
        for arr_name, spec in self.array_bounds.items():
            if not arr_name or len(arr_name) > 64 or not (arr_name[0].isalpha() or arr_name[0] == "_") or not all(
                c.isalnum() or c == "_" for c in arr_name
            ):
                raise ValueError(f"Invalid array identifier in array_bounds: {arr_name!r}.")
            if not isinstance(spec, dict) or set(spec.keys()) - {"index", "length"}:
                raise ValueError(f"array_bounds entry {arr_name!r} may only contain 'index' and 'length'.")
            idx_expr = str(spec.get("index", "")).strip()
            len_expr = str(spec.get("length", "")).strip()
            if not 1 <= len(idx_expr) <= 256 or not 1 <= len(len_expr) <= 256:
                raise ValueError(f"Array bound expressions for {arr_name!r} must be 1 to 256 characters.")
            total_expr_chars += len(arr_name) + len(idx_expr) + len(len_expr)
        if total_expr_chars > 8192:
            raise ValueError("Combined ProofCraft formula and bounds text exceeds 8192 characters.")
        return self


class RepairRequest(StrictModel):
    specification_id: str
    source: str = Field(min_length=1, max_length=100_000)
    cases: list[UnitTestCase] = Field(min_length=1, max_length=100)
    max_attempts: int = Field(default=3, ge=1, le=3)
    timeout_seconds: int = Field(default=30, ge=1, le=120)
    minimize_failures: bool = True


class RepairCandidate(StrictModel):
    source_code: str = Field(min_length=1, max_length=100_000)
    patch_summary: str = Field(min_length=1, max_length=2000)
    assumptions: list[str] = Field(default_factory=list, max_length=32)


class RepairRollbackRequest(StrictModel):
    revision: int = Field(ge=0, le=3)


class BenchmarkTaskEvaluationRequest(StrictModel):
    source: str = Field(min_length=1, max_length=100_000)
    timeout_seconds: int = Field(default=30, ge=1, le=120)


class JobCreate(StrictModel):
    request: str = Field(min_length=1, max_length=20_000)
    specification_id: str | None = Field(default=None, max_length=120)
    language: str = "C++"
    language_standard: str = "C++17"
    time_budget_seconds: int = Field(default=600, ge=1, le=3600)
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    prompt_version: str = Field(default="verispec-gen-v2", min_length=1, max_length=64)
    execute_plan: bool = True
    run_repair: bool = False
    require_ast_lock: bool | None = None
    evidence_ids: list[str] = Field(default_factory=list, max_length=500)
    verification_cases: list[UnitTestCase] = Field(default_factory=list, max_length=200)
    property_expression: str | None = Field(default=None, max_length=1024)
    parameter_ranges: list[IntegerRange] = Field(default_factory=list, max_length=32)
    differential_reference: str | None = Field(default=None, max_length=1024)
    formal_property: ProofCraftRequest | None = None

    @field_validator("evidence_ids")
    @classmethod
    def unique_evidence_ids(cls, value: list[str]) -> list[str]:
        if any(not item.strip() for item in value):
            raise ValueError("evidence_ids must contain non-empty identifiers")
        if len(set(value)) != len(value):
            raise ValueError("evidence_ids must not contain duplicates")
        return value

    @field_validator("language")
    @classmethod
    def supported_language(cls, value: str) -> str:
        if value != "C++":
            raise ValueError("Only C++ code generation is currently supported")
        return value

    @field_validator("language_standard")
    @classmethod
    def supported_language_standard(cls, value: str) -> str:
        if value != "C++17":
            raise ValueError("Only C++17 language_standard is supported in this release.")
        return value


class GeneratedResponse(StrictModel):
    specification: SpecCreate
    explanation: str = Field(default="", max_length=20_000)
    assumptions: list[str] = Field(default_factory=list, max_length=100)
    approach: str = Field(default="", max_length=20_000)
    complexity: str = Field(default="", max_length=2000)
    source_code: str = Field(min_length=1, max_length=100_000)
    potential_risks: list[str] = Field(default_factory=list, max_length=100)
    recommended_tests: list[str] = Field(default_factory=list, max_length=200)


class JobState(StrEnum):
    CREATED = "CREATED"
    VALIDATING = "VALIDATING"
    GENERATING = "GENERATING"
    ANALYZING = "ANALYZING"
    COMPILING = "COMPILING"
    VERIFYING = "VERIFYING"
    REPAIRING = "REPAIRING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    BLOCKED = "BLOCKED"


class ReceiptStatus(StrEnum):
    VERIFIED_WITHIN_DECLARED_SCOPE = "VERIFIED_WITHIN_DECLARED_SCOPE"
    PARTIALLY_VERIFIED = "PARTIALLY_VERIFIED"
    FAILED = "FAILED"
    INCONCLUSIVE = "INCONCLUSIVE"
    BLOCKED = "BLOCKED"
    CANCELLED = "CANCELLED"

