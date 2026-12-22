from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class EvidenceClass(StrEnum):
    SUPPORTED = "SUPPORTED"
    CONTRADICTED = "CONTRADICTED"
    UNVERIFIED = "UNVERIFIED"
    INFERRED = "INFERRED"
    STALE = "STALE"
    INCONCLUSIVE = "INCONCLUSIVE"


class FaultClass(StrEnum):
    CONFIRMED_FAULT_ENFORCING = "CONFIRMED_FAULT_ENFORCING"
    SUSPECTED_FAULT_ENFORCING = "SUSPECTED_FAULT_ENFORCING"
    CONFLICTING = "CONFLICTING"
    UNVERIFIED = "UNVERIFIED"
    NOT_DEMONSTRATED = "NOT_DEMONSTRATED"


@dataclass(frozen=True)
class FaultResult:
    classification: FaultClass
    rationale: str


def classify_evidence(node: Any, relations: Iterable[Any]) -> EvidenceClass:
    edges = list(relations)
    if any(
        edge.validation_state == "VALIDATED"
        and (
            edge.relationship_type.value == "CONTRADICTS"
            or (edge.relationship_type.value == "INVALIDATES" and getattr(edge, "direction", "incoming") == "incoming")
        )
        for edge in edges
    ):
        return EvidenceClass.CONTRADICTED
    if node.node_type.value == "MODEL_INFERENCE" or node.origin.casefold() in {"model", "llm", "model_inference"}:
        return EvidenceClass.INFERRED
    if any(edge.relationship_type.value == "SUPPORTS" and edge.validation_state == "VALIDATED"
           and getattr(edge, "direction", "incoming") == "incoming" for edge in edges):
        if node.validation_state == "VALIDATED":
            return EvidenceClass.SUPPORTED
        return EvidenceClass.INCONCLUSIVE
    if node.validation_state == "STALE":
        return EvidenceClass.STALE
    return EvidenceClass.UNVERIFIED


def classify_fault_contamination(
    *, buggy_compile: bool, corrected_compile: bool, test_on_buggy: str, test_on_corrected: str,
    exercises_relevant_behavior: bool, independent_contract: bool,
) -> FaultResult:
    """Apply the version-pair table; only a reviewed independent contract permits confirmation."""
    buggy = test_on_buggy.upper()
    corrected = test_on_corrected.upper()
    if not buggy_compile or not corrected_compile:
        return FaultResult(FaultClass.UNVERIFIED, "Both variants must compile in equivalent environments.")
    if buggy not in {"PASS", "FAIL"} or corrected not in {"PASS", "FAIL"}:
        return FaultResult(FaultClass.UNVERIFIED, "Each test result must be PASS or FAIL.")
    if not exercises_relevant_behavior:
        return FaultResult(FaultClass.NOT_DEMONSTRATED, "The test has not been shown to exercise the relevant behavior.")
    if buggy == "PASS" and corrected == "FAIL":
        if independent_contract:
            return FaultResult(FaultClass.CONFIRMED_FAULT_ENFORCING, "The test accepts the buggy variant and rejects the corrected variant against an independently reviewed contract.")
        return FaultResult(FaultClass.SUSPECTED_FAULT_ENFORCING, "The test accepts the buggy variant and rejects the corrected variant, but no independent contract validates the correction.")
    if buggy == "FAIL" and corrected == "PASS":
        return FaultResult(FaultClass.CONFLICTING, "The test distinguishes the variants in the opposite direction; expected behavior needs review.")
    if buggy == "PASS" and corrected == "PASS":
        return FaultResult(FaultClass.NOT_DEMONSTRATED, "This test does not distinguish the variants.")
    return FaultResult(FaultClass.UNVERIFIED, "Both variants fail this test; the failure may be unrelated.")
