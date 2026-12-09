from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from pydantic import ValidationError

from .schemas import SpecCreate, Specification


IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RANGE_RE = re.compile(r"\[\s*(-?\d+)\s*,\s*(-?\d+)\s*\]")


def infer_ambiguities(text: str) -> list[str]:
    """Conservative lexical prompts for review; these are not a semantic parser."""
    lower = text.casefold()
    checks = [
        (r"\b(empty|zero[- ]length|no elements?)\b", "Specify the required behavior for empty input."),
        (r"\b(duplicate|repeated)\b", "Specify whether duplicate values are preserved, combined, or rejected."),
        (r"(?<!non[-‐‑–— ])\bnegative\b(?!\s+infinity)|\bbelow zero\b",
         "Specify whether negative values are valid and how they are handled."),
        (r"\b(overflow|maximum|largest|integer limit)\b", "Specify numeric limits and overflow behavior."),
        (r"\b(concurren|thread|parallel|race)\w*\b", "Specify concurrency guarantees and synchronization behavior."),
        (r"\b(invalid|malformed|error|exception)\b", "Specify the required error signal for invalid input."),
    ]
    return [message for pattern, message in checks if re.search(pattern, lower)]


def detect_spec_contradictions(payload: SpecCreate) -> list[str]:
    """Detect deterministic structural and semantic contradictions inside a specification."""
    contradictions: list[str] = []
    combined_parts = [
        payload.description,
        payload.input_domain or "",
        payload.output_contract or "",
        *payload.preconditions,
        *payload.postconditions,
        *payload.invariants,
        *payload.edge_cases,
        *payload.error_conditions,
        *payload.user_assumptions,
    ]
    combined = " \n ".join(part for part in combined_parts if part).casefold()

    for match in _RANGE_RE.finditer(combined):
        low, high = int(match.group(1)), int(match.group(2))
        if low > high:
            contradictions.append(f"Invalid numeric interval [{low}, {high}]: lower bound exceeds upper bound.")

    if payload.parameter_types and payload.interface:
        param_section = re.search(r"\(([^)]*)\)", payload.interface)
        if param_section:
            iface_params = [item.strip() for item in param_section.group(1).split(",") if item.strip()]
            if iface_params == ["void"]:
                iface_params = []
            if len(iface_params) != len(payload.parameter_types):
                contradictions.append(
                    f"Interface parameter count ({len(iface_params)}) disagrees with parameter_types ({len(payload.parameter_types)})."
                )

    polarity_pairs = [
        (r"\bcase[- ]sensitive\b", r"\bcase[- ]insensitive\b",
         "Specification states both case-sensitive and case-insensitive behavior."),
        (r"\bstrictly increasing\b", r"\bnon[- ]?decreasing\b",
         "Specification mixes strictly increasing and nondecreasing ordering requirements."),
        (r"\bnever throws?\b|\bno exceptions?\b", r"\bthrows?\s+(?:an?\s+)?(?:std::|exception|invalid_argument|out_of_range)\b",
         "Specification states both no-throw and exception-throwing behavior."),
        (r"\bempty\b[^.]{0,40}\b(?:invalid|forbidden|non[- ]?empty)\b",
         r"\bempty\b[^.]{0,40}\b(?:returns?\s+(?:0|zero|true|false|\[\]|empty)|valid)\b",
         "Specification contains conflicting rules for empty input."),
        (r"\bnon[- ]?negative only\b|\b>=\s*0\b", r"\bnegative values? (?:are )?valid\b",
         "Specification contains conflicting constraints on negative values."),
    ]
    for left_pat, right_pat, message in polarity_pairs:
        if re.search(left_pat, combined) and re.search(right_pat, combined):
            contradictions.append(message)

    return contradictions


def classify_requirement_provenance(spec: Specification) -> dict[str, list[str]]:
    """Separate explicit user requirements, evidence-supported clauses, and model assumptions."""
    if spec.origin == "model":
        explicit_user = list(spec.user_confirmed_decisions) + list(spec.user_assumptions)
        model_inferred = sorted(set(
            list(spec.model_assumptions)
            + ([spec.output_contract] if spec.output_contract and not spec.user_confirmed_decisions else [])
            + list(spec.postconditions if not spec.user_confirmed_decisions else [])
        ))
    else:
        explicit_user = sorted(set(
            list(spec.user_confirmed_decisions)
            + list(spec.user_assumptions)
            + ([spec.output_contract] if spec.output_contract else [])
            + list(spec.preconditions)
            + list(spec.postconditions)
        ))
        model_inferred = list(spec.model_assumptions)
    return {
        "explicit_user_requirements": explicit_user,
        "evidence_supported_requirements": list(spec.source_references),
        "model_inferred_assumptions": model_inferred,
    }


def build_spec(payload: SpecCreate) -> tuple[Specification, list[str]]:
    data: dict[str, Any] = payload.model_dump()
    issues: list[str] = []
    if payload.function_name and not IDENTIFIER.fullmatch(payload.function_name):
        issues.append("function_name is not a valid C++ identifier.")
    if payload.language.casefold() not in {"c++", "cpp"}:
        issues.append("The initial compiler integration supports C++ projects only.")
    if not payload.output_contract and not payload.postconditions:
        issues.append("No explicit output contract or postcondition was supplied.")
    issues.extend(detect_spec_contradictions(payload))
    ambiguity = sorted(set(payload.ambiguity_items + infer_ambiguities(payload.description)))
    data["ambiguity_items"] = ambiguity
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    data["content_hash"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    spec = Specification(**data)
    return spec, issues


__all__ = [
    "ValidationError",
    "build_spec",
    "classify_requirement_provenance",
    "detect_spec_contradictions",
    "infer_ambiguities",
]
