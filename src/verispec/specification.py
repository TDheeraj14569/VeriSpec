from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from typing import Any

from pydantic import ValidationError

from .schemas import SpecCreate, Specification

IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RANGE_RE = re.compile(r"\[\s*(-?\d+)\s*,\s*(-?\d+)\s*\]")
_EVIDENCE_ID_RE = re.compile(r"evidence_id\s*=\s*([A-Za-z0-9_-]+)")


def split_cpp_parameters(param_str: str) -> list[str]:
    """Split a C++ parameter list honoring template angle brackets, parentheses, and array brackets."""
    text = param_str.strip()
    if not text or text == "void":
        return []
    params: list[str] = []
    current: list[str] = []
    angle_depth = 0
    paren_depth = 0
    bracket_depth = 0
    for ch in text:
        if ch == "<":
            angle_depth += 1
        elif ch == ">" and angle_depth > 0:
            angle_depth -= 1
        elif ch == "(":
            paren_depth += 1
        elif ch == ")" and paren_depth > 0:
            paren_depth -= 1
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]" and bracket_depth > 0:
            bracket_depth -= 1
        elif ch == "," and angle_depth == 0 and paren_depth == 0 and bracket_depth == 0:
            token = "".join(current).strip()
            if token:
                params.append(token)
            current = []
            continue
        current.append(ch)
    tail = "".join(current).strip()
    if tail:
        params.append(tail)
    return params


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
            iface_params = split_cpp_parameters(param_section.group(1))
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


def _extract_confirmed_field_map(decisions: Iterable[Any]) -> dict[str, str]:
    confirmed: dict[str, str] = {}
    for entry in decisions:
        if isinstance(entry, dict):
            key = str(entry.get("ambiguity_id") or entry.get("target") or "").strip().casefold()
            decision = str(entry.get("decision") or "").strip()
            if key and decision:
                confirmed[key] = decision
        elif isinstance(entry, str) and entry.strip():
            text = entry.strip()
            if ":" in text:
                prefix, decision = text.split(":", 1)
                confirmed[prefix.strip().casefold()] = decision.strip()
            else:
                confirmed[text.casefold()] = text
    return confirmed


def classify_requirement_provenance(
    spec: Specification,
    *,
    available_evidence: Iterable[dict[str, Any]] | None = None,
    relationships: Iterable[dict[str, Any]] | None = None,
) -> dict[str, list[str]]:
    """Separate explicit user requirements, verified evidence-supported clauses, and model assumptions."""
    confirmed_map = _extract_confirmed_field_map(spec.user_confirmed_decisions)
    confirmed_strings = [
        json.dumps(item, sort_keys=True) if isinstance(item, dict) else str(item)
        for item in spec.user_confirmed_decisions
    ]

    if spec.origin == "model":
        explicit_user = list(confirmed_strings) + list(spec.user_assumptions)
        model_inferred_list: list[str] = list(spec.model_assumptions)
        # Only remove output_contract / individual postconditions from model_inferred if explicitly confirmed.
        if spec.output_contract and "output_contract" not in confirmed_map:
            model_inferred_list.append(spec.output_contract)
        for idx, post in enumerate(spec.postconditions):
            key = f"postcondition_{idx}".casefold()
            if key not in confirmed_map and post.casefold() not in confirmed_map:
                model_inferred_list.append(post)
        model_inferred = sorted(set(model_inferred_list))
    else:
        explicit_user = sorted(set(
            list(confirmed_strings)
            + list(spec.user_assumptions)
            + ([spec.output_contract] if spec.output_contract else [])
            + list(spec.preconditions)
            + list(spec.postconditions)
        ))
        model_inferred = list(spec.model_assumptions)

    # Validate every cited source_reference against actual OracleTrust evidence context and relationships.
    valid_evidence_map: dict[str, dict[str, Any]] = {}
    if available_evidence is not None:
        for ev in available_evidence:
            eid = str(ev.get("node_id") or ev.get("id") or "")
            if eid:
                valid_evidence_map[eid] = ev

    supported_targets: set[str] = set()
    invalidated_targets: set[str] = set()
    global_approved: set[str] = set()
    rel_list = list(relationships) if relationships is not None else []
    for rel in rel_list:
        if str(rel.get("validation_state", "")).upper() != "VALIDATED":
            continue
        rtype = str(rel.get("relationship_type", "")).upper()
        src = str(rel.get("source_node", "")).strip()
        dst = str(rel.get("target_node", "")).strip()
        if rtype in {"SUPPORTS", "REFINES"}:
            # Preserve directed edge semantics: only the target receives support,
            # and only when its source is present/valid (or not invalidated).
            src_node = valid_evidence_map.get(src)
            src_invalid = bool(
                src_node is not None
                and (
                    str(src_node.get("validation_state", "")).upper() != "VALIDATED"
                    or bool(src_node.get("transitively_stale"))
                    or str(src_node.get("classification", "")).upper() in {"STALE", "CONTRADICTED", "UNVERIFIED", "INCONCLUSIVE"}
                    or str(src_node.get("node_type", "")).upper() == "MODEL_INFERENCE"
                )
            )
            if dst and not src_invalid and src not in invalidated_targets:
                supported_targets.add(dst)
        elif rtype in {"INVALIDATES", "CONTRADICTS"}:
            if dst:
                invalidated_targets.add(dst)

    evidence_supported: list[str] = []
    rejected_refs: list[str] = []
    spec_id = str(getattr(spec, "specification_id", None) or "").strip()
    spec_fn = str(getattr(spec, "function_name", None) or "").strip()
    for ref in spec.source_references:
        ref_str = str(ref).strip()
        match = _EVIDENCE_ID_RE.search(ref_str)
        ref_id = match.group(1) if match else ref_str
        node = valid_evidence_map.get(ref_id)
        if node is None:
            rejected_refs.append(ref_str)
            continue
        raw_node_meta = node.get("metadata")
        node_meta: dict[str, Any] = raw_node_meta if isinstance(raw_node_meta, dict) else {}
        is_global_scope = bool(node_meta.get("global_scope")) and bool(node_meta.get("scope_approved"))
        node_spec = str(node.get("specification_id") or node_meta.get("specification_id") or "").strip()
        node_fn = str(node.get("function_name") or node_meta.get("function_name") or "").strip()
        if not is_global_scope:
            # Require explicit matching specification_id whenever the spec is identified (missing != match).
            if spec_id and node_spec != spec_id:
                rejected_refs.append(ref_str)
                continue
            # Require matching function_name whenever the spec targets a function.
            if spec_fn and node_fn.casefold() != spec_fn.casefold():
                rejected_refs.append(ref_str)
                continue
        else:
            global_approved.add(ref_id)

        node_type = str(node.get("node_type", "")).upper()
        val_state = str(node.get("validation_state", "")).upper()
        classification = str(node.get("classification", "")).upper()
        is_validated = val_state == "VALIDATED" and not bool(node.get("transitively_stale"))
        not_rejected = node_type != "MODEL_INFERENCE" and classification not in {
            "STALE",
            "CONTRADICTED",
            "INFERRED",
            "UNVERIFIED",
            "INCONCLUSIVE",
        }
        has_directed_support = ref_id in supported_targets or ref_id in global_approved
        if is_validated and not_rejected and has_directed_support and ref_id not in invalidated_targets:
            evidence_supported.append(ref_str)
        else:
            rejected_refs.append(ref_str)

    return {
        "explicit_user_requirements": explicit_user,
        "evidence_supported_requirements": evidence_supported,
        "rejected_source_references": rejected_refs,
        "model_inferred_assumptions": model_inferred,
    }


def _contract_answers_ambiguity(payload: SpecCreate, prompt: str) -> bool:
    """Return True when structured contract/domain/error fields already answer a description-inferred prompt."""
    contract_text = " \n ".join(
        part
        for part in [
            payload.output_contract or "",
            payload.input_domain or "",
            *payload.preconditions,
            *payload.postconditions,
            *payload.invariants,
            *payload.edge_cases,
            *payload.error_conditions,
            payload.concurrency_constraints or "",
        ]
        if part
    ).casefold()
    if not contract_text.strip():
        return False
    low = prompt.casefold()
    if "empty" in low:
        return bool(re.search(r"\b(?:empty|size\(\)\s*==\s*0|length\s*==\s*0|\"\"|\[\])\b", contract_text))
    if "duplicate" in low:
        return bool(re.search(r"\b(?:duplicate|distinct|unique|deduplicat|frequency)\w*\b", contract_text))
    if "negative" in low:
        input_only = " \n ".join(
            part for part in [payload.input_domain or "", *payload.preconditions] if part
        ).casefold()
        return bool(
            re.search(r"\b(?:negative|non[- ]?negative)\b|>=\s*0|<\s*0", input_only)
            or re.search(r"\b(?:negative\s+(?:values?|inputs?|numbers?)|non[- ]?negative\s+(?:values?|inputs?))\b", contract_text)
        )
    if "overflow" in low or "limit" in low:
        return bool(re.search(r"\b(?:overflow|clamp|saturat|int_max|llong|long\s+long|2147483647|bound|limit|maximum|minimum)\w*\b|\[\s*-?\d+\s*,\s*-?\d+\s*\]", contract_text))
    if "concurren" in low:
        return bool(payload.concurrency_constraints or re.search(r"\b(?:thread|mutex|atomic|reentrant|single[- ]thread)\w*\b", contract_text))
    if "error signal" in low or "invalid input" in low:
        return bool(payload.error_conditions or re.search(r"\b(?:throw|invalid|return\s+-1|error)\w*\b", contract_text))
    return False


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

    confirmed_map = _extract_confirmed_field_map(payload.user_confirmed_decisions)
    inferred_unanswered = [
        item for item in infer_ambiguities(payload.description)
        if not _contract_answers_ambiguity(payload, item)
    ]
    raw_ambiguities = sorted(set(payload.ambiguity_items + inferred_unanswered))
    unresolved_ambiguities = [
        item for item in raw_ambiguities
        if item.casefold() not in confirmed_map
        and not any(
            len(k) >= 4 and re.search(rf"\b{re.escape(k)}\b", item.casefold())
            for k in confirmed_map
        )
    ]
    data["ambiguity_items"] = unresolved_ambiguities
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
    "split_cpp_parameters",
]
