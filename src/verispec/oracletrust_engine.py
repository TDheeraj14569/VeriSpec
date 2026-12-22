"""OracleTrust provenance graph traversal, semantic conflict extraction, counterfactual challenges,
and sandboxed fault-contamination analysis.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import time
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from .oracletrust import EvidenceClass, FaultClass, classify_fault_contamination
from .schemas import EvidenceType, RelationType

AUTHORITY_TIER: dict[str, int] = {
    EvidenceType.CONTRACT.value: 1,
    EvidenceType.REQUIREMENT.value: 2,
    EvidenceType.DOCUMENTATION.value: 3,
    EvidenceType.REFERENCE_BEHAVIOUR.value: 3,
    EvidenceType.BUG_REPORT.value: 4,
    EvidenceType.TEST_ASSERTION.value: 5,
    EvidenceType.IMPLEMENTATION_VERSION.value: 6,
    EvidenceType.OBSERVATION.value: 6,
    EvidenceType.MODEL_INFERENCE.value: 7,
}

_RANGE_RE = re.compile(
    r"((?:\b[A-Za-z_]\w*\b\s*){0,4})\[\s*(-?\d+)\s*,\s*(-?\d+)\s*(\]|\))"
)
_ASSERT_RE = re.compile(
    r"([A-Za-z_]\w*)\s*\(((?:[^()]|\([^()]*\))*)\)\s*(?:==|->|returns?)\s*(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?(?=[,\s;.)\]]|$)|true\b|false\b|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')"
)
_CALL_SUBJECT_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_GENERIC_SUBJECT_TOKENS = {
    "if", "for", "while", "switch", "return", "sizeof", "alignof", "static_cast",
    "std", "throw", "throws", "returns", "empty", "range", "domain", "valid",
}
_NEGATION_WORDS_PATTERN = (
    r"\b(?:"
    r"not|never|no|none|without|cannot|can['\u2019]t|"
    r"(?:wo|do|does|did|is|are|was|were|could|should|would|must|need|has|have)n['\u2019]t|"
    r"(?:does|do|did|must|should|would|could|is|are|was|were)\s+not"
    r")\b"
)
_CLAUSE_NEGATION_RE = re.compile(
    rf"(?:^|[:,;.])\s*[^:,;.]{{0,80}}{_NEGATION_WORDS_PATTERN}(?:\s+\w+){{0,4}}\s*$"
)
_CLAUSE_ANY_NEGATION_RE = re.compile(_NEGATION_WORDS_PATTERN)


@dataclass(frozen=True)
class ClaimSignature:
    node_id: str
    node_type: str
    source: str
    validation_state: str
    origin: str
    subject: str
    spec_id: str
    intervals: tuple[tuple[str, int, int], ...]
    tags: frozenset[str]
    assertions: tuple[tuple[str, str, str], ...]


_DOMAIN_CONTEXT_WORDS = {
    "in", "within", "range", "domain", "interval", "bounds", "between", "from", "valid", "clamp", "satisfy",
}


def _normalize_assert_args(raw_args: str) -> str:
    """Normalize whitespace OUTSIDE string/char literals while preserving spaces inside quotes."""
    out: list[str] = []
    i = 0
    n = len(raw_args)
    while i < n:
        ch = raw_args[i]
        if ch in {'"', "'"}:
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = raw_args[i]
                out.append(c)
                i += 1
                if c == "\\" and i < n:
                    out.append(raw_args[i])
                    i += 1
                    continue
                if c == quote:
                    break
            continue
        if not ch.isspace():
            out.append(ch)
        i += 1
    return "".join(out)


def _assertion_values_differ(exp_a: str, exp_b: str) -> bool:
    if exp_a == exp_b:
        return False
    try:
        fa = float(exp_a)
        fb = float(exp_b)
        if math.isfinite(fa) and math.isfinite(fb):
            return not math.isclose(fa, fb, rel_tol=1e-12, abs_tol=1e-12)
    except ValueError:
        pass
    return True


def _extract_subject(node: dict[str, Any], assertions: list[tuple[str, str, str]]) -> tuple[str, str]:
    """Identify the specification_id and case-sensitive C++ function/symbol subject."""
    raw_meta = node.get("metadata")
    metadata: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
    spec_id = str(node.get("specification_id") or metadata.get("specification_id") or "").strip()
    explicit_subject = str(
        node.get("function_name")
        or metadata.get("function_name")
        or metadata.get("subject")
        or ""
    ).strip()
    if explicit_subject:
        return explicit_subject, spec_id
    if assertions:
        return assertions[0][0], spec_id
    content = str(node.get("content", ""))
    for match in _CALL_SUBJECT_RE.finditer(content):
        if match.start() >= 2 and content[match.start() - 2:match.start()] == "::":
            continue
        cand = match.group(1)
        if cand.casefold() not in _GENERIC_SUBJECT_TOKENS:
            return cand, spec_id
    return "", spec_id


_GENERIC_DOMAIN_LABELS = {
    "domain", "inputs", "input", "range", "bounds", "value", "values",
    "number", "numbers", "element", "elements", "item", "items",
    "be", "is", "are", "was", "were", "lie", "lies", "fall", "falls", "stay", "stays",
    "in", "within", "on", "of", "for", "with", "parameter", "param", "variable", "arg", "argument", "field",
    "must", "between", "from", "to", "integers", "int", "integer", "and", "or", "the", "a", "an",
}


def extract_claim_signature(node: dict[str, Any]) -> ClaimSignature:
    raw_content = str(node.get("content", ""))
    text = raw_content.casefold()
    intervals: list[tuple[str, int, int]] = []
    for m in _RANGE_RE.finditer(text):
        prefix_tokens = re.findall(r"[A-Za-z_]\w*", m.group(1) or "")
        low_tokens = [t.casefold() for t in prefix_tokens]
        # Ignore array literals / subscripts unless preceded by an explicit domain/range cue.
        if not any(t in _DOMAIN_CONTEXT_WORDS for t in low_tokens):
            continue
        param_label = "_domain"
        for tok in reversed(prefix_tokens):
            t_low = tok.casefold()
            if t_low not in _GENERIC_DOMAIN_LABELS:
                param_label = t_low
                break
        high_val = int(m.group(3)) - (1 if m.group(4) == ")" else 0)
        intervals.append((param_label, int(m.group(2)), high_val))

    tags: set[str] = set()
    tag_patterns = {
        "empty_zero": r"\bempty\b[^.;:]{0,35}\b(?:returns?\s+(?:0|zero))\b",
        "empty_negative_one": r"\bempty\b[^.;:]{0,35}\b(?:returns?\s+-1)\b",
        "empty_throw": r"\bempty\b[^.;:]{0,35}\b(?:throws?|exceptions?|invalid_argument)\b",
        "empty_invalid": r"\bempty\b[^.;:]{0,35}\b(?:invalid|forbidden|non[- ]?empty)\b",
        "case_sensitive": r"\bcase[- ]sensitive\b",
        "case_insensitive": r"\bcase[- ]insensitive\b",
        "strict_increasing": r"\bstrictly increasing\b",
        "nondecreasing": r"\bnon[- ]?decreasing\b",
        "duplicates_preserve": r"\b(?:preserve|keep|include)s?\s+duplicates?\b",
        "duplicates_reject": (
            r"\b(?:remove|deduplicate|reject)s?\s+duplicates?\b"
            r"|\bdeduplicates?\b"
            r"|\b(?:no|without)\s+duplicates?\b"
            r"|\bmust\s+not\s+(?:contain|have|allow)\s+duplicates?\b"
            r"|\bmust\s+be\s+(?:distinct|unique)\b"
        ),
        "negative_allowed": r"\bnegative\s+(?:values?|numbers?|inputs?)\s+(?:are\s+)?(?:valid|allowed|supported)\b",
        "nonnegative_only": (
            r"\bnon[- ]?negative\s+only\b|\bmust\s+be\s*>=\s*0\b|\binputs?\s+in\s+\[0\s*,"
            r"|\bnegative\s+(?:values?|numbers?|inputs?)\s+(?:are\s+)?(?:not\s+(?:valid|allowed|supported|permitted)|disallowed|rejected|forbidden)\b"
        ),
        "floor_div": r"\bfloor\s+division\b|\btoward\s+negative\s+infinity\b",
        "trunc_div": r"\btruncat(?:e|ing)\s+toward\s+zero\b",
        "no_throw": (
            r"\bnever\s+throws?\b|\bno\s+exceptions?\b"
            r"|\b(?:does|do|must|will|shall)\s+not\s+throw(?:\s+(?:an?\s+)?(?:std::\w+|exceptions?))?\b"
        ),
        "throws": r"\bthrows?\s+(?:an?\s+)?(?:std::|exceptions?|invalid_argument|out_of_range)\b",
    }
    negated_flip = {
        "case_sensitive": "case_insensitive",
        "case_insensitive": "case_sensitive",
        "throws": "no_throw",
        "empty_throw": "no_throw",
        "no_throw": "throws",
        "duplicates_preserve": "duplicates_reject",
        "duplicates_reject": "duplicates_preserve",
        "negative_allowed": "nonnegative_only",
        "nonnegative_only": "negative_allowed",
    }
    self_negated_tags = {"duplicates_reject", "no_throw", "nonnegative_only"}
    for tag, pattern in tag_patterns.items():
        for m_tag in re.finditer(pattern, text):
            prefix = text[max(0, m_tag.start() - 60):m_tag.start()]
            # Check negation in the immediate preceding phrase ONLY (never trigger on "not only"/"not just" or self-negating patterns).
            local_prefix = re.split(r"[:,;.]|\b(?:and|but|while|whereas)\b", prefix)[-1]
            # Strip non-negating intensifiers like "not only" / "not just" / "not merely" before negation check.
            cleaned_prefix = re.sub(r"\bnot\s+(?:only|just|merely)\b", "", local_prefix)
            span_has_negation = (
                tag not in self_negated_tags
                and bool(_CLAUSE_ANY_NEGATION_RE.search(m_tag.group(0)))
            )
            is_negated = bool(
                _CLAUSE_NEGATION_RE.search(cleaned_prefix)
                or _CLAUSE_ANY_NEGATION_RE.search(cleaned_prefix)
                or span_has_negation
            )
            if is_negated:
                flipped = negated_flip.get(tag)
                if flipped:
                    tags.add(flipped)
                continue
            tags.add(tag)
            break

    assertions: list[tuple[str, str, str]] = []
    for match in _ASSERT_RE.finditer(raw_content):
        fn_name = match.group(1)
        args = _normalize_assert_args(match.group(2))
        expected = match.group(3).strip()
        assertions.append((fn_name, args, expected))

    subject, spec_id = _extract_subject(node, assertions)
    return ClaimSignature(
        node_id=str(node.get("node_id") or node.get("id") or ""),
        node_type=str(node.get("node_type", "")),
        source=str(node.get("source", "")),
        validation_state=str(node.get("validation_state", "UNVERIFIED")),
        origin=str(node.get("origin", "user")),
        subject=subject,
        spec_id=spec_id,
        intervals=tuple(intervals),
        tags=frozenset(tags),
        assertions=tuple(assertions),
    )


def _classify_subject_scope(sig_a: ClaimSignature, sig_b: ClaimSignature) -> str:
    """Classify scope relationship as COMPATIBLE, INCOMPATIBLE, or UNKNOWN_SCOPE."""
    if sig_a.spec_id and sig_b.spec_id:
        if sig_a.spec_id != sig_b.spec_id:
            return "INCOMPATIBLE"
    elif bool(sig_a.spec_id) != bool(sig_b.spec_id):
        return "UNKNOWN_SCOPE"

    if sig_a.subject and sig_b.subject:
        if sig_a.subject != sig_b.subject:
            return "INCOMPATIBLE"
    elif bool(sig_a.subject) != bool(sig_b.subject):
        return "UNKNOWN_SCOPE"

    if (sig_a.spec_id and sig_b.spec_id) or (sig_a.subject and sig_b.subject):
        return "COMPATIBLE"
    return "UNKNOWN_SCOPE"


def _compatible_subjects(sig_a: ClaimSignature, sig_b: ClaimSignature) -> bool:
    """Return True only when both claims share an established specification or symbol scope."""
    return _classify_subject_scope(sig_a, sig_b) == "COMPATIBLE"


def _authority_conflict_resolution(a: dict[str, Any], b: dict[str, Any], edge_validated: bool) -> tuple[str, set[str]]:
    """Preserve validated high-authority provenance when attacked only by an unverified hypothesis."""
    tier_a = AUTHORITY_TIER.get(str(a.get("node_type", "")), 7)
    tier_b = AUTHORITY_TIER.get(str(b.get("node_type", "")), 7)
    val_a = str(a.get("validation_state", "UNVERIFIED")) == "VALIDATED"
    val_b = str(b.get("validation_state", "UNVERIFIED")) == "VALIDATED"
    id_a = str(a.get("node_id") or a.get("id") or "")
    id_b = str(b.get("node_id") or b.get("id") or "")

    # An unverified low-authority claim cannot downgrade a validated high-authority contract/requirement.
    if not edge_validated:
        if val_a and tier_a <= 3 and (not val_b or tier_b == 7):
            return "HIGH_AUTHORITY_PRESERVED_LOW_REJECTED", {id_b} if id_b else set()
        if val_b and tier_b <= 3 and (not val_a or tier_a == 7):
            return "HIGH_AUTHORITY_PRESERVED_LOW_REJECTED", {id_a} if id_a else set()
    return "REQUIRES_HUMAN_DECISION", {nid for nid in (id_a, id_b) if nid}


def detect_claim_contradictions(
    nodes: Iterable[dict[str, Any]],
    relationships: Iterable[dict[str, Any]] = (),
    *,
    unscoped_out: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Detect explicit graph conflict edges and subject-scoped structural/semantic claim conflicts.

    Pairs with UNKNOWN_SCOPE are never treated as blocking conflicts or used to downgrade
    validated evidence; when `unscoped_out` is provided they are surfaced as non-blocking
    potential disagreements requiring explicit subject/specification identification.
    """
    node_list = list(nodes)
    node_map = {str(item.get("node_id") or item.get("id")): item for item in node_list}
    conflicts: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str, str]] = set()

    for edge in relationships:
        rel_type = str(edge.get("relationship_type", ""))
        if rel_type in {RelationType.CONTRADICTS.value, RelationType.INVALIDATES.value}:
            src = str(edge.get("source_node", ""))
            dst = str(edge.get("target_node", ""))
            a = node_map.get(src, {})
            b = node_map.get(dst, {})
            key = (min(src, dst), max(src, dst), rel_type)
            seen_pairs.add(key)
            edge_val = str(edge.get("validation_state", "UNVERIFIED"))
            res_status, downgraded = _authority_conflict_resolution(a, b, edge_val == "VALIDATED")
            conflicts.append({
                "kind": "EXPLICIT_GRAPH_EDGE",
                "relationship_type": rel_type,
                "relationship_id": edge.get("relationship_id") or edge.get("id"),
                "validation_state": edge_val,
                "effective_conflict": edge_val == "VALIDATED",
                "source_node": src,
                "target_node": dst,
                "source_content": a.get("content"),
                "target_content": b.get("content"),
                "source_provenance": a.get("source"),
                "target_provenance": b.get("source"),
                "source_authority_tier": AUTHORITY_TIER.get(str(a.get("node_type")), 7),
                "target_authority_tier": AUTHORITY_TIER.get(str(b.get("node_type")), 7),
                "downgraded_nodes": sorted(downgraded),
                "justification": edge.get("justification", ""),
                "resolution_status": res_status,
            })

    signatures = [extract_claim_signature(item) for item in node_list]
    incompatible_tag_pairs = [
        ("empty_zero", "empty_negative_one", "Empty-input return value mismatch (0 vs -1)"),
        ("empty_zero", "empty_throw", "Empty-input handling mismatch (return 0 vs throw)"),
        ("empty_zero", "empty_invalid", "Empty-input validity mismatch (returns 0 vs forbidden)"),
        ("empty_throw", "empty_negative_one", "Empty-input handling mismatch (throw vs return -1)"),
        ("case_sensitive", "case_insensitive", "Case sensitivity contradiction"),
        ("strict_increasing", "nondecreasing", "Ordering strictness contradiction"),
        ("duplicates_preserve", "duplicates_reject", "Duplicate element handling contradiction"),
        ("negative_allowed", "nonnegative_only", "Negative value domain contradiction"),
        ("floor_div", "trunc_div", "Division rounding contradiction"),
        ("no_throw", "throws", "Exception contract contradiction"),
    ]

    seen_unscoped_pairs: set[tuple[str, str, str]] = set()
    for i, sig_a in enumerate(signatures):
        for sig_b in signatures[i + 1:]:
            if not sig_a.node_id or not sig_b.node_id:
                continue
            scope_relation = _classify_subject_scope(sig_a, sig_b)
            if scope_relation == "INCOMPATIBLE":
                continue
            pair_key = (min(sig_a.node_id, sig_b.node_id), max(sig_a.node_id, sig_b.node_id))
            reason: str | None = None
            conflict_kind: str | None = None

            for left_tag, right_tag, message in incompatible_tag_pairs:
                if (left_tag in sig_a.tags and right_tag in sig_b.tags) or (
                    right_tag in sig_a.tags and left_tag in sig_b.tags
                ):
                    reason = message
                    conflict_kind = "STRUCTURAL_CLAIM_CONFLICT"
                    break

            if reason is None and sig_a.intervals and sig_b.intervals:
                for label_a, low_a, high_a in sig_a.intervals:
                    for label_b, low_b, high_b in sig_b.intervals:
                        if label_a != label_b:
                            continue
                        if low_a <= high_a and low_b <= high_b and (high_a < low_b or high_b < low_a):
                            reason = f"Disjoint declared intervals on '{label_a}': [{low_a}, {high_a}] vs [{low_b}, {high_b}]"
                            conflict_kind = "DOMAIN_INTERVAL_CONFLICT"
                            break
                    if reason:
                        break

            if reason is None and sig_a.assertions and sig_b.assertions:
                for fn_a, args_a, exp_a in sig_a.assertions:
                    for fn_b, args_b, exp_b in sig_b.assertions:
                        if fn_a == fn_b and args_a == args_b and _assertion_values_differ(exp_a, exp_b):
                            reason = f"Conflicting expected outputs for {fn_a}({args_a}): {exp_a} vs {exp_b}"
                            conflict_kind = "ORACLE_ASSERTION_MISMATCH"
                            break
                    if reason:
                        break

            if reason:
                node_a = node_map[sig_a.node_id]
                node_b = node_map[sig_b.node_id]
                if scope_relation == "UNKNOWN_SCOPE":
                    if unscoped_out is not None and (*pair_key, str(conflict_kind)) not in seen_unscoped_pairs:
                        seen_unscoped_pairs.add((*pair_key, str(conflict_kind)))
                        unscoped_out.append({
                            "kind": "UNSCOPED_POTENTIAL_DISAGREEMENT",
                            "underlying_pattern": conflict_kind,
                            "relationship_type": "UNSCOPED_DISAGREEMENT",
                            "validation_state": "REQUIRES_SUBJECT_IDENTIFICATION",
                            "effective_conflict": False,
                            "source_node": sig_a.node_id,
                            "target_node": sig_b.node_id,
                            "source_spec_id": sig_a.spec_id or None,
                            "target_spec_id": sig_b.spec_id or None,
                            "source_subject": sig_a.subject or None,
                            "target_subject": sig_b.subject or None,
                            "source_content": node_a.get("content"),
                            "target_content": node_b.get("content"),
                            "downgraded_nodes": [],
                            "justification": (
                                f"Potential disagreement ({reason}) involves evidence lacking matching "
                                "specification_id or function/symbol scope; validated evidence is preserved "
                                "until scope identity is confirmed."
                            ),
                            "resolution_status": "UNSCOPED_POTENTIAL_DISAGREEMENT",
                        })
                    continue

                if (*pair_key, str(conflict_kind)) not in seen_pairs:
                    seen_pairs.add((*pair_key, str(conflict_kind)))
                    res_status, downgraded = _authority_conflict_resolution(node_a, node_b, False)
                    conflicts.append({
                        "kind": conflict_kind,
                        "relationship_type": "CONTRADICTS_INFERRED",
                        "validation_state": "DETECTED_BY_ORACLETRUST",
                        "effective_conflict": res_status != "HIGH_AUTHORITY_PRESERVED_LOW_REJECTED",
                        "source_node": sig_a.node_id,
                        "target_node": sig_b.node_id,
                        "subject_scope": sig_a.subject or sig_b.subject or None,
                        "specification_id": sig_a.spec_id or sig_b.spec_id or None,
                        "source_content": node_a.get("content"),
                        "target_content": node_b.get("content"),
                        "source_provenance": sig_a.source,
                        "target_provenance": sig_b.source,
                        "source_authority_tier": AUTHORITY_TIER.get(sig_a.node_type, 7),
                        "target_authority_tier": AUTHORITY_TIER.get(sig_b.node_type, 7),
                        "downgraded_nodes": sorted(downgraded),
                        "justification": reason,
                        "resolution_status": res_status,
                    })

    return conflicts


def analyze_provenance_graph(
    nodes: Iterable[dict[str, Any]],
    relationships: Iterable[dict[str, Any]],
) -> dict[str, Any]:
    """Contextual evidence classification preserving validated authority while surfacing conflicts."""
    node_list = list(nodes)
    rel_list = list(relationships)
    node_map = {str(n.get("node_id") or n.get("id")): n for n in node_list}

    incoming: dict[str, list[dict[str, Any]]] = {nid: [] for nid in node_map}
    outgoing: dict[str, list[dict[str, Any]]] = {nid: [] for nid in node_map}
    for rel in rel_list:
        src = str(rel.get("source_node", ""))
        dst = str(rel.get("target_node", ""))
        if src in outgoing:
            outgoing[src].append(rel)
        if dst in incoming:
            incoming[dst].append(rel)

    # Transitive INVALIDATES / STALE propagation across DERIVED_FROM and REFINES edges.
    transitively_stale: set[str] = {
        nid for nid, n in node_map.items() if str(n.get("validation_state", "")).upper() == "STALE"
    }
    queue: deque[str] = deque(transitively_stale)
    for rel in rel_list:
        if rel.get("relationship_type") == RelationType.INVALIDATES.value and rel.get("validation_state") == "VALIDATED":
            dst = str(rel.get("target_node", ""))
            if dst in node_map and dst not in transitively_stale:
                transitively_stale.add(dst)
                queue.append(dst)
    while queue:
        current = queue.popleft()
        cur_type = str((node_map.get(current) or {}).get("node_type") or "")
        cur_tier = AUTHORITY_TIER.get(cur_type, 7)
        for rel in outgoing.get(current, []):
            if rel.get("validation_state") != "VALIDATED":
                continue
            rtype = rel.get("relationship_type")
            nxt = str(rel.get("target_node", ""))
            if nxt not in node_map or nxt in transitively_stale:
                continue
            if rtype == RelationType.REFINES.value:
                transitively_stale.add(nxt)
                queue.append(nxt)
            elif rtype == RelationType.DERIVED_FROM.value:
                nxt_type = str(node_map[nxt].get("node_type") or "")
                nxt_tier = AUTHORITY_TIER.get(nxt_type, 7)
                # Never taint a higher-authority specification/contract root when a child derivative turns stale.
                if nxt_tier >= cur_tier and nxt_type not in {
                    EvidenceType.CONTRACT.value,
                    EvidenceType.REQUIREMENT.value,
                    EvidenceType.DOCUMENTATION.value,
                    EvidenceType.REFERENCE_BEHAVIOUR.value,
                }:
                    transitively_stale.add(nxt)
                    queue.append(nxt)
        for rel in incoming.get(current, []):
            if rel.get("validation_state") != "VALIDATED":
                continue
            if rel.get("relationship_type") in {RelationType.DERIVED_FROM.value, RelationType.REFINES.value}:
                dependent = str(rel.get("source_node", ""))
                if dependent in node_map and dependent not in transitively_stale:
                    transitively_stale.add(dependent)
                    queue.append(dependent)

    validated_roots: set[str] = {
        nid for nid, n in node_map.items()
        if str(n.get("validation_state", "")) == "VALIDATED"
        and str(n.get("node_type", "")) in {
            EvidenceType.CONTRACT.value,
            EvidenceType.REQUIREMENT.value,
            EvidenceType.DOCUMENTATION.value,
            EvidenceType.REFERENCE_BEHAVIOUR.value,
        }
        and nid not in transitively_stale
    }
    # Validated roots support targets via validated SUPPORTS/REFINES chains (matching oracletrust.classify_evidence).
    supported_via_chain: set[str] = set()
    support_queue: deque[str] = deque(validated_roots)
    while support_queue:
        cur = support_queue.popleft()
        for rel in outgoing.get(cur, []):
            if rel.get("validation_state") == "VALIDATED" and rel.get("relationship_type") in {
                RelationType.SUPPORTS.value,
                RelationType.REFINES.value,
            }:
                nxt = str(rel.get("target_node", ""))
                if nxt in node_map and nxt not in transitively_stale and nxt not in supported_via_chain:
                    if node_map[nxt].get("validation_state") == "VALIDATED":
                        supported_via_chain.add(nxt)
                        support_queue.append(nxt)

    unscoped_disagreements: list[dict[str, Any]] = []
    all_conflicts = detect_claim_contradictions(node_list, rel_list, unscoped_out=unscoped_disagreements)
    active_conflicts = [
        c for c in all_conflicts
        if str(c.get("source_node")) not in transitively_stale
        and str(c.get("target_node")) not in transitively_stale
    ]
    conflicted_nodes: set[str] = set()
    disagreed_preserved_nodes: set[str] = set()
    blocking_conflicts: list[dict[str, Any]] = []
    for c in active_conflicts:
        is_explicit = c.get("kind") == "EXPLICIT_GRAPH_EDGE"
        if is_explicit and c.get("validation_state") != "VALIDATED":
            continue
        downgraded = {str(nid) for nid in (c.get("downgraded_nodes") or []) if nid}
        conflicted_nodes.update(downgraded)
        if c.get("resolution_status") == "HIGH_AUTHORITY_PRESERVED_LOW_REJECTED":
            for end in (str(c["source_node"]), str(c["target_node"])):
                if end and end not in downgraded:
                    disagreed_preserved_nodes.add(end)
        else:
            blocking_conflicts.append(c)

    classifications: list[dict[str, Any]] = []
    for nid, n in node_map.items():
        node_type = str(n.get("node_type", EvidenceType.OBSERVATION.value))
        origin = str(n.get("origin", "user"))
        val_state = str(n.get("validation_state", "UNVERIFIED"))

        if nid in transitively_stale:
            label = EvidenceClass.STALE.value
        elif nid in conflicted_nodes:
            label = EvidenceClass.CONTRADICTED.value
        elif node_type == EvidenceType.MODEL_INFERENCE.value or origin.casefold() in {"model", "llm", "model_inference"}:
            label = EvidenceClass.INFERRED.value
        elif nid in supported_via_chain and val_state == "VALIDATED":
            label = EvidenceClass.SUPPORTED.value
        elif nid in supported_via_chain:
            label = EvidenceClass.INCONCLUSIVE.value
        else:
            label = EvidenceClass.UNVERIFIED.value

        classifications.append({
            "node_id": nid,
            "node_type": node_type,
            "authority_tier": AUTHORITY_TIER.get(node_type, 7),
            "origin": origin,
            "validation_state": val_state,
            "classification": label,
            "source": n.get("source"),
            "content": n.get("content"),
            "transitively_stale": nid in transitively_stale,
            "has_low_authority_disagreement": nid in disagreed_preserved_nodes,
        })

    return {
        "classifications": classifications,
        "contradictions": active_conflicts,
        "blocking_contradictions": blocking_conflicts,
        "unscoped_potential_disagreements": unscoped_disagreements,
        "stale_superseded_conflicts": [c for c in all_conflicts if c not in active_conflicts],
        "supported_ids": [c["node_id"] for c in classifications if c["classification"] == EvidenceClass.SUPPORTED.value],
        "unresolved_count": sum(
            c["classification"] in {
                EvidenceClass.UNVERIFIED.value,
                EvidenceClass.INCONCLUSIVE.value,
                EvidenceClass.INFERRED.value,
                EvidenceClass.STALE.value,
            }
            for c in classifications
        ),
        "has_conflicts": bool(blocking_conflicts),
        "has_any_disagreements": bool(active_conflicts),
    }


def _confirmed_ambiguity_map(spec: dict[str, Any]) -> dict[str, str]:
    """Map resolved ambiguity identifiers/topics cleanly to individual human decisions."""
    resolved: dict[str, str] = {}
    for entry in spec.get("user_confirmed_decisions") or []:
        if isinstance(entry, dict):
            key = str(entry.get("ambiguity_id") or "").strip().casefold()
            decision = str(entry.get("decision") or "").strip()
            if key and decision:
                resolved[key] = decision
        elif isinstance(entry, str) and entry.strip():
            text = entry.strip()
            if ":" in text:
                prefix, decision = text.split(":", 1)
                resolved[prefix.strip().casefold()] = decision.strip()
            else:
                resolved[text.casefold()] = text
    return resolved


def generate_counterfactual_challenges(
    spec: dict[str, Any],
    evidence_nodes: Iterable[dict[str, Any]] = (),
    relationships: Iterable[dict[str, Any]] = (),
) -> dict[str, Any]:
    """Generate concrete discriminating inputs; cite only specification- & function-scoped validated evidence."""
    description = " ".join([
        str(spec.get("description", "")),
        str(spec.get("output_contract") or ""),
        " ".join(str(x) for x in (spec.get("ambiguity_items") or [])),
        " ".join(str(x) for x in (spec.get("preconditions") or [])),
    ]).casefold()
    param_types = [str(p).casefold() for p in (spec.get("parameter_types") or [])]
    target_spec_id = str(spec.get("specification_id") or "").strip()
    fn_name_raw = str(spec.get("function_name") or "").strip()
    fn_name = fn_name_raw or "target_fn"
    nodes = list(evidence_nodes)
    rel_list = list(relationships)
    resolved_map = _confirmed_ambiguity_map(spec)

    # Track validated support and active contradiction/invalidation edges among scoped nodes.
    scoped_ids: set[str] = set()
    for n in nodes:
        nid = str(n.get("node_id") or n.get("id") or "").strip()
        if not nid:
            continue
        raw_meta = n.get("metadata")
        meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
        ev_spec = str(n.get("specification_id") or meta.get("specification_id") or "").strip()
        if target_spec_id and ev_spec != target_spec_id:
            continue
        if fn_name_raw:
            ev_fn = str(n.get("function_name") or meta.get("function_name") or "").strip()
            if not ev_fn or ev_fn != fn_name_raw:
                continue
        scoped_ids.add(nid)

    scoped_edges = [
        rel for rel in rel_list
        if str(rel.get("source_node", "")) in scoped_ids and str(rel.get("target_node", "")) in scoped_ids
    ]
    explicitly_supported_targets = {
        str(rel.get("target_node", ""))
        for rel in scoped_edges
        if rel.get("validation_state") == "VALIDATED"
        and rel.get("relationship_type") in {RelationType.SUPPORTS.value, RelationType.REFINES.value}
    }
    contradicted_targets = {
        str(rel.get("target_node", ""))
        for rel in scoped_edges
        if rel.get("validation_state") == "VALIDATED"
        and rel.get("relationship_type") in {RelationType.INVALIDATES.value, RelationType.CONTRADICTS.value}
    }
    support_edges_by_target: dict[str, list[dict[str, Any]]] = {}
    for rel in scoped_edges:
        if (
            rel.get("validation_state") == "VALIDATED"
            and rel.get("relationship_type") in {RelationType.SUPPORTS.value, RelationType.REFINES.value}
        ):
            support_edges_by_target.setdefault(str(rel.get("target_node", "")), []).append(rel)

    _NEGATION_PREFIX_RE = r"\b(?:not|never|no|without|instead\s+of|rather\s+than|must\s+not|do\s+not|does\s+not|cannot)\b[^.,;]{0,28}"

    def _is_trustworthy_for_support(n: dict[str, Any]) -> bool:
        nid = str(n.get("node_id") or n.get("id") or "").strip()
        if not nid or nid not in scoped_ids or nid in contradicted_targets:
            return False
        val_state = str(n.get("validation_state", "UNVERIFIED")).upper()
        node_type = str(n.get("node_type", "")).upper()
        origin = str(n.get("origin", "")).casefold()
        classification = str(n.get("classification", "")).upper()
        if val_state != "VALIDATED":
            return False
        if bool(n.get("transitively_stale")) or classification in {
            EvidenceClass.STALE.value,
            EvidenceClass.INFERRED.value,
            EvidenceClass.UNVERIFIED.value,
            EvidenceClass.CONTRADICTED.value,
            EvidenceClass.INCONCLUSIVE.value,
        }:
            return False
        if node_type == EvidenceType.MODEL_INFERENCE.value or origin in {"model", "llm", "model_inference"}:
            return False
        # Require an explicit validated incoming support/refinement edge; bare authority nodes
        # or nodes only acting as sources cannot independently certify a specific interpretation.
        if nid not in explicitly_supported_targets:
            return False
        return True

    def _has_affirmative_kw(text: str, keywords: tuple[str, ...]) -> bool:
        for kw in keywords:
            pat = rf"\b{re.escape(kw)}\b" if kw.replace("_", "").replace(" ", "").isalnum() else re.escape(kw)
            if not re.search(pat, text):
                continue
            neg_pat = _NEGATION_PREFIX_RE + pat
            if re.search(neg_pat, text):
                continue
            return True
        return False

    def matching_evidence(
        interpretation_id: str,
        positive_keywords: tuple[str, ...],
        competing_keywords: tuple[str, ...] = (),
    ) -> list[str]:
        matched: list[str] = []
        for n in nodes:
            if not _is_trustworthy_for_support(n):
                continue
            nid = str(n.get("node_id") or n.get("id") or "").strip()
            raw_meta_2 = n.get("metadata")
            meta: dict[str, Any] = raw_meta_2 if isinstance(raw_meta_2, dict) else {}
            edges_for_node = support_edges_by_target.get(nid, [])
            explicit_interp = str(meta.get("interpretation") or "").strip().casefold()
            edge_interps = {
                str((e_meta if isinstance((e_meta := e.get("metadata")), dict) else {}).get("interpretation") or e.get("interpretation") or "").strip().casefold()
                for e in edges_for_node
            } - {""}

            # 1. Explicit graph/structured interpretation binding wins over keyword matching.
            if explicit_interp or edge_interps:
                if explicit_interp == interpretation_id.casefold() or interpretation_id.casefold() in edge_interps:
                    matched.append(nid)
                continue

            # 2. Retrieve candidate via keywords, require relationship alignment (justification/content),
            #    and strictly reject negated terms or competing unresolved clauses in the same node.
            txt = str(n.get("content", "")).casefold()
            edge_just = " ".join(str(e.get("justification") or "") for e in edges_for_node).casefold()
            combined = f"{txt} ; {edge_just}"
            if _has_affirmative_kw(combined, positive_keywords):
                if competing_keywords and _has_affirmative_kw(combined, competing_keywords):
                    # Ambiguous single claim naming multiple competing interpretations without resolving -> exclude.
                    continue
                matched.append(nid)
        return matched

    challenges: list[dict[str, Any]] = []

    def _resolution_for(challenge_id: str, dimension: str, fallback_text: str = "") -> str | None:
        for candidate_key in (challenge_id.casefold(), dimension.casefold(), fallback_text.casefold()):
            if candidate_key and candidate_key in resolved_map:
                return resolved_map[candidate_key]
        return None

    def _has_desc_word(words: tuple[str, ...]) -> bool:
        return any(bool(re.search(rf"\b{re.escape(w)}\b", description)) for w in words)

    def _is_scalar_int_param(p: str) -> bool:
        return "vector" not in p and any(t in p for t in ("int", "long", "short", "size_t"))

    def _is_int_container_or_scalar(p: str) -> bool:
        return any(t in p for t in ("int", "long", "short", "size_t"))

    has_vector_or_str = any("vector" in p or "string" in p for p in param_types)
    if has_vector_or_str or _has_desc_word(("empty", "array", "vector", "string")):
        sample_args = ["[]" if "vector" in p else '""' if "string" in p else "0" for p in param_types] or ["[]"]
        res = _resolution_for("CF-EMPTY-INPUT", "empty_container_behavior", "empty")
        challenges.append({
            "challenge_id": "CF-EMPTY-INPUT",
            "dimension": "empty_container_behavior",
            "discriminating_input": f"{fn_name}({', '.join(sample_args)})",
            "candidate_interpretations": [
                {"interpretation": "Return neutral/zero value (e.g. 0 or false)",
                 "supporting_evidence_ids": matching_evidence("return_zero", ("returns 0", "return 0", "zero", "false", "neutral"), ("throw", "exception", "invalid_argument", "-1", "sentinel"))},
                {"interpretation": "Throw std::invalid_argument / std::out_of_range",
                 "supporting_evidence_ids": matching_evidence("throw_exception", ("throw", "throws", "exception", "invalid_argument", "out_of_range"), ("returns 0", "return 0", "zero", "sentinel"))},
                {"interpretation": "Return sentinel error code (e.g. -1)",
                 "supporting_evidence_ids": matching_evidence("return_sentinel", ("-1", "sentinel"), ("returns 0", "return 0", "throw", "exception"))},
            ],
            "authoritative_resolution": res,
            "status": "RESOLVED_BY_REVIEW" if res else "UNRESOLVED_IF_UNSPECIFIED",
        })

    if any(_is_int_container_or_scalar(p) for p in param_types) and _has_desc_word(
        ("negative", "below zero", "signed", "div", "mod", "factorial", "remainder", "modulo")
    ):
        sample_args = [
            "[-7, 1]" if ("vector" in p and _is_int_container_or_scalar(p))
            else "-7" if _is_scalar_int_param(p)
            else "[]" if "vector" in p
            else '""' if "string" in p
            else "0"
            for p in param_types
        ] or ["-7"]
        res = _resolution_for("CF-NEGATIVE-DOMAIN", "negative_input_semantics", "negative")
        challenges.append({
            "challenge_id": "CF-NEGATIVE-DOMAIN",
            "dimension": "negative_input_semantics",
            "discriminating_input": f"{fn_name}({', '.join(sample_args)})",
            "candidate_interpretations": [
                {"interpretation": "Accept negative values and apply signed mathematical rule",
                 "supporting_evidence_ids": matching_evidence("accept_negative", ("negative", "signed", "floor", "abs"), ("non-negative", "nonnegative", "reject", "throw", ">= 0"))},
                {"interpretation": "Reject negative values (precondition violation / throw / 0)",
                 "supporting_evidence_ids": matching_evidence("reject_negative", ("non-negative", "nonnegative", ">= 0", "reject"), ("accept negative", "signed"))},
            ],
            "authoritative_resolution": res,
            "status": "RESOLVED_BY_REVIEW" if res else "UNRESOLVED_IF_UNSPECIFIED",
        })

    if any("vector" in p for p in param_types) or _has_desc_word(("duplicate", "duplicates")):
        sample_args = ["[2, 2, 1]" if "vector" in p else "2" for p in param_types] or ["[2, 2, 1]"]
        res = _resolution_for("CF-DUPLICATES", "duplicate_element_handling", "duplicate")
        challenges.append({
            "challenge_id": "CF-DUPLICATES",
            "dimension": "duplicate_element_handling",
            "discriminating_input": f"{fn_name}({', '.join(sample_args)})",
            "candidate_interpretations": [
                {"interpretation": "Preserve duplicate elements / count all occurrences",
                 "supporting_evidence_ids": matching_evidence("preserve_duplicates", ("preserve", "count", "nondecreasing", "<="), ("unique", "distinct", "deduplicate", "strictly"))},
                {"interpretation": "Deduplicate or fail strict monotonicity check",
                 "supporting_evidence_ids": matching_evidence("deduplicate", ("unique", "distinct", "deduplicate", "strictly"), ("preserve", "nondecreasing"))},
            ],
            "authoritative_resolution": res,
            "status": "RESOLVED_BY_REVIEW" if res else "UNRESOLVED_IF_UNSPECIFIED",
        })

    if any(_is_int_container_or_scalar(p) for p in param_types) and _has_desc_word(
        ("sum", "overflow", "factorial", "fibonacci", "lcm", "square", "product")
    ):
        sample_args = [
            "[2147483647, 1]" if ("vector" in p and _is_int_container_or_scalar(p))
            else "2147483647" if (_is_scalar_int_param(p) and "int" in p and "64" not in p)
            else "1000000000" if _is_scalar_int_param(p)
            else "[]" if "vector" in p
            else '""' if "string" in p
            else "0"
            for p in param_types
        ] or ["2147483647"]
        res = _resolution_for("CF-NUMERIC-OVERFLOW", "signed_overflow_boundary", "overflow")
        challenges.append({
            "challenge_id": "CF-NUMERIC-OVERFLOW",
            "dimension": "signed_overflow_boundary",
            "discriminating_input": f"{fn_name}({', '.join(sample_args)})",
            "candidate_interpretations": [
                {"interpretation": "Domain precondition bounds input so intermediate and final values fit return type",
                 "supporting_evidence_ids": matching_evidence("domain_bounded", ("domain", "range", "bounds", "["), ("long long", "widen", "clamp"))},
                {"interpretation": "Widen intermediate arithmetic to long long / uint64_t or clamp/throw on overflow",
                 "supporting_evidence_ids": matching_evidence("widen_or_guard", ("long long", "overflow", "wide", "widen", "clamp"), ("domain precondition",))},
            ],
            "authoritative_resolution": res,
            "status": "RESOLVED_BY_REVIEW" if res else "UNRESOLVED_IF_UNSPECIFIED",
        })

    ambiguity_items = [str(item) for item in (spec.get("ambiguity_items") or []) if str(item).strip()]
    unresolved_items = [
        item for item in ambiguity_items
        if item.casefold() not in resolved_map
        and not any(
            bool(re.search(rf"(?<![A-Za-z0-9_]){re.escape(item_key)}(?![A-Za-z0-9_])", item.casefold()))
            for item_key in resolved_map
        )
    ]
    unresolved_challenges = [c for c in challenges if c["authoritative_resolution"] is None]
    if spec.get("validation_state") == "VALIDATED" and not ambiguity_items and not unresolved_challenges:
        all_resolved = True
    elif ambiguity_items:
        all_resolved = len(unresolved_items) == 0 and len(unresolved_challenges) == 0
    elif challenges:
        all_resolved = len(unresolved_challenges) == 0
    else:
        all_resolved = spec.get("validation_state") == "VALIDATED"

    return {
        "specification_id": spec.get("specification_id"),
        "specification_status": "RESOLVED_BY_REVIEW" if all_resolved else "UNRESOLVED",
        "unresolved_ambiguities": unresolved_items,
        "challenge_count": len(challenges),
        "challenges": challenges,
        "policy": "Never silently invent intended behaviour; surface discriminating inputs for explicit per-ambiguity resolution.",
    }


def run_fault_contamination_experiment(
    *,
    specification: dict[str, Any],
    buggy_source: str,
    corrected_source: str,
    cases: list[dict[str, Any]],
    independent_contract_reviewed: bool,
    contract_evidence_id: str | None = None,
    timeout_seconds: int = 30,
) -> dict[str, Any]:
    """Compile and execute an unchanged test harness on buggy vs corrected versions in the sandbox."""
    from .testoracle import run_unit_suite

    buggy_hash = hashlib.sha256(buggy_source.encode("utf-8")).hexdigest()
    corrected_hash = hashlib.sha256(corrected_source.encode("utf-8")).hexdigest()
    test_hash = hashlib.sha256(json.dumps(cases, sort_keys=True).encode("utf-8")).hexdigest()

    deadline = time.monotonic() + float(timeout_seconds)
    buggy_run = run_unit_suite(
        specification,
        buggy_source,
        cases,
        timeout_seconds=max(1, math.ceil(timeout_seconds)),
        deadline_monotonic=deadline,
    )
    remaining_corr = deadline - time.monotonic()
    corrected_run: dict[str, Any]
    if remaining_corr <= 0.0:
        corrected_run = {
            "mode": "unit",
            "status": "TIMEOUT",
            "reason": "Fault-contamination experiment budget exhausted before running corrected implementation.",
            "case_results": [],
        }
    else:
        corrected_run = run_unit_suite(
            specification,
            corrected_source,
            cases,
            timeout_seconds=max(1, math.ceil(remaining_corr)),
            deadline_monotonic=deadline,
        )

    def _compile_ok(res: dict[str, Any]) -> bool:
        return res.get("status") not in {"COMPILE_FAILED", "BLOCKED"}

    def _test_outcome(res: dict[str, Any]) -> str:
        if res.get("status") == "PASS":
            return "PASS"
        if res.get("status") in {"FAILED", "FAILED_RUNTIME"}:
            return "FAIL"
        return str(res.get("status", "UNKNOWN"))

    buggy_compile = _compile_ok(buggy_run)
    corrected_compile = _compile_ok(corrected_run)
    test_on_buggy = _test_outcome(buggy_run)
    test_on_corrected = _test_outcome(corrected_run)

    if buggy_run.get("status") == "BLOCKED" or corrected_run.get("status") == "BLOCKED":
        return {
            "status": "BLOCKED",
            "classification": FaultClass.UNVERIFIED.value,
            "rationale": "Sandbox execution is unavailable (fail-closed); neither implementation was executed.",
            "original_implementation_hash": buggy_hash,
            "corrected_implementation_hash": corrected_hash,
            "test_hash": test_hash,
            "specification_id": specification.get("specification_id"),
            "independent_contract_node_id": contract_evidence_id,
            "buggy_execution": buggy_run,
            "corrected_execution": corrected_run,
        }
    if buggy_run.get("status") == "TIMEOUT" or corrected_run.get("status") == "TIMEOUT":
        return {
            "status": "TIMEOUT",
            "classification": FaultClass.UNVERIFIED.value,
            "rationale": "Fault-contamination sandbox evaluation exceeded its wall-clock budget.",
            "original_implementation_hash": buggy_hash,
            "corrected_implementation_hash": corrected_hash,
            "test_hash": test_hash,
            "specification_id": specification.get("specification_id"),
            "independent_contract_node_id": contract_evidence_id,
            "buggy_execution": buggy_run,
            "corrected_execution": corrected_run,
        }

    # Verify that the two versions actually diverge cleanly on the same individual test case assertions
    # rather than crashing or hitting an infrastructure mismatch on unrelated inputs.
    raw_buggy_cases = buggy_run.get("case_results") if isinstance(buggy_run, dict) else None
    raw_corr_cases = corrected_run.get("case_results") if isinstance(corrected_run, dict) else None
    buggy_cases = {
        str(r["case_id"] if r.get("case_id") is not None else f"case_{idx}"): r.get("status")
        for idx, r in enumerate(raw_buggy_cases or [])
        if isinstance(r, dict)
    }
    corr_cases = {
        str(r["case_id"] if r.get("case_id") is not None else f"case_{idx}"): r.get("status")
        for idx, r in enumerate(raw_corr_cases or [])
        if isinstance(r, dict)
    }
    matching_behavioral_diff = any(
        cid in corr_cases
        and buggy_cases[cid] in {"PASS", "FAIL"}
        and corr_cases[cid] in {"PASS", "FAIL"}
        and buggy_cases[cid] != corr_cases[cid]
        for cid in buggy_cases
    )
    exercises_relevant = (
        buggy_compile
        and corrected_compile
        and buggy_run.get("status") != "TIMEOUT"
        and corrected_run.get("status") != "TIMEOUT"
        and matching_behavioral_diff
    )
    decision = classify_fault_contamination(
        buggy_compile=buggy_compile,
        corrected_compile=corrected_compile,
        test_on_buggy=test_on_buggy,
        test_on_corrected=test_on_corrected,
        exercises_relevant_behavior=exercises_relevant,
        independent_contract=independent_contract_reviewed,
    )
    return {
        "status": "COMPLETED",
        "classification": decision.classification.value,
        "rationale": decision.rationale,
        "original_implementation_hash": buggy_hash,
        "corrected_implementation_hash": corrected_hash,
        "test_hash": test_hash,
        "test_on_buggy": test_on_buggy,
        "test_on_corrected": test_on_corrected,
        "exercises_relevant_behavior": exercises_relevant,
        "specification_id": specification.get("specification_id"),
        "independent_contract_node_id": contract_evidence_id if independent_contract_reviewed else None,
        "confidence_limitations": (
            "Classification requires both implementations to compile and diverge on at least one shared evaluated case."
        ),
        "buggy_execution": buggy_run,
        "corrected_execution": corrected_run,
    }
