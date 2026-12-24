"""Modular job verification pipeline, ProofCraft contract binding, acceptance evaluation, and trust boundaries."""
from __future__ import annotations

import hashlib
import hmac
import inspect
import json
import os
import re
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException, Request

from .ast_lock import validate_generated_against_index
from .minimizer import minimize_test_case
from .oracletrust_engine import analyze_provenance_graph
from .receipt import build_proof_receipt, finalize_receipt_digest
from .repair import bounded_repair
from .resources import ResourceUnavailable
from .schemas import ProofCraftRequest, ReceiptStatus, RepairCandidate
from .specification import split_cpp_parameters
from .strataroute import escalate_on_failure, plan_verification
from .testoracle import (
    TestOracleError,
    build_boundary_sanitizer_harness,
    build_unit_harness,
)

ACTION_TO_CANONICAL_CHECK: dict[str, str] = {
    "compile": "compile",
    "static": "static_analysis",
    "unit": "unit_tests",
    "boundary": "boundary_tests",
    "property": "property_tests",
    "differential": "differential_tests",
    "asan": "sanitizer_address",
    "ubsan": "sanitizer_undefined",
    "mutation": "mutation_tests",
    "z3": "proofcraft",
    "minimizer": "counterexample_minimizer",
}

BLOCKING_TOOL_STATUSES = {"BLOCKED", "TIMEOUT"}
ACCEPTED_PASS_STATUSES = {"PASS", "STATIC_PASS", "VERIFIED_FOR_SPECIFIED_PROPERTY"}
ACCEPTED_BEHAVIORAL_STATUSES = {"PASS"}
FAILURE_TOOL_STATUSES = {
    "COMPILE_FAILED",
    "RUN_FAILED",
    "FAILED",
    "FAILED_RUNTIME",
    "SANITIZER_FINDING",
    "CRASH",
    "SIGNATURE_MISMATCH",
    "PARSE_FAILED",
    "COUNTEREXAMPLE_FOUND",
    "INVALID_SPECIFICATION",
    "STATIC_FAIL",
}


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


_CPP_EXPR_TOKEN_RE = re.compile(
    r'"(?:\\.|[^"\\])*"'
    r"|'(?:\\.|[^'\\])*'"
    r"|(?:<<=|>>=|<=|>=|==|!=|&&|\|\||<<|>>|->|::|\+\+|--|[+\-*/%&|^~!<>=]=?)"
    r"|0[xX][0-9A-Fa-f']+(?:[uUlL]+)?|0[bB][01']+(?:[uUlL]+)?"
    r"|[A-Za-z_]\w*|\d[\d']*(?:\.\d[\d']*)?(?:[eE][+-]?\d[\d']*)?(?:[uUlLfF]+)?|\S"
)


def _normalize_token(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip()


def _normalize_expr(value: Any) -> str:
    """Strip C++ comments outside string/char literals and normalize whitespace while preserving literal/identifier case."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    tokens: list[str] = []
    pos = 0
    n = len(raw)
    while pos < n:
        ch = raw[pos]
        if ch.isspace():
            pos += 1
            continue
        if ch in ('"', "'"):
            # Consume complete string/char literal preserving its interior verbatim.
            m = _CPP_EXPR_TOKEN_RE.match(raw, pos)
            if m:
                tokens.append(m.group(0))
                pos = m.end()
                continue
        if raw.startswith("//", pos):
            nl = raw.find("\n", pos)
            pos = n if nl == -1 else nl + 1
            continue
        if raw.startswith("/*", pos):
            end_c = raw.find("*/", pos + 2)
            pos = n if end_c == -1 else end_c + 2
            continue
        m = _CPP_EXPR_TOKEN_RE.match(raw, pos)
        if m:
            tokens.append(m.group(0))
            pos = m.end()
        else:
            tokens.append(raw[pos])
            pos += 1
    return " ".join(tokens) if tokens else ""


def _supports_kwarg(fn: Callable[..., Any], kwarg: str) -> bool:
    try:
        sig = inspect.signature(fn)
        return kwarg in sig.parameters or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        )
    except (TypeError, ValueError):
        return False


def _call_ast_lock(
    ast_lock_fn: Callable[..., dict[str, Any]],
    source: str,
    *,
    specification: dict[str, Any],
    timeout_seconds: int,
) -> dict[str, Any]:
    if _supports_kwarg(ast_lock_fn, "timeout_seconds"):
        return ast_lock_fn(source, specification=specification, timeout_seconds=timeout_seconds)
    return ast_lock_fn(source, specification=specification)


def _safe_env_int(name: str, default: int, *, low: int, high: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError:
        return default
    return max(low, min(high, val))


def enforce_configured_operator_token(request: Request) -> None:
    """Enforce X-VeriSpec-Operator-Token on resource-consuming routes when configured or strict."""
    configured_token = os.getenv("VERISPEC_OPERATOR_TOKEN", "").strip()
    strict_mode = (
        os.getenv("VERISPEC_REQUIRE_OPERATOR_TOKEN", "").strip().lower() in {"1", "true", "yes"}
        or os.getenv("VERISPEC_ENV", "").strip().casefold() == "production"
    )
    if strict_mode and not configured_token:
        raise HTTPException(
            status_code=403,
            detail="VERISPEC_OPERATOR_TOKEN must be configured when strict operator authentication is enabled.",
        )
    if configured_token:
        supplied = request.headers.get("X-VeriSpec-Operator-Token", "").strip()
        if not hmac.compare_digest(supplied.encode("utf-8"), configured_token.encode("utf-8")):
            raise HTTPException(
                status_code=403,
                detail="This operation requires a valid X-VeriSpec-Operator-Token header.",
            )


def enforce_local_review_boundary(request: Request) -> str:
    """Enforce loopback or operator-token-authenticated trust boundary on human review endpoints."""
    configured_token = os.getenv("VERISPEC_OPERATOR_TOKEN", "").strip()
    strict_mode = (
        os.getenv("VERISPEC_REQUIRE_OPERATOR_TOKEN", "").strip().lower() in {"1", "true", "yes"}
        or os.getenv("VERISPEC_ENV", "").strip().casefold() == "production"
    )
    if strict_mode and not configured_token:
        raise HTTPException(
            status_code=403,
            detail="VERISPEC_OPERATOR_TOKEN must be configured when strict operator authentication is enabled.",
        )
    client_host = (request.client.host if request.client else "") or ""
    allowed_hosts = {"127.0.0.1", "::1", "localhost"}
    if os.getenv("VERISPEC_TESTING") == "1":
        allowed_hosts.add("testclient")
    is_loopback = client_host in allowed_hosts
    if configured_token:
        supplied = request.headers.get("X-VeriSpec-Operator-Token", "").strip()
        if not hmac.compare_digest(supplied.encode("utf-8"), configured_token.encode("utf-8")):
            raise HTTPException(
                status_code=403,
                detail="Human review endpoints require a valid X-VeriSpec-Operator-Token header.",
            )
        return "local_operator_token_verified" if is_loopback else "remote_operator_token_verified"
    if not is_loopback:
        raise HTTPException(
            status_code=403,
            detail="Human review endpoints require loopback access or a configured X-VeriSpec-Operator-Token.",
        )
    return "local_operator_loopback_session"


def detect_contract_drift(approved_spec: dict[str, Any], generated_spec: Any) -> list[str]:
    """Detect whether an LLM response silently altered or omitted any approved contract or constraint."""
    gen_dict = generated_spec.model_dump(mode="json") if hasattr(generated_spec, "model_dump") else dict(generated_spec)
    drifts: list[str] = []

    app_fn = _normalize_token(approved_spec.get("function_name"))
    gen_fn = _normalize_token(gen_dict.get("function_name"))
    if app_fn and gen_fn != app_fn:
        drifts.append(f"function_name changed from '{app_fn}' to '{gen_fn or '<none>'}'")

    app_ret = _normalize_token(approved_spec.get("return_type"))
    gen_ret = _normalize_token(gen_dict.get("return_type"))
    if app_ret and gen_ret != app_ret:
        drifts.append(f"return_type changed from '{app_ret}' to '{gen_ret or '<none>'}'")

    app_params = [_normalize_expr(p) for p in (approved_spec.get("parameter_types") or []) if _normalize_expr(p)]
    gen_params = [_normalize_expr(p) for p in (gen_dict.get("parameter_types") or []) if _normalize_expr(p)]
    if app_params and gen_params != app_params:
        drifts.append(f"parameter_types changed from {approved_spec.get('parameter_types')} to {gen_dict.get('parameter_types')}")

    app_iface = _normalize_token(approved_spec.get("interface"))
    gen_iface = _normalize_token(gen_dict.get("interface"))
    if app_iface:
        if not gen_iface:
            drifts.append(f"interface omitted relative to approved '{app_iface}'")
        else:
            m_app = re.search(r"^(.*?)\((.*)\)(.*)$", app_iface)
            m_gen = re.search(r"^(.*?)\((.*)\)(.*)$", gen_iface)
            if m_app and not m_gen:
                drifts.append(f"interface malformed relative to approved '{app_iface}': '{gen_iface}'")
            elif m_app and m_gen:
                a_prefix = _normalize_token(m_app.group(1))
                g_prefix = _normalize_token(m_gen.group(1))
                a_suffix = _normalize_token(m_app.group(3))
                g_suffix = _normalize_token(m_gen.group(3))
                a_list = [_normalize_expr(p) for p in split_cpp_parameters(m_app.group(2))]
                g_list = [_normalize_expr(p) for p in split_cpp_parameters(m_gen.group(2))]
                if a_list != g_list or a_prefix != g_prefix or a_suffix != g_suffix:
                    drifts.append(f"interface altered from '{app_iface}' to '{gen_iface}'")

    prose_scalars = (
        "output_contract",
        "performance_requirements",
    )
    for field in prose_scalars:
        raw_app = _normalize_token(approved_spec.get(field))
        raw_gen = _normalize_token(gen_dict.get(field))
        if field == "output_contract":
            app_val = raw_app.rstrip(". ")
            gen_val = raw_gen.rstrip(". ")
            if " " in app_val:
                app_val = app_val[:1].casefold() + app_val[1:]
            if " " in gen_val:
                gen_val = gen_val[:1].casefold() + gen_val[1:]
        else:
            app_val = raw_app.casefold()
            gen_val = raw_gen.casefold()
        if app_val and gen_val != app_val:
            if not gen_val:
                drifts.append(f"{field} omitted relative to approved specification")
            else:
                drifts.append(f"{field} differs from approved specification ('{approved_spec.get(field)}' vs '{gen_dict.get(field)}')")

    expr_scalars = (
        "input_domain",
        "memory_constraints",
        "time_constraints",
        "complexity_constraints",
        "concurrency_constraints",
    )
    for field in expr_scalars:
        app_val = _normalize_expr(approved_spec.get(field))
        gen_val = _normalize_expr(gen_dict.get(field))
        if app_val and gen_val != app_val:
            if not gen_val:
                drifts.append(f"{field} omitted relative to approved specification")
            else:
                drifts.append(f"{field} differs from approved specification ('{approved_spec.get(field)}' vs '{gen_dict.get(field)}')")

    list_constraints = (
        "preconditions",
        "postconditions",
        "invariants",
        "edge_cases",
        "error_conditions",
        "existing_api_constraints",
        "user_assumptions",
    )
    for field in list_constraints:
        app_set = sorted({_normalize_expr(item) for item in (approved_spec.get(field) or []) if _normalize_expr(item)})
        gen_set = sorted({_normalize_expr(item) for item in (gen_dict.get(field) or []) if _normalize_expr(item)})
        if app_set and gen_set != app_set:
            if not gen_set:
                drifts.append(f"{field} omitted relative to approved specification")
            else:
                drifts.append(f"{field} changed relative to approved specification")

    return drifts


def validate_proofcraft_contract_binding(
    connection: Any,
    payload: ProofCraftRequest,
    spec_obj: dict[str, Any] | None,
) -> tuple[bool, str | None, str | None]:
    """Validate strict specification, function, and exact array-bound bindings on reviewed contracts."""
    specification_id = payload.specification_id
    needs_contract = bool(payload.assumptions or payload.array_bounds)
    contract_id = payload.independent_contract_node_id
    if not contract_id:
        return (not needs_contract), None, None

    row = connection.execute(
        "SELECT node_type,validation_state,origin,content,metadata_json FROM evidence_nodes WHERE id=?",
        (contract_id,),
    ).fetchone()
    if not row:
        raise HTTPException(status_code=422, detail="Reviewed contract evidence node was not found.")

    try:
        metadata = json.loads(row["metadata_json"]) if row["metadata_json"] else {}
    except (json.JSONDecodeError, TypeError) as exc:
        raise HTTPException(status_code=422, detail="Reviewed contract metadata JSON is malformed.") from exc
    if not isinstance(metadata, dict):
        raise HTTPException(status_code=422, detail="Reviewed contract metadata must be a JSON object.")
    review = metadata.get("human_review")
    base_trusted = (
        row["node_type"] == "CONTRACT"
        and row["validation_state"] == "VALIDATED"
        and str(row["origin"] or "").strip().casefold() not in {"model", "llm", "model_inference"}
        and isinstance(review, dict)
        and bool(review.get("reviewer"))
        and bool(review.get("review_note"))
    )

    binding_ok = True
    contract_binding_error: str | None = None

    meta_spec = str(metadata.get("specification_id") or "").strip()
    spec_fn = str((spec_obj or {}).get("function_name") or "").strip()
    meta_fn = str(metadata.get("function_name") or "").strip()

    if not specification_id or not spec_obj:
        binding_ok = False
        contract_binding_error = "Reviewed contract authorization requires an explicit reviewed specification_id."
    elif not meta_spec:
        binding_ok = False
        contract_binding_error = "Reviewed contract metadata is missing required specification_id binding."
    elif meta_spec != specification_id:
        binding_ok = False
        contract_binding_error = "Reviewed contract belongs to a different specification_id."
    elif not spec_fn or not meta_fn:
        binding_ok = False
        contract_binding_error = (
            "Reviewed contract and target specification must both explicitly bind function_name."
        )
    elif meta_fn != spec_fn:
        binding_ok = False
        contract_binding_error = "Reviewed contract targets a different function_name."

    if binding_ok and payload.array_bounds:
        approved_bounds = metadata.get("approved_array_bounds")
        if not isinstance(approved_bounds, dict) or not approved_bounds:
            binding_ok = False
            contract_binding_error = (
                "Reviewed contract must define approved_array_bounds with exact index and length expressions."
            )
        else:
            for arr_name, submitted_bound in payload.array_bounds.items():
                reviewed_bound = approved_bounds.get(arr_name)
                if not isinstance(reviewed_bound, dict):
                    binding_ok = False
                    contract_binding_error = (
                        f"Reviewed contract does not authorize array_bounds for '{arr_name}'."
                    )
                    break
                sub_idx = _normalize_expr(submitted_bound.get("index"))
                sub_len = _normalize_expr(submitted_bound.get("length"))
                rev_idx = _normalize_expr(reviewed_bound.get("index"))
                rev_len = _normalize_expr(reviewed_bound.get("length"))
                if not sub_idx or not sub_len or sub_idx != rev_idx or sub_len != rev_len:
                    binding_ok = False
                    contract_binding_error = (
                        f"Submitted array_bounds for '{arr_name}' ({sub_idx} < {sub_len}) "
                        f"does not match reviewed expressions ({rev_idx} < {rev_len})."
                    )
                    break

    if binding_ok and payload.assumptions:
        approved_assumps = metadata.get("approved_assumptions")
        if isinstance(approved_assumps, list):
            allowed = {_normalize_token(a) for a in approved_assumps if _normalize_token(a)}
            submitted = {_normalize_token(a) for a in payload.assumptions if _normalize_token(a)}
            if not submitted or not submitted.issubset(allowed):
                binding_ok = False
                contract_binding_error = "Reviewed contract does not authorize all submitted assumptions."
        else:
            binding_ok = False
            contract_binding_error = (
                "Reviewed contract must explicitly define an approved_assumptions list to authorize assumptions."
            )

    if not base_trusted and contract_binding_error is None:
        contract_binding_error = "Contract evidence node lacks validated human review."

    if base_trusted:
        conflict_row = connection.execute(
            "SELECT 1 FROM evidence_relationships "
            "WHERE target_node=? AND relationship_type IN ('INVALIDATES', 'CONTRADICTS') "
            "AND validation_state='VALIDATED' LIMIT 1",
            (contract_id,),
        ).fetchone()
        if conflict_row is not None:
            binding_ok = False
            if contract_binding_error is None:
                contract_binding_error = (
                    "Contract evidence node has a validated INVALIDATES or CONTRADICTS relationship."
                )

    assumptions_validated = base_trusted and binding_ok
    norm_assumptions = sorted({_normalize_token(a) for a in payload.assumptions if _normalize_token(a)})
    norm_bounds = {
        k: {"index": _normalize_expr(v.get("index")), "length": _normalize_expr(v.get("length"))}
        for k, v in sorted(payload.array_bounds.items())
    }
    approved_sha = (
        hashlib.sha256(
            json.dumps(
                {
                    "specification_id": specification_id,
                    "function_name": spec_fn,
                    "assumptions": norm_assumptions,
                    "array_bounds": norm_bounds,
                },
                sort_keys=True,
            ).encode("utf-8")
        ).hexdigest()
        if assumptions_validated
        else None
    )
    return assumptions_validated, contract_binding_error, approved_sha


def _escape_sql_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def load_scoped_counterfactual_context(
    connection: Any,
    specification_id: str,
    spec: dict[str, Any],
    selected_ids: list[str] | None,
    *,
    max_scoped_nodes: int = 500,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Load specification- & function-scoped evidence using paginated queries with explicit truncation reporting."""
    spec_fn = str(spec.get("function_name") or "").strip()

    def _row_to_node(row: Any) -> dict[str, Any]:
        try:
            meta = json.loads(row["metadata_json"]) if row["metadata_json"] else {}
        except (json.JSONDecodeError, TypeError):
            meta = {}
        if not isinstance(meta, dict):
            meta = {}
        return {
            "node_id": row["id"],
            "node_type": row["node_type"],
            "content": row["content"],
            "source": row["source"],
            "source_path": row["source_path"],
            "line_reference": row["line_reference"],
            "content_hash": row["content_hash"],
            "version": row["version"],
            "origin": row["origin"],
            "validation_state": row["validation_state"],
            "metadata": meta,
            "specification_id": meta.get("specification_id"),
            "function_name": meta.get("function_name"),
        }

    def _matches_spec_scope(node: dict[str, Any]) -> bool:
        ev_spec = str(node.get("specification_id") or "").strip()
        if ev_spec != specification_id:
            return False
        if spec_fn:
            ev_fn = str(node.get("function_name") or "").strip()
            if not ev_fn or ev_fn != spec_fn:
                return False
        return True

    context_meta: dict[str, Any] = {
        "context_truncated": False,
        "total_matching_nodes": 0,
        "returned_nodes": 0,
        "scanned_rows": 0,
    }

    if selected_ids:
        unique_selected = list(dict.fromkeys(selected_ids))
        placeholders = ",".join("?" for _ in unique_selected)
        rows = connection.execute(
            f"SELECT * FROM evidence_nodes WHERE id IN ({placeholders})",  # noqa: S608
            unique_selected,
        ).fetchall()
        if len(rows) != len(unique_selected):
            raise HTTPException(
                status_code=422,
                detail="One or more selected OracleTrust evidence identifiers no longer exist.",
            )
        row_map = {r["id"]: _row_to_node(r) for r in rows}
        scoped_nodes = [row_map[eid] for eid in unique_selected if eid in row_map]
        for node in scoped_nodes:
            if not _matches_spec_scope(node):
                raise HTTPException(
                    status_code=422,
                    detail=(
                        f"Evidence node {node['node_id']} does not belong strictly to specification "
                        f"'{specification_id}' and function '{spec_fn or 'unspecified'}'."
                    ),
                )
        context_meta["scanned_rows"] = len(rows)
        context_meta["total_matching_nodes"] = len(scoped_nodes)
        context_meta["returned_nodes"] = len(scoped_nodes)
    else:
        # Query directly for matching specification_id substring across all pages (never silently cut off by LIMIT 1000).
        like_pat = f"%{_escape_sql_like(specification_id)}%"
        page_size = 500
        offset = 0
        matched_all: list[dict[str, Any]] = []
        scanned = 0
        while True:
            page = connection.execute(
                "SELECT * FROM evidence_nodes WHERE metadata_json LIKE ? ESCAPE '\\' ORDER BY created_at DESC, id ASC LIMIT ? OFFSET ?",
                (like_pat, page_size, offset),
            ).fetchall()
            if not page:
                break
            scanned += len(page)
            for row in page:
                node = _row_to_node(row)
                if _matches_spec_scope(node):
                    matched_all.append(node)
            if len(page) < page_size:
                break
            offset += page_size
        context_meta["scanned_rows"] = scanned
        context_meta["total_matching_nodes"] = len(matched_all)
        context_meta["context_truncated"] = len(matched_all) > max_scoped_nodes
        scoped_nodes = matched_all[:max_scoped_nodes]
        context_meta["returned_nodes"] = len(scoped_nodes)

    scoped_id_set = {n["node_id"] for n in scoped_nodes}
    scoped_edges: list[dict[str, Any]] = []
    if scoped_id_set:
        placeholders = ",".join("?" for _ in scoped_id_set)
        ids_tuple = tuple(scoped_id_set)
        raw_edges = connection.execute(
            f"SELECT * FROM evidence_relationships WHERE source_node IN ({placeholders}) "
            f"AND target_node IN ({placeholders})",
            (*ids_tuple, *ids_tuple),
        ).fetchall()
        scoped_edges = [
            {
                "relationship_id": e["id"],
                "source_node": e["source_node"],
                "target_node": e["target_node"],
                "relationship_type": e["relationship_type"],
                "justification": e["justification"],
                "validation_state": e["validation_state"],
            }
            for e in raw_edges
        ]

    if scoped_nodes:
        graph = analyze_provenance_graph(scoped_nodes, scoped_edges)
        cls_map = {item["node_id"]: item for item in graph.get("classifications", [])}
        enriched_nodes = [{**n, **cls_map.get(n["node_id"], {})} for n in scoped_nodes]
    else:
        enriched_nodes = []

    return enriched_nodes, scoped_edges, context_meta


def compute_available_tools(
    *,
    isolated: bool,
    has_compiler: bool,
    has_unit_cases: bool,
    has_property_spec: bool,
    has_differential_spec: bool,
    has_z3: bool,
    has_callable_spec: bool = True,
    has_formal_property: bool = False,
) -> set[str]:
    """Return strictly the verification tools directly runnable by the job executor for this job."""
    tools: set[str] = set()
    if isolated and has_compiler:
        tools.update({"compile", "static", "asan", "ubsan"})
        if has_callable_spec:
            tools.add("boundary")
        if has_unit_cases:
            tools.update({"unit", "mutation", "minimizer"})
        if has_differential_spec:
            tools.add("differential")
        elif has_property_spec:
            tools.add("property")
    if has_z3 and has_formal_property:
        tools.add("z3")
    return tools


def stamp_check_result(
    check_name: str,
    result: dict[str, Any] | None,
    *,
    source_sha256: str,
    specification_sha256: str,
    tool_version: str | None = None,
) -> dict[str, Any]:
    """Attach canonical source/specification revision binding fields to an individual verification result."""
    base = dict(result) if isinstance(result, dict) else {"status": "NOT_RUN"}
    resolved_tool_ver = (
        base.get("tool_version")
        or base.get("compiler")
        or base.get("solver_version")
        or tool_version
    )
    return {
        **base,
        "check": check_name,
        "source_sha256": source_sha256,
        "specification_sha256": specification_sha256,
        "executed_at": base.get("executed_at") or _utc_now(),
        "tool_version": resolved_tool_ver,
    }


def evaluate_job_acceptance(
    *,
    checks: dict[str, Any],
    ast_lock_result: dict[str, Any],
    static_result: dict[str, Any] | None,
    sanitizer_results: dict[str, Any],
    test_results: dict[str, Any],
    formal_results: list[dict[str, Any]] | None = None,
    check_records: dict[str, dict[str, Any]] | None = None,
    required_checks: set[str] | list[str] | None = None,
    expected_source_sha256: str | None = None,
    expected_specification_sha256: str | None = None,
) -> tuple[str, dict[str, str]]:
    """Fail-closed acceptance evaluator checking status, mandatory coverage, and source/spec revision hashes."""
    outcomes: dict[str, str] = {}
    outcomes["compile"] = str(checks.get("status") or "UNKNOWN")

    if isinstance(static_result, dict):
        outcomes["static"] = str(static_result.get("status") or "UNKNOWN")

    ast_status = str(ast_lock_result.get("status") or "UNAVAILABLE")
    outcomes["ast_lock"] = ast_status

    for san_mode, res in sanitizer_results.items():
        if isinstance(res, dict):
            key = "asan" if san_mode == "address" else "ubsan" if san_mode == "undefined" else san_mode
            outcomes[key] = str(res.get("status") or "UNKNOWN")

    for suite_key in ("unit", "boundary", "property", "differential", "fuzz", "mutation"):
        res = test_results.get(suite_key)
        if isinstance(res, dict):
            outcomes[suite_key] = str(res.get("status") or "UNKNOWN")

    z3_priority = {
        "COUNTEREXAMPLE_FOUND": 4,
        "INVALID_SPECIFICATION": 4,
        "FAILED": 4,
        "BLOCKED": 3,
        "TIMEOUT": 3,
        "INCONCLUSIVE": 2,
        "UNSUPPORTED": 1,
        "VERIFIED_FOR_SPECIFIED_PROPERTY": 0,
    }
    worst_z3_rank = -1
    for f_res in formal_results or []:
        if isinstance(f_res, dict):
            z_st = str(f_res.get("status") or "UNKNOWN")
            rank = z3_priority.get(z_st, 2)
            if rank >= worst_z3_rank:
                worst_z3_rank = rank
                outcomes["z3"] = z_st

    if isinstance(check_records, dict):
        for k, rec in check_records.items():
            if isinstance(rec, dict) and k not in outcomes:
                outcomes[k] = str(rec.get("status") or "UNKNOWN")

    # 1. Verify zero mixed revisions or stale results from prior source/specification versions.
    def _has_hash_mismatch(payload: dict[str, Any] | None, *, require_present: bool) -> bool:
        if not isinstance(payload, dict) or not payload:
            return False
        st = str(payload.get("status") or "").upper()
        if not st or st in {"NOT_RUN", "UNAVAILABLE", "SKIPPED", "NOT_NEEDED"}:
            return False
        src_sha = payload.get("source_sha256")
        if expected_source_sha256:
            if src_sha and src_sha != expected_source_sha256:
                return True
            if require_present and not src_sha and str(payload.get("check") or "") != "proofcraft":
                return True
        spec_sha = payload.get("specification_sha256")
        if expected_specification_sha256:
            if spec_sha and spec_sha != expected_specification_sha256:
                return True
            if require_present and not spec_sha and str(payload.get("check") or "") != "proofcraft":
                return True
        return False

    require_stamped = check_records is not None
    candidates_to_hash_check: list[dict[str, Any] | None] = [checks, static_result, ast_lock_result]
    candidates_to_hash_check.extend(v for v in sanitizer_results.values() if isinstance(v, dict))
    candidates_to_hash_check.extend(v for v in test_results.values() if isinstance(v, dict))
    if isinstance(check_records, dict):
        candidates_to_hash_check.extend(v for v in check_records.values() if isinstance(v, dict))
    if any(_has_hash_mismatch(item, require_present=require_stamped) for item in candidates_to_hash_check):
        return ReceiptStatus.INCONCLUSIVE.value, outcomes

    # 2. Explicit failure checks MUST outrank blocking/timeout statuses on unrelated channels so a real defect is never masked as BLOCKED.
    san_failed = any(
        isinstance(res, dict) and str(res.get("status") or "") not in {"PASS", "UNSUPPORTED", "STATIC_PASS", "NOT_RUN", "SKIPPED", *BLOCKING_TOOL_STATUSES}
        for res in sanitizer_results.values()
    )
    ast_failed = ast_status in {"SIGNATURE_MISMATCH", "PARSE_FAILED"}
    static_failed = isinstance(static_result, dict) and static_result.get("status") not in {
        "STATIC_PASS",
        "PASS",
        "UNSUPPORTED",
        "NOT_RUN",
        "SKIPPED",
        *BLOCKING_TOOL_STATUSES,
    }
    fuzz_res = test_results.get("fuzz") if isinstance(test_results.get("fuzz"), dict) else None
    fuzz_failed = bool(fuzz_res and str(fuzz_res.get("status") or "") not in {"PASS", "COMPLETED", "UNSUPPORTED", "NOT_RUN", "SKIPPED", *BLOCKING_TOOL_STATUSES})
    behavioral_failed = fuzz_failed or any(
        k not in {"mutation", "minimizer", "fuzz"}
        and isinstance(res, dict)
        and str(res.get("status") or "") not in {"PASS", "UNSUPPORTED", "NOT_RUN", "SKIPPED", *BLOCKING_TOOL_STATUSES}
        for k, res in test_results.items()
    )
    formal_failed = any(
        isinstance(res, dict) and str(res.get("status") or "") in {"COUNTEREXAMPLE_FOUND", "INVALID_SPECIFICATION"}
        for res in (formal_results or [])
    )

    if (
        checks.get("status") not in {"PASS", "COMPILE_ONLY", *BLOCKING_TOOL_STATUSES}
        or san_failed
        or ast_failed
        or static_failed
        or behavioral_failed
        or formal_failed
    ):
        return ReceiptStatus.FAILED.value, outcomes

    # 3. Blocking execution / budget states when no definite failure occurred
    if any(status in BLOCKING_TOOL_STATUSES for status in outcomes.values()):
        return ReceiptStatus.BLOCKED.value, outcomes

    mut_res = test_results.get("mutation") if isinstance(test_results.get("mutation"), dict) else None
    mut_status = str((mut_res or {}).get("status") or "").upper()
    zero_valid_mutants = False
    if mut_res is not None:
        mut_killed = mut_res.get("mutants_killed", mut_res.get("killed"))
        mut_survived = mut_res.get("mutants_survived", mut_res.get("survived"))
        if mut_res.get("valid_mutants") is not None:
            mut_valid = int(mut_res.get("valid_mutants") or 0)
        elif mut_killed is not None or mut_survived is not None:
            mut_valid = int(mut_killed or 0) + int(mut_survived or 0)
        else:
            mut_valid = int(mut_res.get("mutants_generated", mut_res.get("total_generated", 0)) or 0)
        zero_valid_mutants = bool(
            mut_res.get("zero_valid_mutants_warning")
            or mut_res.get("adequacy_status") == "INSUFFICIENT_NO_VALID_MUTANTS"
            or mut_res.get("coverage_strength") == "INSUFFICIENT_NO_VALID_MUTANTS"
            or mut_valid <= 0
        )
        raw_mut_score = mut_res.get("mutation_score")
        min_mut_raw = os.getenv("VERISPEC_MIN_MUTATION_SCORE", "0.5").strip() or "0.5"
        try:
            min_mut_score = max(0.0, min(1.0, float(min_mut_raw)))
        except ValueError:
            min_mut_score = 0.5
        low_mutation_score = (
            mut_status == "COMPLETED"
            and not zero_valid_mutants
            and isinstance(raw_mut_score, (int, float))
            and not isinstance(raw_mut_score, bool)
            and float(raw_mut_score) < min_mut_score
        )
        if mut_status == "COMPLETED" and zero_valid_mutants:
            outcomes["mutation"] = "INSUFFICIENT_NO_VALID_MUTANTS"
        elif low_mutation_score:
            outcomes["mutation"] = "LOW_MUTATION_SCORE"
        if mut_status == "BASELINE_NOT_PASSING":
            # Behavioral failure would already return FAILED above; without a recorded behavioral fail, fail safely as INCONCLUSIVE.
            return ReceiptStatus.INCONCLUSIVE.value, outcomes
        if mut_status == "PARTIAL" or low_mutation_score:
            return ReceiptStatus.PARTIALLY_VERIFIED.value, outcomes
        if mut_status not in {"COMPLETED", "UNSUPPORTED"}:
            return ReceiptStatus.PARTIALLY_VERIFIED.value, outcomes

    # 4. Require ALL required/requested checks to have explicitly succeeded (never UNSUPPORTED/NOT_RUN/SKIPPED).
    independent_passed = any(
        isinstance(test_results.get(k), dict) and test_results[k].get("status") == "PASS"
        for k in ("unit", "property", "differential")
    )
    if not independent_passed:
        return ReceiptStatus.PARTIALLY_VERIFIED.value, outcomes

    if required_checks:
        for req in required_checks:
            st = outcomes.get(req, "NOT_RUN")
            if req == "compile":
                if st not in {"PASS", "COMPILE_ONLY"}:
                    return ReceiptStatus.PARTIALLY_VERIFIED.value, outcomes
            elif req == "mutation":
                if mut_status != "COMPLETED" or zero_valid_mutants or outcomes.get("mutation") == "LOW_MUTATION_SCORE":
                    return ReceiptStatus.PARTIALLY_VERIFIED.value, outcomes
            elif st not in ACCEPTED_PASS_STATUSES:
                return ReceiptStatus.PARTIALLY_VERIFIED.value, outcomes

    return ReceiptStatus.VERIFIED_WITHIN_DECLARED_SCOPE.value, outcomes


def _build_repair_channel_test_result(
    *,
    compile_or_unit_res: dict[str, Any],
    ast_res: dict[str, Any] | None,
    boundary_res: dict[str, Any] | None,
    prop_res: dict[str, Any] | None,
    prop_key: str,
) -> dict[str, Any]:
    """Combine unit/compile, AST-Lock, boundary, and property checks into a unified fail-closed repair verdict."""
    case_rows: list[dict[str, Any]] = []
    if isinstance(compile_or_unit_res.get("case_results"), list) and compile_or_unit_res["case_results"]:
        case_rows.extend(compile_or_unit_res["case_results"])
    else:
        case_rows.append({
            "case_id": "__channel_compile_run",
            "status": "PASS" if compile_or_unit_res.get("status") == "PASS" else "FAIL",
        })

    failure_reasons: list[tuple[str, str, dict[str, Any]]] = []
    base_status = str(compile_or_unit_res.get("status") or "UNKNOWN")
    if base_status != "PASS":
        failure_reasons.append(("compile_or_unit", base_status, compile_or_unit_res))

    if isinstance(boundary_res, dict):
        b_status = str(boundary_res.get("status") or "UNKNOWN")
        b_ok = b_status == "PASS"
        case_rows.append({"case_id": "__channel_boundary", "status": "PASS" if b_ok else "FAIL"})
        if not b_ok:
            failure_reasons.append(("boundary", b_status, boundary_res))

    if isinstance(prop_res, dict):
        p_status = str(prop_res.get("status") or "UNKNOWN")
        p_ok = p_status == "PASS"
        case_rows.append({"case_id": f"__channel_{prop_key}", "status": "PASS" if p_ok else "FAIL"})
        if not p_ok:
            failure_reasons.append((prop_key, p_status, prop_res))

    if isinstance(ast_res, dict):
        a_status = str(ast_res.get("status") or "UNAVAILABLE")
        a_failed = a_status in {"SIGNATURE_MISMATCH", "PARSE_FAILED"}
        if a_status in {"PASS", "SIGNATURE_MISMATCH", "PARSE_FAILED"}:
            case_rows.append({"case_id": "__channel_ast_lock", "status": "FAIL" if a_failed else "PASS"})
        if a_failed:
            failure_reasons.append(("ast_lock", a_status, ast_res))

    statuses = [st for _, st, _ in failure_reasons]
    if any(st in BLOCKING_TOOL_STATUSES for st in statuses):
        overall = next(st for st in statuses if st in BLOCKING_TOOL_STATUSES)
    elif failure_reasons:
        overall = statuses[0]
        if overall not in {"COMPILE_FAILED", "RUN_FAILED", "FAILED_RUNTIME", "SIGNATURE_MISMATCH", "PARSE_FAILED"}:
            overall = "FAILED"
    else:
        overall = "PASS"

    diagnostics_parts = []
    for ch_name, ch_status, ch_obj in failure_reasons:
        msg = ch_obj.get("reason") or ch_obj.get("stderr") or (ch_obj.get("execution") or {}).get("stderr") or ""
        failing_cases = [
            {
                k: r[k]
                for k in ("case_id", "status", "arguments", "expected", "actual", "reason")
                if k in r
            }
            for r in (ch_obj.get("case_results") or [])
            if isinstance(r, dict) and r.get("status") != "PASS"
        ][:6]
        case_snippet = f" failing_cases={json.dumps(failing_cases, default=str)[:800]}" if failing_cases else ""
        exec_err = (ch_obj.get("execution") or {}).get("stderr") or ch_obj.get("stderr") or ""
        extra_err = f" stderr={str(exec_err)[:600]}" if exec_err and str(exec_err)[:100] not in str(msg) else ""
        diagnostics_parts.append(f"[{ch_name}:{ch_status}] {str(msg)[:400]}{case_snippet}{extra_err}")

    return {
        **compile_or_unit_res,
        "status": overall,
        "case_results": case_rows,
        "stderr": "\n".join(diagnostics_parts) or compile_or_unit_res.get("stderr", ""),
        "channel_results": {
            "compile_or_unit": compile_or_unit_res,
            "ast_lock": ast_res,
            "boundary": boundary_res,
            prop_key: prop_res,
        },
    }


def _collect_all_requested_checks(
    *,
    source: str,
    source_sha: str,
    spec_sha: str,
    payload: Any,
    specification_json: dict[str, Any],
    planned_names: set[str],
    available_tools: set[str],
    isolated: bool,
    job_deadline: float,
    app_state: Any,
    supplied_cases: list[dict[str, Any]],
    prop_key: str,
    missing_entrypoint_fn: Callable[[dict[str, Any]], bool],
    record_metric_fn: Callable[[str, dict[str, Any], str], None],
    runners: dict[str, Callable[..., dict[str, Any]]],
    initial_ast_lock: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run all active/planned verification channels consistently against one exact source revision."""
    verify_cpp_fn = runners["verify_cpp"]
    static_fn = runners["run_cpp_static_analysis"]
    unit_fn = runners["run_unit_suite"]
    prop_fn = runners["run_generated_property_suite"]
    boundary_fn = runners.get("run_boundary_suite")
    ast_lock_fn = runners.get("validate_generated_against_index") or (
        lambda s, specification=None: validate_generated_against_index(s, specification=specification)
    )

    ast_timeout = getattr(getattr(getattr(app_state, "config", None), "verification", None), "ast_lock_timeout_seconds", 10)
    ast_lock_result = stamp_check_result(
        "ast_lock",
        initial_ast_lock if initial_ast_lock is not None else _call_ast_lock(
            ast_lock_fn, source, specification=specification_json, timeout_seconds=ast_timeout
        ),
        source_sha256=source_sha,
        specification_sha256=spec_sha,
    )
    executed_checks: list[str] = []
    if ast_lock_result.get("semantic_ast"):
        executed_checks.append("ast_lock")

    check_records: dict[str, dict[str, Any]] = {"ast_lock": ast_lock_result}
    static_result: dict[str, Any] | None = None
    sanitizer_results: dict[str, Any] = {}
    test_results: dict[str, Any] = {}
    formal_results: list[dict[str, Any]] = []

    try:
        with app_state.resources.track("job_compile_and_run") as measurements:
            checks = verify_cpp_fn(source, timeout_seconds=max(1, min(payload.time_budget_seconds, 60, int(job_deadline - time.monotonic()))))
            if missing_entrypoint_fn(checks):
                compile_only = static_fn(source, timeout_seconds=max(1, min(payload.time_budget_seconds, 60, int(job_deadline - time.monotonic()))))
                compile_only = stamp_check_result("static", compile_only, source_sha256=source_sha, specification_sha256=spec_sha)
                if compile_only.get("status") == "STATIC_PASS":
                    checks = {
                        **compile_only,
                        "status": "COMPILE_ONLY",
                        "reason": "Source compiled in the sandbox but has no main entry point; execution was skipped.",
                        "execution_performed": False,
                    }
                    static_result = compile_only
                else:
                    checks = compile_only
        checks["resource_measurements"] = measurements
        record_metric_fn("compile", measurements, checks.get("status", "UNKNOWN"))
    except ResourceUnavailable as exc:
        checks = {
            "status": "BLOCKED",
            "reason": str(exc),
            "scope": "Verification was not admitted due to local resource limits.",
        }
    checks = stamp_check_result("compile", checks, source_sha256=source_sha, specification_sha256=spec_sha)
    check_records["compile"] = checks
    if static_result is not None:
        check_records["static"] = static_result

    if checks["status"] in {"PASS", "RUN_FAILED"}:
        executed_checks.extend(["compile", "sandbox_process_exit"])
    elif checks["status"] == "COMPILE_ONLY":
        executed_checks.append("compile_only")

    can_run_tests = checks["status"] in {"PASS", "COMPILE_ONLY", "RUN_FAILED"}

    if supplied_cases and can_run_tests:
        unit_kw: dict[str, Any] = {
            "timeout_seconds": min(max(1, int(job_deadline - time.monotonic())), 45),
        }
        if _supports_kwarg(unit_fn, "deadline_monotonic"):
            unit_kw["deadline_monotonic"] = job_deadline
        try:
            unit_res = unit_fn(specification_json, source, supplied_cases, **unit_kw)
        except TestOracleError as exc:
            unit_res = {"mode": "unit", "status": "UNSUPPORTED", "reason": str(exc), "case_results": []}
        unit_res = stamp_check_result("unit", unit_res, source_sha256=source_sha, specification_sha256=spec_sha)
        test_results["unit"] = unit_res
        check_records["unit"] = unit_res
        if unit_res.get("status") not in {"TIMEOUT", "BLOCKED", "UNSUPPORTED", "NOT_RUN", "SKIPPED"}:
            executed_checks.append("unit_tests")

    if "boundary" in planned_names and isolated and boundary_fn is not None and can_run_tests and (job_deadline - time.monotonic()) > 10:
        bnd_kw: dict[str, Any] = {
            "timeout_seconds": min(max(1, int(job_deadline - time.monotonic())), 25),
        }
        if _supports_kwarg(boundary_fn, "deadline_monotonic"):
            bnd_kw["deadline_monotonic"] = job_deadline
        try:
            bnd_res = boundary_fn(specification_json, source, **bnd_kw)
        except TestOracleError as exc:
            bnd_res = {"mode": "boundary", "status": "UNSUPPORTED", "reason": str(exc)}
        bnd_res = stamp_check_result("boundary", bnd_res, source_sha256=source_sha, specification_sha256=spec_sha)
        test_results["boundary"] = bnd_res
        check_records["boundary"] = bnd_res
        if bnd_res.get("status") not in {"TIMEOUT", "BLOCKED", "UNSUPPORTED", "NOT_RUN", "SKIPPED"}:
            executed_checks.append("boundary_tests")

    if (
        payload.property_expression
        and payload.parameter_ranges
        and can_run_tests
    ):
        rem_prop = int(job_deadline - time.monotonic())
        if rem_prop > 5:
            bounds = [r.model_dump() for r in payload.parameter_ranges]
            prop_kw: dict[str, Any] = {
                "mode": prop_key,
                "reference_expression": payload.differential_reference,
                "timeout_seconds": min(max(1, rem_prop), 45),
            }
            if _supports_kwarg(prop_fn, "deadline_monotonic"):
                prop_kw["deadline_monotonic"] = job_deadline
            try:
                prop_res = prop_fn(specification_json, source, bounds, payload.property_expression, **prop_kw)
            except TestOracleError as exc:
                prop_res = {"mode": prop_key, "status": "UNSUPPORTED", "reason": str(exc)}
        else:
            prop_res = {"mode": prop_key, "status": "TIMEOUT", "reason": "Insufficient remaining time budget for property check."}
        prop_res = stamp_check_result(prop_key, prop_res, source_sha256=source_sha, specification_sha256=spec_sha)
        test_results[prop_key] = prop_res
        check_records[prop_key] = prop_res
        if prop_res.get("status") not in {"TIMEOUT", "BLOCKED", "UNSUPPORTED", "NOT_RUN", "SKIPPED"}:
            executed_checks.append("differential_tests" if prop_key == "differential" else "property_tests")

    return {
        "ast_lock_result": ast_lock_result,
        "checks": checks,
        "static_result": static_result,
        "sanitizer_results": sanitizer_results,
        "test_results": test_results,
        "formal_results": formal_results,
        "check_records": check_records,
        "executed_checks": executed_checks,
        "can_run_tests": can_run_tests,
    }


def _execute_planned_extras(
    *,
    stage: dict[str, Any],
    source: str,
    source_sha: str,
    spec_sha: str,
    payload: Any,
    specification_json: dict[str, Any],
    planned_names: set[str],
    available_tools: set[str],
    isolated: bool,
    job_deadline: float,
    app_state: Any,
    supplied_cases: list[dict[str, Any]],
    record_metric_fn: Callable[[str, dict[str, Any], str], Any],
    runners: dict[str, Callable[..., dict[str, Any]]],
    allow_escalation: bool,
) -> list[str]:
    """Execute static, ASan/UBSan, mutation, and authorized ProofCraft/Z3 checks for a revision."""
    static_fn = runners["run_cpp_static_analysis"]
    sanitized_fn = runners["verify_cpp_sanitized"]
    mutation_fn = runners.get("run_mutation_suite")
    proofcraft_fn = runners.get("check_integer_property")
    escalated_actions: list[str] = []

    checks = stage["checks"]
    test_results = stage["test_results"]
    sanitizer_results = stage["sanitizer_results"]
    executed_checks = stage["executed_checks"]
    check_records = stage["check_records"]
    ver_cfg = getattr(getattr(app_state, "config", None), "verification", None)

    if payload.execute_plan and isolated and stage["can_run_tests"]:
        if allow_escalation:
            unit_failed = test_results.get("unit", {}).get("status") not in {None, "PASS", "UNSUPPORTED"}
            prop_failed = any(
                test_results.get(k, {}).get("status") not in {None, "PASS", "UNSUPPORTED"}
                for k in ("boundary", "property", "differential")
            )
            if checks["status"] != "PASS" or unit_failed or prop_failed:
                escalated_actions = escalate_on_failure(
                    "UNIT_FAILED" if (unit_failed or prop_failed) else checks["status"],
                    remaining_budget_seconds=max(0.0, job_deadline - time.monotonic()),
                    already_executed=set(executed_checks),
                    available_tools=available_tools,
                )
                planned_names.update(escalated_actions)

        if "static" in planned_names and stage["static_result"] is None and (job_deadline - time.monotonic()) > 10:
            try:
                with app_state.resources.track("static_analysis") as s_meas:
                    raw_static = static_fn(source, timeout_seconds=max(1, min(20, int(job_deadline - time.monotonic()))))
                raw_static["resource_measurements"] = s_meas
                record_metric_fn("static", s_meas, raw_static.get("status", "UNKNOWN"))
                stamped_static = stamp_check_result("static", raw_static, source_sha256=source_sha, specification_sha256=spec_sha)
                stage["static_result"] = stamped_static
                check_records["static"] = stamped_static
                executed_checks.append("static_analysis")
            except ResourceUnavailable as exc:
                stamped_static = stamp_check_result(
                    "static", {"status": "BLOCKED", "reason": str(exc)}, source_sha256=source_sha, specification_sha256=spec_sha
                )
                stage["static_result"] = stamped_static
                check_records["static"] = stamped_static

        san_harness: str | None = None
        san_anchor: str | None = None
        san_linkage_hint: str | None = None
        if checks.get("status") == "COMPILE_ONLY":
            if supplied_cases:
                try:
                    san_harness, _ = build_unit_harness(specification_json, supplied_cases[:6], candidate_source=source)
                except TestOracleError:
                    san_harness = None
            elif specification_json.get("function_name") and isinstance(specification_json.get("parameter_types"), list):
                try:
                    san_harness, san_anchor, san_linkage_hint = build_boundary_sanitizer_harness(
                        specification_json, candidate_source=source
                    )
                except TestOracleError:
                    san_harness = None
        san_accepts_harness = _supports_kwarg(sanitized_fn, "harness_source") if san_harness is not None else False
        san_accepts_anchor = _supports_kwarg(sanitized_fn, "inline_anchor_code")

        for san_tool, san_mode in (("asan", "address"), ("ubsan", "undefined")):
            if san_tool in planned_names:
                if checks.get("status") == "COMPILE_ONLY" and san_harness is None:
                    san_res = {
                        "status": "UNSUPPORTED",
                        "reason": "Function-only source lacks main() and callable boundary signature/cases for runtime sanitizer execution.",
                    }
                else:
                    rem_san = int(job_deadline - time.monotonic())
                    if rem_san > 12:
                        try:
                            with app_state.resources.track(f"sanitizer_{san_mode}") as san_meas:
                                s_kw: dict[str, Any] = {
                                    "timeout_seconds": min(25, rem_san),
                                    "run_seconds": 8,
                                }
                                if san_accepts_harness and san_harness is not None:
                                    s_kw["harness_source"] = san_harness
                                if san_accepts_anchor and san_anchor is not None:
                                    s_kw["inline_anchor_code"] = san_anchor
                                    s_kw["linkage_hint"] = san_linkage_hint
                                san_res = sanitized_fn(source, san_mode, **s_kw)
                            san_res["resource_measurements"] = san_meas
                            record_metric_fn(san_tool, san_meas, san_res.get("status", "UNKNOWN"))
                        except ResourceUnavailable as exc:
                            san_res = {"status": "BLOCKED", "reason": str(exc)}
                    else:
                        san_res = {"status": "TIMEOUT", "reason": f"Insufficient remaining time budget for {san_tool}."}
                stamped_san = stamp_check_result(san_tool, san_res, source_sha256=source_sha, specification_sha256=spec_sha)
                sanitizer_results[san_mode] = stamped_san
                check_records[san_tool] = stamped_san
                if stamped_san.get("status") not in {"TIMEOUT", "BLOCKED", "NOT_RUN", "SKIPPED", "UNSUPPORTED"}:
                    executed_checks.append(f"sanitizer_{san_mode}")

        if "mutation" in planned_names and supplied_cases and mutation_fn is not None:
            rem_mut = int(job_deadline - time.monotonic())
            if rem_mut > 15:
                try:
                    mut_limit = min(int(getattr(ver_cfg, "mutation_default_limit", 10)), 25)
                    mut_kw: dict[str, Any] = {
                        "limit": mut_limit,
                        "time_budget_seconds": min(25, max(5, rem_mut)),
                        "timeout_seconds": 15,
                    }
                    if _supports_kwarg(mutation_fn, "deadline_monotonic"):
                        mut_kw["deadline_monotonic"] = job_deadline
                    mut_res = mutation_fn(specification_json, source, supplied_cases, **mut_kw)
                except TestOracleError as exc:
                    mut_res = {"mode": "mutation", "status": "UNSUPPORTED", "reason": str(exc)}
            else:
                mut_res = {"mode": "mutation", "status": "TIMEOUT", "reason": "Insufficient remaining time budget for mutation testing."}
            stamped_mut = stamp_check_result("mutation", mut_res, source_sha256=source_sha, specification_sha256=spec_sha)
            test_results["mutation"] = stamped_mut
            check_records["mutation"] = stamped_mut
            if stamped_mut.get("status") not in {"TIMEOUT", "BLOCKED", "UNSUPPORTED", "NOT_RUN", "SKIPPED"}:
                executed_checks.append("mutation_tests")

    if "z3" in planned_names and payload.formal_property is not None and proofcraft_fn is not None:
        fp = payload.formal_property
        outer_spec_id = specification_json.get("specification_id")
        if fp.specification_id is not None and fp.specification_id != outer_spec_id:
            pc_res = {
                "requirement": fp.requirement,
                "formal_property": fp.property_expression,
                "status": "INCONCLUSIVE",
                "reason": "Formal property specification_id does not match the job specification_id.",
            }
        else:
            pc_timeout_ms = (
                fp.timeout_ms
                if "timeout_ms" in getattr(fp, "model_fields_set", set())
                else int(getattr(ver_cfg, "proofcraft_timeout_ms", fp.timeout_ms))
            )
            pc_res = proofcraft_fn(
                requirement=fp.requirement,
                property_expression=fp.property_expression,
                variable_names=fp.variable_names,
                assumptions=fp.assumptions,
                assumptions_validated=(False if fp.independent_contract_node_id else not (fp.assumptions or fp.array_bounds)),
                array_bounds=fp.array_bounds,
                timeout_ms=pc_timeout_ms,
            )
        stamped_pc = stamp_check_result("z3", pc_res, source_sha256=source_sha, specification_sha256=spec_sha)
        stage["formal_results"].append(stamped_pc)
        check_records["z3"] = stamped_pc
        if stamped_pc.get("status") not in {"TIMEOUT", "BLOCKED", "NOT_RUN", "SKIPPED"}:
            executed_checks.append("proofcraft")

    # Execute standalone counterexample minimization only when planned/escalated AND an actual unit failure/crash exists.
    unit_res_now = test_results.get("unit") if isinstance(test_results.get("unit"), dict) else {}
    unit_status_now = str(unit_res_now.get("status") or "")
    minimize_fn = runners.get("minimize_test_case") or minimize_test_case
    if (
        "minimizer" in planned_names
        and payload.execute_plan
        and isolated
        and stage["can_run_tests"]
        and supplied_cases
        and unit_status_now in {"FAILED", "FAILED_RUNTIME"}
    ):
        unit_fn = runners["run_unit_suite"]
        failing_idx = _select_failing_case_index(unit_res_now, supplied_cases)
        if failing_idx is not None and failing_idx < len(supplied_cases) and (job_deadline - time.monotonic()) > 1.0:
            t_min = time.perf_counter()
            original_case = supplied_cases[failing_idx]

            def _standalone_probe(cand_case: dict[str, Any]) -> str | None:
                remaining_s = job_deadline - time.monotonic()
                if remaining_s < 1.0:
                    return None
                rem_m = min(10, int(remaining_s))
                r = unit_fn(specification_json, source, [cand_case], timeout_seconds=rem_m)
                if r.get("status") == "FAILED":
                    return "assertion_failure"
                if r.get("status") == "FAILED_RUNTIME":
                    return "runtime_failure"
                return None

            min_budget = min(int(getattr(ver_cfg, "minimization_default_budget", 80)), 40)
            min_out = _call_minimizer_with_deadline(
                minimize_fn,
                original_case,
                _standalone_probe,
                attempt_budget=min_budget,
                deadline_monotonic=job_deadline,
            )
            min_elapsed = round(time.perf_counter() - t_min, 6)
            reduced_case = min_out.get("reduced_case") if isinstance(min_out, dict) else None
            initial_case = min_out.get("initial_case") if isinstance(min_out, dict) else original_case
            raw_min_status = str((min_out or {}).get("status") or "").upper()
            reduced_flag = bool(
                isinstance(min_out, dict)
                and (min_out.get("reduced") or (reduced_case is not None and reduced_case != initial_case))
            )
            # Preserve NOT_REPRODUCIBLE, BUDGET_EXHAUSTED, UNSUPPORTED_INPUT_SHAPE, REDUCED, or UNCHANGED truthfully.
            preserved_status = raw_min_status or ("REDUCED" if reduced_flag else "NO_REDUCTION")
            raw_min_res = {
                **(min_out if isinstance(min_out, dict) else {}),
                "status": preserved_status,
                "reduced": reduced_flag,
                "elapsed_seconds": min_elapsed,
                "original_case": original_case,
                "minimized_case": reduced_case,
            }
            stamped_min = stamp_check_result("minimizer", raw_min_res, source_sha256=source_sha, specification_sha256=spec_sha)
            check_records["minimizer"] = stamped_min
            stage["minimizer_result"] = stamped_min
            executed_checks.append("counterexample_minimizer")

    return escalated_actions


def _select_failing_case_index(unit_result: dict[str, Any], supplied_cases: list[dict[str, Any]]) -> int | None:
    """Pick the triggering unit-case index across assertion failures and pre-marker runtime crashes."""
    rows = [
        (i, row)
        for i, row in enumerate(unit_result.get("case_results") or [])
        if isinstance(row, dict) and not str(row.get("case_id", "")).startswith("__channel_")
    ]
    explicit_fail = next((i for i, row in rows if row.get("status") == "FAIL"), None)
    if explicit_fail is not None and explicit_fail < len(supplied_cases):
        return explicit_fail
    if str(unit_result.get("status") or "") == "FAILED_RUNTIME":
        crash_candidate = next(
            (i for i, row in rows if row.get("status") in {"FAIL", "FAILED_RUNTIME", "CRASH", "NOT_RUN", "ERROR"}),
            None,
        )
        if crash_candidate is not None and crash_candidate < len(supplied_cases):
            return crash_candidate
        if supplied_cases:
            return 0
    return None


def _call_minimizer_with_deadline(
    minimize_fn: Callable[..., dict[str, Any]],
    case: dict[str, Any],
    probe_fn: Callable[[dict[str, Any]], str | None],
    *,
    attempt_budget: int,
    deadline_monotonic: float,
) -> dict[str, Any]:
    """Forward monotonic deadline to minimizers supporting it while staying compatible with custom mocks."""
    try:
        sig = inspect.signature(minimize_fn)
        accepts_deadline = (
            "deadline_monotonic" in sig.parameters
            or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
        )
    except (TypeError, ValueError):
        accepts_deadline = False
    if accepts_deadline:
        return minimize_fn(case, probe_fn, attempt_budget=attempt_budget, deadline_monotonic=deadline_monotonic)
    return minimize_fn(case, probe_fn, attempt_budget=attempt_budget)


def execute_verification_pipeline(
    *,
    job_id: str,
    payload: Any,
    spec: Any,
    specification_json: dict[str, Any],
    spec_provenance: dict[str, list[str]],
    evidence_analysis: dict[str, Any],
    parsed: Any,
    generated: dict[str, Any],
    schema_attempts: list[dict[str, Any]],
    history: dict[str, dict[str, Any]],
    available_tools: set[str],
    isolated: bool,
    memory_available: int | None,
    job_deadline: float,
    app_state: Any,
    model: Any,
    cancelled_fn: Callable[[], bool],
    on_repair_start_fn: Callable[[], Any] | None = None,
    decode_json_fn: Callable[[str], Any],
    missing_entrypoint_fn: Callable[[dict[str, Any]], bool],
    record_metric_fn: Callable[[str, dict[str, Any], str], None],
    runners: dict[str, Callable[..., dict[str, Any]]],
    prompt_version: str,
) -> dict[str, Any] | None:
    """Execute planned verification, failing-channel repair verification, full post-repair re-verification, and ProofReceipt."""
    initial_source = parsed.source_code
    source = initial_source
    spec_sha = spec.content_hash
    initial_sha = _sha256_text(initial_source)
    ast_lock_fn = runners.get("validate_generated_against_index") or (
        lambda s, specification=None: validate_generated_against_index(s, specification=specification)
    )
    ast_timeout = int(getattr(getattr(getattr(app_state, "config", None), "verification", None), "ast_lock_timeout_seconds", 10))
    initial_ast_raw = _call_ast_lock(
        ast_lock_fn, source, specification=specification_json, timeout_seconds=ast_timeout
    )
    plan = plan_verification(
        source=source,
        specification_complete=True,
        time_budget_seconds=payload.time_budget_seconds,
        historical_costs=history,
        available_tools=available_tools,
        available_memory_bytes=memory_available,
        oracletrust_status=evidence_analysis["status"],
        ast_summary=initial_ast_raw,
    )
    if cancelled_fn():
        return None

    supplied_cases = [c.model_dump() for c in payload.verification_cases] if payload.verification_cases else []
    prop_key = "differential" if payload.differential_reference else "property"
    if payload.formal_property is not None and "z3" in available_tools:
        if all(a.get("name") != "z3" for a in plan["actions"]):
            z3_skipped = next((s for s in plan.get("skipped", []) if s.get("name") == "z3"), None)
            if z3_skipped is None or z3_skipped.get("reason") == "no_relevant_risk_category":
                if plan.get("remaining_budget_seconds", 0.0) >= 6.0:
                    plan["actions"].append({
                        "name": "z3",
                        "estimated_seconds": 6.0,
                        "mandatory": False,
                        "risk_tags": ("arithmetic", "array", "uncertain_spec", "oracle_conflict"),
                        "utility": 0.88,
                        "description": "ProofCraft Z3 integer and bounds constraint check.",
                        "reason": "explicit_formal_property_requested",
                        "within_budget": True,
                    })
                    plan["skipped"] = [s for s in plan.get("skipped", []) if s.get("name") != "z3"]
                    plan["remaining_budget_seconds"] = round(max(0.0, plan.get("remaining_budget_seconds", 0.0) - 6.0), 3)
                    plan["estimated_selected_seconds"] = round(plan.get("estimated_selected_seconds", 0.0) + 6.0, 3)
    planned_names = {a["name"] for a in plan["actions"]}

    stage = _collect_all_requested_checks(
        source=source,
        source_sha=initial_sha,
        spec_sha=spec_sha,
        payload=payload,
        specification_json=specification_json,
        planned_names=planned_names,
        available_tools=available_tools,
        isolated=isolated,
        job_deadline=job_deadline,
        app_state=app_state,
        supplied_cases=supplied_cases,
        prop_key=prop_key,
        missing_entrypoint_fn=missing_entrypoint_fn,
        record_metric_fn=record_metric_fn,
        runners=runners,
        initial_ast_lock=initial_ast_raw,
    )
    escalated = _execute_planned_extras(
        stage=stage,
        source=source,
        source_sha=initial_sha,
        spec_sha=spec_sha,
        payload=payload,
        specification_json=specification_json,
        planned_names=planned_names,
        available_tools=available_tools,
        isolated=isolated,
        job_deadline=job_deadline,
        app_state=app_state,
        supplied_cases=supplied_cases,
        record_metric_fn=record_metric_fn,
        runners=runners,
        allow_escalation=True,
    )
    if escalated:
        plan["escalated_actions"] = escalated

    checks = stage["checks"]
    ast_lock_result = stage["ast_lock_result"]
    static_result = stage["static_result"]
    sanitizer_results = stage["sanitizer_results"]
    test_results = stage["test_results"]
    formal_results = stage["formal_results"]
    check_records = stage["check_records"]
    executed_checks = stage["executed_checks"]

    unit_failing = bool(test_results.get("unit") and test_results["unit"].get("status") not in {"PASS", "UNSUPPORTED"})
    boundary_failing = bool(test_results.get("boundary") and test_results["boundary"].get("status") not in {"PASS", "UNSUPPORTED"})
    prop_failing = bool(test_results.get(prop_key) and test_results[prop_key].get("status") not in {"PASS", "UNSUPPORTED"})
    san_failing = any(
        isinstance(r, dict) and r.get("status") in {"SANITIZER_FINDING", "RUN_FAILED", "COMPILE_FAILED", "FAILED"}
        for r in sanitizer_results.values()
    )
    static_failing = isinstance(static_result, dict) and static_result.get("status") not in {"STATIC_PASS", "PASS", "UNSUPPORTED"}
    ast_failing = ast_lock_result.get("status") in {"SIGNATURE_MISMATCH", "PARSE_FAILED"}
    needs_repair = (
        checks.get("status") in {"COMPILE_FAILED", "RUN_FAILED"}
        or unit_failing
        or boundary_failing
        or prop_failing
        or san_failing
        or static_failing
        or ast_failing
    )

    repair_history: dict[str, Any] | None = None
    verify_cpp_fn = runners["verify_cpp"]
    static_fn = runners["run_cpp_static_analysis"]
    sanitized_fn = runners["verify_cpp_sanitized"]
    unit_fn = runners["run_unit_suite"]
    prop_fn = runners["run_generated_property_suite"]
    boundary_fn = runners.get("run_boundary_suite")

    pre_repair_snapshot = {
        "source_sha256": initial_sha,
        "checks": checks,
        "ast_lock": ast_lock_result,
        "static_analysis": static_result,
        "sanitizer_results": sanitizer_results,
        "test_results": test_results,
        "formal_properties": formal_results,
        "check_records": check_records,
    }

    if payload.run_repair and needs_repair and not spec.output_contract and not cancelled_fn():
        repair_history = {
            "status": "SKIPPED",
            "reason": "Repair skipped because the approved specification has no output_contract.",
            "revisions": [],
            "pre_repair_checks": pre_repair_snapshot,
        }
    elif payload.run_repair and needs_repair and spec.output_contract and not cancelled_fn():
        if on_repair_start_fn is not None:
            on_repair_start_fn()

        had_boundary = "boundary" in test_results or "boundary" in planned_names
        had_prop = bool(payload.property_expression and payload.parameter_ranges)
        had_asan = "address" in sanitizer_results or (
            isinstance(sanitizer_results.get("address"), dict)
            and sanitizer_results["address"].get("status") in {"SANITIZER_FINDING", "RUN_FAILED", "COMPILE_FAILED", "FAILED"}
        )
        had_ubsan = "undefined" in sanitizer_results
        had_static = static_failing or ("static" in planned_names) or (static_result is not None)

        def _job_test(candidate_src: str) -> dict[str, Any]:
            if cancelled_fn():
                return {"status": "BLOCKED", "reason": "Cancelled during repair verification."}
            rem = max(1, min(30, int(job_deadline - time.monotonic())))
            if supplied_cases:
                u_kw: dict[str, Any] = {"timeout_seconds": rem}
                if _supports_kwarg(unit_fn, "deadline_monotonic"):
                    u_kw["deadline_monotonic"] = job_deadline
                try:
                    base_res = unit_fn(specification_json, candidate_src, supplied_cases, **u_kw)
                except TestOracleError as exc:
                    base_res = {"status": "UNSUPPORTED", "reason": str(exc)}
            else:
                base_res = verify_cpp_fn(candidate_src, timeout_seconds=rem)
                if missing_entrypoint_fn(base_res):
                    st_res = static_fn(candidate_src, timeout_seconds=rem)
                    if st_res.get("status") == "STATIC_PASS":
                        base_res = {**st_res, "status": "PASS", "compile_only": True}
                    else:
                        base_res = st_res

            cand_ast = _call_ast_lock(
                ast_lock_fn, candidate_src, specification=specification_json, timeout_seconds=ast_timeout
            )
            cand_bnd = None
            if had_boundary and isolated and boundary_fn is not None:
                rem_b = max(1, min(20, int(job_deadline - time.monotonic())))
                b_kw: dict[str, Any] = {"timeout_seconds": rem_b}
                if _supports_kwarg(boundary_fn, "deadline_monotonic"):
                    b_kw["deadline_monotonic"] = job_deadline
                try:
                    cand_bnd = boundary_fn(specification_json, candidate_src, **b_kw)
                except TestOracleError as exc:
                    cand_bnd = {"mode": "boundary", "status": "UNSUPPORTED", "reason": str(exc)}
            cand_prop = None
            if had_prop:
                bounds = [r.model_dump() for r in payload.parameter_ranges]
                rem_p = max(1, min(30, int(job_deadline - time.monotonic())))
                p_kw: dict[str, Any] = {
                    "mode": prop_key,
                    "reference_expression": payload.differential_reference,
                    "timeout_seconds": rem_p,
                }
                if _supports_kwarg(prop_fn, "deadline_monotonic"):
                    p_kw["deadline_monotonic"] = job_deadline
                try:
                    cand_prop = prop_fn(specification_json, candidate_src, bounds, payload.property_expression, **p_kw)
                except TestOracleError as exc:
                    cand_prop = {"mode": prop_key, "status": "UNSUPPORTED", "reason": str(exc)}

            return _build_repair_channel_test_result(
                compile_or_unit_res=base_res,
                ast_res=cand_ast,
                boundary_res=cand_bnd,
                prop_res=cand_prop,
                prop_key=prop_key,
            )

        def _job_extra_verify(candidate_src: str) -> dict[str, Any]:
            rem_extra = int(job_deadline - time.monotonic())
            if rem_extra <= 2:
                return {"status": "TIMEOUT", "reason": "Deadline exceeded before extra repair verification."}
            extra_outcomes: dict[str, dict[str, Any]] = {}
            san_harness: str | None = None
            san_anchor: str | None = None
            san_linkage_hint: str | None = None
            if checks.get("status") == "COMPILE_ONLY" and (had_asan or had_ubsan):
                if supplied_cases:
                    try:
                        san_harness, _ = build_unit_harness(specification_json, supplied_cases[:6], candidate_source=candidate_src)
                    except TestOracleError:
                        san_harness = None
                elif specification_json.get("function_name") and isinstance(specification_json.get("parameter_types"), list):
                    try:
                        san_harness, san_anchor, san_linkage_hint = build_boundary_sanitizer_harness(
                            specification_json, candidate_source=candidate_src
                        )
                    except TestOracleError:
                        san_harness = None
            san_accepts_harness = _supports_kwarg(sanitized_fn, "harness_source") if san_harness is not None else False
            san_accepts_anchor = _supports_kwarg(sanitized_fn, "inline_anchor_code")
            try:
                if had_static:
                    extra_outcomes["static"] = static_fn(candidate_src, timeout_seconds=min(rem_extra, 20))
                if isolated and had_asan:
                    if checks.get("status") == "COMPILE_ONLY" and san_harness is None:
                        extra_outcomes["address"] = {"status": "UNSUPPORTED", "reason": "No main() or callable boundary harness."}
                    else:
                        a_kw: dict[str, Any] = {"timeout_seconds": min(25, rem_extra), "run_seconds": 8}
                        if san_accepts_harness and san_harness is not None:
                            a_kw["harness_source"] = san_harness
                        if san_accepts_anchor and san_anchor is not None:
                            a_kw["inline_anchor_code"] = san_anchor
                            a_kw["linkage_hint"] = san_linkage_hint
                        extra_outcomes["address"] = sanitized_fn(candidate_src, "address", **a_kw)
                if isolated and had_ubsan:
                    if checks.get("status") == "COMPILE_ONLY" and san_harness is None:
                        extra_outcomes["undefined"] = {"status": "UNSUPPORTED", "reason": "No main() or callable boundary harness."}
                    else:
                        u_kw: dict[str, Any] = {"timeout_seconds": min(25, rem_extra), "run_seconds": 8}
                        if san_accepts_harness and san_harness is not None:
                            u_kw["harness_source"] = san_harness
                        if san_accepts_anchor and san_anchor is not None:
                            u_kw["inline_anchor_code"] = san_anchor
                            u_kw["linkage_hint"] = san_linkage_hint
                        extra_outcomes["undefined"] = sanitized_fn(candidate_src, "undefined", **u_kw)
            except ResourceUnavailable as exc:
                return {"status": "BLOCKED", "reason": str(exc)}
            if not extra_outcomes:
                return {"status": "PASS"}
            statuses = [str(v.get("status") or "UNKNOWN") for v in extra_outcomes.values()]
            if any(st in BLOCKING_TOOL_STATUSES for st in statuses):
                overall = next(st for st in statuses if st in BLOCKING_TOOL_STATUSES)
            elif all(st in {"PASS", "STATIC_PASS"} for st in statuses):
                overall = "PASS"
            elif "UNSUPPORTED" in statuses and all(st in {"PASS", "STATIC_PASS", "UNSUPPORTED"} for st in statuses):
                overall = "UNSUPPORTED"
            else:
                overall = next((st for st in statuses if st not in {"PASS", "STATIC_PASS", "UNSUPPORTED"}), "FAILED")
            extra_err_parts = [
                f"[{k}:{v.get('status')}] {str(v.get('stderr') or v.get('reason') or '')[:800]}"
                for k, v in extra_outcomes.items()
                if str(v.get("status") or "") not in {"PASS", "STATIC_PASS", "UNSUPPORTED"}
            ]
            return {"status": overall, "details": extra_outcomes, "stderr": "\n".join(extra_err_parts)}

        def _job_gen(prev_src: str, failure_info: dict[str, Any], attempt: int) -> dict[str, Any]:
            if cancelled_fn():
                return {"source_code": None, "patch_summary": "Cancelled."}
            latest_ast = (failure_info.get("channel_results") or {}).get("ast_lock") or ast_lock_result
            precond_txt = "; ".join(spec.preconditions) if getattr(spec, "preconditions", None) else "none"
            extra_err = str(failure_info.get("stderr") or "").strip()
            case_fail_rows = [
                {
                    k: r[k]
                    for k in ("case_id", "status", "arguments", "expected", "actual", "reason")
                    if k in r
                }
                for r in (failure_info.get("case_results") or [])
                if isinstance(r, dict) and r.get("status") != "PASS"
            ][:6]
            case_diag = f"\nFailing test cases: {json.dumps(case_fail_rows, default=str)[:2000]}" if case_fail_rows else ""
            repair_prompt = (
                "Return exactly one JSON object with source_code, patch_summary, and assumptions. "
                "Repair this C++17 source file while preserving the specification.\n"
                f"Interface: {spec.interface or specification_json.get('interface')}\n"
                f"Preconditions: {precond_txt}\n"
                f"Contract: {spec.output_contract}\n"
                f"AST-Lock diagnostics: {latest_ast.get('signature_mismatches', [])}\n"
                f"Failure ({failure_info.get('status')}): {extra_err[:8000]}{case_diag}\n"
                f"Attempt {attempt}\nSource:\n{prev_src}"
            )
            rem_timeout = max(1, min(180, int(job_deadline - time.monotonic())))
            gen_out = model.generate(
                repair_prompt,
                max_tokens=4096,
                temperature=payload.temperature,
                timeout_seconds=rem_timeout,
                request_id=job_id,
                json_mode=True,
            )
            try:
                data_obj = decode_json_fn(gen_out["text"])
                if isinstance(data_obj, dict) and isinstance(data_obj.get("assumptions"), str):
                    data_obj = {**data_obj, "assumptions": [data_obj["assumptions"]]}
                cand = RepairCandidate.model_validate(data_obj)
                return {**cand.model_dump(), "model_metrics": gen_out}
            except (json.JSONDecodeError, ValueError, KeyError):
                return {"source_code": None, "patch_summary": "Malformed repair output", "model_metrics": gen_out}

        def _minimize_for_job(failure_info: dict[str, Any], curr_src: str) -> dict[str, Any] | None:
            if not supplied_cases or failure_info.get("status") not in {"FAILED", "FAILED_RUNTIME"}:
                return None
            failing_idx = _select_failing_case_index(failure_info, supplied_cases)
            if failing_idx is None:
                return None

            def _probe(cand_case: dict[str, Any]) -> str | None:
                remaining_s = job_deadline - time.monotonic()
                if remaining_s < 1.0:
                    return None
                rem_m = min(10, int(remaining_s))
                res = unit_fn(specification_json, curr_src, [cand_case], timeout_seconds=rem_m)
                if res.get("status") == "FAILED":
                    return "assertion_failure"
                if res.get("status") == "FAILED_RUNTIME":
                    return "runtime_failure"
                return None

            min_repair_budget = min(int(getattr(getattr(getattr(app_state, "config", None), "verification", None), "minimization_default_budget", 80)), 40)
            return minimize_test_case(
                supplied_cases[failing_idx],
                _probe,
                attempt_budget=min_repair_budget,
                deadline_monotonic=job_deadline,
            )

        need_extra_verify = bool(had_static or (isolated and (had_asan or had_ubsan)))
        req_ast_repair = (
            ast_lock_result.get("status") == "PASS"
            or bool(ast_lock_result.get("semantic_ast"))
            or ast_lock_result.get("status") in {"SIGNATURE_MISMATCH", "PARSE_FAILED"}
        )
        rem_total = max(1.0, job_deadline - time.monotonic())
        reverify_reserve = min(15.0, float(payload.time_budget_seconds) * 0.25) if rem_total >= 25.0 else 0.0
        repair_budget = max(1.0, rem_total - reverify_reserve)
        ver_cfg = getattr(getattr(app_state, "config", None), "verification", None)
        max_rep_attempts = _safe_env_int(
            "VERISPEC_MAX_REPAIR_ATTEMPTS",
            int(getattr(ver_cfg, "max_repair_attempts", 3)),
            low=1,
            high=3,
        )
        repair_history = bounded_repair(
            specification=specification_json,
            source=source,
            max_attempts=max_rep_attempts,
            test_candidate=_job_test,
            generate_candidate=_job_gen,
            minimize_failure=_minimize_for_job if supplied_cases else None,
            ast_validator=lambda c: _call_ast_lock(ast_lock_fn, c, specification=specification_json, timeout_seconds=ast_timeout),
            require_ast_pass=req_ast_repair,
            additional_verify=_job_extra_verify if need_extra_verify else None,
            time_budget_seconds=repair_budget,
        )
        repair_history["pre_repair_checks"] = pre_repair_snapshot

        final_candidate_code = repair_history.get("final_source_code")
        source_changed = bool(final_candidate_code and final_candidate_code != initial_source)
        if source_changed:
            source = str(final_candidate_code)
            final_sha = _sha256_text(source)
            # Re-run EVERY requested/executed verification channel strictly against the repaired source hash!
            refreshed = _collect_all_requested_checks(
                source=source,
                source_sha=final_sha,
                spec_sha=spec_sha,
                payload=payload,
                specification_json=specification_json,
                planned_names=planned_names,
                available_tools=available_tools,
                isolated=isolated,
                job_deadline=job_deadline,
                app_state=app_state,
                supplied_cases=supplied_cases,
                prop_key=prop_key,
                missing_entrypoint_fn=missing_entrypoint_fn,
                record_metric_fn=record_metric_fn,
                runners=runners,
            )
            _execute_planned_extras(
                stage=refreshed,
                source=source,
                source_sha=final_sha,
                spec_sha=spec_sha,
                payload=payload,
                specification_json=specification_json,
                planned_names=planned_names,
                available_tools=available_tools,
                isolated=isolated,
                job_deadline=job_deadline,
                app_state=app_state,
                supplied_cases=supplied_cases,
                record_metric_fn=record_metric_fn,
                runners=runners,
                allow_escalation=False,
            )
            checks = refreshed["checks"]
            ast_lock_result = refreshed["ast_lock_result"]
            static_result = refreshed["static_result"]
            sanitizer_results = refreshed["sanitizer_results"]
            test_results = refreshed["test_results"]
            formal_results = refreshed["formal_results"]
            check_records = refreshed["check_records"]
            executed_checks = [*refreshed["executed_checks"], "bounded_repair"]
        elif repair_history.get("attempts"):
            executed_checks.append("bounded_repair")

    if cancelled_fn():
        return None

    final_sha = _sha256_text(source)
    has_callable_fn = bool(specification_json.get("function_name") and specification_json.get("parameter_types") is not None)
    ast_lock_required = (
        bool(payload.require_ast_lock)
        if getattr(payload, "require_ast_lock", None) is not None
        else has_callable_fn
    )
    required_checks: set[str] = {"compile"}
    if ast_lock_required:
        required_checks.add("ast_lock")
    if supplied_cases:
        required_checks.add("unit")
    if payload.property_expression and payload.parameter_ranges:
        required_checks.add(prop_key)
    if payload.formal_property is not None:
        required_checks.add("z3")
    for act in planned_names:
        if act in {"static", "boundary", "asan", "ubsan", "mutation", "z3"}:
            if act == "mutation" and not supplied_cases:
                continue
            if act == "z3" and payload.formal_property is None:
                continue
            if act in {"static", "boundary", "asan", "ubsan", "mutation"} and not isolated:
                continue
            if act == "boundary" and not (specification_json.get("function_name") and specification_json.get("parameter_types")):
                continue
            required_checks.add(act)

    final_status, action_outcomes = evaluate_job_acceptance(
        checks=checks,
        ast_lock_result=ast_lock_result,
        static_result=static_result,
        sanitizer_results=sanitizer_results,
        test_results=test_results,
        formal_results=formal_results,
        check_records=check_records,
        required_checks=required_checks,
        expected_source_sha256=final_sha,
        expected_specification_sha256=spec_sha,
    )

    executed_set = set(executed_checks)
    skipped_list: list[str] = []
    planned_action_outcomes: dict[str, str] = {}
    for action in plan["actions"]:
        name = action["name"]
        canon = ACTION_TO_CANONICAL_CHECK.get(name, name)
        outcome = action_outcomes.get(name)
        if outcome is None:
            outcome = "NOT_NEEDED" if name == "minimizer" else "NOT_RUN"
        elif outcome == "STATIC_PASS":
            outcome = "PASS"
        elif outcome in {"FAILED", "COMPILE_FAILED", "RUN_FAILED", "FAILED_RUNTIME", "SANITIZER_FINDING", "COUNTEREXAMPLE_FOUND"}:
            outcome = "FAIL"
        planned_action_outcomes[name] = outcome
        already_covered = (
            canon in executed_set
            or (name == "compile" and checks.get("status") in {"PASS", "RUN_FAILED", "COMPILE_ONLY"})
            or (name == "static" and ("static_analysis" in executed_set or checks.get("status") == "COMPILE_ONLY"))
        )
        if not already_covered and name not in skipped_list:
            skipped_list.append(name)

    for label, flag in (
        ("AST-Lock semantic analysis", ast_lock_result.get("status") not in {"UNAVAILABLE", "NOT_RUN"}),
        ("independent unit tests", "unit" in test_results and test_results["unit"].get("status") not in {"TIMEOUT", "BLOCKED", "NOT_RUN"}),
        ("boundary tests", "boundary" in test_results and test_results["boundary"].get("status") not in {"UNSUPPORTED", "TIMEOUT", "BLOCKED", "NOT_RUN"}),
        ("property tests", "property" in test_results and test_results["property"].get("status") not in {"TIMEOUT", "BLOCKED", "NOT_RUN"}),
        ("differential tests", "differential" in test_results and test_results["differential"].get("status") not in {"TIMEOUT", "BLOCKED", "NOT_RUN"}),
        ("mutation testing", "mutation" in test_results and test_results["mutation"].get("status") not in {"TIMEOUT", "BLOCKED", "NOT_RUN"}),
        ("ProofCraft", bool(formal_results) and any(r.get("status") not in {"TIMEOUT", "BLOCKED", "NOT_RUN"} for r in formal_results)),
    ):
        if not flag and label not in skipped_list:
            skipped_list.append(label)
    if checks["status"] == "COMPILE_ONLY" and "unit" not in test_results:
        skipped_list.insert(0, "runtime execution")

    ast_omitted = ast_lock_result.get("status") in {"UNAVAILABLE", "NOT_RUN"}
    verification_tier = (
        "FULL_VERIFIED_WITHIN_SCOPE"
        if final_status == ReceiptStatus.VERIFIED_WITHIN_DECLARED_SCOPE.value and not ast_omitted
        else "LOWER_TIER_WITHOUT_SEMANTIC_AST"
        if ast_omitted
        else "PARTIAL_OR_FAILED"
    )
    if final_status == ReceiptStatus.FAILED.value:
        job_limitations = ["One or more required verification checks failed on final_code_hash."]
    elif final_status == ReceiptStatus.BLOCKED.value:
        job_limitations = ["One or more verification checks were blocked or exceeded the configured time budget."]
    elif final_status == ReceiptStatus.INCONCLUSIVE.value:
        job_limitations = ["Verification evidence was inconclusive or detected inconsistent revision hashes."]
    elif checks["status"] == "COMPILE_ONLY" and not any(
        isinstance(test_results.get(k), dict) and test_results[k].get("status") == "PASS"
        for k in ("unit", "property", "differential")
    ):
        job_limitations = [
            "Function-only source was compiled but not executed because it lacked a main entry point.",
            "Compilation does not establish semantic correctness.",
        ]
    else:
        job_limitations = [
            "Verified strictly for the supplied bounded checks against exact source_sha256; zero observed defects is not proof of universal correctness."
        ]
    if ast_omitted:
        job_limitations.append(
            "AST-Lock semantic validation was unavailable; full semantic verification tier was not satisfied."
            if ast_lock_required
            else "Lower-level verification mode explicitly omitted mandatory semantic AST-Lock validation."
        )

    independent_passed = any(
        isinstance(test_results.get(k), dict) and test_results[k].get("status") == "PASS"
        for k in ("unit", "property", "differential")
    )
    receipt = build_proof_receipt(
        job_id=job_id,
        status=final_status,
        scope=(
            "All required TestOracle, AST-Lock, sanitizer, and compilation checks passed on the final source digest."
            if final_status == ReceiptStatus.VERIFIED_WITHIN_DECLARED_SCOPE.value
            else "Function-only source compiled in sandbox; runtime and behavioral suite skipped."
            if checks["status"] == "COMPILE_ONLY" and not independent_passed
            else "Verification failed on final_code_hash."
            if final_status == ReceiptStatus.FAILED.value
            else "Verification checks executed on the final source digest, with unsupported or omitted required checks recorded."
        ),
        specification_hash=spec_sha,
        model_status=model.status(),
        generation_metrics=generated,
        prompt_version=prompt_version,
        initial_source=initial_source,
        final_source=source,
        repair_history=repair_history,
        compile_and_run=checks,
        static_analysis=static_result,
        ast_lock_result=ast_lock_result,
        sanitizer_results=sanitizer_results,
        test_results=test_results,
        formal_properties=formal_results,
        verification_plan=plan,
        executed_checks=executed_checks,
        skipped_checks=skipped_list,
        generation_attempts=schema_attempts,
        check_records=check_records,
        known_limitations=job_limitations,
    )
    receipt["specification_provenance"] = spec_provenance
    receipt["action_outcomes"] = action_outcomes
    receipt["planned_action_outcomes"] = planned_action_outcomes
    receipt["required_checks"] = sorted(required_checks)
    receipt["verification_tier"] = verification_tier
    receipt["ast_lock_required"] = ast_lock_required
    if "minimizer" in check_records:
        receipt["counterexample_minimization"] = check_records["minimizer"]
    receipt["planned_but_not_executed_actions"] = [
        action["name"] for action in plan["actions"]
        if planned_action_outcomes.get(action["name"]) in {"NOT_RUN", "NOT_NEEDED"}
    ]
    finalize_receipt_digest(receipt)

    result = {
        "specification": specification_json,
        "specification_provenance": spec_provenance,
        "source_code": source,
        "initial_source_code": initial_source,
        "explanation": parsed.explanation,
        "assumptions": parsed.assumptions,
        "approach": parsed.approach,
        "complexity": parsed.complexity,
        "potential_risks": parsed.potential_risks,
        "recommended_tests": parsed.recommended_tests,
        "verification": checks,
        "test_results": test_results,
        "ast_lock": ast_lock_result,
        "static_analysis": static_result,
        "sanitizers": sanitizer_results,
        "formal_properties": formal_results,
        "check_records": check_records,
        "repair": repair_history,
        "verification_plan": plan,
        "receipt": receipt,
        "model_metrics": generated,
        "oracletrust_analysis": evidence_analysis,
    }
    return {"final_status": receipt["status"], "receipt": receipt, "result": result, "source": source}
