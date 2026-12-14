"""Modular job verification pipeline, ProofCraft contract binding, acceptance evaluation, and trust boundaries."""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from typing import Any, Callable

from fastapi import HTTPException, Request

from .ast_lock import validate_generated_against_index
from .minimizer import minimize_test_case
from .oracletrust_engine import analyze_provenance_graph
from .receipt import build_proof_receipt
from .repair import bounded_repair
from .resources import ResourceUnavailable
from .schemas import ProofCraftRequest, ReceiptStatus
from .specification import classify_requirement_provenance
from .strataroute import escalate_on_failure, plan_verification
from .testoracle import TestOracleError

ACTION_TO_CANONICAL_CHECK: dict[str, str] = {
    "compile": "compile",
    "static": "static_analysis",
    "unit": "unit_tests",
    "boundary": "unit_tests",
    "property": "property_tests",
    "differential": "differential_tests",
    "asan": "sanitizer_address",
    "ubsan": "sanitizer_undefined",
    "mutation": "mutation_tests",
    "z3": "proofcraft",
    "minimizer": "counterexample_minimizer",
}

BLOCKING_TOOL_STATUSES = {"BLOCKED", "TIMEOUT"}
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
}


def enforce_local_review_boundary(request: Request) -> None:
    """Enforce the local-operator trust boundary for review/validation endpoints."""
    configured_token = os.getenv("VERISPEC_OPERATOR_TOKEN", "").strip()
    if configured_token:
        supplied = request.headers.get("X-VeriSpec-Operator-Token", "").strip()
        if supplied != configured_token:
            raise HTTPException(
                status_code=403,
                detail="Human review endpoints require a valid X-VeriSpec-Operator-Token header.",
            )
    client_host = (request.client.host if request.client else "") or ""
    allowed_hosts = {"127.0.0.1", "::1", "localhost", "testclient"}
    if client_host not in allowed_hosts:
        raise HTTPException(
            status_code=403,
            detail="Human review endpoints accept local-operator loopback requests only.",
        )


def _normalize_expr(value: Any) -> str:
    return re.sub(r"\s+", "", str(value or "")).strip()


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

    metadata = json.loads(row["metadata_json"]) if row["metadata_json"] else {}
    review = metadata.get("human_review")
    base_trusted = (
        row["node_type"] == "CONTRACT"
        and row["validation_state"] == "VALIDATED"
        and row["origin"] == "human_review"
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
    elif meta_fn.casefold() != spec_fn.casefold():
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
        norm_content = re.sub(r"\s+", " ", str(row["content"] or "")).casefold()
        if isinstance(approved_assumps, list):
            allowed = {re.sub(r"\s+", " ", str(a)).strip() for a in approved_assumps}
            submitted = {re.sub(r"\s+", " ", str(a)).strip() for a in payload.assumptions}
            if not submitted.issubset(allowed):
                binding_ok = False
                contract_binding_error = "Reviewed contract does not authorize all submitted assumptions."
        else:
            if any(re.sub(r"\s+", " ", str(a)).strip().casefold() not in norm_content for a in payload.assumptions):
                binding_ok = False
                contract_binding_error = "Reviewed contract content does not cover all submitted assumptions."

    if not base_trusted and contract_binding_error is None:
        contract_binding_error = "Contract evidence node lacks validated human review."

    assumptions_validated = base_trusted and binding_ok
    approved_sha = (
        hashlib.sha256(
            json.dumps(
                {
                    "specification_id": specification_id,
                    "function_name": spec_fn,
                    "assumptions": payload.assumptions,
                    "array_bounds": payload.array_bounds,
                },
                sort_keys=True,
            ).encode("utf-8")
        ).hexdigest()
        if assumptions_validated
        else None
    )
    return assumptions_validated, contract_binding_error, approved_sha


def load_scoped_counterfactual_context(
    connection: Any,
    specification_id: str,
    spec: dict[str, Any],
    selected_ids: list[str] | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Load strictly specification- & function-scoped evidence nodes and relationships for counterfactuals."""
    spec_fn = str(spec.get("function_name") or "").strip()

    def _row_to_node(row: Any) -> dict[str, Any]:
        meta = json.loads(row["metadata_json"]) if row["metadata_json"] else {}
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
            if not ev_fn or ev_fn.casefold() != spec_fn.casefold():
                return False
        return True

    if selected_ids:
        placeholders = ",".join("?" for _ in selected_ids)
        rows = connection.execute(
            f"SELECT * FROM evidence_nodes WHERE id IN ({placeholders})",
            selected_ids,
        ).fetchall()
        if len(rows) != len(selected_ids):
            raise HTTPException(
                status_code=422,
                detail="One or more selected OracleTrust evidence identifiers no longer exist.",
            )
        row_map = {r["id"]: _row_to_node(r) for r in rows}
        scoped_nodes = [row_map[eid] for eid in selected_ids if eid in row_map]
        for node in scoped_nodes:
            if not _matches_spec_scope(node):
                raise HTTPException(
                    status_code=422,
                    detail=(
                        f"Evidence node {node['node_id']} does not belong strictly to specification "
                        f"'{specification_id}' and function '{spec_fn or 'unspecified'}'."
                    ),
                )
    else:
        # Never fetch global unscoped evidence: scan bounded recent records and filter strictly by scope.
        rows = connection.execute(
            "SELECT * FROM evidence_nodes ORDER BY created_at DESC LIMIT 1000"
        ).fetchall()
        scoped_nodes = [n for n in (_row_to_node(r) for r in rows) if _matches_spec_scope(n)]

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

    return enriched_nodes, scoped_edges


def compute_available_tools(
    *,
    isolated: bool,
    has_compiler: bool,
    has_unit_cases: bool,
    has_property_spec: bool,
    has_differential_spec: bool,
    has_z3: bool,
) -> set[str]:
    """Return strictly the verification tools runnable for this specific job context."""
    if not (isolated and has_compiler):
        return set()
    tools = {"compile", "static", "asan", "ubsan"}
    if has_unit_cases:
        tools.update({"unit", "boundary", "mutation", "minimizer"})
    if has_differential_spec:
        tools.add("differential")
    elif has_property_spec:
        tools.add("property")
    if has_property_spec:
        tools.add("minimizer")
        if has_z3:
            tools.add("z3")
    return tools


def evaluate_job_acceptance(
    *,
    checks: dict[str, Any],
    ast_lock_result: dict[str, Any],
    static_result: dict[str, Any] | None,
    sanitizer_results: dict[str, Any],
    test_results: dict[str, Any],
) -> tuple[str, dict[str, str]]:
    """Single authoritative fail-closed acceptance evaluator across all verification channels."""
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

    for suite_key in ("unit", "property", "differential", "mutation"):
        res = test_results.get(suite_key)
        if isinstance(res, dict):
            outcomes[suite_key] = str(res.get("status") or "UNKNOWN")

    blocking_reasons = any(
        status in BLOCKING_TOOL_STATUSES
        for status in outcomes.values()
    )
    if blocking_reasons:
        return ReceiptStatus.BLOCKED.value, outcomes

    san_failed = any(
        isinstance(res, dict) and str(res.get("status") or "") not in {"PASS", "UNSUPPORTED", "STATIC_PASS"}
        for res in sanitizer_results.values()
    )
    ast_failed = ast_status in {"SIGNATURE_MISMATCH", "PARSE_FAILED"}
    static_failed = isinstance(static_result, dict) and static_result.get("status") not in {"STATIC_PASS", "PASS", "UNSUPPORTED"}
    test_failed = any(
        isinstance(res, dict) and str(res.get("status") or "") not in {"PASS", "UNSUPPORTED"}
        for res in test_results.values()
    )

    if checks.get("status") not in {"PASS", "COMPILE_ONLY"} or san_failed or ast_failed or static_failed or test_failed:
        return ReceiptStatus.FAILED.value, outcomes

    unit_status = test_results.get("unit", {}).get("status") if isinstance(test_results.get("unit"), dict) else None
    prop_status = test_results.get("property", {}).get("status") if isinstance(test_results.get("property"), dict) else None
    diff_status = test_results.get("differential", {}).get("status") if isinstance(test_results.get("differential"), dict) else None
    independent_passed = unit_status == "PASS" or prop_status == "PASS" or diff_status == "PASS"

    if independent_passed:
        return ReceiptStatus.VERIFIED_WITHIN_DECLARED_SCOPE.value, outcomes
    return ReceiptStatus.PARTIALLY_VERIFIED.value, outcomes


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
    on_repair_start_fn: Callable[[], None] | None = None,
    decode_json_fn: Callable[[str], Any],
    missing_entrypoint_fn: Callable[[dict[str, Any]], bool],
    record_metric_fn: Callable[[str, dict[str, Any], str], None],
    runners: dict[str, Callable[..., dict[str, Any]]],
    prompt_version: str,
) -> dict[str, Any] | None:
    """Execute planned verification, bounded self-repair, escalation, and ProofReceipt construction."""
    initial_source = parsed.source_code
    source = initial_source
    ast_lock_result = validate_generated_against_index(source, specification=specification_json)
    plan = plan_verification(
        source=source,
        specification_complete=True,
        time_budget_seconds=payload.time_budget_seconds,
        historical_costs=history,
        available_tools=available_tools,
        available_memory_bytes=memory_available,
        oracletrust_status=evidence_analysis["status"],
    )
    if cancelled_fn():
        return None

    executed_checks: list[str] = []
    if ast_lock_result.get("semantic_ast"):
        executed_checks.append("ast_lock")

    static_result: dict[str, Any] | None = None
    sanitizer_results: dict[str, Any] = {}
    test_results: dict[str, Any] = {}
    repair_history: dict[str, Any] | None = None
    verify_cpp_fn = runners["verify_cpp"]
    static_fn = runners["run_cpp_static_analysis"]
    sanitized_fn = runners["verify_cpp_sanitized"]
    unit_fn = runners["run_unit_suite"]
    prop_fn = runners["run_generated_property_suite"]
    mutation_fn = runners.get("run_mutation_suite")

    try:
        with app_state.resources.track("job_compile_and_run") as measurements:
            checks = verify_cpp_fn(source, timeout_seconds=min(payload.time_budget_seconds, 60))
            if missing_entrypoint_fn(checks):
                compile_only = static_fn(source, timeout_seconds=min(payload.time_budget_seconds, 60))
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
        record_metric_fn("compile_and_run", measurements, checks.get("status", "UNKNOWN"))
    except ResourceUnavailable as exc:
        checks = {
            "status": "BLOCKED",
            "reason": str(exc),
            "scope": "Verification was not admitted due to local resource limits.",
        }

    if checks["status"] in {"PASS", "RUN_FAILED"}:
        executed_checks.extend(["compile", "sandbox_process_exit"])
    elif checks["status"] == "COMPILE_ONLY":
        executed_checks.append("compile_only")

    supplied_cases = [c.model_dump() for c in payload.verification_cases] if payload.verification_cases else []
    if supplied_cases and checks["status"] in {"PASS", "COMPILE_ONLY", "RUN_FAILED"}:
        try:
            unit_res = unit_fn(
                specification_json,
                source,
                supplied_cases,
                timeout_seconds=min(max(1, int(job_deadline - time.monotonic())), 45),
            )
        except TestOracleError as exc:
            unit_res = {"mode": "unit", "status": "UNSUPPORTED", "reason": str(exc), "case_results": []}
        test_results["unit"] = unit_res
        executed_checks.append("unit_tests")

    prop_key = "differential" if payload.differential_reference else "property"
    if (
        payload.property_expression
        and payload.parameter_ranges
        and checks["status"] in {"PASS", "COMPILE_ONLY", "RUN_FAILED"}
        and (job_deadline - time.monotonic()) > 15
    ):
        bounds = [r.model_dump() for r in payload.parameter_ranges]
        try:
            prop_res = prop_fn(
                specification_json,
                source,
                bounds,
                payload.property_expression,
                mode=prop_key,
                reference_expression=payload.differential_reference,
                timeout_seconds=min(max(1, int(job_deadline - time.monotonic())), 45),
            )
        except TestOracleError as exc:
            prop_res = {"mode": prop_key, "status": "UNSUPPORTED", "reason": str(exc)}
        test_results[prop_key] = prop_res
        executed_checks.append("differential_tests" if prop_key == "differential" else "property_tests")

    planned_names = {a["name"] for a in plan["actions"]}
    if payload.execute_plan and isolated and checks["status"] in {"PASS", "COMPILE_ONLY", "RUN_FAILED"}:
        unit_failed = test_results.get("unit", {}).get("status") not in {None, "PASS", "UNSUPPORTED"}
        if checks["status"] != "PASS" or unit_failed:
            escalated = escalate_on_failure(
                "UNIT_FAILED" if unit_failed else checks["status"],
                remaining_budget_seconds=max(0.0, job_deadline - time.monotonic()),
                already_executed=set(executed_checks),
                available_tools=available_tools,
            )
            planned_names.update(escalated)
            plan["escalated_actions"] = escalated

        if "static" in planned_names and static_result is None and (job_deadline - time.monotonic()) > 10:
            try:
                with app_state.resources.track("static_analysis") as s_meas:
                    static_result = static_fn(source, timeout_seconds=20)
                static_result["resource_measurements"] = s_meas
                executed_checks.append("static_analysis")
            except ResourceUnavailable:
                pass

        for san_tool, san_mode in (("asan", "address"), ("ubsan", "undefined")):
            if san_tool in planned_names and (job_deadline - time.monotonic()) > 20:
                try:
                    with app_state.resources.track(f"sanitizer_{san_mode}") as san_meas:
                        san_res = sanitized_fn(source, san_mode, timeout_seconds=25, run_seconds=8)
                    san_res["resource_measurements"] = san_meas
                    sanitizer_results[san_mode] = san_res
                    executed_checks.append(f"sanitizer_{san_mode}")
                except ResourceUnavailable:
                    pass

        if (
            "mutation" in planned_names
            and supplied_cases
            and mutation_fn is not None
            and (job_deadline - time.monotonic()) > 25
        ):
            try:
                mut_res = mutation_fn(
                    specification_json,
                    source,
                    supplied_cases,
                    limit=10,
                    time_budget_seconds=min(25, max(5, int(job_deadline - time.monotonic()))),
                    timeout_seconds=15,
                )
            except TestOracleError as exc:
                mut_res = {"mode": "mutation", "status": "UNSUPPORTED", "reason": str(exc)}
            test_results["mutation"] = mut_res
            executed_checks.append("mutation_tests")

    unit_failing = bool(test_results.get("unit") and test_results["unit"].get("status") not in {"PASS", "UNSUPPORTED"})
    prop_failing = bool(test_results.get(prop_key) and test_results[prop_key].get("status") not in {"PASS", "UNSUPPORTED"})
    san_failing = any(
        isinstance(r, dict) and r.get("status") in {"SANITIZER_FINDING", "RUN_FAILED"}
        for r in sanitizer_results.values()
    )
    ast_failing = ast_lock_result.get("status") in {"SIGNATURE_MISMATCH", "PARSE_FAILED"}
    needs_repair = (
        checks.get("status") in {"COMPILE_FAILED", "RUN_FAILED"}
        or unit_failing
        or prop_failing
        or san_failing
        or ast_failing
    )

    if payload.run_repair and needs_repair and spec.output_contract and not cancelled_fn():
        from .schemas import RepairCandidate
        if on_repair_start_fn is not None:
            on_repair_start_fn()

        def _job_test(candidate_src: str) -> dict[str, Any]:
            if cancelled_fn():
                return {"status": "BLOCKED", "reason": "Cancelled during repair verification."}
            rem = max(1, min(30, int(job_deadline - time.monotonic())))
            if supplied_cases:
                try:
                    return unit_fn(specification_json, candidate_src, supplied_cases, timeout_seconds=rem)
                except TestOracleError as exc:
                    return {"status": "UNSUPPORTED", "reason": str(exc)}
            return verify_cpp_fn(candidate_src, timeout_seconds=rem)

        def _job_gen(prev_src: str, failure_info: dict[str, Any], attempt: int) -> dict[str, Any]:
            if cancelled_fn():
                return {"source_code": None, "patch_summary": "Cancelled."}
            repair_prompt = (
                "Return exactly one JSON object with source_code, patch_summary, and assumptions. "
                "Repair this C++17 source file while preserving the specification.\n"
                f"Contract: {spec.output_contract}\n"
                f"AST-Lock diagnostics: {ast_lock_result.get('signature_mismatches', [])}\n"
                f"Failure ({failure_info.get('status')}): {str(failure_info.get('stderr', ''))[:8000]}\n"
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
            if not supplied_cases or failure_info.get("status") != "FAILED":
                return None
            failing_idx = next(
                (i for i, row in enumerate(failure_info.get("case_results") or []) if row.get("status") == "FAIL"),
                None,
            )
            if failing_idx is None:
                return None

            def _probe(cand_case: dict[str, Any]) -> str | None:
                rem_m = max(1, min(10, int(job_deadline - time.monotonic())))
                res = unit_fn(specification_json, curr_src, [cand_case], timeout_seconds=rem_m)
                if res.get("status") == "FAILED":
                    return "assertion_failure"
                if res.get("status") == "FAILED_RUNTIME":
                    return "runtime_failure"
                return None

            return minimize_test_case(supplied_cases[failing_idx], _probe, attempt_budget=30)

        repair_history = bounded_repair(
            specification=specification_json,
            source=source,
            max_attempts=min(3, int(os.getenv("VERISPEC_MAX_REPAIR_ATTEMPTS", "3"))),
            test_candidate=_job_test,
            generate_candidate=_job_gen,
            minimize_failure=_minimize_for_job if supplied_cases else None,
            ast_validator=lambda c: validate_generated_against_index(c, specification=specification_json),
            additional_verify=(
                (lambda c: sanitized_fn(c, "address", timeout_seconds=25, run_seconds=8))
                if isolated and sanitizer_results.get("address") is not None
                else None
            ),
            time_budget_seconds=max(1.0, job_deadline - time.monotonic()),
        )
        if repair_history.get("status") == "REPAIRED" and repair_history.get("final_source_code"):
            source = repair_history["final_source_code"]
            repaired_ver = repair_history["revisions"][-1].get("verification") or checks
            ast_lock_result = validate_generated_against_index(source, specification=specification_json)
            if isinstance(repaired_ver.get("additional_verification"), dict):
                sanitizer_results["address"] = repaired_ver["additional_verification"]
            if supplied_cases:
                test_results["unit"] = repaired_ver
                if checks.get("status") in {"COMPILE_FAILED", "RUN_FAILED"}:
                    checks = repaired_ver.get("execution") or checks
            else:
                checks = repaired_ver
            executed_checks.append("bounded_repair")

    if cancelled_fn():
        return None

    final_status, action_outcomes = evaluate_job_acceptance(
        checks=checks,
        ast_lock_result=ast_lock_result,
        static_result=static_result,
        sanitizer_results=sanitizer_results,
        test_results=test_results,
    )

    executed_set = set(executed_checks)
    skipped_list: list[str] = []
    for action in plan["actions"]:
        name = action["name"]
        canon = ACTION_TO_CANONICAL_CHECK.get(name, name)
        already_covered = (
            canon in executed_set
            or (name == "compile" and checks.get("status") in {"PASS", "RUN_FAILED", "COMPILE_ONLY"})
            or (name == "static" and ("static_analysis" in executed_set or checks.get("status") == "COMPILE_ONLY"))
            or (name == "boundary" and "unit_tests" in executed_set)
        )
        if not already_covered and name not in skipped_list:
            skipped_list.append(name)

    for label, flag in (
        ("independent unit tests", "unit" in test_results),
        ("property tests", "property" in test_results),
        ("differential tests", "differential" in test_results),
        ("mutation testing", "mutation" in test_results),
        ("fuzzing", False),
        ("ProofCraft", False),
    ):
        if not flag and label not in skipped_list:
            skipped_list.append(label)
    if checks["status"] == "COMPILE_ONLY" and "unit" not in test_results:
        skipped_list.insert(0, "runtime execution")

    independent_passed = (
        test_results.get("unit", {}).get("status") == "PASS"
        or test_results.get("property", {}).get("status") == "PASS"
        or test_results.get("differential", {}).get("status") == "PASS"
    )
    receipt = build_proof_receipt(
        job_id=job_id,
        status=final_status,
        scope=(
            "Independent TestOracle checks and sandboxed compilation passed within the declared scope."
            if final_status == ReceiptStatus.VERIFIED_WITHIN_DECLARED_SCOPE.value
            else "Function-only source compiled in sandbox; runtime and behavioral suite skipped."
            if checks["status"] == "COMPILE_ONLY" and not independent_passed
            else "Sandboxed compilation, execution, and selected StrataRoute checks completed; independent unit cases were not supplied."
        ),
        specification_hash=spec.content_hash,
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
        verification_plan=plan,
        executed_checks=executed_checks,
        skipped_checks=skipped_list,
        generation_attempts=schema_attempts,
        known_limitations=(
            ["Function-only source was compiled but not executed because it lacked a main entry point.",
             "Compilation does not establish semantic correctness."]
            if checks["status"] == "COMPILE_ONLY" and not independent_passed
            else ["Verified strictly for the supplied bounded test cases/properties; zero observed defects is not proof of universal correctness."]
        ),
    )
    receipt["specification_provenance"] = spec_provenance
    receipt["action_outcomes"] = action_outcomes
    receipt["planned_but_not_executed_actions"] = [
        action["name"] for action in plan["actions"]
        if ACTION_TO_CANONICAL_CHECK.get(action["name"], action["name"]) not in executed_set
        and not (action["name"] == "compile" and checks.get("status") in {"PASS", "RUN_FAILED", "COMPILE_ONLY"})
        and not (action["name"] == "static" and checks.get("status") == "COMPILE_ONLY")
        and not (action["name"] == "boundary" and "unit_tests" in executed_set)
    ]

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
        "repair": repair_history,
        "verification_plan": plan,
        "receipt": receipt,
        "model_metrics": generated,
        "oracletrust_analysis": evidence_analysis,
    }
    return {"final_status": final_status, "receipt": receipt, "result": result, "source": source}
