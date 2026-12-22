from __future__ import annotations

import re
import time
from typing import Any

from .expressions import ExpressionError, to_z3_expression

PROOF_STATUSES = {
    "VERIFIED_FOR_SPECIFIED_PROPERTY",
    "COUNTEREXAMPLE_FOUND",
    "UNKNOWN",
    "TIMEOUT",
    "UNSUPPORTED",
    "INVALID_SPECIFICATION",
    "INCONCLUSIVE",
}


def check_integer_property(
    *,
    requirement: str,
    property_expression: str,
    variable_names: list[str],
    assumptions: list[str] | None = None,
    assumptions_validated: bool = False,
    array_bounds: dict[str, dict[str, str]] | None = None,
    timeout_ms: int = 1000,
    deadline_monotonic: float | None = None,
) -> dict[str, Any]:
    """Check scalar integer/Boolean properties and bounded array-index safety with Z3."""
    assumptions = assumptions or []
    array_bounds = array_bounds or {}
    base: dict[str, Any] = {
        "requirement": requirement,
        "formal_property": property_expression,
        "assumptions": assumptions,
        "array_bounds": array_bounds,
        "solver": "Z3",
        "solver_version": None,
        "timeout_ms": timeout_ms,
        "counterexample": None,
        "intermediate_representation": None,
        "scope": "Mathematical integer & abstract index-bounds formula only; this check does not execute or prove arbitrary C++ source code.",
    }
    if not requirement.strip() or not property_expression.strip() or not variable_names:
        return {**base, "status": "INVALID_SPECIFICATION", "reason": "Requirement, property, and variables are required."}
    if not 1 <= timeout_ms <= 30_000 or len(variable_names) > 32 or len(assumptions) > 64 or len(array_bounds) > 16:
        return {**base, "status": "INVALID_SPECIFICATION", "reason": "Solver bounds exceed configured limits."}
    if any(not re.fullmatch(r"[A-Za-z_]\w*", name) for name in variable_names) or len(set(variable_names)) != len(variable_names):
        return {**base, "status": "INVALID_SPECIFICATION", "reason": "Variable names must be unique simple identifiers."}
    if any(not isinstance(item, str) or len(item) > 1024 for item in assumptions) or len(property_expression) > 1024:
        return {**base, "status": "INVALID_SPECIFICATION", "reason": "Property or assumption expression exceeds 1024-char limit."}
    total_expr_chars = len(property_expression) + sum(len(item) for item in assumptions)
    for arr_name, spec in array_bounds.items():
        if not isinstance(arr_name, str) or not re.fullmatch(r"[A-Za-z_]\w*", arr_name) or len(arr_name) > 64:
            return {**base, "status": "INVALID_SPECIFICATION", "reason": f"Invalid array identifier: {arr_name!r}."}
        if not isinstance(spec, dict) or set(spec.keys()) - {"index", "length"}:
            return {**base, "status": "INVALID_SPECIFICATION", "reason": f"Malformed array bound specification for {arr_name!r}."}
        idx_expr = str(spec.get("index", "")).strip()
        len_expr = str(spec.get("length", "")).strip()
        if not 1 <= len(idx_expr) <= 256 or not 1 <= len(len_expr) <= 256:
            return {**base, "status": "INVALID_SPECIFICATION", "reason": f"Array bound expressions for {arr_name!r} must be 1..256 chars."}
        total_expr_chars += len(arr_name) + len(idx_expr) + len(len_expr)
    if total_expr_chars > 8192:
        return {**base, "status": "INVALID_SPECIFICATION", "reason": "Combined formula and array bounds text exceeds 8192-char limit."}
    if (assumptions or array_bounds) and not assumptions_validated:
        return {**base, "status": "INCONCLUSIVE",
                "reason": "No proof was attempted because assumptions lack reviewed contract evidence."}

    started = time.perf_counter()
    deadline = time.monotonic() + (timeout_ms / 1000.0)
    if deadline_monotonic is not None:
        deadline = min(deadline, deadline_monotonic)
    rem_ms_before_assump = int((deadline - time.monotonic()) * 1000.0)
    if rem_ms_before_assump <= 0:
        return {**base, "status": "TIMEOUT", "elapsed_seconds": 0.0,
                "reason": "ProofCraft timeout budget already exhausted."}
    try:
        import z3
    except ImportError:
        return {**base, "status": "UNSUPPORTED", "reason": "The pinned z3-solver package is not installed."}

    variables = {name: z3.Int(name) for name in variable_names}
    try:
        prop = to_z3_expression(property_expression, variables)
        if not z3.is_bool(prop):
            return {**base, "status": "INVALID_SPECIFICATION", "reason": "The formal property expression must be Boolean."}
        constraints = [to_z3_expression(item, variables) for item in assumptions]
        if any(not z3.is_bool(item) for item in constraints):
            return {**base, "status": "INVALID_SPECIFICATION", "reason": "Every assumption must be Boolean."}

        bound_goals: list[Any] = []
        ir_bounds: list[dict[str, str]] = []
        for arr_name, spec in array_bounds.items():
            idx_expr = str(spec.get("index", ""))
            len_expr = str(spec.get("length", ""))
            if not idx_expr or not len_expr:
                return {**base, "status": "INVALID_SPECIFICATION", "reason": f"Array bound entry for {arr_name!r} needs index and length expressions."}
            idx_z3 = to_z3_expression(idx_expr, variables)
            len_z3 = to_z3_expression(len_expr, variables)
            if not (z3.is_int(idx_z3) and z3.is_int(len_z3)):
                return {**base, "status": "INVALID_SPECIFICATION", "reason": f"Array bound index/length for {arr_name!r} must be integer expressions."}
            constraints.append(len_z3 >= 0)
            bound_goals.append(z3.And(idx_z3 >= 0, idx_z3 < len_z3))
            ir_bounds.append({"array": arr_name, "index": idx_expr, "length": len_expr, "constraint": f"0 <= ({idx_expr}) < ({len_expr})"})
        full_goal = z3.And(prop, *bound_goals) if bound_goals else prop
    except ExpressionError as exc:
        return {**base, "status": "UNSUPPORTED", "reason": str(exc)}
    except (z3.Z3Exception, TypeError) as exc:
        return {**base, "status": "INVALID_SPECIFICATION", "reason": f"Incompatible expression types: {type(exc).__name__}."}

    assump_rem_ms = max(1, int((deadline - time.monotonic()) * 1000.0))
    if deadline <= time.monotonic():
        return {**base, "status": "TIMEOUT", "elapsed_seconds": time.perf_counter() - started,
                "solver_version": z3.get_version_string(),
                "reason": "ProofCraft timeout budget exhausted before assumption check."}
    assump_solver = z3.Solver()
    assump_solver.set(timeout=assump_rem_ms)
    assump_solver.add(*constraints)
    try:
        assump_outcome = assump_solver.check()
    except z3.Z3Exception as exc:
        return {**base, "status": "UNKNOWN",
                "reason": f"Z3 could not decide assumption satisfiability: {type(exc).__name__}.",
                "elapsed_seconds": time.perf_counter() - started, "solver_version": z3.get_version_string()}

    if assump_outcome == z3.unsat:
        return {
            **base,
            "status": "INVALID_SPECIFICATION",
            "intermediate_representation": {
                "kind": "RestrictedIntegerAndBoundsIR-v1",
                "variables": dict.fromkeys(variable_names, "Int"),
                "assumptions": assumptions,
                "array_index_bounds": ir_bounds,
                "property": property_expression,
                "smt2": assump_solver.to_smt2(),
            },
            "elapsed_seconds": time.perf_counter() - started,
            "solver_version": z3.get_version_string(),
            "reason": "Supplied assumptions or array-bound length constraints are contradictory (unsatisfiable); refusing vacuous proof.",
        }
    if assump_outcome == z3.unknown:
        assump_reason = assump_solver.reason_unknown()
        return {
            **base,
            "status": "TIMEOUT" if "timeout" in assump_reason.casefold() else "UNKNOWN",
            "elapsed_seconds": time.perf_counter() - started,
            "solver_version": z3.get_version_string(),
            "reason": f"Could not decide assumption satisfiability: {assump_reason}",
        }

    rem_solver_ms = int((deadline - time.monotonic()) * 1000.0)
    if rem_solver_ms <= 0:
        return {
            **base,
            "status": "TIMEOUT",
            "elapsed_seconds": time.perf_counter() - started,
            "solver_version": z3.get_version_string(),
            "reason": "Shared ProofCraft timeout budget exhausted after assumption check.",
        }
    solver = z3.Solver()
    solver.set(timeout=max(1, rem_solver_ms))
    solver.add(*constraints)
    solver.add(z3.Not(full_goal))
    smt2 = solver.to_smt2()
    ir = {
        "kind": "RestrictedIntegerAndBoundsIR-v1",
        "variables": dict.fromkeys(variable_names, "Int"),
        "assumptions": assumptions,
        "array_index_bounds": ir_bounds,
        "property": property_expression,
        "smt2": smt2,
    }

    try:
        outcome = solver.check()
    except z3.Z3Exception as exc:
        return {**base, "status": "UNKNOWN", "intermediate_representation": ir,
                "reason": f"Z3 could not decide the formula: {type(exc).__name__}.",
                "elapsed_seconds": time.perf_counter() - started, "solver_version": z3.get_version_string()}

    elapsed = time.perf_counter() - started
    common = {**base, "intermediate_representation": ir, "elapsed_seconds": elapsed,
              "solver_version": z3.get_version_string()}
    if outcome == z3.unsat:
        return {**common, "status": "VERIFIED_FOR_SPECIFIED_PROPERTY",
                "reason": "The negated property (and any specified index bounds) is unsatisfiable under the supplied assumptions."}
    if outcome == z3.sat:
        model = solver.model()
        counterexample = {name: str(model.eval(symbol, model_completion=True)) for name, symbol in variables.items()}
        return {**common, "status": "COUNTEREXAMPLE_FOUND", "counterexample": counterexample,
                "reason": "A mathematical integer assignment violates the property or index-bounds constraint."}
    reason = solver.reason_unknown()
    return {**common, "status": "TIMEOUT" if "timeout" in reason.casefold() else "UNKNOWN", "reason": reason}
