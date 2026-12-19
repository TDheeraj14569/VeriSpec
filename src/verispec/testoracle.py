from __future__ import annotations

import math
import re
import secrets
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from hypothesis import given, settings
from hypothesis import seed as hypothesis_seed
from hypothesis import strategies as st

from .expressions import ExpressionError, to_cpp_expression
from .sandbox import verify_cpp, verify_cpp_rapidcheck


class TestOracleError(ValueError):
    __test__ = False



_INT_LIMITS = {
    "short": (-(2**15), 2**15 - 1), "unsigned short": (0, 2**16 - 1),
    "int": (-(2**31), 2**31 - 1), "unsigned": (0, 2**32 - 1),
    "unsigned int": (0, 2**32 - 1), "long": (-(2**63), 2**63 - 1),
    "long long": (-(2**63), 2**63 - 1), "unsigned long": (0, 2**64 - 1),
    "unsigned long long": (0, 2**64 - 1), "size_t": (0, 2**64 - 1),
    "std::size_t": (0, 2**64 - 1), "std::int32_t": (-(2**31), 2**31 - 1),
    "int32_t": (-(2**31), 2**31 - 1), "std::int64_t": (-(2**63), 2**63 - 1),
    "int64_t": (-(2**63), 2**63 - 1), "std::uint32_t": (0, 2**32 - 1),
    "uint32_t": (0, 2**32 - 1), "std::uint64_t": (0, 2**64 - 1), "uint64_t": (0, 2**64 - 1),
}
_BOOL_TYPES = {"bool"}
_FLOAT_TYPES = {"float", "double"}
_STRING_TYPES = {"string", "std::string"}
_VECTOR_RE = re.compile(r"^(?:std::)?vector\s*<\s*([^<>]+)\s*>$")
_FUNCTION_RE = re.compile(r"^(?:[A-Za-z_]\w*::)*[A-Za-z_]\w*$")
_TOKEN_RE = re.compile(r"""^\s*#[^\n]*|//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|(?:&&|\|\||<=|>=|==|!=|\+\+|--|->|::)|[A-Za-z_]\w*|\d+(?:\.\d+)?|[^\s]""", re.MULTILINE)


def normalize_type(spelling: str) -> str:
    value = re.sub(r"\b(?:const|volatile)\b|&&|[&]", "", spelling).strip()
    value = re.sub(r"\s+", " ", value)
    return value


def _vector_element(type_name: str) -> str | None:
    match = _VECTOR_RE.fullmatch(type_name)
    return normalize_type(match.group(1)) if match else None


def _valid_type(type_name: str, *, allow_vector: bool = True) -> str:
    normalized = normalize_type(type_name)
    if normalized in _INT_LIMITS or normalized in _BOOL_TYPES | _FLOAT_TYPES | _STRING_TYPES:
        return normalized
    element = _vector_element(normalized) if allow_vector else None
    if element and (element in _INT_LIMITS or element in _BOOL_TYPES | _FLOAT_TYPES | _STRING_TYPES):
        return normalized
    raise TestOracleError(f"Unsupported C++ test type: {type_name!r}.")


def _string_literal(value: str) -> str:
    encoded = value.encode("utf-8")
    return 'std::string("' + "".join(f"\\{byte:03o}" for byte in encoded) + '")'


def _literal(value: Any, type_name: str) -> str:
    type_name = _valid_type(type_name)
    element = _vector_element(type_name)
    if element:
        if not isinstance(value, list):
            raise TestOracleError(f"Expected a JSON array for {type_name}.")
        return f"std::vector<{element}>{{" + ", ".join(_literal(item, element) for item in value) + "}"
    if type_name in _BOOL_TYPES:
        if not isinstance(value, bool):
            raise TestOracleError("Expected a JSON Boolean for bool.")
        return "true" if value else "false"
    if type_name in _INT_LIMITS:
        if isinstance(value, bool) or not isinstance(value, int):
            raise TestOracleError(f"Expected a JSON integer for {type_name}.")
        low, high = _INT_LIMITS[type_name]
        if not low <= value <= high:
            raise TestOracleError(f"Integer test value is outside {type_name} range.")
        return str(value)
    if type_name in _FLOAT_TYPES:
        if isinstance(value, bool) or not isinstance(value, (float, int)):
            raise TestOracleError(f"Expected a numeric value for {type_name}.")
        fval = float(value)
        if math.isnan(fval):
            return f"std::numeric_limits<{type_name}>::quiet_NaN()"
        if math.isinf(fval):
            sign = "-" if fval < 0 else ""
            return f"({sign}std::numeric_limits<{type_name}>::infinity())"
        return f"{fval!r}f" if type_name == "float" else repr(fval)
    if type_name in _STRING_TYPES:
        if not isinstance(value, str):
            raise TestOracleError(f"Expected a JSON string for {type_name}.")
        return _string_literal(value)
    raise TestOracleError(f"Unsupported C++ test type: {type_name!r}.")


def _specification_fields(spec: dict[str, Any]) -> tuple[str, list[str], str]:
    function = spec.get("function_name")
    if not isinstance(function, str) or not _FUNCTION_RE.fullmatch(function):
        raise TestOracleError("The specification must contain a simple C++ function_name.")
    parameter_types = spec.get("parameter_types")
    if not isinstance(parameter_types, list):
        raise TestOracleError("The specification parameter_types must be a list.")
    params = [_valid_type(str(item)) for item in parameter_types]
    result_type = _valid_type(str(spec.get("return_type") or "int"), allow_vector=True)
    return function, params, result_type


def build_unit_harness(spec: dict[str, Any], cases: Sequence[dict[str, Any]], *,
                       fail_fast: bool = False) -> tuple[str, str]:
    if not cases or len(cases) > 500:
        raise TestOracleError("A unit suite must contain 1 to 500 test cases.")
    function, parameter_types, result_type = _specification_fields(spec)
    if result_type == "void":
        raise TestOracleError("Void-returning functions need an explicit observation adapter, which this runner does not yet support.")
    nonce = secrets.token_hex(12)
    lines = ["#include <cmath>", "#include <cstdint>", "#include <iostream>", "#include <limits>",
             "#include <string>", "#include <vector>",
             "int main() {", "  int checks = 0;"]
    for index, case in enumerate(cases):
        arguments = case.get("arguments")
        if arguments is None:
            arguments = []
        if not isinstance(arguments, list) or len(arguments) != len(parameter_types):
            raise TestOracleError(f"Case {index + 1} must provide {len(parameter_types)} arguments.")
        raw_expected = case.get("expected")
        expected = _literal(raw_expected, result_type)
        args = ", ".join(_literal(value, type_name) for value, type_name in zip(arguments, parameter_types))
        actual_name = f"vs_actual_{index}"
        lines.append(f"  const auto {actual_name} = {function}({args});")
        if result_type in _FLOAT_TYPES and raw_expected is not None:
            fval = float(raw_expected)
            if math.isnan(fval):
                comparison = f"std::isnan(static_cast<double>({actual_name}))"
            elif math.isinf(fval):
                comparison = f"(static_cast<double>({actual_name}) == static_cast<double>({expected}))"
            else:
                default_tol = 1e-5 if result_type == "float" else 1e-9
                atol = float(case["atol"]) if case.get("atol") is not None else default_tol
                rtol = float(case["rtol"]) if case.get("rtol") is not None else default_tol
                comparison = (
                    f"(std::isfinite(static_cast<double>({actual_name})) && "
                    f"std::fabs(static_cast<double>({actual_name}) - static_cast<double>({expected})) <= "
                    f"({atol!r} + {rtol!r} * std::fabs(static_cast<double>({expected}))))"
                )
        else:
            comparison = f"({actual_name} == {expected})"
        marker = f"VSPEC_{nonce}_{index}"
        if fail_fast:
            lines.extend([
                f"  if (!({comparison})) {{ std::cout << \"{marker}_FAIL\\n\"; return {100 + index % 100}; }}",
                f"  std::cout << \"{marker}_PASS\\n\";",
                "  ++checks;",
            ])
        else:
            lines.extend([
                f"  if ({comparison}) {{ std::cout << \"{marker}_PASS\\n\"; ++checks; }}",
                f"  else {{ std::cout << \"{marker}_FAIL\\n\"; }}",
            ])
    lines.extend([f"  return checks == {len(cases)} ? 0 : 1;", "}"])
    return "\n".join(lines), nonce


def _combine_candidate_and_harness(source: str, harness: str, nonce: str) -> str:
    candidate_entrypoint = f"verispec_candidate_entry_{nonce}"
    return f"#define main {candidate_entrypoint}\n{source}\n#undef main\n{harness}"


def run_unit_suite(spec: dict[str, Any], source: str, cases: Sequence[dict[str, Any]], *,
                   timeout_seconds: int = 30, fail_fast: bool = False) -> dict[str, Any]:
    harness, nonce = build_unit_harness(spec, cases, fail_fast=fail_fast)
    run = verify_cpp(_combine_candidate_and_harness(source, harness, nonce), timeout_seconds=timeout_seconds,
                     run_seconds=min(timeout_seconds, 10))
    markers = [f"VSPEC_{nonce}_{index}" for index in range(len(cases))]
    passed = [marker + "_PASS" in run.get("stdout", "") for marker in markers]
    failed = [marker + "_FAIL" in run.get("stdout", "") for marker in markers]
    if run["status"] == "PASS":
        status = "PASS" if all(passed) else "INCONCLUSIVE"
    elif run["status"] == "RUN_FAILED":
        status = "FAILED" if any(failed) else "FAILED_RUNTIME"
    elif run["status"] == "COMPILE_FAILED":
        status = "COMPILE_FAILED"
    else:
        status = run["status"]
    results = []
    for index, case in enumerate(cases):
        case_status = "PASS" if passed[index] else "FAIL" if failed[index] else "NOT_RUN"
        results.append({"case_id": str(case.get("case_id", index + 1)), "status": case_status})
    return {"mode": "unit", "status": status, "case_count": len(cases),
            "passed_cases": sum(passed), "failed_cases": sum(failed), "case_results": results,
            "execution": run,
            "test_provenance": "Caller-supplied expected values; VeriSpec generated only the bounded C++ harness.",
            "scope": "Observed function results for explicit cases in the configured sandbox."}


def generate_integer_examples(bounds: Sequence[dict[str, int]], *, examples: int, seed: int) -> list[tuple[int, ...]]:
    if not bounds or len(bounds) > 32 or not 1 <= examples <= 2000:
        raise TestOracleError("Property generation requires 1-32 integer ranges and 1-2000 examples.")
    strategies = []
    for index, bound in enumerate(bounds):
        low, high = bound.get("minimum"), bound.get("maximum")
        if isinstance(low, bool) or isinstance(high, bool) or not isinstance(low, int) or not isinstance(high, int) or low > high:
            raise TestOracleError(f"Parameter range {index + 1} is invalid.")
        if low < -(2**63) or high > 2**64 - 1:
            raise TestOracleError(f"Parameter range {index + 1} exceeds supported integer widths.")
        strategies.append(st.integers(min_value=low, max_value=high))
    strategy = st.tuples(*strategies)
    values: list[tuple[int, ...]] = []

    @hypothesis_seed(seed)
    @settings(max_examples=examples, database=None, deadline=None, derandomize=False, suppress_health_check=[])
    @given(strategy)
    def collect(args: tuple[int, ...]) -> None:
        values.append(args)

    collect()
    return values


def build_property_harness(spec: dict[str, Any], examples: Sequence[Sequence[int]], expression: str,
                           *, reference_expression: str | None = None,
                           transformed_arguments: Sequence[Sequence[int]] | None = None) -> tuple[str, str]:
    function, parameter_types, result_type = _specification_fields(spec)
    if not parameter_types:
        raise TestOracleError("Property generation requires at least one parameter.")
    if len(examples) > 2000 or not examples:
        raise TestOracleError("Property suite must contain 1 to 2000 examples.")
    if any(_vector_element(kind) or (kind not in _INT_LIMITS and kind not in _BOOL_TYPES) for kind in parameter_types):
        raise TestOracleError("Property generation currently supports integral and Boolean scalar parameters only.")
    if result_type not in _INT_LIMITS and result_type not in _BOOL_TYPES:
        raise TestOracleError("Property expressions currently support integral or Boolean return values only.")
    allowed = {f"arg{i}" for i in range(len(parameter_types))} | {"result"}
    if reference_expression:
        allowed.add("reference")
    if transformed_arguments is not None:
        allowed.add("transformed_result")
    try:
        compiled_expression = to_cpp_expression(expression, allowed)
        if reference_expression:
            to_cpp_expression(reference_expression, allowed - {"result", "reference"})
    except ExpressionError as exc:
        raise TestOracleError(str(exc)) from exc
    if transformed_arguments is not None and len(transformed_arguments) != len(examples):
        raise TestOracleError("Transformed examples must match the generated example count.")
    nonce = secrets.token_hex(12)
    lines = ["#include <cstdint>", "#include <iostream>", "int main() {", "  int checks = 0;"]
    for index, args in enumerate(examples):
        if len(args) != len(parameter_types):
            raise TestOracleError(f"Property example {index + 1} has the wrong number of arguments.")
        literals = [_literal(value, kind) for value, kind in zip(args, parameter_types)]
        names = [f"vs_arg{position}_{index}" for position in range(len(args))]
        for name, literal in zip(names, literals):
            lines.append(f"  const auto {name} = {literal};")
        call_args = ", ".join(names)
        lines.append(f"  const auto vs_result_{index} = {function}({call_args});")
        expression_names = {f"arg{position}": name for position, name in enumerate(names)}
        expression_names["result"] = f"vs_result_{index}"
        if reference_expression:
            ref_expr = to_cpp_expression(reference_expression, {f"arg{position}" for position in range(len(names))})
            for key, name in expression_names.items():
                ref_expr = re.sub(rf"\b{re.escape(key)}\b", name, ref_expr)
            lines.append(f"  const auto vs_reference_{index} = {ref_expr};")
            expression_names["reference"] = f"vs_reference_{index}"
        if transformed_arguments is not None:
            other = transformed_arguments[index]
            if len(other) != len(parameter_types):
                raise TestOracleError("Transformed example has the wrong argument count.")
            other_literals = [_literal(value, kind) for value, kind in zip(other, parameter_types)]
            other_names = [f"vs_transformed_arg{position}_{index}" for position in range(len(other))]
            for name, literal in zip(other_names, other_literals):
                lines.append(f"  const auto {name} = {literal};")
            lines.append(f"  const auto vs_transformed_result_{index} = {function}({', '.join(other_names)});")
            expression_names["transformed_result"] = f"vs_transformed_result_{index}"
        compiled = compiled_expression
        for key, name in expression_names.items():
            compiled = re.sub(rf"\b{re.escape(key)}\b", name, compiled)
        marker = f"VSPEC_{nonce}_{index}"
        lines.extend([f"  if (!({compiled})) {{ std::cout << \"{marker}_FAIL\\n\"; return {100 + index % 100}; }}",
                      f"  std::cout << \"{marker}_PASS\\n\";", "  ++checks;"])
    lines.extend([f"  return checks == {len(examples)} ? 0 : 90;", "}"])
    return "\n".join(lines), nonce


def run_generated_property_suite(spec: dict[str, Any], source: str, bounds: Sequence[dict[str, int]],
                                 expression: str, *, examples: int = 100, seed: int = 0,
                                 mode: str = "property", reference_expression: str | None = None,
                                 transformed_arguments: Sequence[Sequence[int]] | None = None,
                                 timeout_seconds: int = 30) -> dict[str, Any]:
    generated = generate_integer_examples(bounds, examples=examples, seed=seed)
    harness, nonce = build_property_harness(spec, generated, expression,
                                            reference_expression=reference_expression,
                                            transformed_arguments=transformed_arguments)
    run = verify_cpp(_combine_candidate_and_harness(source, harness, nonce), timeout_seconds=timeout_seconds,
                     run_seconds=min(timeout_seconds, 10))
    marker_prefix = f"VSPEC_{nonce}_"
    output_lines = run.get("stdout", "").splitlines()
    passed = sum(line.startswith(marker_prefix) and line.endswith("_PASS") for line in output_lines)
    failed = [line for line in output_lines if line.startswith(marker_prefix) and line.endswith("_FAIL")]
    status = ("PASS" if passed == len(generated) and run["status"] == "PASS" else
              "FAILED" if failed or run["status"] == "RUN_FAILED" else run["status"])
    return {"mode": mode, "status": status, "seed": seed, "generated_examples": len(generated),
            "passed_examples": passed, "failure_marker": failed[0] if failed else None,
            "input_ranges": list(bounds), "property_expression": expression,
            "reference_expression": reference_expression, "execution": run,
            "test_provenance": "Hypothesis-generated arguments; caller supplied the property or reference expression.",
            "scope": "Bounded property checks against generated integer/Boolean examples; not a proof over all inputs."}


def _code_tokens(source: str) -> list[tuple[str, int, int]]:
    tokens = []
    for match in _TOKEN_RE.finditer(source):
        text = match.group(0)
        if text.lstrip().startswith("#") or text.startswith(("//", "/*", '"', "'")):
            continue
        tokens.append((text, match.start(), match.end()))
    return tokens


@dataclass(frozen=True)
class Mutation:
    mutation_id: str
    operator: str
    original: str
    replacement: str
    start: int
    end: int


def generate_mutations(source: str, *, limit: int = 50) -> list[Mutation]:
    if not 1 <= limit <= 500:
        raise TestOracleError("Mutation limit must be between 1 and 500.")
    tokens = _code_tokens(source)
    relational = {"<": "<=", "<=": "<", ">": ">=", ">=": ">", "==": "!=", "!=": "=="}
    arithmetic = {"+": "-", "-": "+", "*": "/", "/": "*"}
    boolean_ops = {"&&": "||", "||": "&&", "true": "false", "false": "true"}
    boundary_lits = {"0": "1", "1": "0"}
    mutations: list[Mutation] = []

    template_names = {"vector", "array", "span", "set", "map", "unordered_map", "unordered_set", "limits", "pair", "tuple", "static_cast"}
    for index, (value, start, end) in enumerate(tokens):
        if value in relational:
            prev_tok = tokens[index - 1][0] if index > 0 else ""
            next_tok = tokens[index + 1][0] if index + 1 < len(tokens) else ""
            if value in {"<", ">"} and (prev_tok in template_names or next_tok in {";", ")", ">", ","}):
                continue
            mutations.append(Mutation(f"M{len(mutations)+1:04d}", "relational", value, relational[value], start, end))
        elif value in arithmetic:
            mutations.append(Mutation(f"M{len(mutations)+1:04d}", "arithmetic", value, arithmetic[value], start, end))
        elif value in boolean_ops:
            mutations.append(Mutation(f"M{len(mutations)+1:04d}", "boolean", value, boolean_ops[value], start, end))
        elif value in boundary_lits and index > 0 and tokens[index - 1][0] in {"=", "<", "<=", ">", ">=", "+", "-"}:
            mutations.append(Mutation(f"M{len(mutations)+1:04d}", "boundary", value, boundary_lits[value], start, end))
        elif value in {"++", "--"}:
            mutations.append(Mutation(f"M{len(mutations)+1:04d}", "boundary", value, "--" if value == "++" else "++", start, end))
        if value in {"0", "1"} and index > 0 and tokens[index - 1][0] == "return":
            other = "-1" if value == "0" else "0"
            mutations.append(Mutation(f"M{len(mutations)+1:04d}", "return_value", value, other, start, end))
        elif value == "return" and index + 2 < len(tokens) and tokens[index + 1][0] not in {"0", "1", ";"}:
            stmt_end = next((tokens[j][2] for j in range(index + 1, min(len(tokens), index + 16)) if tokens[j][0] == ";"), None)
            if stmt_end is not None:
                original_expr = source[tokens[index + 1][1]:stmt_end - 1]
                if original_expr.strip() and original_expr.strip() != "0":
                    mutations.append(Mutation(
                        f"M{len(mutations)+1:04d}", "return_value", original_expr, "0",
                        tokens[index + 1][1], stmt_end - 1,
                    ))
        if len(mutations) >= limit:
            break

    # Selected statement deletion for standalone simple expression/assignment lines inside braces.
    if len(mutations) < limit:
        offset = 0
        brace_depth = 0
        for line in source.splitlines(keepends=True):
            stripped = line.strip()
            brace_depth += stripped.count("{") - stripped.count("}")
            if (brace_depth > 0 and stripped.endswith(";") and not stripped.startswith((
                "#", "//", "return ", "if ", "for ", "while ", "int ", "long ", "bool ",
                "std::", "double ", "float ", "size_t ", "const ", "auto ", "using ", "typedef ",
            )) and ("=" in stripped or "++" in stripped or "--" in stripped)):
                mutations.append(Mutation(
                    f"M{len(mutations)+1:04d}", "statement_deletion", stripped, "/* deleted */",
                    offset + line.find(stripped), offset + line.find(stripped) + len(stripped),
                ))
                if len(mutations) >= limit:
                    break
            offset += len(line)
    return mutations


def apply_mutation(source: str, mutation: Mutation) -> str:
    if source[mutation.start:mutation.end] != mutation.original:
        raise TestOracleError("Mutation source offsets no longer match the original source.")
    return source[:mutation.start] + mutation.replacement + source[mutation.end:]


def _token_signature(source: str) -> str:
    return " ".join(tok for tok, _, _ in _code_tokens(source))


def run_mutation_suite(spec: dict[str, Any], source: str, cases: Sequence[dict[str, Any]], *,
                       limit: int = 50, timeout_seconds: int = 30,
                       time_budget_seconds: int = 120) -> dict[str, Any]:
    if not 1 <= time_budget_seconds <= 600:
        raise TestOracleError("Mutation time budget must be between 1 and 600 seconds.")
    started = time.perf_counter()
    deadline = started + time_budget_seconds
    baseline = run_unit_suite(spec, source, cases, timeout_seconds=min(timeout_seconds, time_budget_seconds))
    if baseline["status"] != "PASS":
        return {"mode": "mutation", "status": "BASELINE_NOT_PASSING", "baseline": baseline,
                "total_generated": 0, "executed": 0, "killed": 0, "survived": 0,
                "invalid": 0, "suspected_equivalent": 0, "blocked": 0, "mutants": []}
    baseline_sig = _token_signature(source)
    mutants = generate_mutations(source, limit=limit)
    rows: list[dict[str, Any]] = []
    for mutation in mutants:
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            rows.extend({"mutation": item.__dict__, "status": "NOT_RUN", "result": None}
                        for item in mutants[len(rows):])
            break
        mutated_source = apply_mutation(source, mutation)
        if _token_signature(mutated_source) == baseline_sig:
            rows.append({"mutation": mutation.__dict__, "status": "SUSPECTED_EQUIVALENT", "result": None})
            continue
        result = run_unit_suite(spec, mutated_source, cases,
                                timeout_seconds=max(1, min(timeout_seconds, int(remaining))))
        status = ("BLOCKED" if result["status"] in {"BLOCKED", "TIMEOUT"} else
                  "INVALID" if result["status"] == "COMPILE_FAILED" else
                  "SURVIVED" if result["status"] == "PASS" else "KILLED")
        rows.append({"mutation": mutation.__dict__, "status": status, "result": result})
    counts = {status.lower(): sum(row["status"] == status for row in rows)
              for status in ("KILLED", "SURVIVED", "INVALID", "SUSPECTED_EQUIVALENT", "BLOCKED", "NOT_RUN")}
    denominator = counts["killed"] + counts["survived"]
    limitations = [
        "Token/statement fallback mutator covers relational, boundary, arithmetic, boolean, return-value, and simple statement deletion.",
        "A high mutation score does not prove specification correctness or cover equivalent mutants semantically.",
    ]
    if denominator == 0:
        limitations.append("Zero valid/compilable mutants were evaluated; mutation analysis does not establish test-oracle strength.")
    exec_status = "COMPLETED" if not counts["blocked"] and not counts["not_run"] else "PARTIAL"
    adequacy_status = "INSUFFICIENT_NO_VALID_MUTANTS" if denominator == 0 else "EVALUATED"
    return {"mode": "mutation", "status": exec_status,
            "execution_status": exec_status,
            "adequacy_status": adequacy_status,
            "baseline": baseline, "total_generated": len(mutants), "executed": denominator,
            "valid_mutants": denominator, "zero_valid_mutants_warning": denominator == 0,
            "coverage_strength": adequacy_status,
            "killed": counts["killed"], "survived": counts["survived"], "invalid": counts["invalid"],
            "suspected_equivalent": counts["suspected_equivalent"],
            "blocked": counts["blocked"], "mutation_score": counts["killed"] / denominator if denominator else None,
            "not_run": counts["not_run"], "time_budget_seconds": time_budget_seconds,
            "elapsed_seconds": time.perf_counter() - started,
            "mull_compatibility": "Mull is unavailable for Clang/LLVM 21 on Ubuntu 26.04; using bounded 6-operator VeriSpec C++ fallback mutator.",
            "limitations": limitations,
            "mutants": rows}


def run_rapidcheck_suite(spec: dict[str, Any], source: str, property_expression: str,
                         *, justification: str = "Caller-reviewed RapidCheck property",
                         max_success: int = 100, seed: int | None = None,
                         timeout_seconds: int = 30) -> dict[str, Any]:
    """Build and execute a real C++17 RapidCheck property test with native RapidCheck shrinking."""
    function, parameter_types, result_type = _specification_fields(spec)
    supported_elem = _INT_LIMITS.keys() | _BOOL_TYPES
    for kind in parameter_types:
        elem = _vector_element(kind)
        if elem:
            if elem not in supported_elem:
                raise TestOracleError(f"RapidCheck does not currently support vector element type {elem!r}.")
        elif kind not in _INT_LIMITS and kind not in _BOOL_TYPES and kind not in _STRING_TYPES:
            raise TestOracleError(f"RapidCheck does not currently support parameter type {kind!r}.")
    if result_type not in _INT_LIMITS and result_type not in _BOOL_TYPES:
        raise TestOracleError("RapidCheck property expression currently supports integral or Boolean return types.")
    allowed = {f"arg{i}" for i in range(len(parameter_types))} | {"result"}
    compiled = to_cpp_expression(property_expression, allowed)
    params_sig = ", ".join(
        f"const {kind}& arg{i}" if (_vector_element(kind) or kind in _STRING_TYPES) else f"{kind} arg{i}"
        for i, kind in enumerate(parameter_types)
    )
    nonce = secrets.token_hex(8)
    rc_config = f"max_success={int(max_success)}"
    if seed is not None:
        rc_config += f" seed={int(seed)}"
    harness = "\n".join([
        "#include <rapidcheck.h>",
        "#include <cstdint>",
        "#include <cstdlib>",
        "#include <iostream>",
        "#include <string>",
        "#include <vector>",
        "int main() {",
        f"  setenv(\"RC_PARAMS\", \"{rc_config}\", 1);",
        f"  const bool ok = rc::check(\"{nonce}\", []({params_sig}) {{",
        f"    const auto result = {function}({', '.join(f'arg{i}' for i in range(len(parameter_types)))});",
        f"    RC_ASSERT({compiled});",
        "  });",
        "  return ok ? 0 : 1;",
        "}",
    ])
    combined = _combine_candidate_and_harness(source, harness, nonce)
    run = verify_cpp_rapidcheck(combined, timeout_seconds=timeout_seconds, run_seconds=min(timeout_seconds, 15))
    status = ("PASS" if run["status"] == "PASS" else
              "FAILED" if run["status"] == "RUN_FAILED" else run["status"])
    rc_stderr = run.get("stderr") or ""
    shrunk_match = re.search(r"Falsifiable after \d+ tests?\s*\n\s*\n([^\n]+\n[^\n]+)", rc_stderr)
    repro_match = re.search(r'reproduce=([A-Za-z0-9+/=_-]+)', rc_stderr)
    return {
        "mode": "rapidcheck",
        "status": status,
        "property_expression": property_expression,
        "justification": justification,
        "max_success": max_success,
        "seed": seed,
        "shrunk_counterexample": shrunk_match.group(1).strip() if shrunk_match else None,
        "reproduce_token": repro_match.group(1) if repro_match else None,
        "shrinking": "RapidCheck native C++ shrinking",
        "execution": run,
        "scope": "Real C++17 RapidCheck randomized property checking and shrinking inside Linux bubblewrap.",
    }


def generate_standard_boundary_inputs(spec: dict[str, Any]) -> list[list[Any]]:
    """Generate deterministic normal, empty, boundary, duplicate, and negative test inputs from types."""
    _, parameter_types, _ = _specification_fields(spec)
    per_param_candidates: list[list[Any]] = []
    for kind in parameter_types:
        elem = _vector_element(kind)
        if elem:
            per_param_candidates.append([[], [0], [1, 1, 2], [-5, 0, 5], [9, -4, 9, -4]])
        elif kind in _STRING_TYPES:
            per_param_candidates.append(["", "a", "abba", "Aa", "verispec_123"])
        elif kind in _BOOL_TYPES:
            per_param_candidates.append([False, True])
        elif kind in _INT_LIMITS:
            low, high = _INT_LIMITS[kind]
            if low < 0:
                per_param_candidates.append([0, 1, -1, 7, -7, 100, -100])
            else:
                per_param_candidates.append([0, 1, 2, 12, min(high, 100)])
        else:
            per_param_candidates.append([0.0, 1.0, -1.5, 3.25])

    max_len = max(len(c) for c in per_param_candidates)
    cases: list[list[Any]] = []
    for idx in range(max_len):
        cases.append([c[idx % len(c)] for c in per_param_candidates])
    return cases


def run_boundary_suite(
    spec: dict[str, Any],
    source: str,
    *,
    timeout_seconds: int = 20,
    max_vectors: int = 8,
) -> dict[str, Any]:
    """Generate and run deterministic boundary inputs inside the sandbox to catch crashes, hangs, or compilation defects."""
    if not spec.get("function_name") or not spec.get("parameter_types"):
        return {
            "mode": "boundary",
            "status": "UNSUPPORTED",
            "reason": "Boundary execution requires an explicit function_name and non-empty parameter_types.",
            "vector_count": 0,
            "elapsed_seconds": 0.0,
        }
    try:
        fn_name, param_types, _ = _specification_fields(spec)
        arg_sets = generate_standard_boundary_inputs(spec)[:max_vectors]
    except TestOracleError as exc:
        return {
            "mode": "boundary",
            "status": "UNSUPPORTED",
            "reason": str(exc),
            "vector_count": 0,
            "elapsed_seconds": 0.0,
        }
    if not arg_sets:
        return {
            "mode": "boundary",
            "status": "UNSUPPORTED",
            "reason": "No boundary input vectors could be derived from the parameter types.",
            "vector_count": 0,
            "elapsed_seconds": 0.0,
        }

    nonce = uuid4().hex[:12]
    lines = ["#include <iostream>", "#include <limits>", "#include <string>", "#include <vector>", "int main() {"]
    for idx, args in enumerate(arg_sets):
        call_parts = []
        for pos, (val, ptype) in enumerate(zip(args, param_types)):
            var = f"vs_bnd_{idx}_{pos}"
            lines.append(f"  const auto {var} = {_literal(val, ptype)};")
            call_parts.append(var)
        lines.append(f"  try {{ (void){fn_name}({', '.join(call_parts)}); }} catch (...) {{}}")
    lines.append(f'  std::cout << "BOUNDARY_COMPLETE_{nonce}\\n";')
    lines.append("  return 0;\n}")
    combined = _combine_candidate_and_harness(source, "\n".join(lines), f"bnd_{nonce}")
    run = verify_cpp(combined, timeout_seconds=timeout_seconds, run_seconds=min(timeout_seconds, 8))
    stdout = run.get("stdout", "") or ""
    if run.get("status") == "PASS":
        status = "PASS" if f"BOUNDARY_COMPLETE_{nonce}" in stdout else "INCONCLUSIVE"
    elif run.get("status") == "RUN_FAILED":
        status = "FAILED_RUNTIME"
    else:
        status = str(run.get("status") or "UNKNOWN")
    return {
        "mode": "boundary",
        "status": status,
        "vector_count": len(arg_sets),
        "sample_vectors": arg_sets[:3],
        "elapsed_seconds": run.get("elapsed_seconds", 0.0),
        "execution": run,
        "test_provenance": "VeriSpec deterministic type-derived boundary & empty/negative/duplicate inputs.",
        "scope": "Executes deterministic boundary inputs in the sandbox to detect runtime crashes, aborts, or hangs; does not assert return values without an oracle.",
    }
