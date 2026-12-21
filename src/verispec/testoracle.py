from __future__ import annotations

import ast
import math
import re
import secrets
import shutil
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from hypothesis import HealthCheck, given, settings
from hypothesis import errors as hypothesis_errors
from hypothesis import seed as hypothesis_seed
from hypothesis import strategies as st

from .expressions import (
    ExpressionError,
    parse_restricted_expression,
    to_cpp_expression,
    to_z3_expression,
)
from .sandbox import verify_cpp_rapidcheck, verify_cpp_translation_units

_FLT_MAX = 3.4028234663852886e+38


class TestOracleError(ValueError):
    __test__ = False


_INT_LIMITS = {
    "signed char": (-(2**7), 2**7 - 1),
    "unsigned char": (0, 2**8 - 1),
    "int8_t": (-(2**7), 2**7 - 1),
    "std::int8_t": (-(2**7), 2**7 - 1),
    "uint8_t": (0, 2**8 - 1),
    "std::uint8_t": (0, 2**8 - 1),
    "short": (-(2**15), 2**15 - 1),
    "short int": (-(2**15), 2**15 - 1),
    "int16_t": (-(2**15), 2**15 - 1),
    "std::int16_t": (-(2**15), 2**15 - 1),
    "unsigned short": (0, 2**16 - 1),
    "uint16_t": (0, 2**16 - 1),
    "std::uint16_t": (0, 2**16 - 1),
    "int": (-(2**31), 2**31 - 1),
    "unsigned": (0, 2**32 - 1),
    "unsigned int": (0, 2**32 - 1),
    "long": (-(2**63), 2**63 - 1),
    "long long": (-(2**63), 2**63 - 1),
    "unsigned long": (0, 2**64 - 1),
    "unsigned long long": (0, 2**64 - 1),
    "size_t": (0, 2**64 - 1),
    "std::size_t": (0, 2**64 - 1),
    "std::int32_t": (-(2**31), 2**31 - 1),
    "int32_t": (-(2**31), 2**31 - 1),
    "std::int64_t": (-(2**63), 2**63 - 1),
    "int64_t": (-(2**63), 2**63 - 1),
    "std::uint32_t": (0, 2**32 - 1),
    "uint32_t": (0, 2**32 - 1),
    "std::uint64_t": (0, 2**64 - 1),
    "uint64_t": (0, 2**64 - 1),
}
_BOOL_TYPES = {"bool"}
_FLOAT_TYPES = {"float", "double"}
_STRING_TYPES = {"string", "std::string"}
_VECTOR_RE = re.compile(r"^(?:std::)?vector\s*<\s*([^<>]+)\s*>$")
_FUNCTION_RE = re.compile(r"^(?:[A-Za-z_]\w*::)*[A-Za-z_]\w*$")
_TOKEN_RE = re.compile(
    r"""^\s*#[^\n]*|//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'"""
    r"""|(?:<<=|>>=|<<|>>|\+=|-=|\*=|/=|&&|\|\||<=|>=|==|!=|\+\+|--|->|::)"""
    r"""|0[xX][0-9A-Fa-f']+(?:[uUlL]+)?|0[bB][01']+(?:[uUlL]+)?|[A-Za-z_]\w*|\d+(?:\.\d+)?(?:[uUlLfF]+)?|[^\s]""",
    re.MULTILINE,
)


def _int_limits_for_abi(target_abi: str | None = None) -> dict[str, tuple[int, int]]:
    """Return C++17 integer type bounds for target ABI ('LP64' Linux sandbox default, or 'LLP64' Windows)."""
    import platform as _plat

    abi = target_abi or ("LLP64" if _plat.system() == "Windows" and target_abi == "host" else "LP64")
    long_limits = (-(2**31), 2**31 - 1) if abi == "LLP64" else (-(2**63), 2**63 - 1)
    ulong_limits = (0, 2**32 - 1) if abi == "LLP64" else (0, 2**64 - 1)
    return {
        **_INT_LIMITS,
        "long": long_limits,
        "unsigned long": ulong_limits,
    }


def normalize_type(spelling: str, *, preserve_ref: bool = False) -> str:
    """Normalize whitespace and qualifiers; only strip const-ref or non-ref const unless preserve_ref=True."""
    text = re.sub(r"\s+", " ", spelling).strip()
    if preserve_ref:
        text = re.sub(r"^(.*?)\s+\bconst\b\s*(&&|[&*])$", r"const \1\2", text)
        text = re.sub(r"\s*(&&|[&*])\s*", r"\1", text)
        return re.sub(r"\s+", " ", text).strip()
    value = re.sub(r"\b(?:const|volatile)\b|&&|[&]", "", text).strip()
    value = re.sub(r"\s+", " ", value)
    return value


def _check_supported_reference_mode(raw_type: str, context: str = "parameter") -> None:
    """Reject non-const lvalue references (T&) and rvalue references (T&&) cleanly as UNSUPPORTED."""
    cleaned = normalize_type(raw_type, preserve_ref=True)
    if "&&" in cleaned:
        raise TestOracleError(
            f"Rvalue reference {context} type {raw_type!r} is UNSUPPORTED in generated harnesses."
        )
    if "&" in cleaned and not re.search(r"\bconst\b", cleaned):
        raise TestOracleError(
            f"Mutable lvalue reference {context} type {raw_type!r} is UNSUPPORTED without an explicit mutation-observing harness."
        )


def _vector_element(type_name: str) -> str | None:
    match = _VECTOR_RE.fullmatch(type_name)
    return normalize_type(match.group(1)) if match else None


def _canonical_cpp_type(type_name: str) -> str:
    elem = _vector_element(type_name)
    if elem:
        return f"std::vector<{_canonical_cpp_type(elem)}>"
    if type_name == "string":
        return "std::string"
    return type_name


def _valid_type(type_name: str, *, allow_vector: bool = True, check_ref: bool = True) -> str:
    if check_ref:
        _check_supported_reference_mode(type_name)
    normalized = normalize_type(type_name)
    if normalized == "void":
        raise TestOracleError("Void-returning functions need an explicit observation adapter, which this runner does not yet support.")
    if normalized in _INT_LIMITS or normalized in _BOOL_TYPES | _FLOAT_TYPES | _STRING_TYPES:
        return normalized
    element = _vector_element(normalized) if allow_vector else None
    if element and (element in _INT_LIMITS or element in _BOOL_TYPES | _FLOAT_TYPES | _STRING_TYPES):
        return normalized
    raise TestOracleError(f"Unsupported C++ test type: {type_name!r}.")


def _string_literal(value: str) -> str:
    encoded = value.encode("utf-8")
    escaped = "".join(f"\\{byte:03o}" for byte in encoded)
    return f'std::string("{escaped}", {len(encoded)}ULL)'


def _literal(value: Any, type_name: str, *, target_abi: str = "LP64") -> str:
    type_name = _valid_type(type_name)
    limits_map = _int_limits_for_abi(target_abi)
    element = _vector_element(type_name)
    if element:
        if not isinstance(value, list):
            raise TestOracleError(f"Expected a JSON array for {type_name}.")
        cpp_elem = _canonical_cpp_type(element)
        return f"std::vector<{cpp_elem}>{{" + ", ".join(_literal(item, element, target_abi=target_abi) for item in value) + "}"
    if type_name in _BOOL_TYPES:
        if not isinstance(value, bool):
            raise TestOracleError("Expected a JSON Boolean for bool.")
        return "true" if value else "false"
    if type_name in limits_map:
        if isinstance(value, bool) or not isinstance(value, int):
            raise TestOracleError(f"Expected a JSON integer for {type_name}.")
        low, high = limits_map[type_name]
        if not low <= value <= high:
            raise TestOracleError(f"Integer test value is outside {type_name} range.")
        if value == -(2**63):
            return "(-9223372036854775807LL - 1LL)"
        if high >= 2**63:
            return f"{value}ULL"
        if low < -(2**31) or abs(value) > 2**31 - 1:
            return f"{value}LL"
        return str(value)
    if type_name in _FLOAT_TYPES:
        if isinstance(value, bool) or not isinstance(value, (float, int)):
            raise TestOracleError(f"Expected a numeric value for {type_name}.")
        try:
            fval = float(value)
        except OverflowError as exc:
            raise TestOracleError(f"Floating-point test value overflows {type_name}.") from exc
        if math.isnan(fval):
            return f"std::numeric_limits<{type_name}>::quiet_NaN()"
        if math.isinf(fval):
            if isinstance(value, int):
                raise TestOracleError(f"Integer literal overflows {type_name} range.")
            sign = "-" if fval < 0 else ""
            return f"({sign}std::numeric_limits<{type_name}>::infinity())"
        if type_name == "float" and abs(fval) > _FLT_MAX:
            raise TestOracleError(f"Finite float test value {fval!r} exceeds std::numeric_limits<float>::max().")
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


def _validated_tol(raw: Any, default_val: float, name: str) -> float:
    val = float(raw) if raw is not None else default_val
    if isinstance(raw, bool) or not math.isfinite(val) or val < 0.0:
        raise TestOracleError(f"{name} tolerance must be a finite non-negative number.")
    return val


def _raw_string_quote_pos(source: str, idx: int) -> int:
    n = len(source)
    prev = source[idx - 1] if idx > 0 else ""
    if prev and (prev.isalnum() or prev == "_"):
        return -1
    if idx + 1 < n and source[idx:idx + 2] == 'R"':
        return idx + 1
    for prefix in ('u8R"', 'LR"', 'uR"', 'UR"'):
        if source[idx:idx + len(prefix)] == prefix:
            return idx + len(prefix) - 1
    return -1


def _strip_comments_strings_and_macros(source: str) -> str:
    """Stateful C++17 lexer: strips comments (incl. spliced //), raw strings, char/str literals, and macros preserving lines."""
    out: list[str] = []
    n = len(source)
    i = 0
    in_preproc = False
    at_line_start = True
    while i < n:
        ch = source[i]
        if in_preproc:
            if ch == "\\" and i + 1 < n and (
                source[i + 1] == "\n" or (source[i + 1] == "\r" and i + 2 < n and source[i + 2] == "\n")
            ):
                if source[i + 1] == "\r":
                    out.append("  \n")
                    i += 3
                else:
                    out.append(" \n")
                    i += 2
                continue
            if ch == "/" and i + 1 < n and source[i + 1] == "*":
                out.append("  ")
                i += 2
                while i < n - 1 and not (source[i] == "*" and source[i + 1] == "/"):
                    out.append("\n" if source[i] == "\n" else " ")
                    if source[i] == "\n":
                        at_line_start = True
                    i += 1
                if i < n:
                    out.extend(" " * min(2, n - i))
                    i += 2
                continue
            if ch == "\n":
                in_preproc = False
                at_line_start = True
                out.append("\n")
            else:
                out.append(" ")
            i += 1
            continue
        if ch == "\n":
            at_line_start = True
            out.append("\n")
            i += 1
            continue
        if at_line_start and ch == "#":
            in_preproc = True
            at_line_start = False
            out.append(" ")
            i += 1
            continue
        if not ch.isspace():
            at_line_start = False
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            out.append("  ")
            i += 2
            while i < n:
                if source[i] == "\n":
                    prev_i = i - 1
                    if prev_i >= 0 and source[prev_i] == "\r":
                        prev_i -= 1
                    spliced = prev_i >= 0 and source[prev_i] == "\\"
                    out.append("\n")
                    i += 1
                    if not spliced:
                        at_line_start = True
                        break
                    continue
                out.append(" ")
                i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            out.append("  ")
            i += 2
            while i < n - 1 and not (source[i] == "*" and source[i + 1] == "/"):
                out.append("\n" if source[i] == "\n" else " ")
                if source[i] == "\n":
                    at_line_start = True
                i += 1
            if i < n:
                out.extend(" " * min(2, n - i))
                i += 2
            continue
        raw_q = _raw_string_quote_pos(source, i)
        if raw_q != -1:
            open_p = source.find("(", raw_q + 1)
            if open_p != -1 and (open_p - (raw_q + 1)) <= 16:
                delim = ")" + source[raw_q + 1:open_p] + '"'
                end_p = source.find(delim, open_p + 1)
                limit = n if end_p == -1 else end_p + len(delim)
                while i < limit:
                    out.append("\n" if source[i] == "\n" else " ")
                    if source[i] == "\n":
                        at_line_start = True
                    i += 1
                continue
        if ch == "'" and i > 0 and source[i - 1].isdigit():
            # C++14 numeric digit separator (e.g. 1'000'000), NOT a character literal!
            out.append("'")
            i += 1
            continue
        if ch in {'"', "'"}:
            quote = ch
            out.append(" ")
            i += 1
            while i < n:
                c = source[i]
                if c == "\\":
                    out.append(" ")
                    if i + 1 < n:
                        out.append("\n" if source[i + 1] == "\n" else " ")
                    i += 2
                    continue
                out.append("\n" if c == "\n" else " ")
                i += 1
                if c == quote:
                    break
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _split_top_level_params(inner: str) -> list[str]:
    stripped = inner.strip()
    if not stripped or stripped == "void":
        return []
    parts: list[str] = []
    cur: list[str] = []
    angle = paren = bracket = 0
    for ch in stripped:
        if ch == "<":
            angle += 1
        elif ch == ">" and angle > 0:
            angle -= 1
        elif ch == "(":
            paren += 1
        elif ch == ")" and paren > 0:
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket > 0:
            bracket -= 1
        elif ch == "," and angle == 0 and paren == 0 and bracket == 0:
            parts.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    parts.append("".join(cur).strip())
    return parts


def _extract_candidate_param_decls(source: str, function: str, expected_arity: int) -> list[str] | None:
    """Inspect candidate definitions to detect const-ref parameter ABI (never accepting mismatched value types)."""
    cleaned = _strip_comments_strings_and_macros(source)
    leaf = function.split("::")[-1]
    pattern = re.compile(rf"(?<![\w:~]){re.escape(leaf)}\s*\(")
    fallback: list[str] | None = None
    for match in pattern.finditer(cleaned):
        idx = match.end()
        depth = 1
        while idx < len(cleaned) and depth > 0:
            if cleaned[idx] == "(":
                depth += 1
            elif cleaned[idx] == ")":
                depth -= 1
            idx += 1
        if depth != 0:
            continue
        param_blob = cleaned[match.end():idx - 1]
        tail = cleaned[idx:].lstrip()
        # Support function qualifiers and C++11/17 trailing return types (`-> T {`) before opening '{'.
        tail = re.sub(r"^(?:const|volatile|final|override)\b\s*", "", tail).lstrip()
        if tail.startswith("noexcept"):
            tail = tail[len("noexcept"):].lstrip()
            if tail.startswith("("):
                ndepth = 1
                nidx = 1
                while nidx < len(tail) and ndepth > 0:
                    if tail[nidx] == "(":
                        ndepth += 1
                    elif tail[nidx] == ")":
                        ndepth -= 1
                    nidx += 1
                tail = tail[nidx:].lstrip()
        if tail.startswith("->"):
            brace_pos = tail.find("{")
            semi_pos = tail.find(";")
            if brace_pos == -1 or (semi_pos != -1 and semi_pos < brace_pos):
                continue
            tail = tail[brace_pos:]
        if not tail.startswith("{"):
            continue
        params = _split_top_level_params(param_blob)
        if len(params) != expected_arity:
            continue
        prefix = cleaned[max(0, match.start() - len(function)):match.end()]
        if "::" in function and prefix.endswith(f"{function}("):
            return params
        if fallback is None:
            fallback = params
    return fallback


def _cand_param_matches_base(cand_param: str, base_cpp_type: str) -> bool:
    cand = cand_param.strip()
    if not cand:
        return False
    stripped_name = re.sub(r"(?:(?<=[\s&*>]))[A-Za-z_]\w*(?:\s*=[\s\S]+)?$", "", cand).strip()
    for variant in (cand, stripped_name):
        if not variant:
            continue
        try:
            if _canonical_cpp_type(normalize_type(variant)) == base_cpp_type:
                return True
        except Exception:
            continue
    return False


def _forward_declaration(spec: dict[str, Any], candidate_source: str | None = None) -> str:
    """Emit a C++17 forward declaration from the approved spec for separate-translation-unit linking."""
    function, parameter_types, result_type = _specification_fields(spec)
    raw_params = list(spec.get("parameter_types") or [])
    cand_params = (
        _extract_candidate_param_decls(candidate_source, function, len(parameter_types))
        if candidate_source
        else None
    )
    param_decls: list[str] = []
    for index, kind in enumerate(parameter_types):
        base = _canonical_cpp_type(kind)
        raw_spec = str(raw_params[index]) if index < len(raw_params) else ""
        spec_const_ref = bool(re.search(r"\bconst\b", raw_spec)) and "&" in raw_spec and "&&" not in raw_spec
        cand_const_ref = False
        if cand_params is not None:
            cand = cand_params[index]
            if "&" in cand or "&&" in cand:
                _check_supported_reference_mode(cand, context="candidate parameter")
            if (
                not spec_const_ref
                and re.search(r"\bconst\b", cand)
                and "&" in cand
                and "&&" not in cand
                and _cand_param_matches_base(cand, base)
            ):
                cand_const_ref = True
        param_decls.append(f"const {base}&" if (spec_const_ref or cand_const_ref) else base)

    parts = function.split("::")
    ret_cpp = _canonical_cpp_type(result_type)
    decl = f"{ret_cpp} {parts[-1]}({', '.join(param_decls)});"
    for ns in reversed(parts[:-1]):
        decl = f"namespace {ns} {{ {decl} }}"
    return decl


def _assert_meaningful_property(
    expression: str,
    parameter_types: Sequence[str],
    result_type: str,
    allowed_names: set[str],
    *,
    reference_expression: str | None = None,
) -> None:
    """Reject empty/non-result/tautological properties (e.g. 'result >= 0 or result < 0') via AST + Z3."""
    try:
        parsed = parse_restricted_expression(expression, allowed_names)
    except ExpressionError as exc:
        raise TestOracleError(str(exc)) from exc
    used_names = {node.id for node in ast.walk(parsed) if isinstance(node, ast.Name)}
    if "result" not in used_names:
        raise TestOracleError(
            "Property expression must reference 'result' so it validates observed program output rather than input identities."
        )
    if "transformed_result" in allowed_names and "transformed_result" not in used_names:
        raise TestOracleError(
            "Metamorphic relation expression must reference 'transformed_result' to relate original and transformed outputs."
        )

    import z3

    z3_vars: dict[str, Any] = {}
    domain_constraints: list[Any] = []
    for index, kind in enumerate(parameter_types):
        name = f"arg{index}"
        if name not in allowed_names:
            continue
        if kind in _BOOL_TYPES:
            z3_vars[name] = z3.Bool(name)
        elif kind in _INT_LIMITS:
            var = z3.Int(name)
            low, high = _INT_LIMITS[kind]
            z3_vars[name] = var
            domain_constraints.append(z3.And(var >= low, var <= high))
        else:
            z3_vars[name] = z3.Int(name)

    for out_name in ("result", "reference", "transformed_result"):
        if out_name not in allowed_names:
            continue
        if result_type in _BOOL_TYPES:
            z3_vars[out_name] = z3.Bool(out_name)
        elif result_type in _INT_LIMITS:
            var = z3.Int(out_name)
            low, high = _INT_LIMITS[result_type]
            z3_vars[out_name] = var
            domain_constraints.append(z3.And(var >= low, var <= high))
        else:
            z3_vars[out_name] = z3.Int(out_name)

    try:
        if reference_expression and "reference" in z3_vars:
            arg_vars = {k: v for k, v in z3_vars.items() if k.startswith("arg")}
            ref_z3 = to_z3_expression(reference_expression, arg_vars)
            domain_constraints.append(z3_vars["reference"] == ref_z3)
        prop_z3 = to_z3_expression(expression, z3_vars)
    except ExpressionError as exc:
        raise TestOracleError(str(exc)) from exc

    prop_bool = prop_z3 if z3.is_bool(prop_z3) else (prop_z3 != 0)
    solver = z3.Solver()
    solver.set("timeout", 2000)
    solver.add(*domain_constraints, z3.Not(prop_bool))
    check_res = solver.check()
    if check_res == z3.unsat:
        raise TestOracleError(
            "Property expression is a tautology (always true across the declared return/parameter domain) and cannot verify behavior."
        )
    if check_res != z3.sat:
        raise TestOracleError(
            "Property tautology check could not decide satisfiability (Z3 returned unknown/timeout); failing closed."
        )


def build_unit_harness(
    spec: dict[str, Any],
    cases: Sequence[dict[str, Any]],
    *,
    fail_fast: bool = False,
    candidate_source: str | None = None,
) -> tuple[str, str]:
    if not cases or len(cases) > 500:
        raise TestOracleError("A unit suite must contain 1 to 500 test cases.")
    function, parameter_types, result_type = _specification_fields(spec)
    nonce = secrets.token_hex(12)
    forward_decl = _forward_declaration(spec, candidate_source)
    lines = ["#include <cmath>", "#include <cstddef>", "#include <cstdint>", "#include <iostream>", "#include <limits>",
             "#include <string>", "#include <vector>", forward_decl,
             "int main() {", "  int checks = 0;"]
    ret_vec_elem = _vector_element(result_type)
    for index, case in enumerate(cases):
        arguments = case.get("arguments")
        if arguments is None:
            arguments = []
        if not isinstance(arguments, list) or len(arguments) != len(parameter_types):
            raise TestOracleError(f"Case {index + 1} must provide {len(parameter_types)} arguments.")
        raw_expected = case.get("expected")
        expected = _literal(raw_expected, result_type)
        args = ", ".join(_literal(value, type_name) for value, type_name in zip(arguments, parameter_types, strict=True))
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
                atol = _validated_tol(case.get("atol"), default_tol, "atol")
                rtol = _validated_tol(case.get("rtol"), default_tol, "rtol")
                comparison = (
                    f"(std::isfinite(static_cast<double>({actual_name})) && "
                    f"std::fabs(static_cast<double>({actual_name}) - static_cast<double>({expected})) <= "
                    f"({atol!r} + {rtol!r} * std::fabs(static_cast<double>({expected}))))"
                )
        elif ret_vec_elem in _FLOAT_TYPES and isinstance(raw_expected, list):
            default_tol = 1e-5 if ret_vec_elem == "float" else 1e-9
            atol = _validated_tol(case.get("atol"), default_tol, "atol")
            rtol = _validated_tol(case.get("rtol"), default_tol, "rtol")
            exp_name = f"vs_expected_{index}"
            lines.append(f"  const auto {exp_name} = {expected};")
            comparison = (
                f"([&]() {{ if ({actual_name}.size() != {exp_name}.size()) return false; "
                f"for (size_t vi = 0; vi < {actual_name}.size(); ++vi) {{ "
                f"const double a = static_cast<double>({actual_name}[vi]); "
                f"const double e = static_cast<double>({exp_name}[vi]); "
                f"if (std::isnan(e)) {{ if (!std::isnan(a)) return false; }} "
                f"else if (std::isinf(e)) {{ if (a != e) return false; }} "
                f"else if (!std::isfinite(a) || std::fabs(a - e) > ({atol!r} + {rtol!r} * std::fabs(e))) {{ return false; }} "
                f"}} return true; }})()"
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


def run_unit_suite(spec: dict[str, Any], source: str, cases: Sequence[dict[str, Any]], *,
                   timeout_seconds: int = 30, fail_fast: bool = False) -> dict[str, Any]:
    harness, nonce = build_unit_harness(spec, cases, fail_fast=fail_fast, candidate_source=source)
    run = verify_cpp_translation_units(
        source,
        harness,
        timeout_seconds=timeout_seconds,
        run_seconds=min(timeout_seconds, 10),
    )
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
            "translation_unit_isolation": "Candidate and harness compile as separate C++17 translation units.",
            "test_provenance": "Caller-supplied expected values; VeriSpec generated only the bounded separate-TU C++ harness.",
            "scope": "Observed function results for explicit cases in the configured sandbox."}


def generate_integer_examples(
    bounds: Sequence[dict[str, int]],
    *,
    examples: int,
    seed: int,
    parameter_types: Sequence[str] | None = None,
    target_abi: str = "LP64",
) -> list[tuple[int | bool, ...]]:
    limits_map = _int_limits_for_abi(target_abi)
    if not bounds or len(bounds) > 32 or not 1 <= examples <= 2000:
        raise TestOracleError("Property generation requires 1-32 integer ranges and 1-2000 examples.")
    if parameter_types is not None and len(parameter_types) != len(bounds):
        raise TestOracleError(
            f"Property generation received {len(bounds)} parameter ranges for {len(parameter_types)} parameters."
        )
    strategies: list[st.SearchStrategy[int | bool]] = []
    for index, bound in enumerate(bounds):
        low, high = bound.get("minimum"), bound.get("maximum")
        if isinstance(low, bool) or isinstance(high, bool) or not isinstance(low, int) or not isinstance(high, int) or low > high:
            raise TestOracleError(f"Parameter range {index + 1} is invalid.")
        if low < -(2**63) or high > 2**64 - 1:
            raise TestOracleError(f"Parameter range {index + 1} exceeds supported integer widths.")
        norm: str | None = None
        if parameter_types is not None:
            norm = normalize_type(str(parameter_types[index]))
            if norm in limits_map:
                p_low, p_high = limits_map[norm]
                if low < p_low or high > p_high:
                    raise TestOracleError(
                        f"Parameter range {index + 1} [{low}, {high}] exceeds range [{p_low}, {p_high}] of C++ parameter type {norm!r}."
                    )
            elif norm in _BOOL_TYPES:
                if low < 0 or high > 1:
                    raise TestOracleError(f"Parameter range {index + 1} [{low}, {high}] exceeds Boolean bounds [0, 1].")
            else:
                raise TestOracleError(f"Property generation does not support range for parameter type {norm!r}.")
        if norm in _BOOL_TYPES:
            if low == 0 and high == 0:
                strategies.append(st.just(False))
            elif low == 1 and high == 1:
                strategies.append(st.just(True))
            else:
                strategies.append(st.booleans())
        else:
            strategies.append(st.integers(min_value=low, max_value=high))
    strategy = st.tuples(*strategies)
    values: list[tuple[int | bool, ...]] = []

    @hypothesis_seed(seed)
    @settings(
        max_examples=examples,
        database=None,
        deadline=None,
        derandomize=False,
        suppress_health_check=list(HealthCheck),
    )
    @given(strategy)
    def collect(args: tuple[int | bool, ...]) -> None:
        values.append(args)

    try:
        collect()
    except hypothesis_errors.HypothesisException as exc:
        raise TestOracleError(f"Hypothesis could not generate property examples: {exc}") from exc
    return values


def build_property_harness(spec: dict[str, Any], examples: Sequence[Sequence[int | bool]], expression: str,
                           *, reference_expression: str | None = None,
                           transformed_arguments: Sequence[Sequence[int | bool]] | None = None,
                           candidate_source: str | None = None) -> tuple[str, str]:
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
    _assert_meaningful_property(
        expression, parameter_types, result_type, allowed, reference_expression=reference_expression
    )
    try:
        compiled_expression = to_cpp_expression(expression, allowed)
        base_ref_expr = (
            to_cpp_expression(reference_expression, allowed - {"result", "reference"})
            if reference_expression
            else None
        )
    except ExpressionError as exc:
        raise TestOracleError(str(exc)) from exc
    if transformed_arguments is not None and len(transformed_arguments) != len(examples):
        raise TestOracleError("Transformed examples must match the generated example count.")
    nonce = secrets.token_hex(12)
    forward_decl = _forward_declaration(spec, candidate_source)
    lines = ["#include <cstddef>", "#include <cstdint>", "#include <iostream>", "#include <string>", "#include <vector>", forward_decl, "int main() {", "  int checks = 0;"]
    for index, args in enumerate(examples):
        if len(args) != len(parameter_types):
            raise TestOracleError(f"Property example {index + 1} has the wrong number of arguments.")
        literals = [_literal(value, kind) for value, kind in zip(args, parameter_types, strict=True)]
        names = [f"vs_arg{position}_{index}" for position in range(len(args))]
        for name, literal, kind in zip(names, literals, parameter_types, strict=True):
            lines.append(f"  const {_canonical_cpp_type(kind)} {name} = {literal};")
        call_args = ", ".join(names)
        lines.append(f"  const {_canonical_cpp_type(result_type)} vs_result_{index} = {function}({call_args});")
        expression_names = {f"arg{position}": name for position, name in enumerate(names)}
        expression_names["result"] = f"vs_result_{index}"
        if base_ref_expr:
            ref_expr = base_ref_expr
            for key, name in expression_names.items():
                ref_expr = re.sub(rf"\b{re.escape(key)}\b", name, ref_expr)
            lines.append(f"  const {_canonical_cpp_type(result_type)} vs_reference_{index} = {ref_expr};")
            expression_names["reference"] = f"vs_reference_{index}"
        if transformed_arguments is not None:
            other = transformed_arguments[index]
            if len(other) != len(parameter_types):
                raise TestOracleError("Transformed example has the wrong argument count.")
            other_literals = [_literal(value, kind) for value, kind in zip(other, parameter_types, strict=True)]
            other_names = [f"vs_transformed_arg{position}_{index}" for position in range(len(other))]
            for name, literal, kind in zip(other_names, other_literals, parameter_types, strict=True):
                lines.append(f"  const {_canonical_cpp_type(kind)} {name} = {literal};")
            lines.append(f"  const {_canonical_cpp_type(result_type)} vs_transformed_result_{index} = {function}({', '.join(other_names)});")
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
                                 transformed_arguments: Sequence[Sequence[int | bool]] | None = None,
                                 timeout_seconds: int = 30) -> dict[str, Any]:
    _, parameter_types, _ = _specification_fields(spec)
    generated = generate_integer_examples(bounds, examples=examples, seed=seed, parameter_types=parameter_types)
    harness, nonce = build_property_harness(spec, generated, expression,
                                            reference_expression=reference_expression,
                                            transformed_arguments=transformed_arguments,
                                            candidate_source=source)
    run = verify_cpp_translation_units(
        source,
        harness,
        timeout_seconds=timeout_seconds,
        run_seconds=min(timeout_seconds, 10),
    )
    marker_prefix = f"VSPEC_{nonce}_"
    output_lines = run.get("stdout", "").splitlines()
    passed = sum(line.startswith(marker_prefix) and line.endswith("_PASS") for line in output_lines)
    failed = [line for line in output_lines if line.startswith(marker_prefix) and line.endswith("_FAIL")]
    if run["status"] == "PASS":
        status = "PASS" if passed == len(generated) else "INCONCLUSIVE"
    elif failed or run["status"] == "RUN_FAILED":
        status = "FAILED"
    else:
        status = str(run["status"])
    return {"mode": mode, "status": status, "seed": seed, "generated_examples": len(generated),
            "passed_examples": passed, "failure_marker": failed[0] if failed else None,
            "input_ranges": list(bounds), "property_expression": expression,
            "reference_expression": reference_expression, "execution": run,
            "translation_unit_isolation": "Candidate and property harness compile as separate C++17 translation units.",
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
    type_or_decl = {
        "void", "bool", "char", "short", "int", "long", "float", "double", "signed", "unsigned",
        "auto", "const", "volatile", "struct", "class", "typename", "using", "typedef",
        "*", "&", "::", "<", ",", "(", ";", "=", "return", "static_cast", "reinterpret_cast",
    }
    brace_depth = 0
    for index, (value, start, end) in enumerate(tokens):
        if value == "{":
            brace_depth += 1
            continue
        if value == "}":
            brace_depth = max(0, brace_depth - 1)
            continue
        if brace_depth <= 0:
            continue
        prev_tok = tokens[index - 1][0] if index > 0 else ""
        next_tok = tokens[index + 1][0] if index + 1 < len(tokens) else ""
        if value in relational:
            if value in {"<", ">"} and (prev_tok in template_names or next_tok in {";", ")", ">", ","}):
                continue
            mutations.append(Mutation(f"M{len(mutations)+1:04d}", "relational", value, relational[value], start, end))
        elif value in arithmetic:
            if value in {"*", "/"} and (
                prev_tok in type_or_decl
                or next_tok in {"const", "volatile", ")", ",", ";", "*", "&"}
            ):
                continue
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

    # Selected statement deletion for standalone simple expression/assignment lines inside braces (comment/string-safe!).
    if len(mutations) < limit:
        cleaned_src = _strip_comments_strings_and_macros(source)
        raw_lines = source.splitlines(keepends=True)
        clean_lines = cleaned_src.splitlines(keepends=True)
        offset = 0
        brace_depth = 0
        for line, cline in zip(raw_lines, clean_lines):
            stripped = cline.strip()
            brace_depth += stripped.count("{") - stripped.count("}")
            raw_stripped = line.strip()
            if (brace_depth > 0 and stripped.endswith(";") and not stripped.startswith((
                "#", "//", "return ", "if ", "for ", "while ", "int ", "long ", "bool ",
                "std::", "double ", "float ", "size_t ", "const ", "auto ", "using ", "typedef ",
            )) and ("=" in stripped or "++" in stripped or "--" in stripped)):
                mutations.append(Mutation(
                    f"M{len(mutations)+1:04d}", "statement_deletion", raw_stripped, "/* deleted */",
                    offset + line.find(raw_stripped), offset + line.find(raw_stripped) + len(raw_stripped),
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
                "invalid": 0, "suspected_equivalent": 0, "blocked": 0, "timeout": 0,
                "unclassified": 0, "mutants": []}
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
        run_status = str(result.get("status") or "")
        raw_exec = result.get("execution")
        exec_info: dict[str, Any] = raw_exec if isinstance(raw_exec, dict) else {}
        timed_out_stage = str(exec_info.get("timed_out_stage") or "")
        if run_status == "PASS":
            status = "SURVIVED"
        elif run_status in {"FAILED", "FAILED_RUNTIME", "RUN_FAILED"}:
            status = "KILLED"
        elif run_status == "COMPILE_FAILED":
            status = "INVALID"
        elif run_status == "BLOCKED":
            status = "BLOCKED"
        elif run_status == "TIMEOUT":
            # Only runtime hangs indicate a mutant-induced infinite loop; compilation timeouts are tracked separately.
            status = "KILLED" if timed_out_stage == "runtime" else "TIMEOUT"
        elif run_status in {"INCONCLUSIVE", "UNSUPPORTED", "CANCELLED"}:
            status = "UNCLASSIFIED"
        else:
            status = "UNCLASSIFIED"
        rows.append({"mutation": mutation.__dict__, "status": status, "result": result})
    counts = {status.lower(): sum(row["status"] == status for row in rows)
              for status in ("KILLED", "SURVIVED", "INVALID", "SUSPECTED_EQUIVALENT", "BLOCKED", "TIMEOUT", "UNCLASSIFIED", "NOT_RUN")}
    denominator = counts["killed"] + counts["survived"]
    limitations = [
        "Token/statement fallback mutator covers relational, boundary, arithmetic, boolean, return-value, and simple statement deletion.",
        "A high mutation score does not prove specification correctness or cover equivalent mutants semantically.",
    ]
    if denominator == 0:
        limitations.append("Zero valid/compilable mutants were evaluated; mutation analysis does not establish test-oracle strength.")
    incomplete = counts["blocked"] or counts["not_run"] or counts["timeout"] or counts["unclassified"]
    exec_status = "COMPLETED" if not incomplete else "PARTIAL"
    adequacy_status = "INSUFFICIENT_NO_VALID_MUTANTS" if denominator == 0 else "EVALUATED"
    mull_bin = shutil.which("mull-runner") or shutil.which("mull-cxx")
    mull_note = (
        f"Mull binary detected at {mull_bin}; VeriSpec executes its controlled in-process C++17 fallback mutator to guarantee per-mutant sandbox/budget isolation."
        if mull_bin
        else f"Mull is unavailable or not configured on this host (clang++={shutil.which('clang++') or 'none'}); using bounded VeriSpec C++ fallback mutator."
    )
    return {"mode": "mutation", "status": exec_status,
            "execution_status": exec_status,
            "adequacy_status": adequacy_status,
            "baseline": baseline, "total_generated": len(mutants), "executed": denominator,
            "valid_mutants": denominator, "zero_valid_mutants_warning": denominator == 0,
            "coverage_strength": adequacy_status,
            "killed": counts["killed"], "survived": counts["survived"], "invalid": counts["invalid"],
            "suspected_equivalent": counts["suspected_equivalent"],
            "blocked": counts["blocked"], "timeout": counts["timeout"],
            "unclassified": counts["unclassified"],
            "mutation_score": counts["killed"] / denominator if denominator else None,
            "not_run": counts["not_run"], "time_budget_seconds": time_budget_seconds,
            "elapsed_seconds": time.perf_counter() - started,
            "mull_binary_detected": mull_bin,
            "mull_compatibility": mull_note,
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
    _assert_meaningful_property(property_expression, parameter_types, result_type, allowed)
    try:
        compiled = to_cpp_expression(property_expression, allowed)
    except ExpressionError as exc:
        raise TestOracleError(str(exc)) from exc
    params_sig = ", ".join(
        f"const {_canonical_cpp_type(kind)}& arg{i}" if (_vector_element(kind) or kind in _STRING_TYPES) else f"{_canonical_cpp_type(kind)} arg{i}"
        for i, kind in enumerate(parameter_types)
    )
    nonce = secrets.token_hex(8)
    rc_config = f"max_success={int(max_success)}"
    if seed is not None:
        rc_config += f" seed={int(seed)}"
    forward_decl = _forward_declaration(spec, source)
    harness = "\n".join([
        "#include <rapidcheck.h>",
        "#include <cstddef>",
        "#include <cstdint>",
        "#include <cstdlib>",
        "#include <iostream>",
        "#include <string>",
        "#include <vector>",
        forward_decl,
        "int main() {",
        f"  setenv(\"RC_PARAMS\", \"{rc_config}\", 1);",
        f"  const bool ok = rc::check(\"{nonce}\", []({params_sig}) {{",
        f"    const auto result = {function}({', '.join(f'arg{i}' for i in range(len(parameter_types)))});",
        f"    RC_ASSERT({compiled});",
        "  });",
        f"  if (ok) {{ std::cout << \"VSPEC_RC_PASS_{nonce}\\n\"; }}",
        "  return ok ? 0 : 1;",
        "}",
    ])
    run = verify_cpp_rapidcheck(
        source,
        harness_source=harness,
        timeout_seconds=timeout_seconds,
        run_seconds=min(timeout_seconds, 15),
    )
    stdout_text = run.get("stdout") or ""
    status = (
        ("PASS" if f"VSPEC_RC_PASS_{nonce}" in stdout_text else "INCONCLUSIVE")
        if run["status"] == "PASS"
        else "FAILED"
        if run["status"] == "RUN_FAILED"
        else run["status"]
    )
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


def _vector_boundary_candidates(elem: str) -> list[list[Any]]:
    if elem in _BOOL_TYPES:
        return [[], [False], [True, True], [False, True, False]]
    if elem in _STRING_TYPES:
        return [[], [""], ["a", "a"], ["verispec_123", "a\x00b"]]
    if elem in _FLOAT_TYPES:
        return [[], [0.0], [1.0, -1.5, 1.0], [1e-5, -1e-5]]
    if elem in _INT_LIMITS:
        low, high = _INT_LIMITS[elem]
        if low < 0:
            return [[], [0], [1, 1, 2], [-5, 0, 5], [max(low, -100), min(high, 100)], [low, high]]
        return [[], [0], [1, 1, 2], [0, min(high, 100)], [0, min(high, 4294967295)]]
    raise TestOracleError(f"Unsupported boundary vector element type: {elem!r}.")


def generate_standard_boundary_inputs(spec: dict[str, Any]) -> list[list[Any]]:
    """Generate deterministic normal, empty, boundary, duplicate, and type-safe extreme inputs."""
    _, parameter_types, _ = _specification_fields(spec)
    per_param_candidates: list[list[Any]] = []
    for kind in parameter_types:
        elem = _vector_element(kind)
        if elem:
            per_param_candidates.append(_vector_boundary_candidates(elem))
        elif kind in _STRING_TYPES:
            per_param_candidates.append(["", "a", "abba", "Aa", "verispec_123"])
        elif kind in _BOOL_TYPES:
            per_param_candidates.append([False, True])
        elif kind in _INT_LIMITS:
            low, high = _INT_LIMITS[kind]
            if low < 0:
                per_param_candidates.append([0, 1, -1, 7, -7, max(low, -100), min(high, 100), low, high])
            else:
                per_param_candidates.append([0, 1, 2, 12, min(high, 100), high])
        else:
            per_param_candidates.append([0.0, 1.0, -1.5, 3.25])

    if not per_param_candidates:
        return [[]]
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
    max_vectors: int = 9,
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
        if not arg_sets:
            return {
                "mode": "boundary",
                "status": "UNSUPPORTED",
                "reason": "No boundary input vectors could be derived from the parameter types.",
                "vector_count": 0,
                "elapsed_seconds": 0.0,
            }

        nonce = uuid4().hex[:12]
        forward_decl = _forward_declaration(spec, source)
        lines = ["#include <cstddef>", "#include <cstdint>", "#include <iostream>", "#include <limits>", "#include <string>", "#include <vector>", forward_decl, "int main() {"]
        for idx, args in enumerate(arg_sets):
            call_parts = []
            for pos, (val, ptype) in enumerate(zip(args, param_types, strict=True)):
                var = f"vs_bnd_{idx}_{pos}"
                lines.append(f"  const {_canonical_cpp_type(ptype)} {var} = {_literal(val, ptype)};")
                call_parts.append(var)
            lines.append(
                f"  try {{ (void){fn_name}({', '.join(call_parts)}); }} "
                f"catch (...) {{ std::cout << \"BOUNDARY_EXC_{nonce}_{idx}\\n\"; }}"
            )
    except TestOracleError as exc:
        return {
            "mode": "boundary",
            "status": "UNSUPPORTED",
            "reason": str(exc),
            "vector_count": 0,
            "elapsed_seconds": 0.0,
        }
    lines.append(f'  std::cout << "BOUNDARY_COMPLETE_{nonce}\\n";')
    lines.append("  return 0;\n}")
    run = verify_cpp_translation_units(
        source,
        "\n".join(lines),
        timeout_seconds=timeout_seconds,
        run_seconds=min(timeout_seconds, 8),
    )
    stdout = run.get("stdout", "") or ""
    exception_indices = [
        idx for idx in range(len(arg_sets)) if f"BOUNDARY_EXC_{nonce}_{idx}" in stdout
    ]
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
        "exceptions_thrown": len(exception_indices),
        "exception_indices": exception_indices,
        "elapsed_seconds": run.get("elapsed_seconds", 0.0),
        "execution": run,
        "translation_unit_isolation": "Candidate and boundary harness compile as separate C++17 translation units.",
        "test_provenance": "VeriSpec deterministic type-derived boundary & empty/negative/duplicate inputs.",
        "scope": "Executes deterministic boundary inputs in the sandbox to detect runtime crashes, aborts, hangs, or unhandled exception boundaries; does not assert expected return values.",
    }
