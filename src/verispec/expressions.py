from __future__ import annotations

import ast
from collections.abc import Mapping
from typing import Any


class ExpressionError(ValueError):
    pass


_BINOPS = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*"}
_CMPOPS = {ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">="}


def _min_int64_constant_ids(parsed: ast.Expression) -> set[int]:
    """Identify ast.Constant(2**63) nodes directly negated by unary minus (-9223372036854775808)."""
    allowed: set[int] = set()
    for node in ast.walk(parsed):
        if (
            isinstance(node, ast.UnaryOp)
            and isinstance(node.op, ast.USub)
            and isinstance(node.operand, ast.Constant)
            and type(node.operand.value) is int
            and node.operand.value == 2**63
        ):
            allowed.add(id(node.operand))
    return allowed


def _infer_expr_kind(node: ast.AST) -> str | None:
    """Return 'bool', 'int', or None (unknown variable) while rejecting mixed Bool/Int operations."""
    if isinstance(node, ast.Expression):
        return _infer_expr_kind(node.body)
    if isinstance(node, ast.Name):
        return None
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool):
            return "bool"
        if isinstance(node.value, int):
            return "int"
        return None
    if isinstance(node, ast.BinOp):
        lk = _infer_expr_kind(node.left)
        rk = _infer_expr_kind(node.right)
        if lk == "bool" or rk == "bool":
            raise ExpressionError("Arithmetic operators require integer operands, not Boolean expressions.")
        return "int"
    if isinstance(node, ast.UnaryOp):
        vk = _infer_expr_kind(node.operand)
        if isinstance(node.op, ast.Not):
            return "bool"
        if vk == "bool":
            raise ExpressionError("Unary sign operators require integer operands, not Boolean expressions.")
        return "int"
    if isinstance(node, ast.BoolOp):
        for val in node.values:
            _infer_expr_kind(val)
        return "bool"
    if isinstance(node, ast.Compare):
        left = node.left
        lk = _infer_expr_kind(left)
        for op, right in zip(node.ops, node.comparators, strict=True):
            rk = _infer_expr_kind(right)
            if lk is not None and rk is not None and lk != rk:
                raise ExpressionError("Comparisons cannot mix Boolean and integer operands.")
            if isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE)) and (lk == "bool" or rk == "bool"):
                raise ExpressionError("Ordered comparisons require integer operands.")
            lk = rk
        return "bool"
    return None


def parse_restricted_expression(expression: str, allowed_names: set[str]) -> ast.Expression:
    if not expression or len(expression) > 1024:
        raise ExpressionError("Expression must contain 1 to 1024 characters.")
    try:
        parsed = ast.parse(expression, mode="eval")
    except (SyntaxError, RecursionError, MemoryError) as exc:
        raise ExpressionError("Expression syntax or nesting is invalid.") from exc
    nodes = list(ast.walk(parsed))
    if len(nodes) > 128:
        raise ExpressionError("Expression exceeds the 128-node limit.")
    min_int64_ids = _min_int64_constant_ids(parsed)
    for node in nodes:
        if isinstance(node, ast.Name) and node.id not in allowed_names:
            raise ExpressionError(f"Unknown symbol: {node.id}")
        if isinstance(node, ast.Constant) and not (
            isinstance(node.value, bool)
            or (
                isinstance(node.value, int)
                and (
                    -(2**63) <= node.value <= 2**63 - 1
                    or (id(node) in min_int64_ids and node.value == 2**63)
                )
            )
        ):
            raise ExpressionError("Only Boolean and signed 64-bit integer constants are supported.")
        if isinstance(node, ast.BinOp) and type(node.op) not in _BINOPS:
            raise ExpressionError("Only addition, subtraction, and multiplication are supported.")
        if isinstance(node, ast.UnaryOp) and not isinstance(node.op, (ast.Not, ast.USub, ast.UAdd)):
            raise ExpressionError("Only Boolean not and unary plus/minus are supported.")
        if isinstance(node, ast.Compare) and any(type(op) not in _CMPOPS for op in node.ops):
            raise ExpressionError("Only equality and ordered comparisons are supported.")
        if isinstance(node, ast.BoolOp) and not isinstance(node.op, (ast.And, ast.Or)):
            raise ExpressionError("Unsupported Boolean operator.")
        if isinstance(node, (ast.Call, ast.Attribute, ast.Subscript, ast.Lambda, ast.IfExp, ast.NamedExpr)):
            raise ExpressionError(f"Unsupported expression construct: {type(node).__name__}.")
        if not isinstance(node, (ast.Expression, ast.Load, ast.Name, ast.Constant, ast.BinOp,
                                 ast.Add, ast.Sub, ast.Mult, ast.UnaryOp, ast.Not, ast.USub, ast.UAdd,
                                 ast.Compare, ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE,
                                 ast.BoolOp, ast.And, ast.Or, ast.operator, ast.unaryop,
                                 ast.cmpop, ast.boolop)):
            raise ExpressionError(f"Unsupported expression construct: {type(node).__name__}.")
    _infer_expr_kind(parsed)
    return parsed


def eval_restricted_expression(expression: str, env: Mapping[str, int | bool]) -> int | bool:
    """Safely evaluate a validated restricted integer/Boolean AST expression without Python eval()."""
    parsed = parse_restricted_expression(expression, set(env))

    def _ev(node: ast.AST) -> int | bool:
        if isinstance(node, ast.Expression):
            return _ev(node.body)
        if isinstance(node, ast.Name):
            return env[node.id]
        if isinstance(node, ast.Constant):
            if isinstance(node.value, bool):
                return bool(node.value)
            if isinstance(node.value, int):
                return int(node.value)
            raise ExpressionError("Only Boolean and integer constants are supported.")
        if isinstance(node, ast.BinOp):
            lv = _ev(node.left)
            rv = _ev(node.right)
            if isinstance(lv, bool) or isinstance(rv, bool):
                raise ExpressionError("Arithmetic operators require integer operands.")
            if isinstance(node.op, ast.Add):
                return lv + rv
            if isinstance(node.op, ast.Sub):
                return lv - rv
            return lv * rv
        if isinstance(node, ast.UnaryOp):
            val = _ev(node.operand)
            if isinstance(node.op, ast.Not):
                return not bool(val)
            if isinstance(val, bool):
                raise ExpressionError("Unary sign operators require integer operands.")
            return -val if isinstance(node.op, ast.USub) else +val
        if isinstance(node, ast.Compare):
            left_val = _ev(node.left)
            for op, right_node in zip(node.ops, node.comparators, strict=True):
                right_val = _ev(right_node)
                if isinstance(left_val, bool) != isinstance(right_val, bool):
                    raise ExpressionError("Comparisons cannot mix Boolean and integer operands.")
                if isinstance(op, ast.Eq):
                    ok = left_val == right_val
                elif isinstance(op, ast.NotEq):
                    ok = left_val != right_val
                elif isinstance(left_val, bool) or isinstance(right_val, bool):
                    raise ExpressionError("Ordered comparisons require integer operands.")
                elif isinstance(op, ast.Lt):
                    ok = left_val < right_val
                elif isinstance(op, ast.LtE):
                    ok = left_val <= right_val
                elif isinstance(op, ast.Gt):
                    ok = left_val > right_val
                else:
                    ok = left_val >= right_val
                if not ok:
                    return False
                left_val = right_val
            return True
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.And):
                for v in node.values:
                    if not bool(_ev(v)):
                        return False
                return True
            for v in node.values:
                if bool(_ev(v)):
                    return True
            return False
        raise ExpressionError(f"Unsupported expression node: {type(node).__name__}.")

    return _ev(parsed)


def _cpp(node: ast.AST) -> str:
    if isinstance(node, ast.Expression):
        return _cpp(node.body)
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Constant):
        if node.value is True:
            return "true"
        if node.value is False:
            return "false"
        if isinstance(node.value, int) and node.value == -(2**63):
            return "(-9223372036854775807LL - 1LL)"
        if isinstance(node.value, int) and (node.value > 2**31 - 1 or node.value < -(2**31)):
            return f"{node.value}LL"
        return str(node.value)
    if isinstance(node, ast.BinOp):
        return f"({_cpp(node.left)} {_BINOPS[type(node.op)]} {_cpp(node.right)})"
    if isinstance(node, ast.UnaryOp):
        if (
            isinstance(node.op, ast.USub)
            and isinstance(node.operand, ast.Constant)
            and type(node.operand.value) is int
            and node.operand.value == 2**63
        ):
            return "(-9223372036854775807LL - 1LL)"
        op = "!" if isinstance(node.op, ast.Not) else "-" if isinstance(node.op, ast.USub) else "+"
        return f"({op}{_cpp(node.operand)})"
    if isinstance(node, ast.Compare):
        terms = []
        left = node.left
        for op_node, right in zip(node.ops, node.comparators, strict=True):
            terms.append(f"({_cpp(left)} {_CMPOPS[type(op_node)]} {_cpp(right)})")
            left = right
        return "(" + " && ".join(terms) + ")"
    if isinstance(node, ast.BoolOp):
        op = " && " if isinstance(node.op, ast.And) else " || "
        return "(" + op.join(_cpp(value) for value in node.values) + ")"
    raise ExpressionError(f"Unsupported expression node: {type(node).__name__}.")


def to_cpp_expression(expression: str, allowed_names: set[str]) -> str:
    return _cpp(parse_restricted_expression(expression, allowed_names))


def to_z3_expression(expression: str, variables: Mapping[str, Any]) -> Any:
    parsed = parse_restricted_expression(expression, set(variables))
    import z3

    def _as_bool(expr: Any) -> Any:
        return expr if z3.is_bool(expr) else (expr != 0)

    def _as_arith(expr: Any) -> Any:
        if z3.is_bool(expr):
            raise ExpressionError("Arithmetic operators require integer operands, not Boolean subexpressions.")
        return expr

    def build(node: ast.AST) -> Any:
        if isinstance(node, ast.Expression):
            return build(node.body)
        if isinstance(node, ast.Name):
            return variables[node.id]
        if isinstance(node, ast.Constant):
            return z3.BoolVal(node.value) if isinstance(node.value, bool) else z3.IntVal(node.value)
        if isinstance(node, ast.BinOp):
            left, right = _as_arith(build(node.left)), _as_arith(build(node.right))
            return left + right if isinstance(node.op, ast.Add) else left - right if isinstance(node.op, ast.Sub) else left * right
        if isinstance(node, ast.UnaryOp):
            value = build(node.operand)
            if isinstance(node.op, ast.Not):
                return z3.Not(_as_bool(value))
            arith_val = _as_arith(value)
            return -arith_val if isinstance(node.op, ast.USub) else arith_val
        if isinstance(node, ast.Compare):
            pairs = []
            left = node.left
            for op, right in zip(node.ops, node.comparators, strict=True):
                lhs, rhs = build(left), build(right)
                if z3.is_bool(lhs) != z3.is_bool(rhs):
                    raise ExpressionError("Comparisons cannot mix Boolean and integer operands.")
                if isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE)) and z3.is_bool(lhs):
                    raise ExpressionError("Ordered comparisons require integer operands.")
                pair = (lhs == rhs if isinstance(op, ast.Eq) else lhs != rhs if isinstance(op, ast.NotEq) else
                        lhs < rhs if isinstance(op, ast.Lt) else lhs <= rhs if isinstance(op, ast.LtE) else
                        lhs > rhs if isinstance(op, ast.Gt) else lhs >= rhs)
                pairs.append(pair)
                left = right
            return z3.And(*pairs)
        if isinstance(node, ast.BoolOp):
            parts = [_as_bool(build(value)) for value in node.values]
            return z3.And(*parts) if isinstance(node.op, ast.And) else z3.Or(*parts)
        raise ExpressionError(f"Unsupported expression node: {type(node).__name__}.")

    try:
        return build(parsed)
    except z3.Z3Exception as exc:
        raise ExpressionError(f"Incompatible Z3 expression types: {type(exc).__name__}.") from exc
