"""Validate and normalize policy conditions before compilation."""

import math

import re2  # type: ignore[import-untyped]


class ExpressionError(ValueError):
    """A condition is malformed or uses unsupported expression features."""


_COMPARISONS = frozenset({"eq", "ne", "in", "gt", "gte", "lt", "lte", "startswith", "regex", "exists"})


def normalize_condition(expression: object, *, _depth: int = 0) -> dict[str, object]:
    """Convert documented arg/signal condition syntax to evaluator expressions.

    Invalid expressions are rejected before activation. References are placed
    in separate arg/signal namespaces; binding those namespaces to a request
    is a later step in the decision pipeline.
    """
    if _depth > 32 or not isinstance(expression, dict):
        raise ExpressionError("invalid condition")
    if len(expression) == 1 and next(iter(expression)) in ("all", "any", "not"):
        op = next(iter(expression))
        value = expression[op]
        if op == "not":
            return {op: normalize_condition(value, _depth=_depth + 1)}
        if not isinstance(value, list) or len(value) > 256:
            raise ExpressionError("invalid logical condition")
        return {op: [normalize_condition(child, _depth=_depth + 1) for child in value]}

    reference_kinds = {key for key in ("arg", "signal") if key in expression}
    if len(reference_kinds) != 1 or len(expression) != 2:
        raise ExpressionError("condition must have one reference and one operator")
    kind = reference_kinds.pop()
    field = expression[kind]
    if not isinstance(field, str) or not field or len(field) > 512:
        raise ExpressionError("invalid reference")
    ops = set(expression) - {kind}
    if len(ops) != 1:
        raise ExpressionError("invalid condition operator")
    op = ops.pop()
    if not isinstance(op, str) or op not in _COMPARISONS:
        raise ExpressionError("unknown condition operator")
    operand = expression[op]
    reference = {"ref": f"{kind}.{field}"}
    if op == "exists":
        if operand is not True:
            raise ExpressionError("exists expects true")
        return {"exists": reference}
    if op == "in":
        if not isinstance(operand, list) or len(operand) > 256 or not all(_scalar(item) for item in operand):
            raise ExpressionError("in expects a list of scalar values")
    elif not _scalar(operand):
        raise ExpressionError("operator expects a scalar value")
    if op in ("gt", "gte", "lt", "lte") and (type(operand) not in (int, float)):
        raise ExpressionError("ordering expects a number")
    if op in ("startswith", "regex") and not isinstance(operand, str):
        raise ExpressionError("string operator expects a string")
    if op == "regex":
        if len(operand) > 1024:
            raise ExpressionError("regex is too large")
        options = re2.Options()
        options.log_errors = False
        try:
            re2.compile(operand, options=options)
        except (re2.error, UnicodeError) as exc:
            raise ExpressionError("invalid regex") from exc
    return {op: [reference, operand]}


def _scalar(value: object) -> bool:
    return (value is None or type(value) in (bool, int, str)
            or (type(value) is float and math.isfinite(value)))
