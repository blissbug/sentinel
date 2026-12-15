"""Documented condition syntax must compile without implicit coercion."""

import pytest

from sentinel.policy.conditions import ConditionResult, evaluate_condition
from sentinel.policy.expressions import ExpressionError, normalize_condition


def test_normalized_nested_condition_evaluates() -> None:
    expression = {"all": [{"arg": "amount", "lte": 5000}, {"arg": "currency", "in": ["USD"]}]}
    normalized = normalize_condition(expression)
    assert evaluate_condition(normalized, {"arg.amount": 100, "arg.currency": "USD"}) is ConditionResult.TRUE
    assert evaluate_condition(normalized, {"arg.amount": 6000, "arg.currency": "USD"}) is ConditionResult.FALSE
    assert evaluate_condition(normalized, {"arg.currency": "USD"}) is ConditionResult.ERROR


@pytest.mark.parametrize("expression", [
    {"arg": "x", "eq": 1, "ne": 2}, {"arg": "x", "signal": "x", "eq": 1},
    {"arg": "x", "regex": "["}, {"arg": "x", "eq": []}, {"arg": "x", "gte": True},
    {"arg": "x", "eq": float("inf")}, {"arg": "x", "exists": False},
    {"all": "bad"}, {"all": [None]},
])
def test_invalid_expressions_are_rejected(expression: object) -> None:
    with pytest.raises(ExpressionError):
        normalize_condition(expression)
