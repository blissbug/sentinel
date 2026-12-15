"""Acceptance tests for the initial condition-language subset."""

import pytest

from sentinel.policy.conditions import ConditionResult as Result
from sentinel.policy.conditions import evaluate_condition


@pytest.mark.parametrize(
    ("condition", "context", "expected"),
    [
        ({"eq": [{"ref": "tool"}, "read"]}, {"tool": "read"}, Result.TRUE),
        ({"eq": [{"ref": "tool"}, "write"]}, {"tool": "read"}, Result.FALSE),
        ({"eq": [{"ref": "tool"}, "read"]}, {}, Result.ERROR),
        ({"eq": [{"ref": "count"}, 1]}, {"count": "1"}, Result.ERROR),
        ({"eq": [{"ref": "count"}, 1]}, {"count": True}, Result.ERROR),
        ({"eq": [{"ref": "items"}, [1]]}, {"items": [True]}, Result.ERROR),
        ({"eq": [{"ref": "value"}, {"x": 1}]}, {"value": {"x": True}}, Result.ERROR),
        ({"eq": [{"ref": "value"}, None]}, {"value": None}, Result.TRUE),
        ({"exists": {"ref": "value"}}, {"value": None}, Result.TRUE),
        ({"exists": {"ref": "value"}}, {}, Result.FALSE),
        ({"eq": [{"ref": "signal"}, True]}, {}, Result.ERROR),
        ({"eq": [{"ref": "signal"}, 1.0]}, {"signal": float("nan")}, Result.ERROR),
        ({"ne": [{"ref": "signal"}, 1.0]}, {"signal": float("inf")}, Result.ERROR),
        ({"in": [{"ref": "signal"}, [float("nan")]]}, {"signal": 1.0}, Result.ERROR),
        ({"ne": [{"ref": "tool"}, "read"]}, {"tool": "write"}, Result.TRUE),
        ({"ne": [{"ref": "tool"}, "read"]}, {"tool": "read"}, Result.FALSE),
        ({"ne": [{"ref": "tool"}, "read"]}, {}, Result.ERROR),
        ({"ne": [{"ref": "count"}, 1]}, {"count": True}, Result.ERROR),
        ({"in": [{"ref": "tool"}, ["read", "list"]]}, {"tool": "read"}, Result.TRUE),
        ({"in": [{"ref": "tool"}, ["read", "list"]]}, {"tool": "write"}, Result.FALSE),
        ({"in": [{"ref": "tool"}, []]}, {"tool": "read"}, Result.FALSE),
        ({"in": [{"ref": "tool"}, ["read"]]}, {}, Result.ERROR),
        ({"in": [{"ref": "count"}, [1]]}, {"count": True}, Result.ERROR),
        ({"in": [{"ref": "count"}, [1, "1"]]}, {"count": 1}, Result.ERROR),
        ({"in": [{"ref": "tool"}, "read"]}, {"tool": "read"}, Result.ERROR),
    ],
)
def test_condition_values(condition: object, context: dict[str, object], expected: Result) -> None:
    assert evaluate_condition(condition, context) is expected


@pytest.mark.parametrize(
    ("op", "actual", "expected_value", "result"),
    [
        ("gt", 4, 3, Result.TRUE), ("gt", 3, 3, Result.FALSE),
        ("gte", 3, 3, Result.TRUE), ("gte", 2, 3, Result.FALSE),
        ("lt", 2, 3, Result.TRUE), ("lt", 3, 3, Result.FALSE),
        ("lte", 3, 3, Result.TRUE), ("lte", 4, 3, Result.FALSE),
        ("lt", 1.5, 2.0, Result.TRUE), ("gt", 2, 1.0, Result.ERROR),
        ("gt", True, 1, Result.ERROR), ("lt", "a", "b", Result.ERROR),
        ("gt", float("nan"), 1.0, Result.ERROR), ("lte", 1.0, float("inf"), Result.ERROR),
        ("startswith", "reports/q1", "reports/", Result.TRUE),
        ("startswith", "private/q1", "reports/", Result.FALSE),
        ("startswith", 123, "1", Result.ERROR),
    ],
)
def test_ordering_and_prefix(op: str, actual: object, expected_value: object, result: Result) -> None:
    assert evaluate_condition({op: [{"ref": "x"}, expected_value]}, {"x": actual}) is result


@pytest.mark.parametrize("op", ["gt", "gte", "lt", "lte", "startswith"])
def test_ordering_and_prefix_require_existing_reference(op: str) -> None:
    assert evaluate_condition({op: [{"ref": "missing"}, 1]}, {}) is Result.ERROR


@pytest.mark.parametrize(
    ("pattern", "value", "result"),
    [
        (r"^reports/[^/]+$", "reports/q1", Result.TRUE),
        (r"^reports/[^/]+$", "private/q1", Result.FALSE),
        ("[", "anything", Result.ERROR),
        (r"(a+)\1", "aaaa", Result.ERROR),
        ("a" * 1025, "a", Result.ERROR),
        ("a", "a" * 16385, Result.ERROR),
        (r"(a+)+$", "a" * 10000 + "!", Result.FALSE),
    ],
)
def test_regex_uses_safe_engine_and_handles_errors(pattern: str, value: str, result: Result) -> None:
    assert evaluate_condition({"regex": [{"ref": "text"}, pattern]}, {"text": value}) is result


TRUE = {"eq": [{"ref": "x"}, 1]}
FALSE = {"eq": [{"ref": "x"}, 2]}
ERROR = {"eq": [{"ref": "missing"}, 1]}


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ({"all": [TRUE, TRUE]}, Result.TRUE),
        ({"all": [TRUE, FALSE]}, Result.FALSE),
        ({"all": [TRUE, ERROR]}, Result.ERROR),
        ({"all": [ERROR, FALSE]}, Result.FALSE),
        ({"any": [FALSE, FALSE]}, Result.FALSE),
        ({"any": [FALSE, TRUE]}, Result.TRUE),
        ({"any": [FALSE, ERROR]}, Result.ERROR),
        ({"any": [ERROR, TRUE]}, Result.TRUE),
        ({"not": TRUE}, Result.FALSE),
        ({"not": FALSE}, Result.TRUE),
        ({"not": ERROR}, Result.ERROR),
        ({"all": []}, Result.TRUE),
        ({"any": []}, Result.FALSE),
        ({"not": {"any": [FALSE, ERROR]}}, Result.ERROR),
    ],
)
def test_three_valued_logic(condition: object, expected: Result) -> None:
    assert evaluate_condition(condition, {"x": 1}) is expected


@pytest.mark.parametrize(
    "condition",
    [None, {}, {"unknown": []}, {"eq": []}, {"eq": [{"ref": "x"}]},
     {"eq": 3}, {"eq": [{"ref": []}, 1]}, {"exists": {"ref": "x", "extra": 1}},
     {"exists": "x"}, {"all": "not a list"}, {"not": []},
     {"eq": [{"ref": "x"}, 1], "exists": {"ref": "x"}}],
)
def test_malformed_condition_is_error(condition: object) -> None:
    assert evaluate_condition(condition, {"x": 1}) is Result.ERROR
