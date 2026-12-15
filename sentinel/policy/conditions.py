"""Pure, three-valued evaluation of policy conditions."""

import math
import operator
from collections.abc import Mapping
from enum import Enum

import re2  # type: ignore[import-untyped]


class ConditionResult(Enum):
    """A condition can match, not match, or fail to evaluate safely."""

    TRUE = "true"
    FALSE = "false"
    ERROR = "error"


class Condition(Enum):
    EQ = "eq"
    NE = "ne"
    IN = "in"
    GT = "gt"
    GTE = "gte"
    LT = "lt"
    LTE = "lte"
    STARTSWITH = "startswith"
    REGEX = "regex"
    EXISTS = "exists"
    NOT = "not"
    ALL = "all"
    ANY = "any"


def evaluate_condition(condition: object, context: Mapping[str, object]) -> ConditionResult:
    """Evaluate the first subset of the condition language without I/O.

    Conditions are single-key dictionaries. Supported forms in this step are:
    {"eq": [{"ref": "field"}, value]}, {"ne": [{"ref": "field"}, value]},
    {"in": [{"ref": "field"}, [value, ...]]}, numeric gt/gte/lt/lte,
    string startswith and regex, {"exists": {"ref": "field"}},
    {"all": [condition, ...]}, {"any": [condition, ...]}, and {"not": condition}.
    References resolve top-level context keys; a missing key is different from
    a key whose value is None. Equality supports scalar values without type
    coercion; containers return ERROR until their semantics are defined.
    Malformed expressions and missing required references return ERROR.

    For all/any, FALSE dominates all and TRUE dominates any; otherwise ERROR
    propagates. Empty all is TRUE and empty any is FALSE. Not preserves ERROR.
    This only evaluates conditions; it does not make authorization decisions.
    """
    if not isinstance(condition, dict) or len(condition) != 1:
        return ConditionResult.ERROR

    condition_key = next(iter(condition))
    if not isinstance(condition_key, str) or condition_key not in {item.value for item in Condition}:
        return ConditionResult.ERROR

    value = condition[condition_key]
    if condition_key not in (Condition.NOT.value, Condition.ALL.value, Condition.ANY.value):
        if condition_key != Condition.EXISTS.value:
            if not isinstance(value, list) or len(value) != 2:
                return ConditionResult.ERROR
            reference, expected = value
        else:
            reference = value

        if not isinstance(reference, dict) or set(reference) != {"ref"}:
            return ConditionResult.ERROR
        field = reference["ref"]
        if not isinstance(field, str):
            return ConditionResult.ERROR
        if condition_key == Condition.EXISTS.value:
            return ConditionResult.TRUE if field in context else ConditionResult.FALSE
        if field not in context:
            return ConditionResult.ERROR
        actual = context[field]
        if type(actual) not in (type(None), bool, int, float, str):
            return ConditionResult.ERROR
        if isinstance(actual, float) and not math.isfinite(actual):
            return ConditionResult.ERROR
        if condition_key == Condition.REGEX.value:
            if not isinstance(actual, str) or not isinstance(expected, str):
                return ConditionResult.ERROR
            if len(actual) > 16384 or len(expected) > 1024:
                return ConditionResult.ERROR
            options = re2.Options()
            options.log_errors = False
            try:
                matches = re2.search(expected, actual, options=options) is not None
            except (re2.error, UnicodeError):
                return ConditionResult.ERROR
            return ConditionResult.TRUE if matches else ConditionResult.FALSE
        if condition_key == Condition.STARTSWITH.value:
            if not isinstance(actual, str) or not isinstance(expected, str):
                return ConditionResult.ERROR
            return ConditionResult.TRUE if actual.startswith(expected) else ConditionResult.FALSE
        comparisons = {
            Condition.GT.value: operator.gt,
            Condition.GTE.value: operator.ge,
            Condition.LT.value: operator.lt,
            Condition.LTE.value: operator.le,
        }
        if condition_key in comparisons:
            if (
                not isinstance(actual, (int, float)) or isinstance(actual, bool)
                or not isinstance(expected, (int, float)) or type(actual) is not type(expected)
            ):
                return ConditionResult.ERROR
            if isinstance(actual, float) and not (math.isfinite(actual) and math.isfinite(expected)):
                return ConditionResult.ERROR
            matches = comparisons[condition_key](actual, expected)
            return ConditionResult.TRUE if matches else ConditionResult.FALSE
        if condition_key == Condition.IN.value:
            if not isinstance(expected, list):
                return ConditionResult.ERROR
            if any(type(item) is not type(actual) for item in expected):
                return ConditionResult.ERROR
            if any(isinstance(item, float) and not math.isfinite(item) for item in expected):
                return ConditionResult.ERROR
            return ConditionResult.TRUE if actual in expected else ConditionResult.FALSE
        if type(expected) not in (type(None), bool, int, float, str):
            return ConditionResult.ERROR
        if isinstance(expected, float) and not math.isfinite(expected):
            return ConditionResult.ERROR
        if type(actual) is not type(expected):
            return ConditionResult.ERROR
        matches = actual == expected if condition_key == Condition.EQ.value else actual != expected
        return ConditionResult.TRUE if matches else ConditionResult.FALSE

    if condition_key == Condition.NOT.value:
        result = evaluate_condition(value, context)
        if result is ConditionResult.ERROR:
            return result
        return ConditionResult.FALSE if result is ConditionResult.TRUE else ConditionResult.TRUE

    if not isinstance(value, list):
        return ConditionResult.ERROR
    results = [evaluate_condition(item, context) for item in value]
    if condition_key == Condition.ALL.value:
        if ConditionResult.FALSE in results:
            return ConditionResult.FALSE
        return ConditionResult.ERROR if ConditionResult.ERROR in results else ConditionResult.TRUE
    if ConditionResult.TRUE in results:
        return ConditionResult.TRUE
    return ConditionResult.ERROR if ConditionResult.ERROR in results else ConditionResult.FALSE
