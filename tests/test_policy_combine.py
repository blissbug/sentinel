"""Acceptance tests for combining policy rule outcomes."""

from itertools import permutations
from typing import cast

import pytest

from sentinel.policy.combine import Decision, EvaluatedRule, RuleEffect, combine_rules
from sentinel.policy.conditions import ConditionResult


@pytest.mark.parametrize("effect", list(RuleEffect))
@pytest.mark.parametrize("condition", list(ConditionResult))
def test_one_rule(effect: RuleEffect, condition: ConditionResult) -> None:
    expected = {
        (RuleEffect.ALLOW, ConditionResult.TRUE): Decision.ALLOW,
        (RuleEffect.ALLOW, ConditionResult.FALSE): Decision.DENY,
        (RuleEffect.ALLOW, ConditionResult.ERROR): Decision.DENY,
        (RuleEffect.DENY, ConditionResult.TRUE): Decision.DENY,
        (RuleEffect.DENY, ConditionResult.FALSE): Decision.DENY,
        (RuleEffect.DENY, ConditionResult.ERROR): Decision.DENY,
        (RuleEffect.REQUIRE_APPROVAL, ConditionResult.TRUE): Decision.REQUIRE_APPROVAL,
        (RuleEffect.REQUIRE_APPROVAL, ConditionResult.FALSE): Decision.DENY,
        (RuleEffect.REQUIRE_APPROVAL, ConditionResult.ERROR): Decision.REQUIRE_APPROVAL,
    }
    assert combine_rules([EvaluatedRule(effect, condition)]) is expected[effect, condition]


@pytest.mark.parametrize("condition", [ConditionResult.TRUE, ConditionResult.ERROR])
@pytest.mark.parametrize("reverse", [False, True])
def test_restrictive_rules_override_allow(condition: ConditionResult, reverse: bool) -> None:
    allow = EvaluatedRule(RuleEffect.ALLOW, ConditionResult.TRUE)
    deny = EvaluatedRule(RuleEffect.DENY, condition)
    approval = EvaluatedRule(RuleEffect.REQUIRE_APPROVAL, condition)
    rules = [allow, approval, deny]
    assert combine_rules(reversed(rules) if reverse else rules) is Decision.DENY
    assert combine_rules([allow, approval]) is Decision.REQUIRE_APPROVAL


def test_false_restrictions_do_not_block_allow() -> None:
    rules = [
        EvaluatedRule(RuleEffect.DENY, ConditionResult.FALSE),
        EvaluatedRule(RuleEffect.REQUIRE_APPROVAL, ConditionResult.FALSE),
        EvaluatedRule(RuleEffect.ALLOW, ConditionResult.TRUE),
    ]
    assert combine_rules(iter(rules)) is Decision.ALLOW


def test_no_rules_defaults_to_deny() -> None:
    assert combine_rules([]) is Decision.DENY


def test_order_independence_for_mixed_rules() -> None:
    rules = [
        EvaluatedRule(RuleEffect.ALLOW, ConditionResult.TRUE),
        EvaluatedRule(RuleEffect.REQUIRE_APPROVAL, ConditionResult.ERROR),
        EvaluatedRule(RuleEffect.DENY, ConditionResult.FALSE),
    ]
    assert all(combine_rules(order) is Decision.REQUIRE_APPROVAL for order in permutations(rules))


def test_malformed_rule_effect_or_condition_fails_closed() -> None:
    invalid_effect = EvaluatedRule(cast(RuleEffect, "unknown"), ConditionResult.TRUE)
    invalid_condition = EvaluatedRule(RuleEffect.ALLOW, cast(ConditionResult, "unknown"))
    allow = EvaluatedRule(RuleEffect.ALLOW, ConditionResult.TRUE)
    assert combine_rules([allow, invalid_effect]) is Decision.DENY
    assert combine_rules([allow, invalid_condition]) is Decision.DENY
