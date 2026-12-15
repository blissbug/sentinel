"""Security properties for decision combining."""

from hypothesis import given, settings
from hypothesis import strategies as st

from sentinel.policy.combine import Decision, EvaluatedRule, RuleEffect, combine_rules
from sentinel.policy.conditions import ConditionResult

rule_strategy = st.builds(EvaluatedRule, st.sampled_from(list(RuleEffect)), st.sampled_from(list(ConditionResult)))


@settings(max_examples=500, deadline=None)
@given(st.lists(rule_strategy, max_size=15))
def test_deny_is_monotone_and_order_independent(rules: list[EvaluatedRule]) -> None:
    decision = combine_rules(rules)
    assert combine_rules(reversed(rules)) is decision
    assert combine_rules(rules) is decision
    assert combine_rules([*rules, EvaluatedRule(RuleEffect.DENY, ConditionResult.TRUE)]) is Decision.DENY


@settings(max_examples=500, deadline=None)
@given(st.lists(rule_strategy, min_size=1, max_size=15), st.data())
def test_INV_06_replacing_condition_with_error_never_creates_an_allow(
    rules: list[EvaluatedRule], data: st.DataObject
) -> None:
    original = combine_rules(rules)
    index = data.draw(st.integers(min_value=0, max_value=len(rules) - 1))
    changed = list(rules)
    changed[index] = EvaluatedRule(rules[index].effect, ConditionResult.ERROR)
    if original is not Decision.ALLOW:
        assert combine_rules(changed) is not Decision.ALLOW
