"""Combine evaluated rule conditions into a policy decision."""

from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum

from sentinel.policy.conditions import ConditionResult


class RuleEffect(Enum):
    """The action a rule requests when its condition matches."""

    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


class Decision(Enum):
    """The overall outcome after combining all relevant rules."""

    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


@dataclass(frozen=True)
class EvaluatedRule:
    """A rule effect paired with its already-evaluated condition."""

    effect: RuleEffect
    condition: ConditionResult


def combine_rules(rules: Iterable[EvaluatedRule]) -> Decision:
    """Combine rules, defaulting to deny when no allow matches.

    A TRUE condition matches; FALSE does not. ERROR matches deny and approval
    rules but never matches an allow. Among matching rules, deny takes priority,
    then approval, then allow. Input order must not change the outcome.

    This function returns only the outcome; the policy evaluator handles
    explanations, incident recording, and obligations separately.
    """
    decision = Decision.DENY
    for rule in rules:
        if not isinstance(rule.effect, RuleEffect) or not isinstance(rule.condition, ConditionResult):
            return Decision.DENY
        if rule.condition is ConditionResult.FALSE:
            continue
        if rule.effect is RuleEffect.DENY:
            return Decision.DENY
        if rule.effect is RuleEffect.REQUIRE_APPROVAL:
            decision = Decision.REQUIRE_APPROVAL
        elif rule.condition is ConditionResult.TRUE and decision is not Decision.REQUIRE_APPROVAL:
            decision = Decision.ALLOW
    return decision
