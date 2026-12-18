"""Decision counters must not accept unbounded or sensitive labels."""

from typing import cast

import pytest
from prometheus_client import REGISTRY

from sentinel.audit.metrics import observe_policy_decision
from sentinel.policy.combine import Decision
from sentinel.policy.evaluate import PolicyOutcome


def sample(name: str, labels: dict[str, str]) -> float:
    value = REGISTRY.get_sample_value(name, labels)
    return value if value is not None else 0.0


def test_counts_decision_once_and_each_distinct_reason_once() -> None:
    decision = {"effect": "deny"}
    first, second = {"reason": "EXPLICIT_DENY"}, {"reason": "COND_ERROR"}
    before = (sample("sentinel_policy_decisions_total", decision),
              sample("sentinel_policy_decision_reasons_total", first),
              sample("sentinel_policy_decision_reasons_total", second))
    observe_policy_decision(PolicyOutcome(Decision.DENY, ("EXPLICIT_DENY", "COND_ERROR", "COND_ERROR")))
    assert sample("sentinel_policy_decisions_total", decision) == before[0] + 1
    assert sample("sentinel_policy_decision_reasons_total", first) == before[1] + 1
    assert sample("sentinel_policy_decision_reasons_total", second) == before[2] + 1


@pytest.mark.parametrize("outcome", [
    PolicyOutcome(Decision.DENY, ()),
    PolicyOutcome(Decision.DENY, ("EXPLICIT_DENY", "untrusted-secret")),
    PolicyOutcome(cast(Decision, "deny"), ("EXPLICIT_DENY",)),
])
def test_invalid_outcome_changes_no_counters(outcome: PolicyOutcome) -> None:
    labels = {"effect": "deny"}
    before = sample("sentinel_policy_decisions_total", labels)
    with pytest.raises(ValueError):
        observe_policy_decision(outcome)
    assert sample("sentinel_policy_decisions_total", labels) == before
    assert REGISTRY.get_sample_value("sentinel_policy_decision_reasons_total", {"reason": "untrusted-secret"}) is None
