"""Low-cardinality counters for policy decision outcomes."""

from prometheus_client import Counter

from sentinel.audit.producer import ALLOWED_REASON_CODES
from sentinel.policy.combine import Decision
from sentinel.policy.evaluate import PolicyOutcome

POLICY_DECISIONS = Counter("sentinel_policy_decisions", "Policy decisions by outcome.", ["effect"])
POLICY_REASONS = Counter("sentinel_policy_decision_reasons", "Decision reason occurrences.", ["reason"])


def observe_policy_decision(outcome: PolicyOutcome) -> None:
    """Count a valid outcome once, and each distinct reason once.

    Validate that decision is a Decision and reasons is nonempty and contains
    only ALLOWED_REASON_CODES before modifying any counters; otherwise raise
    ValueError. Never use tenant IDs, request IDs, tool arguments, rule names,
    policy text or arbitrary strings as metric labels.
    """
    if (not isinstance(outcome.decision, Decision) or not outcome.reasons
            or not all(reason in ALLOWED_REASON_CODES for reason in outcome.reasons)):
        raise ValueError("invalid policy outcome")
    POLICY_DECISIONS.labels(effect=outcome.decision.value).inc()
    for reason in set(outcome.reasons):
        POLICY_REASONS.labels(reason=reason).inc()
