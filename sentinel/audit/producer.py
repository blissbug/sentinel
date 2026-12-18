"""Create minimal audit metadata for policy decisions."""

from uuid import uuid4

from sentinel.audit.runtime import AuditRuntime
from sentinel.identity.auth import Principal
from sentinel.policy.combine import Decision
from sentinel.policy.evaluate import PolicyOutcome

ALLOWED_REASON_CODES = frozenset({
    "POLICY_UNAVAILABLE", "BINDING_CONFLICT", "ARGS_INVALID", "RESOURCE_OUT_OF_SCOPE",
    "EXPLICIT_DENY", "NO_MATCHING_ALLOW", "APPROVAL_REQUIRED", "MATCHING_ALLOW", "COND_ERROR",
})


async def enqueue_policy_decision(runtime: AuditRuntime, principal: Principal, outcome: PolicyOutcome) -> bool:
    """Enqueue one non-critical decision event using only approved metadata.

    Require a Decision enum and at least one known reason code. Reject unknown
    codes with ValueError before starting a worker. Get the tenant worker from
    runtime using the authenticated principal. Submit a new event containing a
    UUID string, event_type 'policy_decision', argument_hash None and a payload
    containing only the decision value and reason-code list. Submit as
    non-critical and return the queue's boolean result. Never include raw
    request data, tool arguments, policy text, rule IDs or credentials.

    Policy dry-runs use this producer; durable write-ahead audit for protected
    mutations remains a separate synchronous transaction.
    """
    outcome_reasons = outcome.reasons
    if (not isinstance(outcome.decision, Decision) or not outcome_reasons
            or not all(item in ALLOWED_REASON_CODES for item in outcome_reasons)):
        raise ValueError("invalid policy outcome")

    tenant_worker = runtime.get_or_start(principal)
    audit_event: dict[str, object] = {
        "event_id":str(uuid4()),
        "event_type": "policy_decision",
        "argument_hash":None,
        "payload":{"decision":outcome.decision.value,"reasons":list(outcome.reasons)}
    }

    res = await tenant_worker.queue.submit(audit_event,critical=False)

    return res
