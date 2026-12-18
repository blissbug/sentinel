"""Policy audit production must use trusted tenants and minimal metadata."""

from unittest.mock import AsyncMock, Mock
from uuid import UUID

import pytest

from sentinel.audit.producer import enqueue_policy_decision
from sentinel.audit.runtime import AuditRuntime
from sentinel.identity.auth import Principal
from sentinel.policy.combine import Decision
from sentinel.policy.evaluate import PolicyOutcome

PRINCIPAL = Principal(UUID(int=1), UUID(int=2), "admin", None, UUID(int=3), ("admin",))


@pytest.mark.asyncio
async def test_producer_enqueues_only_approved_decision_metadata() -> None:
    runtime = Mock(spec=AuditRuntime)
    queue = Mock()
    queue.submit = AsyncMock(return_value=True)
    runtime.get_or_start.return_value.queue = queue
    outcome = PolicyOutcome(Decision.DENY, ("EXPLICIT_DENY", "COND_ERROR"))
    assert await enqueue_policy_decision(runtime, PRINCIPAL, outcome) is True
    runtime.get_or_start.assert_called_once_with(PRINCIPAL)
    event = queue.submit.await_args.args[0]
    assert str(UUID(event["event_id"])) == event["event_id"]
    assert event["event_type"] == "policy_decision"
    assert event["argument_hash"] is None
    assert event["payload"] == {"decision": "deny", "reasons": ["EXPLICIT_DENY", "COND_ERROR"]}
    assert queue.submit.await_args.kwargs == {"critical": False}


@pytest.mark.asyncio
async def test_queue_overflow_is_visible_to_caller() -> None:
    runtime = Mock(spec=AuditRuntime)
    runtime.get_or_start.return_value.queue.submit = AsyncMock(return_value=False)
    assert await enqueue_policy_decision(runtime, PRINCIPAL, PolicyOutcome(Decision.ALLOW, ("MATCHING_ALLOW",))) is False


@pytest.mark.asyncio
@pytest.mark.parametrize("reasons", [(), ("unexpected free text",)])
async def test_unknown_or_missing_reason_does_not_start_a_worker(reasons: tuple[str, ...]) -> None:
    runtime = Mock(spec=AuditRuntime)
    with pytest.raises(ValueError):
        await enqueue_policy_decision(runtime, PRINCIPAL, PolicyOutcome(Decision.DENY, reasons))
    runtime.get_or_start.assert_not_called()
