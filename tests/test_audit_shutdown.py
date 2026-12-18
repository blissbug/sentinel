"""A shutdown wait must not claim unfinished audit work is complete."""

import asyncio

import pytest

from sentinel.audit.queue import AuditQueue
from sentinel.audit.shutdown import wait_for_audit_drain


@pytest.mark.asyncio
async def test_empty_queue_drains() -> None:
    await wait_for_audit_drain(AuditQueue(1), 1)


@pytest.mark.asyncio
async def test_waits_for_acknowledgement() -> None:
    queue = AuditQueue(1)
    await queue.submit({"event": "queued"}, critical=False)
    assert await queue.get() == {"event": "queued"}
    waiting = asyncio.create_task(wait_for_audit_drain(queue, 1))
    try:
        await asyncio.sleep(0)
        assert not waiting.done()
        queue.task_done()
        await asyncio.wait_for(waiting, timeout=1)
    finally:
        waiting.cancel()
        await asyncio.gather(waiting, return_exceptions=True)


@pytest.mark.asyncio
async def test_timeout_does_not_acknowledge_unfinished_event() -> None:
    queue = AuditQueue(1)
    await queue.submit({"event": "queued"}, critical=False)
    await queue.get()
    with pytest.raises(TimeoutError):
        await wait_for_audit_drain(queue, 0.01)
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(queue.join(), timeout=0.01)
    queue.task_done()


@pytest.mark.asyncio
@pytest.mark.parametrize("timeout", [0, -1, True, float("nan"), float("inf")])
async def test_invalid_timeout_is_rejected(timeout: float) -> None:
    with pytest.raises(ValueError):
        await wait_for_audit_drain(AuditQueue(1), timeout)
