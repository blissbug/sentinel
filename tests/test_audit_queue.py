"""Acceptance tests for bounded audit queue behavior."""

import asyncio

import pytest
from prometheus_client import REGISTRY

from sentinel.audit.queue import AuditQueue


@pytest.mark.parametrize("capacity", [0, -1, True])
def test_invalid_capacity_is_rejected(capacity: int) -> None:
    with pytest.raises(ValueError):
        AuditQueue(capacity)


@pytest.mark.asyncio
async def test_redacts_before_queueing_and_preserves_input() -> None:
    queue = AuditQueue(2)
    event: dict[str, object] = {"event": "decision", "password": "private"}
    assert await queue.submit(event, critical=False) is True
    assert await queue.get() == {"event": "decision", "password": "[REDACTED]"}
    assert event["password"] == "private"
    queue.task_done()
    await asyncio.wait_for(queue.join(), timeout=1)


@pytest.mark.asyncio
async def test_noncritical_event_is_dropped_when_full() -> None:
    queue = AuditQueue(1)
    before = REGISTRY.get_sample_value("sentinel_audit_events_dropped_total")
    assert await queue.submit({"event": "first"}, critical=False) is True
    assert await queue.submit({"event": "second"}, critical=False) is False
    assert before is not None
    assert REGISTRY.get_sample_value("sentinel_audit_events_dropped_total") == before + 1
    assert await queue.get() == {"event": "first"}
    queue.task_done()


@pytest.mark.asyncio
async def test_queue_depth_counts_only_waiting_events() -> None:
    queue = AuditQueue(2)
    before = REGISTRY.get_sample_value("sentinel_audit_queue_depth")
    assert before is not None
    await queue.submit({"event": "first"}, critical=False)
    await queue.submit({"event": "second"}, critical=False)
    assert REGISTRY.get_sample_value("sentinel_audit_queue_depth") == before + 2
    assert len(await queue.get_batch(2)) == 2
    assert REGISTRY.get_sample_value("sentinel_audit_queue_depth") == before
    queue.task_done()
    queue.task_done()


@pytest.mark.asyncio
async def test_critical_event_waits_for_space() -> None:
    queue = AuditQueue(1)
    await queue.submit({"event": "first"}, critical=False)
    waiting = asyncio.create_task(queue.submit({"event": "second"}, critical=True))
    await asyncio.sleep(0)
    assert not waiting.done()
    assert await queue.get() == {"event": "first"}
    queue.task_done()
    assert await asyncio.wait_for(waiting, timeout=1) is True
    assert await queue.get() == {"event": "second"}
    queue.task_done()
    await asyncio.wait_for(queue.join(), timeout=1)


@pytest.mark.asyncio
async def test_unredactable_event_is_not_queued() -> None:
    queue = AuditQueue(1)
    with pytest.raises(TypeError):
        await queue.submit({"event": object()}, critical=False)
    assert await queue.submit({"event": "safe"}, critical=False) is True


@pytest.mark.asyncio
async def test_get_batch_waits_for_first_item_and_takes_available_items_in_order() -> None:
    queue = AuditQueue(3)
    waiting = asyncio.create_task(queue.get_batch(2))
    await asyncio.sleep(0)
    assert not waiting.done()
    await queue.submit({"event": "first"}, critical=False)
    await queue.submit({"event": "second"}, critical=False)
    await queue.submit({"event": "third"}, critical=False)
    assert await asyncio.wait_for(waiting, 1) == [{"event": "first"}, {"event": "second"}]
    queue.task_done()
    queue.task_done()
    assert await queue.get_batch(2) == [{"event": "third"}]
    queue.task_done()
    await asyncio.wait_for(queue.join(), 1)


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [0, -1, True])
async def test_get_batch_rejects_invalid_size_without_removing_events(size: int) -> None:
    queue = AuditQueue(1)
    await queue.submit({"event": "safe"}, critical=False)
    with pytest.raises(ValueError):
        await queue.get_batch(size)
    assert await queue.get() == {"event": "safe"}
    queue.task_done()
