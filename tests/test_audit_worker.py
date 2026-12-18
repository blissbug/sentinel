"""A worker must retain a collected batch when a flush does not finish."""

import asyncio
from unittest.mock import AsyncMock
from uuid import UUID

import pytest

from sentinel.audit import worker as worker_module
from sentinel.audit.queue import AuditQueue
from sentinel.audit.worker import AuditWorker
from sentinel.identity.auth import Principal

PRINCIPAL = Principal(UUID(int=1), UUID(int=2), "admin", None, UUID(int=3), ("admin",))
EVENT = {"event_id": str(UUID(int=4)), "event_type": "tool_call", "argument_hash": None, "payload": {}}


@pytest.mark.asyncio
async def test_success_flushes_one_batch_and_clears_pending(monkeypatch: pytest.MonkeyPatch) -> None:
    queue = AuditQueue(2)
    await queue.submit(EVENT, critical=False)
    flush = AsyncMock()
    monkeypatch.setattr(worker_module, "flush_audit_batch", flush)
    worker = AuditWorker(queue, PRINCIPAL, 2)
    await worker.run_once()
    flush.assert_awaited_once_with(queue, PRINCIPAL, [EVENT])
    assert worker.pending is None


@pytest.mark.asyncio
async def test_failed_batch_is_retained_and_reused(monkeypatch: pytest.MonkeyPatch) -> None:
    queue = AuditQueue(2)
    await queue.submit(EVENT, critical=False)
    flush = AsyncMock(side_effect=[RuntimeError("database unavailable"), None])
    monkeypatch.setattr(worker_module, "flush_audit_batch", flush)
    worker = AuditWorker(queue, PRINCIPAL, 2)
    with pytest.raises(RuntimeError, match="database unavailable"):
        await worker.run_once()
    assert worker.pending == [EVENT]
    await worker.run_once()
    assert flush.await_count == 2
    assert flush.await_args_list[0].args[2] is flush.await_args_list[1].args[2]
    assert worker.pending is None


@pytest.mark.asyncio
async def test_cancelled_flush_keeps_batch_for_caller(monkeypatch: pytest.MonkeyPatch) -> None:
    queue = AuditQueue(1)
    await queue.submit(EVENT, critical=False)
    started = asyncio.Event()

    async def blocked_flush(*args: object) -> None:
        started.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(worker_module, "flush_audit_batch", blocked_flush)
    worker = AuditWorker(queue, PRINCIPAL, 1)
    task = asyncio.create_task(worker.run_once())
    try:
        await asyncio.wait_for(started.wait(), timeout=1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    assert worker.pending == [EVENT]
