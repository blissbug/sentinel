"""Stop handling for an audit worker without a live background service."""

import asyncio
from unittest.mock import AsyncMock, Mock

import pytest
from fastapi import HTTPException

from sentinel.audit.worker import AuditWorker, run_audit_worker


@pytest.mark.asyncio
async def test_already_stopped_does_not_start_a_cycle() -> None:
    worker = Mock(spec=AuditWorker)
    worker.run_once = AsyncMock()
    stop = asyncio.Event()
    stop.set()
    await run_audit_worker(worker, stop)
    worker.run_once.assert_not_awaited()


@pytest.mark.asyncio
async def test_stop_cancels_an_idle_cycle() -> None:
    worker = Mock(spec=AuditWorker)
    worker.pending = None
    started, cancelled = asyncio.Event(), asyncio.Event()

    async def idle() -> None:
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.set()

    worker.run_once = AsyncMock(side_effect=idle)
    stop = asyncio.Event()
    supervisor = asyncio.create_task(run_audit_worker(worker, stop))
    try:
        await asyncio.wait_for(started.wait(), 1)
        stop.set()
        await asyncio.wait_for(supervisor, 1)
        assert cancelled.is_set()
    finally:
        supervisor.cancel()
        await asyncio.gather(supervisor, return_exceptions=True)


@pytest.mark.asyncio
async def test_stop_waits_for_inflight_batch() -> None:
    worker = Mock(spec=AuditWorker)
    worker.pending = [{"event": "in flight"}]
    started, release = asyncio.Event(), asyncio.Event()

    async def active() -> None:
        started.set()
        await release.wait()
        worker.pending = None

    worker.run_once = AsyncMock(side_effect=active)
    stop = asyncio.Event()
    supervisor = asyncio.create_task(run_audit_worker(worker, stop))
    try:
        await asyncio.wait_for(started.wait(), 1)
        stop.set()
        await asyncio.sleep(0)
        assert not supervisor.done()
        release.set()
        await asyncio.wait_for(supervisor, 1)
        assert worker.run_once.await_count == 1
    finally:
        release.set()
        supervisor.cancel()
        await asyncio.gather(supervisor, return_exceptions=True)


@pytest.mark.asyncio
async def test_worker_error_propagates() -> None:
    worker = Mock(spec=AuditWorker)
    worker.pending = [{"event": "pending"}]
    worker.run_once = AsyncMock(side_effect=RuntimeError("write failed"))
    with pytest.raises(RuntimeError, match="write failed"):
        await run_audit_worker(worker, asyncio.Event())


@pytest.mark.asyncio
async def test_database_unavailable_retries_the_pending_batch(monkeypatch: pytest.MonkeyPatch) -> None:
    worker = Mock(spec=AuditWorker)
    pending = [{"event": "pending"}]
    worker.pending = pending
    stop = asyncio.Event()
    attempts = []

    async def cycle() -> None:
        attempts.append(worker.pending)
        if len(attempts) == 1:
            raise HTTPException(503, "Database unavailable")
        stop.set()

    sleep = AsyncMock()
    monkeypatch.setattr("sentinel.audit.worker.asyncio.sleep", sleep)
    worker.run_once = AsyncMock(side_effect=cycle)
    await run_audit_worker(worker, stop)
    assert attempts == [pending, pending]
    assert attempts[0] is attempts[1]
    sleep.assert_awaited_once_with(0.1)


@pytest.mark.asyncio
async def test_database_unavailable_stops_after_three_attempts(monkeypatch: pytest.MonkeyPatch) -> None:
    worker = Mock(spec=AuditWorker)
    worker.pending = [{"event": "pending"}]
    worker.run_once = AsyncMock(side_effect=HTTPException(503, "Database unavailable"))
    monkeypatch.setattr("sentinel.audit.worker.asyncio.sleep", AsyncMock())
    with pytest.raises(HTTPException) as error:
        await run_audit_worker(worker, asyncio.Event())
    assert error.value.status_code == 503
    assert worker.run_once.await_count == 3
    assert worker.pending is not None


@pytest.mark.asyncio
async def test_other_http_errors_are_not_retried() -> None:
    worker = Mock(spec=AuditWorker)
    worker.pending = [{"event": "pending"}]
    worker.run_once = AsyncMock(side_effect=HTTPException(403, "Forbidden"))
    with pytest.raises(HTTPException):
        await run_audit_worker(worker, asyncio.Event())
    assert worker.run_once.await_count == 1


@pytest.mark.asyncio
async def test_unavailable_without_pending_batch_is_not_retried() -> None:
    worker = Mock(spec=AuditWorker)
    worker.pending = None
    worker.run_once = AsyncMock(side_effect=HTTPException(503, "Database unavailable"))
    with pytest.raises(HTTPException):
        await run_audit_worker(worker, asyncio.Event())
    assert worker.run_once.await_count == 1


@pytest.mark.asyncio
async def test_successful_cycles_continue_until_stop() -> None:
    worker = Mock(spec=AuditWorker)
    worker.pending = None
    stop = asyncio.Event()

    async def cycle() -> None:
        if worker.run_once.await_count == 2:
            stop.set()

    worker.run_once = AsyncMock(side_effect=cycle)
    await asyncio.wait_for(run_audit_worker(worker, stop), 1)
    assert worker.run_once.await_count == 2


@pytest.mark.asyncio
async def test_failure_is_not_hidden_when_stop_is_also_set() -> None:
    worker = Mock(spec=AuditWorker)
    worker.pending = [{"event": "pending"}]
    stop = asyncio.Event()

    async def fail() -> None:
        stop.set()
        raise RuntimeError("write failed")

    worker.run_once = AsyncMock(side_effect=fail)
    with pytest.raises(RuntimeError, match="write failed"):
        await asyncio.wait_for(run_audit_worker(worker, stop), 1)


@pytest.mark.asyncio
async def test_external_cancellation_cleans_up_idle_cycle() -> None:
    worker = Mock(spec=AuditWorker)
    worker.pending = None
    started, cancelled = asyncio.Event(), asyncio.Event()

    async def idle() -> None:
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.set()

    worker.run_once = AsyncMock(side_effect=idle)
    supervisor = asyncio.create_task(run_audit_worker(worker, asyncio.Event()))
    try:
        await asyncio.wait_for(started.wait(), 1)
        supervisor.cancel()
        with pytest.raises(asyncio.CancelledError):
            await supervisor
        assert cancelled.is_set()
    finally:
        supervisor.cancel()
        await asyncio.gather(supervisor, return_exceptions=True)
