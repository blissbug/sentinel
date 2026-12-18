"""A shutdown must drain audit work and expose worker failures."""

import asyncio

import pytest

from sentinel.audit.queue import AuditQueue
from sentinel.audit.shutdown import shutdown_audit_worker


@pytest.mark.asyncio
async def test_drain_precedes_stop_and_worker_is_awaited() -> None:
    queue, stop = AuditQueue(1), asyncio.Event()
    await queue.submit({"event": "queued"}, critical=False)
    await queue.get()
    worker = asyncio.create_task(stop.wait())
    shutdown = asyncio.create_task(shutdown_audit_worker(queue, stop, worker, 1))  # type: ignore[arg-type]
    try:
        await asyncio.sleep(0)
        assert not stop.is_set()
        queue.task_done()
        await asyncio.wait_for(shutdown, 1)
        assert stop.is_set() and worker.done()
    finally:
        shutdown.cancel()
        worker.cancel()
        await asyncio.gather(shutdown, worker, return_exceptions=True)


@pytest.mark.asyncio
async def test_worker_failure_propagates_without_waiting_for_undrainable_queue() -> None:
    queue, stop = AuditQueue(1), asyncio.Event()
    await queue.submit({"event": "queued"}, critical=False)

    async def fail() -> None:
        raise RuntimeError("writer failed")

    worker = asyncio.create_task(fail())
    with pytest.raises(RuntimeError, match="writer failed"):
        await asyncio.wait_for(shutdown_audit_worker(queue, stop, worker, 1), 1)
    assert stop.is_set()


@pytest.mark.asyncio
async def test_timeout_leaves_unfinished_work_unacknowledged() -> None:
    queue, stop = AuditQueue(1), asyncio.Event()
    await queue.submit({"event": "queued"}, critical=False)

    async def wait_for_stop() -> None:
        await stop.wait()

    worker = asyncio.create_task(wait_for_stop())
    try:
        with pytest.raises(TimeoutError):
            await shutdown_audit_worker(queue, stop, worker, 0.01)
        assert stop.is_set()
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(queue.join(), 0.01)
    finally:
        worker.cancel()
        await asyncio.gather(worker, return_exceptions=True)


@pytest.mark.asyncio
async def test_early_normal_worker_exit_is_failure() -> None:
    queue, stop = AuditQueue(1), asyncio.Event()
    await queue.submit({"event": "queued"}, critical=False)

    async def exits() -> None:
        return

    worker = asyncio.create_task(exits())
    with pytest.raises(RuntimeError):
        await shutdown_audit_worker(queue, stop, worker, 1)
    assert stop.is_set()


@pytest.mark.asyncio
async def test_timeout_does_not_cancel_inflight_worker() -> None:
    queue, stop = AuditQueue(1), asyncio.Event()
    started = asyncio.Event()

    async def running() -> None:
        started.set()
        await asyncio.Event().wait()

    worker = asyncio.create_task(running())
    try:
        await asyncio.wait_for(started.wait(), 1)
        with pytest.raises(TimeoutError):
            await shutdown_audit_worker(queue, stop, worker, 0.01)
        assert stop.is_set()
        assert not worker.done()
    finally:
        worker.cancel()
        await asyncio.gather(worker, return_exceptions=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("timeout", [0, -1, True, float("nan"), float("inf")])
async def test_invalid_timeout_does_not_start_shutdown(timeout: float) -> None:
    queue, stop = AuditQueue(1), asyncio.Event()

    async def idle() -> None:
        await stop.wait()

    worker = asyncio.create_task(idle())
    try:
        with pytest.raises(ValueError):
            await shutdown_audit_worker(queue, stop, worker, timeout)
        assert not stop.is_set()
    finally:
        worker.cancel()
        await asyncio.gather(worker, return_exceptions=True)
