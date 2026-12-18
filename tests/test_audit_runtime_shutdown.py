"""Multiple tenant workers must all receive a bounded shutdown attempt."""

import asyncio
from unittest.mock import AsyncMock
from uuid import UUID

import pytest

from sentinel.audit import runtime as runtime_module
from sentinel.audit.registry import AuditWorkerRegistry
from sentinel.audit.runtime import AuditRuntime
from sentinel.identity.auth import Principal


def principal(tenant: int) -> Principal:
    return Principal(UUID(int=tenant), UUID(int=3), "admin", None, UUID(int=4), ("admin",))


@pytest.mark.asyncio
async def test_all_workers_drain_concurrently_and_close_submissions(monkeypatch: pytest.MonkeyPatch) -> None:
    async def run(worker: object, stop: asyncio.Event) -> None:
        await stop.wait()

    runtime = AuditRuntime(AuditWorkerRegistry(max_tenants=2, queue_capacity=2, batch_size=1))
    started = 0
    both_started = asyncio.Event()

    async def shutdown(queue: object, stop: asyncio.Event, task: asyncio.Task[None], timeout: float) -> None:
        nonlocal started
        assert runtime._closing and timeout == 1
        started += 1
        if started == 2:
            both_started.set()
        await asyncio.wait_for(both_started.wait(), 0.5)
        stop.set()
        await task

    monkeypatch.setattr(runtime_module, "run_audit_worker", run)
    monkeypatch.setattr(runtime_module, "shutdown_audit_worker", shutdown)
    runtime.get_or_start(principal(1))
    runtime.get_or_start(principal(2))
    try:
        await asyncio.wait_for(runtime.shutdown(1), 2)
        assert started == 2
        assert all(handle.task.done() for handle in runtime._handles.values())
        with pytest.raises(RuntimeError):
            runtime.get_or_start(principal(1))
    finally:
        for handle in runtime._handles.values():
            handle.stop.set()
        await asyncio.gather(*(handle.task for handle in runtime._handles.values()), return_exceptions=True)


@pytest.mark.asyncio
async def test_one_failure_does_not_skip_other_worker_shutdown(monkeypatch: pytest.MonkeyPatch) -> None:
    async def run(worker: object, stop: asyncio.Event) -> None:
        await stop.wait()

    runtime = AuditRuntime(AuditWorkerRegistry(max_tenants=2, queue_capacity=1, batch_size=1))
    monkeypatch.setattr(runtime_module, "run_audit_worker", run)
    runtime.get_or_start(principal(1))
    runtime.get_or_start(principal(2))
    handles = list(runtime._handles.values())

    async def shutdown(queue: object, stop: asyncio.Event, task: asyncio.Task[None], timeout: float) -> None:
        if stop is handles[0].stop:
            raise RuntimeError("drain failed")
        stop.set()
        await task

    cleanup = AsyncMock(side_effect=shutdown)
    monkeypatch.setattr(runtime_module, "shutdown_audit_worker", cleanup)
    try:
        with pytest.raises(RuntimeError, match="drain failed"):
            await asyncio.wait_for(runtime.shutdown(1), 2)
        assert cleanup.await_count == 2
        assert all(handle.stop.is_set() for handle in handles)
    finally:
        for handle in handles:
            handle.stop.set()
        await asyncio.gather(*(handle.task for handle in handles), return_exceptions=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("timeout", [0, -1, True, float("inf"), float("nan")])
async def test_invalid_timeout_does_not_close_runtime(timeout: float) -> None:
    runtime = AuditRuntime(AuditWorkerRegistry(max_tenants=1, queue_capacity=1, batch_size=1))
    with pytest.raises(ValueError):
        await runtime.shutdown(timeout)
    assert not runtime._closing
