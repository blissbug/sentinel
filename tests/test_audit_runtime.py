"""The audit runtime must own one live task per tenant."""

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
async def test_start_reuses_tenant_worker_and_separates_tenants(monkeypatch: pytest.MonkeyPatch) -> None:
    async def run(worker: object, stop: asyncio.Event) -> None:
        await stop.wait()

    supervisor = AsyncMock(side_effect=run)
    monkeypatch.setattr(runtime_module, "run_audit_worker", supervisor)
    runtime = AuditRuntime(AuditWorkerRegistry(max_tenants=2, queue_capacity=2, batch_size=1))
    try:
        first = runtime.get_or_start(principal(1))
        assert runtime.get_or_start(principal(1)) is first
        second = runtime.get_or_start(principal(2))
        assert first is not second and first.queue is not second.queue
        await asyncio.sleep(0)
        assert supervisor.await_count == 2
    finally:
        for handle in runtime._handles.values():
            handle.stop.set()
        await asyncio.gather(*(handle.task for handle in runtime._handles.values()), return_exceptions=True)


@pytest.mark.asyncio
async def test_failed_worker_is_not_silently_restarted(monkeypatch: pytest.MonkeyPatch) -> None:
    supervisor = AsyncMock(side_effect=RuntimeError("worker failed"))
    monkeypatch.setattr(runtime_module, "run_audit_worker", supervisor)
    runtime = AuditRuntime(AuditWorkerRegistry(max_tenants=1, queue_capacity=1, batch_size=1))
    runtime.get_or_start(principal(1))
    await asyncio.sleep(0)
    try:
        with pytest.raises(RuntimeError):
            runtime.get_or_start(principal(1))
        assert supervisor.await_count == 1
    finally:
        await asyncio.gather(*(handle.task for handle in runtime._handles.values()), return_exceptions=True)


@pytest.mark.asyncio
async def test_closing_runtime_refuses_new_work() -> None:
    runtime = AuditRuntime(AuditWorkerRegistry(max_tenants=1, queue_capacity=1, batch_size=1))
    runtime._closing = True
    with pytest.raises(RuntimeError) as error:
        runtime.get_or_start(principal(1))
    assert type(error.value) is RuntimeError
    assert not runtime._handles
