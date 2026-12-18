"""The application owns and drains its audit runtime."""

from uuid import UUID

import pytest

from sentinel.app import create_app
from sentinel.audit import worker as worker_module
from sentinel.audit.queue import AuditQueue
from sentinel.identity.auth import Principal


@pytest.mark.asyncio
async def test_app_lifespan_drains_worker_before_exit(monkeypatch: pytest.MonkeyPatch) -> None:
    persisted: list[dict[str, object]] = []

    async def flush(queue: AuditQueue, principal: Principal, events: list[dict[str, object]]) -> None:
        persisted.extend(events)
        for _ in events:
            queue.task_done()

    monkeypatch.setattr(worker_module, "flush_audit_batch", flush)
    app = create_app()
    principal = Principal(UUID(int=1), UUID(int=2), "admin", None, UUID(int=3), ("admin",))
    async with app.router.lifespan_context(app):
        runtime = app.state.audit_runtime
        worker = runtime.get_or_start(principal)
        assert await worker.queue.submit({"event": "test"}, critical=False)
    assert persisted == [{"event": "test"}]
    assert runtime._closing
    assert all(handle.task.done() for handle in runtime._handles.values())
