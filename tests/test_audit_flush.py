"""Audit batches must be acknowledged only after persistence succeeds."""

import asyncio
from unittest.mock import AsyncMock, Mock
from uuid import UUID

import pytest
from prometheus_client import REGISTRY

from sentinel.audit import flush
from sentinel.audit.batch import AuditEntry
from sentinel.audit.flush import flush_audit_batch
from sentinel.audit.queue import AuditQueue
from sentinel.identity.auth import Principal

PRINCIPAL = Principal(UUID(int=1), UUID(int=2), "admin", None, UUID(int=3), ("admin",))
EVENT = {"event_id": str(UUID(int=4)), "event_type": "tool_call", "argument_hash": None,
         "payload": {"result": "ok"}}


@pytest.mark.asyncio
async def test_flush_persists_with_trusted_principal_before_acknowledging(monkeypatch: pytest.MonkeyPatch) -> None:
    queue = AuditQueue(2)
    await queue.submit(EVENT, critical=False)
    events = await queue.get_batch(2)
    writer = AsyncMock()
    monkeypatch.setattr(flush, "write_audit_batch", writer)
    before = REGISTRY.get_sample_value("sentinel_audit_write_duration_seconds_count") or 0
    await flush_audit_batch(queue, PRINCIPAL, events)
    assert REGISTRY.get_sample_value("sentinel_audit_write_duration_seconds_count") == before + 1
    writer.assert_awaited_once_with(PRINCIPAL, [AuditEntry(UUID(int=4), "tool_call", None, {"result": "ok"})])
    await asyncio.wait_for(queue.join(), timeout=1)


@pytest.mark.asyncio
async def test_write_failure_leaves_batch_unacknowledged(monkeypatch: pytest.MonkeyPatch) -> None:
    queue = Mock(spec=AuditQueue)
    writer = AsyncMock(side_effect=RuntimeError("database unavailable"))
    monkeypatch.setattr(flush, "write_audit_batch", writer)
    before = REGISTRY.get_sample_value("sentinel_audit_write_duration_seconds_count") or 0
    with pytest.raises(RuntimeError, match="database unavailable"):
        await flush_audit_batch(queue, PRINCIPAL, [EVENT])
    assert REGISTRY.get_sample_value("sentinel_audit_write_duration_seconds_count") == before + 1
    queue.task_done.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", [
    {**EVENT, "event_id": "not-a-uuid"}, {**EVENT, "event_type": "unknown"},
    {**EVENT, "payload": []}, {**EVENT, "argument_hash": 1}, {**EVENT, "tenant_id": "other"},
])
async def test_invalid_event_never_reaches_writer(bad: dict[str, object], monkeypatch: pytest.MonkeyPatch) -> None:
    queue = Mock(spec=AuditQueue)
    writer = AsyncMock()
    monkeypatch.setattr(flush, "write_audit_batch", writer)
    with pytest.raises(ValueError):
        await flush_audit_batch(queue, PRINCIPAL, [EVENT, bad])
    writer.assert_not_awaited()
    queue.task_done.assert_not_called()


@pytest.mark.asyncio
async def test_empty_batch_does_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    queue = Mock(spec=AuditQueue)
    writer = AsyncMock()
    monkeypatch.setattr(flush, "write_audit_batch", writer)
    await flush_audit_batch(queue, PRINCIPAL, [])
    writer.assert_not_awaited()
    queue.task_done.assert_not_called()


@pytest.mark.asyncio
async def test_writer_returning_none_still_acknowledges(monkeypatch: pytest.MonkeyPatch) -> None:
    queue = Mock(spec=AuditQueue)
    writer = AsyncMock(return_value=None)
    monkeypatch.setattr(flush, "write_audit_batch", writer)
    await flush_audit_batch(queue, PRINCIPAL, [EVENT])
    queue.task_done.assert_called_once()


@pytest.mark.asyncio
async def test_missing_optional_hash_key_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    queue = Mock(spec=AuditQueue)
    writer = AsyncMock()
    monkeypatch.setattr(flush, "write_audit_batch", writer)
    missing_hash = {key: value for key, value in EVENT.items() if key != "argument_hash"}
    with pytest.raises(ValueError):
        await flush_audit_batch(queue, PRINCIPAL, [missing_hash])
    writer.assert_not_awaited()


@pytest.mark.asyncio
async def test_empty_payload_is_valid(monkeypatch: pytest.MonkeyPatch) -> None:
    queue = Mock(spec=AuditQueue)
    writer = AsyncMock(return_value=None)
    monkeypatch.setattr(flush, "write_audit_batch", writer)
    await flush_audit_batch(queue, PRINCIPAL, [{**EVENT, "payload": {}}])
    writer.assert_awaited_once()
    queue.task_done.assert_called_once()
