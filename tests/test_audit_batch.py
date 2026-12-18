"""Acceptance tests for all-or-nothing tenant audit batches."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock
from uuid import UUID

import pytest

from sentinel.audit import batch
from sentinel.audit.batch import AuditEntry, write_audit_batch
from sentinel.identity.auth import Principal

PRINCIPAL = Principal(UUID(int=1), UUID(int=2), "admin", None, UUID(int=3), ("admin",))
EVENTS = [AuditEntry(UUID(int=4), "policy_decision", None, {"decision": "deny"}),
          AuditEntry(UUID(int=5), "tool_call", "a" * 64, {"status": "ok"})]


@pytest.mark.asyncio
async def test_batch_uses_one_transaction_and_writes_in_order(monkeypatch: pytest.MonkeyPatch) -> None:
    state: list[str] = []
    connection = object()
    writer = AsyncMock()

    @asynccontextmanager
    async def transaction(principal: Principal) -> AsyncIterator[object]:
        assert principal is PRINCIPAL
        state.append("begin")
        yield connection
        state.append("commit")

    monkeypatch.setattr(batch, "tenant_transaction", transaction)
    monkeypatch.setattr(batch, "write_audit_event", writer)
    await write_audit_batch(PRINCIPAL, EVENTS)
    assert state == ["begin", "commit"]
    assert [call.args for call in writer.await_args_list] == [
        (connection, PRINCIPAL, event.event_id, event.event_type, event.argument_hash, event.payload)
        for event in EVENTS
    ]


@pytest.mark.asyncio
async def test_empty_batch_does_not_open_transaction(monkeypatch: pytest.MonkeyPatch) -> None:
    transaction = AsyncMock()
    monkeypatch.setattr(batch, "tenant_transaction", transaction)
    await write_audit_batch(PRINCIPAL, [])
    transaction.assert_not_called()


@pytest.mark.asyncio
async def test_failure_propagates_and_transaction_does_not_commit(monkeypatch: pytest.MonkeyPatch) -> None:
    state: list[str] = []
    writer = AsyncMock(side_effect=[None, RuntimeError("write failed")])

    @asynccontextmanager
    async def transaction(principal: Principal) -> AsyncIterator[object]:
        try:
            yield object()
        except RuntimeError:
            state.append("rollback")
            raise
        else:
            state.append("commit")

    monkeypatch.setattr(batch, "tenant_transaction", transaction)
    monkeypatch.setattr(batch, "write_audit_event", writer)
    with pytest.raises(RuntimeError, match="write failed"):
        await write_audit_batch(PRINCIPAL, EVENTS)
    assert state == ["rollback"]
