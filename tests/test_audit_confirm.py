"""Read-only confirmation must never accept partial or mismatched batches."""

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock
from uuid import UUID

import pytest

from sentinel.audit import confirm
from sentinel.audit.batch import AuditEntry
from sentinel.identity.auth import Principal

PRINCIPAL = Principal(UUID(int=1), UUID(int=2), "admin", None, UUID(int=3), ("admin",))
EVENT = AuditEntry(UUID(int=4), "tool_call", None, {"password": "secret"})


@pytest.mark.asyncio
async def test_confirm_checks_redacted_row_for_authenticated_tenant(monkeypatch: pytest.MonkeyPatch) -> None:
    connection = AsyncMock()
    connection.fetch.return_value = [{"id": EVENT.event_id, "tenant_id": PRINCIPAL.tenant_id,
                                     "event_type": EVENT.event_type, "argument_hash": None,
                                     "payload": json.dumps({"password": "[REDACTED]"})}]

    @asynccontextmanager
    async def transaction(principal: Principal) -> AsyncIterator[AsyncMock]:
        assert principal is PRINCIPAL
        yield connection

    monkeypatch.setattr(confirm, "tenant_transaction", transaction)
    assert await confirm.confirm_audit_batch(PRINCIPAL, [EVENT]) is True
    assert connection.fetch.await_args.args[1:] == (PRINCIPAL.tenant_id, [EVENT.event_id])
    connection.fetch.return_value[0]["tenant_id"] = UUID(int=9)
    assert await confirm.confirm_audit_batch(PRINCIPAL, [EVENT]) is False
    connection.fetch.return_value = []
    assert await confirm.confirm_audit_batch(PRINCIPAL, [EVENT]) is False


@pytest.mark.asyncio
async def test_empty_or_duplicate_batch_does_not_query_database(monkeypatch: pytest.MonkeyPatch) -> None:
    transaction = AsyncMock()
    monkeypatch.setattr(confirm, "tenant_transaction", transaction)
    assert not await confirm.confirm_audit_batch(PRINCIPAL, [])
    assert not await confirm.confirm_audit_batch(PRINCIPAL, [EVENT, EVENT])
    transaction.assert_not_called()


@pytest.mark.asyncio
async def test_invalid_stored_json_never_confirms(monkeypatch: pytest.MonkeyPatch) -> None:
    connection = AsyncMock()
    connection.fetch.return_value = [{"id": EVENT.event_id, "tenant_id": PRINCIPAL.tenant_id,
                                     "event_type": EVENT.event_type, "argument_hash": None, "payload": "["}]

    @asynccontextmanager
    async def transaction(principal: Principal) -> AsyncIterator[AsyncMock]:
        yield connection

    monkeypatch.setattr(confirm, "tenant_transaction", transaction)
    assert not await confirm.confirm_audit_batch(PRINCIPAL, [EVENT])
