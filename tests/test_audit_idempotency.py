"""Audit event IDs can be replayed only for identical tenant-scoped events."""

from unittest.mock import AsyncMock
from uuid import UUID

import asyncpg
import pytest

from sentinel.audit.writer import AuditConflict, write_audit_event
from sentinel.identity.auth import Principal

TENANT, EVENT = UUID(int=1), UUID(int=2)
PRINCIPAL = Principal(TENANT, UUID(int=3), "admin", None, UUID(int=4), ("admin",))
STORED = {"id": EVENT, "tenant_id": TENANT, "event_type": "tool_call", "argument_hash": None,
          "payload": '{"password":"[REDACTED]"}'}


@pytest.mark.asyncio
async def test_new_event_does_not_need_duplicate_lookup() -> None:
    connection = AsyncMock(spec=asyncpg.Connection)
    connection.fetchval.return_value = EVENT
    await write_audit_event(connection, PRINCIPAL, EVENT, "tool_call", None, {"password": "secret"})
    query = connection.fetchval.await_args.args[0]
    assert "ON CONFLICT (id) DO NOTHING" in query and "RETURNING id" in query
    connection.fetchrow.assert_not_awaited()


@pytest.mark.asyncio
async def test_exact_duplicate_is_accepted_after_tenant_scoped_lookup() -> None:
    connection = AsyncMock(spec=asyncpg.Connection)
    connection.fetchval.return_value = None
    connection.fetchrow.return_value = STORED
    await write_audit_event(connection, PRINCIPAL, EVENT, "tool_call", None, {"password": "secret"})
    query, *parameters = connection.fetchrow.await_args.args
    assert "tenant_id = $1" in query
    assert parameters == [TENANT, EVENT]


@pytest.mark.asyncio
async def test_duplicate_lookup_does_not_print_stored_payload(capsys: pytest.CaptureFixture[str]) -> None:
    connection = AsyncMock(spec=asyncpg.Connection)
    connection.fetchval.return_value = None
    connection.fetchrow.return_value = STORED | {"payload": '{"password":"sentinel-canary-secret"}'}
    with pytest.raises(AuditConflict):
        await write_audit_event(connection, PRINCIPAL, EVENT, "tool_call", None, {"password": "secret"})
    captured = capsys.readouterr()
    assert "sentinel-canary-secret" not in captured.out + captured.err


@pytest.mark.asyncio
@pytest.mark.parametrize("stored", [
    None, STORED | {"tenant_id": UUID(int=9)}, STORED | {"event_type": "policy_decision"},
    STORED | {"argument_hash": "a" * 64},
    STORED | {"payload": '{"password":"not-redacted"}'}, STORED | {"payload": "["},
])
async def test_mismatch_or_inaccessible_duplicate_is_rejected(stored: object) -> None:
    connection = AsyncMock(spec=asyncpg.Connection)
    connection.fetchval.return_value = None
    connection.fetchrow.return_value = stored
    with pytest.raises(AuditConflict):
        await write_audit_event(connection, PRINCIPAL, EVENT, "tool_call", None, {"password": "secret"})
