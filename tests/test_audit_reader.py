"""Acceptance tests for tenant-scoped audit page queries."""

from datetime import UTC, datetime
from unittest.mock import AsyncMock
from uuid import UUID

import asyncpg
import pytest

from sentinel.audit.reader import list_audit_events
from sentinel.identity.auth import Principal

PRINCIPAL = Principal(UUID(int=1), UUID(int=2), "admin", None, UUID(int=3), ("admin",))


@pytest.mark.asyncio
async def test_first_page_uses_authenticated_tenant_and_limit() -> None:
    connection = AsyncMock(spec=asyncpg.Connection)
    connection.fetch.return_value = [{"id": UUID(int=4)}]
    rows = await list_audit_events(connection, PRINCIPAL, 20)
    assert rows == [{"id": UUID(int=4)}]
    query, *parameters = connection.fetch.await_args.args
    assert "tenant_id = $1" in query
    assert "ORDER BY created_at DESC, id DESC" in query
    assert "LIMIT $4" in query
    assert parameters == [PRINCIPAL.tenant_id, None, None, 20, None]


@pytest.mark.asyncio
async def test_cursor_uses_timestamp_and_id_as_a_strict_boundary() -> None:
    connection = AsyncMock(spec=asyncpg.Connection)
    cursor = (datetime(2025, 1, 1, tzinfo=UTC), UUID(int=7))
    await list_audit_events(connection, PRINCIPAL, 5, cursor)
    query, *parameters = connection.fetch.await_args.args
    assert "(created_at, id) < ($2, $3)" in query
    assert parameters == [PRINCIPAL.tenant_id, cursor[0], cursor[1], 5, None]


@pytest.mark.asyncio
async def test_reason_is_parameterized_and_invalid_reason_is_rejected() -> None:
    connection = AsyncMock(spec=asyncpg.Connection)
    await list_audit_events(connection, PRINCIPAL, 5, reason="EXPLICIT_DENY")
    query, *parameters = connection.fetch.await_args.args
    assert "payload->'reasons'" in query
    assert parameters == [PRINCIPAL.tenant_id, None, None, 5, "EXPLICIT_DENY"]
    connection.fetch.reset_mock()
    with pytest.raises(ValueError):
        await list_audit_events(connection, PRINCIPAL, 5, reason="private-canary")
    connection.fetch.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("limit", [0, -1, 101, True])
async def test_invalid_page_size_never_queries_database(limit: int) -> None:
    connection = AsyncMock(spec=asyncpg.Connection)
    with pytest.raises(ValueError):
        await list_audit_events(connection, PRINCIPAL, limit)
    connection.fetch.assert_not_awaited()


@pytest.mark.asyncio
async def test_naive_cursor_is_rejected() -> None:
    connection = AsyncMock(spec=asyncpg.Connection)
    with pytest.raises(ValueError):
        await list_audit_events(connection, PRINCIPAL, 5, (datetime(2025, 1, 1), UUID(int=7)))
    connection.fetch.assert_not_awaited()


@pytest.mark.asyncio
async def test_database_error_propagates() -> None:
    connection = AsyncMock(spec=asyncpg.Connection)
    connection.fetch.side_effect = RuntimeError("database unavailable")
    with pytest.raises(RuntimeError, match="database unavailable"):
        await list_audit_events(connection, PRINCIPAL, 10)
