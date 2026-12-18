"""Acceptance tests for the audit write-ahead interface."""

import json
from typing import cast
from unittest.mock import AsyncMock
from uuid import UUID

import asyncpg
import pytest

from sentinel.audit.writer import AuditEventType, write_audit_event
from sentinel.identity.auth import Principal

TENANT_ID = UUID(int=1)
EVENT_ID = UUID(int=2)
PRINCIPAL = Principal(TENANT_ID, UUID(int=3), "admin", None, UUID(int=4), ("admin",))


@pytest.mark.asyncio
async def test_event_is_redacted_and_written_using_authenticated_tenant() -> None:
    connection = AsyncMock(spec=asyncpg.Connection)
    connection.fetchval.return_value = EVENT_ID
    payload: dict[str, object] = {"decision": "deny", "details": {"password": "private"}}
    await write_audit_event(connection, PRINCIPAL, EVENT_ID, "policy_decision", "a" * 64, payload)

    connection.fetchval.assert_awaited_once()
    query, *values = connection.fetchval.await_args.args
    assert "INSERT INTO audit_events" in query
    assert values[:4] == [EVENT_ID, TENANT_ID, "policy_decision", "a" * 64]
    assert json.loads(values[4]) == {"decision": "deny", "details": {"password": "[REDACTED]"}}
    assert payload["details"] == {"password": "private"}


@pytest.mark.asyncio
async def test_canary_and_sentinel_key_are_absent_from_persisted_payload() -> None:
    connection = AsyncMock(spec=asyncpg.Connection)
    connection.fetchval.return_value = EVENT_ID
    key = f"snl_exec_{'a' * 12}_{'b' * 43}="
    await write_audit_event(connection, PRINCIPAL, EVENT_ID, "policy_decision", None,
                            {"details": [f"sentinel-canary-secret {key}"]})
    persisted_payload = connection.fetchval.await_args.args[-1]
    assert "sentinel-canary-secret" not in persisted_payload
    assert key not in persisted_payload
    assert persisted_payload.count("[REDACTED]") == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("digest", ["secret", "A" * 64, "g" * 64, "a" * 63])
async def test_invalid_hash_never_reaches_database(digest: str) -> None:
    connection = AsyncMock(spec=asyncpg.Connection)
    with pytest.raises(ValueError):
        await write_audit_event(connection, PRINCIPAL, EVENT_ID, "tool_call", digest, {})
    connection.fetchval.assert_not_awaited()


@pytest.mark.asyncio
async def test_unknown_event_type_is_rejected() -> None:
    connection = AsyncMock(spec=asyncpg.Connection)
    with pytest.raises(ValueError):
        await write_audit_event(connection, PRINCIPAL, EVENT_ID, cast(AuditEventType, "unknown"), None, {})
    connection.fetchval.assert_not_awaited()


@pytest.mark.asyncio
async def test_unredactable_payload_never_reaches_database() -> None:
    connection = AsyncMock(spec=asyncpg.Connection)
    with pytest.raises(TypeError):
        await write_audit_event(connection, PRINCIPAL, EVENT_ID, "tool_call", None, {"data": object()})
    connection.fetchval.assert_not_awaited()


@pytest.mark.asyncio
async def test_database_failure_is_not_hidden() -> None:
    connection = AsyncMock(spec=asyncpg.Connection)
    connection.fetchval.side_effect = RuntimeError("database unavailable")
    with pytest.raises(RuntimeError, match="database unavailable"):
        await write_audit_event(connection, PRINCIPAL, EVENT_ID, "tool_call", None, {})
