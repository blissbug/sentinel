"""Retention must use only the restricted worker identity."""

import asyncio
from unittest.mock import AsyncMock

import pytest

from sentinel.audit import retention


@pytest.mark.asyncio
async def test_retention_checks_role_and_deletes_only_expired(monkeypatch: pytest.MonkeyPatch) -> None:
    connection = AsyncMock()
    connection.fetchrow.return_value = {"name": "sentinel_worker", "rolsuper": False, "rolbypassrls": False}
    monkeypatch.setattr(retention.asyncpg, "connect", AsyncMock(return_value=connection))
    await retention.purge_expired_audit("worker-url")
    assert "created_at < now() - interval '90 days'" in connection.execute.await_args.args[0]
    connection.close.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("role", [
    None,
    {"name": "sentinel_app", "rolsuper": False, "rolbypassrls": False},
    {"name": "sentinel_worker", "rolsuper": True, "rolbypassrls": False},
    {"name": "sentinel_worker", "rolsuper": False, "rolbypassrls": True},
])
async def test_invalid_role_cannot_delete(monkeypatch: pytest.MonkeyPatch, role: object) -> None:
    connection = AsyncMock()
    connection.fetchrow.return_value = role
    monkeypatch.setattr(retention.asyncpg, "connect", AsyncMock(return_value=connection))
    with pytest.raises(RuntimeError, match="invalid audit retention role"):
        await retention.purge_expired_audit("worker-url")
    connection.execute.assert_not_awaited()
    connection.close.assert_awaited_once()


@pytest.mark.asyncio
async def test_worker_runs_then_waits_one_day(monkeypatch: pytest.MonkeyPatch) -> None:
    purge = AsyncMock()
    sleep = AsyncMock(side_effect=asyncio.CancelledError)
    monkeypatch.setattr(retention, "purge_expired_audit", purge)
    monkeypatch.setattr(retention.asyncio, "sleep", sleep)
    with pytest.raises(asyncio.CancelledError):
        await retention.run_retention_worker("worker-url")
    purge.assert_awaited_once_with("worker-url")
    sleep.assert_awaited_once_with(86400)
