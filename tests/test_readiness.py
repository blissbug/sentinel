"""Acceptance tests for the readiness endpoint."""

from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sentinel import readiness
from sentinel.app import create_app


@pytest.mark.parametrize(
    ("postgres_ready", "redis_ready", "expected_status"),
    [(True, True, 200), (False, True, 503), (True, False, 503), (False, False, 503)],
)
def test_readiness_requires_both_dependencies(
    monkeypatch: pytest.MonkeyPatch,
    postgres_ready: bool,
    redis_ready: bool,
    expected_status: int,
) -> None:
    async def postgres_probe() -> bool:
        return postgres_ready

    async def redis_probe() -> bool:
        return redis_ready

    monkeypatch.setattr(readiness, "check_postgres", postgres_probe)
    monkeypatch.setattr(readiness, "check_redis", redis_probe)

    with TestClient(create_app()) as client:
        response = client.get("/readyz")

    assert response.status_code == expected_status


@pytest.mark.asyncio
async def test_postgres_failure_closes_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    connection = AsyncMock()
    connection.fetchval.side_effect = OSError("unavailable")
    monkeypatch.setenv("DATABASE_URL", "postgresql://localhost/test")
    monkeypatch.setattr(readiness.asyncpg, "connect", AsyncMock(return_value=connection))

    assert not await readiness.check_postgres()
    connection.close.assert_awaited_once()


@pytest.mark.asyncio
async def test_redis_failure_closes_client(monkeypatch: pytest.MonkeyPatch) -> None:
    client = AsyncMock()
    client.ping.side_effect = OSError("unavailable")
    monkeypatch.setenv("REDIS_URL", "redis://localhost")
    monkeypatch.setattr(readiness.redis, "from_url", lambda url: client)

    assert not await readiness.check_redis()
    client.aclose.assert_awaited_once()


@pytest.mark.asyncio
async def test_missing_urls_are_not_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("REDIS_URL", raising=False)
    assert not await readiness.check_postgres()
    assert not await readiness.check_redis()


@pytest.mark.asyncio
async def test_postgres_connection_timeout_is_not_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql://localhost/test")
    monkeypatch.setattr(readiness.asyncpg, "connect", AsyncMock(side_effect=TimeoutError))
    assert not await readiness.check_postgres()
