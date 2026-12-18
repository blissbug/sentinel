"""Authentication failure metrics must not expose supplied credentials."""

from unittest.mock import AsyncMock, Mock

import pytest
from fastapi import HTTPException, Request
from prometheus_client import REGISTRY

from sentinel.identity import auth


@pytest.mark.asyncio
async def test_invalid_credentials_increment_unlabelled_counter(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql://unused")
    monkeypatch.setenv("REDIS_URL", "redis://unused")
    monkeypatch.setenv("SENTINEL_KEY_PEPPER", "p" * 32)
    client = Mock(get=AsyncMock(return_value=None), eval=AsyncMock(), aclose=AsyncMock())
    connection = Mock(fetchrow=AsyncMock(side_effect=[
        {"name": "sentinel_app", "rolsuper": False, "rolbypassrls": False}, None,
    ]), close=AsyncMock())
    monkeypatch.setattr(auth.redis, "from_url", lambda _: client)
    monkeypatch.setattr(auth.asyncpg, "connect", AsyncMock(return_value=connection))
    request = Request({"type": "http", "method": "GET", "path": "/", "headers": [], "client": ("127.0.0.1", 1)})
    before = REGISTRY.get_sample_value("sentinel_auth_failures_total") or 0
    with pytest.raises(HTTPException) as error:
        await anext(auth.authenticate(request, "Bearer sentinel-canary-secret"))
    assert error.value.status_code == 401
    assert REGISTRY.get_sample_value("sentinel_auth_failures_total") == before + 1
    metric = next(metric for metric in REGISTRY.collect() if metric.name == "sentinel_auth_failures")
    assert all(not sample.labels for sample in metric.samples)
