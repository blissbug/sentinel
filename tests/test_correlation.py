"""Request IDs must be safe, isolated and cleaned up after each request."""

import asyncio
import json
import re

import httpx
import pytest
import structlog
from fastapi import FastAPI, Request, Response
from fastapi.testclient import TestClient

from sentinel.app import create_app
from sentinel.correlation import correlation_middleware, request_id


def application() -> FastAPI:
    app = FastAPI()
    app.middleware("http")(correlation_middleware)

    @app.get("/id")
    async def get_id() -> dict[str, str | None]:
        before = request_id.get()
        await asyncio.sleep(0)
        return {"before": before, "after": request_id.get()}

    return app


def test_valid_request_id_reaches_handler_and_response() -> None:
    with TestClient(application()) as client:
        response = client.get("/id", headers={"X-Request-ID": "request-123"})
    assert response.headers["X-Request-ID"] == "request-123"
    assert response.json() == {"before": "request-123", "after": "request-123"}
    assert request_id.get() is None


@pytest.mark.parametrize("incoming", ["bad value", "x" * 65])
def test_invalid_request_id_is_replaced(incoming: str) -> None:
    with TestClient(application()) as client:
        response = client.get("/id", headers={"X-Request-ID": incoming})
    generated = response.headers["X-Request-ID"]
    assert re.fullmatch(r"[0-9a-f]{32}", generated)
    assert response.json()["before"] == generated


@pytest.mark.asyncio
async def test_request_context_restored_when_handler_raises() -> None:
    request = Request({"type": "http", "method": "GET", "path": "/", "headers": []})
    token = request_id.set("outer")

    async def fail(request: Request) -> Response:
        assert request_id.get() != "outer"
        raise RuntimeError("handler failed")

    try:
        with pytest.raises(RuntimeError, match="handler failed"):
            await correlation_middleware(request, fail)
        assert request_id.get() == "outer"
    finally:
        request_id.reset(token)


@pytest.mark.asyncio
async def test_concurrent_requests_do_not_share_ids() -> None:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=application()), base_url="http://test") as client:
        first, second = await asyncio.gather(
            client.get("/id", headers={"X-Request-ID": "first"}),
            client.get("/id", headers={"X-Request-ID": "second"}),
        )
    assert first.json() == {"before": "first", "after": "first"}
    assert second.json() == {"before": "second", "after": "second"}


def test_registered_app_adds_request_id_to_structured_logs(capsys: pytest.CaptureFixture[str]) -> None:
    app = create_app()

    @app.get("/log-correlation")
    async def log_event() -> dict[str, str]:
        structlog.get_logger().info("example", request_id="spoofed")
        return {"status": "ok"}

    with TestClient(app) as client:
        response = client.get("/log-correlation", headers={"X-Request-ID": "request-123"})
    assert response.headers["X-Request-ID"] == "request-123"
    output = capsys.readouterr().out.splitlines()
    assert json.loads(output[-1])["request_id"] == "request-123"
