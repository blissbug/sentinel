"""Acceptance tests for the admin audit query endpoint."""

from contextlib import asynccontextmanager
from datetime import UTC, datetime
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from sentinel.app import create_app
from sentinel.audit import api
from sentinel.identity.auth import Principal, authenticate

PRINCIPAL = Principal(UUID(int=1), UUID(int=2), "admin", None, UUID(int=3), ("admin",))
STAMP = datetime(2025, 1, 1, tzinfo=UTC)


@pytest.fixture
def audit_client(monkeypatch: pytest.MonkeyPatch) -> tuple[TestClient, AsyncMock]:
    app = create_app()
    app.dependency_overrides[authenticate] = lambda: PRINCIPAL
    reader = AsyncMock(return_value=[{
        "id": UUID(int=5), "event_type": "policy_decision", "argument_hash": None,
        "payload": '{"decision":"deny"}', "created_at": STAMP,
    }])
    connection = object()

    @asynccontextmanager
    async def transaction(principal: Principal):  # type: ignore[no-untyped-def]
        assert principal is PRINCIPAL
        yield connection

    monkeypatch.setattr(api, "tenant_transaction", transaction)
    monkeypatch.setattr(api, "list_audit_events", reader)
    return TestClient(app), reader


def test_admin_receives_events_and_cursor(audit_client: tuple[TestClient, AsyncMock]) -> None:
    client, reader = audit_client
    response = client.get("/admin/v1/audit-events?limit=1")
    assert response.status_code == 200
    body = response.json()
    assert body["events"][0]["payload"] == {"decision": "deny"}
    assert body["events"][0]["id"] == str(UUID(int=5))
    assert body["next_cursor"]["id"] == str(UUID(int=5))
    assert datetime.fromisoformat(body["next_cursor"]["created_at"]) == STAMP
    reader.assert_awaited_once()


def test_incomplete_or_naive_cursor_is_rejected(audit_client: tuple[TestClient, AsyncMock]) -> None:
    client, reader = audit_client
    assert client.get("/admin/v1/audit-events?before_id=00000000-0000-0000-0000-000000000005").status_code == 400
    response = client.get("/admin/v1/audit-events", params={
        "before_id": str(UUID(int=5)), "before_created_at": "2025-01-01T00:00:00",
    })
    assert response.status_code == 400
    reader.assert_not_awaited()


def test_short_page_does_not_return_input_cursor(audit_client: tuple[TestClient, AsyncMock]) -> None:
    client, reader = audit_client
    response = client.get("/admin/v1/audit-events", params={
        "limit": 2, "before_id": str(UUID(int=7)), "before_created_at": STAMP.isoformat(),
    })
    assert response.status_code == 200
    assert response.json()["next_cursor"] is None
    assert reader.await_args.args[3] == (STAMP, UUID(int=7))


def test_execution_identity_cannot_read_audit_events(audit_client: tuple[TestClient, AsyncMock]) -> None:
    client, reader = audit_client
    client.app.dependency_overrides[authenticate] = lambda: Principal(  # type: ignore[attr-defined]
        UUID(int=1), UUID(int=2), "exec", UUID(int=3), None, (),
    )
    assert client.get("/admin/v1/audit-events").status_code == 403
    reader.assert_not_awaited()


def test_reason_filter_is_validated_and_passed_to_reader(audit_client: tuple[TestClient, AsyncMock]) -> None:
    client, reader = audit_client
    assert client.get("/admin/v1/audit-events?reason=private-canary").status_code == 400
    reader.assert_not_awaited()
    assert client.get("/admin/v1/audit-events?reason=EXPLICIT_DENY").status_code == 200
    assert reader.await_args.args[4] == "EXPLICIT_DENY"
