"""Policy dry-run decisions are handed to the audit producer safely."""

from pathlib import Path
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from prometheus_client import REGISTRY

from sentinel.app import create_app
from sentinel.identity import policies
from sentinel.identity.auth import Principal, authenticate

PRINCIPAL = Principal(UUID(int=1), UUID(int=2), "admin", None, UUID(int=3), ("admin",))
SOURCE = Path("examples/policies/support.yaml").read_text(encoding="utf-8")
REQUEST = {"source": SOURCE, "tool": "get_customer", "roles": ["support_agent"],
           "arguments": {}, "argument_schema": {"type": "object"}, "signals": {}}


def test_dry_run_hands_decision_to_audit_producer(monkeypatch: pytest.MonkeyPatch) -> None:
    producer = AsyncMock(return_value=True)
    monkeypatch.setattr(policies, "enqueue_policy_decision", producer)
    app = create_app()
    app.dependency_overrides[authenticate] = lambda: PRINCIPAL
    before = REGISTRY.get_sample_value("sentinel_policy_decisions_total", {"effect": "allow"}) or 0
    before_duration = REGISTRY.get_sample_value("sentinel_policy_evaluation_duration_seconds_count") or 0
    with TestClient(app) as client:
        response = client.post("/admin/v1/policies/dry-run", json=REQUEST)
    assert response.status_code == 200
    assert response.json()["decision"] == "allow"
    assert producer.await_args.args[1] is PRINCIPAL
    assert producer.await_args.args[2].decision.value == "allow"
    assert REGISTRY.get_sample_value("sentinel_policy_decisions_total", {"effect": "allow"}) == before + 1
    assert REGISTRY.get_sample_value("sentinel_policy_evaluation_duration_seconds_count") == before_duration + 1


def test_unavailable_audit_runtime_fails_dry_run_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    producer = AsyncMock(side_effect=RuntimeError("internal detail"))
    monkeypatch.setattr(policies, "enqueue_policy_decision", producer)
    app = create_app()
    app.dependency_overrides[authenticate] = lambda: PRINCIPAL
    with TestClient(app) as client:
        response = client.post("/admin/v1/policies/dry-run", json=REQUEST)
    assert response.status_code == 503
    assert response.json() == {"detail": "Audit unavailable"}


def test_dry_run_explains_decision_without_returning_arguments(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(policies, "enqueue_policy_decision", AsyncMock(return_value=True))
    app = create_app()
    app.dependency_overrides[authenticate] = lambda: PRINCIPAL
    request = REQUEST | {"arguments": {"example": "private-canary-value"}}
    with TestClient(app) as client:
        response = client.post("/admin/v1/policies/dry-run", json=request)
        metrics = client.get("/metrics")
    body = response.json()
    assert response.status_code == 200
    assert body["decision"] == "allow"
    assert body["reasons"] == ["MATCHING_ALLOW"]
    assert body["matched_rule_ids"] == ["allow-support-reads"]
    assert body["explain"] == [{"rule": "allow-support-reads", "condition": "true"}]
    assert "private-canary-value" not in response.text
    assert "private-canary-value" not in metrics.text
