"""Tests for the policy validation command."""

import json
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

import sentinel.cli as cli_module
from sentinel.cli import app


def test_validate_example_policy() -> None:
    result = CliRunner().invoke(app, ["policy", "validate", "examples/policies/support.yaml"])
    assert result.exit_code == 0
    assert "passed" in result.stdout


def test_invalid_policy_does_not_validate(tmp_path: Path) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text("version: 1\nname: bad\nrules: [{id: r, scope: tenant, effect: allow, tools: ['*']}]\n")
    result = CliRunner().invoke(app, ["policy", "validate", str(path)])
    assert result.exit_code != 0


def test_policy_test_explains_demo_decision() -> None:
    result = CliRunner().invoke(app, ["policy", "test", "examples/policies/support.yaml",
                                     "examples/policies/support-request.json"])
    assert result.exit_code == 0
    output = json.loads(result.stdout)
    assert output["decision"] == "allow"
    assert output["explain"] == [{"rule": "allow-support-reads", "condition": "true"}]


def test_policy_test_rejects_duplicate_json_keys(tmp_path: Path) -> None:
    path = tmp_path / "request.json"
    path.write_text('{"tenant_id":"a","tenant_id":"b"}', encoding="utf-8")
    result = CliRunner().invoke(app, ["policy", "test", "examples/policies/support.yaml", str(path)])
    assert result.exit_code != 0


def test_apply_uploads_then_activates(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    set_id = "00000000-0000-0000-0000-000000000001"
    version_id = "00000000-0000-0000-0000-000000000002"

    def respond(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        assert request.headers["authorization"] == "Bearer test-key"
        if len(calls) == 1:
            return httpx.Response(201, json={"policy_set_id": set_id, "version_id": version_id})
        return httpx.Response(200, json={"active_version_id": version_id})

    original_client = httpx.Client

    def client_with_transport(**kwargs: object) -> httpx.Client:
        return original_client(transport=httpx.MockTransport(respond), **kwargs)  # type: ignore[arg-type]

    monkeypatch.setenv("SENTINEL_ADMIN_KEY", "test-key")
    monkeypatch.setattr(cli_module.httpx, "Client", client_with_transport)
    result = CliRunner().invoke(app, ["policy", "apply", "examples/policies/support.yaml"])
    assert result.exit_code == 0, result.stdout
    assert calls == ["/admin/v1/policies", f"/admin/v1/policies/{set_id}/activate"]


def test_apply_refuses_insecure_remote_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINEL_ADMIN_KEY", "test-key")
    monkeypatch.setenv("SENTINEL_API_URL", "http://remote.example")
    result = CliRunner().invoke(app, ["policy", "apply", "examples/policies/support.yaml"])
    assert result.exit_code != 0
