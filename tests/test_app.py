"""Acceptance tests for the application factory."""

from fastapi.testclient import TestClient

from sentinel.app import create_app


def test_healthz_reports_process_health() -> None:
    with TestClient(create_app()) as client:
        response = client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_app_factory_returns_independent_apps() -> None:
    assert create_app() is not create_app()


def test_metrics_are_exposed() -> None:
    with TestClient(create_app()) as client:
        response = client.get("/metrics")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    assert "python_info" in response.text
