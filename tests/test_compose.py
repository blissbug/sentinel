"""Acceptance checks for the M0 Compose configuration."""

import json
import os
import subprocess
from pathlib import Path


def test_compose_defines_required_services() -> None:
    env = os.environ | {
        "POSTGRES_USER": "sentinel_test",
        "POSTGRES_PASSWORD": "test_only_password",
        "POSTGRES_DB": "sentinel_test",
        "DATABASE_URL": "postgresql://sentinel_test:test_only_password@postgres/sentinel_test",
    }
    result = subprocess.run(
        ["docker", "compose", "config", "--format", "json"],
        capture_output=True,
        text=True,
        env=env,
        check=True,
        timeout=30,
    )
    services = json.loads(result.stdout)["services"]
    assert {"api", "postgres", "redis"} <= services.keys()
    assert services["postgres"]["image"].startswith("postgres:16")
    assert services["redis"]["image"].startswith("redis:7")
    assert Path(services["api"]["build"]["context"]).resolve() == Path(__file__).resolve().parent.parent
