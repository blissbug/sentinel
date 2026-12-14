"""Exercise the first M1 migration against an isolated PostgreSQL instance."""

import asyncio
import os
import subprocess
import sys
import time
from types import SimpleNamespace
from typing import Annotated
from uuid import UUID

import asyncpg
import pytest
from fastapi import Depends
from fastapi.testclient import TestClient
from testcontainers.core.container import DockerContainer
from typer.testing import CliRunner

from sentinel.app import create_app
from sentinel.cli import app as cli_app
from sentinel.identity import admin as identity_admin
from sentinel.identity import auth as identity_auth
from sentinel.identity.keys import digest_key, generate_key


@pytest.fixture(scope="module")
def database_url() -> str:
    """Start a disposable database; migration failures must fail the test."""
    with (
        DockerContainer("postgres:16")
        .with_env("POSTGRES_USER", "test_admin")
        .with_env("POSTGRES_PASSWORD", "test_password")
        .with_env("POSTGRES_DB", "sentinel_test")
        .with_exposed_ports(5432) as postgres
    ):
        host = postgres.get_container_host_ip()
        for _ in range(30):
            try:
                port = postgres.get_exposed_port(5432)
                break
            except ConnectionError:
                time.sleep(1)
        else:
            pytest.fail("PostgreSQL port was not published")
        url = f"postgresql://test_admin:test_password@{host}:{port}/sentinel_test"

        async def wait_for_database() -> bool:
            try:
                connection = await asyncpg.connect(url, timeout=1)
                await connection.close()
                return True
            except (OSError, asyncpg.PostgresError, TimeoutError):
                return False

        for _ in range(30):
            if asyncio.run(wait_for_database()):
                break
            time.sleep(1)
        else:
            pytest.fail("PostgreSQL did not become ready")

        env = os.environ | {"MIGRATION_DATABASE_URL": url.replace("postgresql://", "postgresql+asyncpg://", 1)}
        subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"],
            env=env,
            check=True,
            timeout=60,
        )
        yield url


@pytest.mark.asyncio
async def test_FR_AUTH_02_bootstrap_creates_admin_once(
    database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    pepper = b"a-test-only-pepper-with-32-bytes"
    monkeypatch.setenv("BOOTSTRAP_DATABASE_URL", database_url)
    monkeypatch.setenv("SENTINEL_KEY_PEPPER", pepper.decode())
    runner = CliRunner()
    result = await asyncio.to_thread(runner.invoke, cli_app, ["init", "Bootstrap tenant", "bootstrap@example.test"])
    assert result.exit_code == 0
    key = result.stdout.strip().split(": ", 1)[1]
    connection = await asyncpg.connect(database_url, timeout=5)
    try:
        owners = await connection.fetch(
            "SELECT tablename, tableowner FROM pg_tables WHERE schemaname = 'public' "
            "AND tablename = ANY($1::text[])",
            ["organizations", "human_users", "human_roles", "agents", "api_keys"],
        )
        assert len(owners) == 5
        assert all(row["tableowner"] == "sentinel_migrator" for row in owners)
        rls = await connection.fetch(
            "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
            "WHERE relname = ANY($1::text[]) AND relnamespace = 'public'::regnamespace",
            ["organizations", "human_users", "human_roles", "agents", "api_keys"],
        )
        assert len(rls) == 5
        assert all(row["relrowsecurity"] and row["relforcerowsecurity"] for row in rls)
        row = await connection.fetchrow("SELECT digest, kind FROM api_keys WHERE prefix = $1", key.split("_", 3)[2])
        assert row is not None
        assert row["kind"] == "admin"
        assert row["digest"] == digest_key(key, pepper)
        second_init = await asyncio.to_thread(runner.invoke, cli_app, ["init", "Another tenant", "another@example.test"])
        assert second_init.exit_code != 0
        second = await asyncio.to_thread(
            runner.invoke, cli_app, ["add-org", "Another tenant", "another@example.test"]
        )
        assert second.exit_code == 0
        second_key = second.stdout.strip().split(": ", 1)[1]
        second_tenant = await connection.fetchval(
            "SELECT tenant_id FROM api_keys WHERE prefix = $1", second_key.split("_", 3)[2]
        )
        first_tenant = await connection.fetchval(
            "SELECT tenant_id FROM api_keys WHERE prefix = $1", key.split("_", 3)[2]
        )
        assert first_tenant != second_tenant
    finally:
        await connection.close()


@pytest.mark.asyncio
@pytest.mark.inv
@pytest.mark.r01
async def test_FR_AUTH_05_INV_01_human_users_are_isolated_by_tenant(database_url: str) -> None:
    tenant_a = UUID("00000000-0000-0000-0000-000000000001")
    tenant_b = UUID("00000000-0000-0000-0000-000000000002")
    user_a = UUID("10000000-0000-0000-0000-000000000001")
    user_b = UUID("10000000-0000-0000-0000-000000000002")
    connection = await asyncpg.connect(database_url, timeout=5)
    try:
        await connection.execute(
            "INSERT INTO organizations (id, name, status) VALUES ($1, 'A', 'active'), ($2, 'B', 'active')",
            tenant_a,
            tenant_b,
        )
        await connection.execute(
            "INSERT INTO human_users (id, tenant_id, subject, display_name, status) "
            "VALUES ($1, $2, 'a@example.test', 'A', 'active'), "
            "($3, $4, 'b@example.test', 'B', 'active')",
            user_a,
            tenant_a,
            user_b,
            tenant_b,
        )
        await connection.execute(
            "INSERT INTO human_roles (tenant_id, user_id, role) VALUES ($1, $2, 'admin'), ($3, $4, 'admin')",
            tenant_a, user_a, tenant_b, user_b,
        )
        await connection.execute(
            "INSERT INTO agents (id, tenant_id, name, owner_user_id) VALUES ($1, $2, 'A', $3), ($4, $5, 'B', $6)",
            UUID(int=501), tenant_a, user_a, UUID(int=502), tenant_b, user_b,
        )
        await connection.execute(
            "INSERT INTO api_keys (id, tenant_id, kind, user_id, prefix, digest, created_by) "
            "VALUES ($1, $2, 'admin', $3, 'Prefixtest01', $4, $3), "
            "($5, $6, 'admin', $7, 'Prefixtest02', $4, $7)",
            UUID(int=601), tenant_a, user_a, b"digest", UUID(int=602), tenant_b, user_b,
        )
        async with connection.transaction():
            await connection.execute("SET LOCAL ROLE sentinel_app")
            assert await connection.fetch("SELECT id FROM organizations") == []
            for table in ("human_users", "human_roles", "agents", "api_keys"):
                assert await connection.fetch(f"SELECT tenant_id FROM {table}") == []
            await connection.execute("SELECT set_config('app.tenant_id', $1, true)", str(tenant_a))
            assert [row["id"] for row in await connection.fetch("SELECT id FROM organizations")] == [tenant_a]
            assert [row["id"] for row in await connection.fetch("SELECT id FROM human_users")] == [user_a]
            for table in ("human_roles", "agents", "api_keys"):
                assert [row["tenant_id"] for row in await connection.fetch(f"SELECT tenant_id FROM {table}")] == [tenant_a]
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                async with connection.transaction():
                    await connection.execute(
                        "INSERT INTO human_users (id, tenant_id, subject, display_name, status) "
                        "VALUES ($1, $2, 'wrong@example.test', 'Wrong', 'active')",
                        UUID("10000000-0000-0000-0000-000000000003"), tenant_b,
                    )
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                async with connection.transaction():
                    await connection.execute(
                        "INSERT INTO human_roles (tenant_id, user_id, role) VALUES ($1, $2, 'auditor')", tenant_b, user_b
                    )
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                async with connection.transaction():
                    await connection.execute(
                        "INSERT INTO agents (id, tenant_id, name, owner_user_id) VALUES ($1, $2, 'wrong', $3)",
                        UUID(int=503), tenant_b, user_b,
                    )
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                async with connection.transaction():
                    await connection.execute(
                        "INSERT INTO api_keys (id, tenant_id, kind, user_id, prefix, digest, created_by) "
                        "VALUES ($1, $2, 'admin', $3, 'Prefixtest03', $4, $3)",
                        UUID(int=603), tenant_b, user_b, b"digest",
                    )
    finally:
        await connection.close()


@pytest.mark.asyncio
@pytest.mark.inv
@pytest.mark.r01
async def test_FR_AUTH_07_INV_02_lookup_is_exact_and_cross_tenant_references_fail(database_url: str) -> None:
    tenant_a = UUID("00000000-0000-0000-0000-000000000011")
    tenant_b = UUID("00000000-0000-0000-0000-000000000012")
    user_a = UUID("10000000-0000-0000-0000-000000000011")
    key_id = UUID("20000000-0000-0000-0000-000000000011")
    connection = await asyncpg.connect(database_url, timeout=5)
    try:
        await connection.execute(
            "INSERT INTO organizations (id, name, status) VALUES ($1, 'A', 'active'), ($2, 'B', 'active')",
            tenant_a, tenant_b,
        )
        await connection.execute(
            "INSERT INTO human_users (id, tenant_id, subject, display_name, status) "
            "VALUES ($1, $2, 'a@example.test', 'A', 'active')",
            user_a, tenant_a,
        )
        with pytest.raises(asyncpg.ForeignKeyViolationError):
            await connection.execute(
                "INSERT INTO agents (id, tenant_id, name, owner_user_id) VALUES ($1, $2, 'bad', $3)",
                UUID("30000000-0000-0000-0000-000000000011"), tenant_b, user_a,
            )
        await connection.execute(
            "INSERT INTO api_keys (id, tenant_id, kind, user_id, prefix, digest, created_by) "
            "VALUES ($1, $2, 'admin', $3, 'Abc123Abc123', $4, $3)",
            key_id, tenant_a, user_a, b"digest",
        )
        async with connection.transaction():
            await connection.execute("SET LOCAL ROLE sentinel_app")
            assert await connection.fetch("SELECT id FROM api_keys") == []
            assert await connection.fetch("SELECT * FROM auth.lookup_key('%')") == []
            row = await connection.fetchrow("SELECT * FROM auth.lookup_key($1)", "Abc123Abc123")
            assert row is not None
            assert set(row.keys()) == {
                "key_id", "tenant_id", "kind", "agent_id", "user_id", "digest", "expires_at", "revoked_at"
            }
            assert row["key_id"] == key_id
    finally:
        await connection.close()


@pytest.mark.asyncio
@pytest.mark.inv
@pytest.mark.r01
async def test_INV_03_tenant_aware_foreign_keys_reject_cross_tenant_links(database_url: str) -> None:
    a, b = UUID(int=41), UUID(int=42)
    user_a, user_b, agent_a = UUID(int=141), UUID(int=142), UUID(int=241)
    connection = await asyncpg.connect(database_url, timeout=5)
    try:
        await connection.execute("INSERT INTO organizations (id, name, status) VALUES ($1, 'A', 'active'), ($2, 'B', 'active')", a, b)
        await connection.execute(
            "INSERT INTO human_users (id, tenant_id, subject, display_name, status) "
            "VALUES ($1, $2, 'a', 'A', 'active'), ($3, $4, 'b', 'B', 'active')", user_a, a, user_b, b,
        )
        await connection.execute("INSERT INTO agents (id, tenant_id, name, owner_user_id) VALUES ($1, $2, 'a', $3)", agent_a, a, user_a)
        with pytest.raises(asyncpg.ForeignKeyViolationError):
            await connection.execute("INSERT INTO human_roles (tenant_id, user_id, role) VALUES ($1, $2, 'admin')", b, user_a)
        with pytest.raises(asyncpg.ForeignKeyViolationError):
            await connection.execute("INSERT INTO human_roles (tenant_id, user_id, role, granted_by) VALUES ($1, $2, 'admin', $3)", b, user_b, user_a)
        with pytest.raises(asyncpg.ForeignKeyViolationError):
            await connection.execute(
                "INSERT INTO api_keys (id, tenant_id, kind, user_id, prefix, digest, created_by) VALUES ($1,$2,'admin',$3,'Prefix000001',$4,$5)",
                UUID(int=341), b, user_a, b"digest", user_b,
            )
        with pytest.raises(asyncpg.ForeignKeyViolationError):
            await connection.execute(
                "INSERT INTO api_keys (id, tenant_id, kind, agent_id, prefix, digest, created_by) VALUES ($1,$2,'exec',$3,'Prefix000002',$4,$5)",
                UUID(int=342), b, agent_a, b"digest", user_b,
            )
        with pytest.raises(asyncpg.ForeignKeyViolationError):
            await connection.execute(
                "INSERT INTO api_keys (id, tenant_id, kind, user_id, prefix, digest, created_by) VALUES ($1,$2,'admin',$3,'Prefix000003',$4,$5)",
                UUID(int=343), b, user_b, b"digest", user_a,
            )
    finally:
        await connection.close()


def test_FR_AUTH_04_FR_AUTH_08_admin_authorization_and_revocation(database_url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    tenant_id = UUID("00000000-0000-0000-0000-000000000021")
    user_id = UUID("10000000-0000-0000-0000-000000000021")
    agent_id = UUID("30000000-0000-0000-0000-000000000021")
    pepper = b"a-test-only-pepper-with-32-bytes"
    admin_key = generate_key("admin")
    exec_key = generate_key("exec")
    expired_key = generate_key("admin")
    admin_key_id = UUID("20000000-0000-0000-0000-000000000021")

    async def seed() -> None:
        connection = await asyncpg.connect(database_url, timeout=5)
        try:
            await connection.execute("ALTER ROLE sentinel_app PASSWORD 'test_app_password'")
            await connection.execute(
                "INSERT INTO organizations (id, name, status) VALUES ($1, 'auth test', 'active')", tenant_id
            )
            await connection.execute(
                "INSERT INTO human_users (id, tenant_id, subject, display_name, status) "
                "VALUES ($1, $2, 'admin@example.test', 'admin', 'active')", user_id, tenant_id,
            )
            await connection.execute(
                "INSERT INTO human_roles (tenant_id, user_id, role) VALUES ($1, $2, 'admin')", tenant_id, user_id
            )
            await connection.execute(
                "INSERT INTO agents (id, tenant_id, name, owner_user_id) VALUES ($1, $2, 'agent', $3)",
                agent_id, tenant_id, user_id,
            )
            for key, kind, key_id, agent, user in (
                (admin_key, "admin", admin_key_id, None, user_id),
                (exec_key, "exec", UUID("20000000-0000-0000-0000-000000000022"), agent_id, None),
            ):
                await connection.execute(
                    "INSERT INTO api_keys (id, tenant_id, kind, agent_id, user_id, prefix, digest, created_by) "
                    "VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                    key_id, tenant_id, kind, agent, user, key.split("_", 3)[2], digest_key(key, pepper), user_id,
                )
            await connection.execute(
                "INSERT INTO api_keys (id, tenant_id, kind, user_id, prefix, digest, created_by, expires_at) "
                "VALUES ($1, $2, 'admin', $3, $4, $5, $3, now() - interval '1 second')",
                UUID(int=222), tenant_id, user_id, expired_key.split("_", 3)[2], digest_key(expired_key, pepper),
            )
        finally:
            await connection.close()

    asyncio.run(seed())
    with DockerContainer("redis:7-alpine").with_exposed_ports(6379) as redis_container:
        for _ in range(30):
            try:
                redis_port = redis_container.get_exposed_port(6379)
                break
            except ConnectionError:
                time.sleep(1)
        else:
            pytest.fail("Redis port was not published")
        monkeypatch.setenv("DATABASE_URL", database_url.replace("test_admin:test_password", "sentinel_app:test_app_password"))
        monkeypatch.setenv("REDIS_URL", f"redis://{redis_container.get_container_host_ip()}:{redis_port}/0")
        monkeypatch.setenv("SENTINEL_KEY_PEPPER", pepper.decode())
        monkeypatch.setenv("SENTINEL_KEY_CACHE_SECONDS", "0")
        app = create_app()

        @app.get("/test-exec")
        async def exec_probe(
            principal: Annotated[identity_auth.Principal, Depends(identity_auth.authenticate)],
        ) -> dict[str, str]:
            identity_auth.require_exec(principal)
            assert identity_auth.current_principal.get() == principal
            return {"tenant_id": str(principal.tenant_id)}

        with TestClient(app) as client:
            body = {"subject": "new@example.test", "display_name": "New"}
            assert client.get("/test-exec", headers={"Authorization": f"Bearer {exec_key}"}).json() == {
                "tenant_id": str(tenant_id)
            }
            assert client.get("/test-exec", headers={"Authorization": f"Bearer {admin_key}"}).status_code == 403
            assert client.post("/admin/v1/users", json=body).status_code == 401
            assert client.post("/admin/v1/users", json=body, headers={"Authorization": f"Bearer {expired_key}"}).status_code == 401
            assert client.post("/admin/v1/users", json=body, headers={"Authorization": f"Bearer {exec_key}"}).status_code == 403
            for path in (
                "/admin/v1/users", f"/admin/v1/users/{user_id}/roles", "/admin/v1/agents",
                "/admin/v1/api-keys", f"/admin/v1/api-keys/{admin_key_id}/revoke",
            ):
                assert client.post(path, json={}, headers={"Authorization": f"Bearer {exec_key}"}).status_code == 403
            redis_url = os.environ["REDIS_URL"]
            monkeypatch.setenv("REDIS_URL", "redis://127.0.0.1:1/0")
            assert client.post(
                "/admin/v1/users", json=body, headers={"Authorization": f"Bearer {admin_key}"}
            ).status_code == 503
            monkeypatch.setenv("REDIS_URL", redis_url)
            app_url = os.environ["DATABASE_URL"]
            monkeypatch.setenv("DATABASE_URL", database_url)
            assert client.post(
                "/admin/v1/users", json=body, headers={"Authorization": f"Bearer {admin_key}"}
            ).status_code == 503
            monkeypatch.setenv("DATABASE_URL", app_url)
            response = client.post(
                "/admin/v1/users", json=body,
                headers={"Authorization": f"Bearer {admin_key}", "X-Tenant-Id": str(UUID(int=999))},
            )
            assert response.status_code == 201
            issued = client.post(
                "/admin/v1/api-keys", json={"kind": "exec", "agent_id": str(agent_id)},
                headers={"Authorization": f"Bearer {admin_key}"},
            )
            assert issued.status_code == 201
            assert issued.headers["cache-control"] == "no-store"
            issued_key = issued.json()["secret"]
            generated: list[str] = []

            def colliding_then_fresh(kind: str) -> str:
                key = generate_key(kind)
                if not generated:
                    key = f"snl_{kind}_{admin_key.split('_', 3)[2]}_{key.split('_', 3)[3]}"
                generated.append(key)
                return key

            with monkeypatch.context() as patcher:
                patcher.setattr(identity_admin, "generate_key", colliding_then_fresh)
                retry = client.post(
                    "/admin/v1/api-keys", json={"kind": "exec", "agent_id": str(agent_id)},
                    headers={"Authorization": f"Bearer {admin_key}"},
                )
            assert retry.status_code == 201
            assert len(generated) == 2
            assert client.post(
                "/admin/v1/users", json=body | {"tenant_id": str(UUID(int=999))},
                headers={"Authorization": f"Bearer {admin_key}"},
            ).status_code == 422
            clock = [100.0]
            monkeypatch.setattr(identity_auth, "time", SimpleNamespace(monotonic=lambda: clock[0]))
            monkeypatch.setenv("SENTINEL_KEY_CACHE_SECONDS", "5")
            identity_auth._KEY_CACHE.clear()
            assert client.post(
                "/admin/v1/users", json=body, headers={"Authorization": f"Bearer {admin_key}"}
            ).status_code == 409
            assert client.post(
                f"/admin/v1/api-keys/{admin_key_id}/revoke", headers={"Authorization": f"Bearer {admin_key}"}
            ).status_code == 200
            assert client.post(
                "/admin/v1/users", json=body, headers={"Authorization": f"Bearer {admin_key}"}
            ).status_code == 409
            clock[0] += 6
            assert client.post(
                "/admin/v1/users", json=body, headers={"Authorization": f"Bearer {admin_key}"}
            ).status_code == 401

            async def disable_owner() -> None:
                connection = await asyncpg.connect(database_url, timeout=5)
                try:
                    await connection.execute("UPDATE human_users SET status = 'disabled' WHERE id = $1", user_id)
                finally:
                    await connection.close()

            asyncio.run(disable_owner())
            assert client.post(
                "/admin/v1/users", json=body, headers={"Authorization": f"Bearer {exec_key}"}
            ).status_code == 401
            statuses = [client.post("/admin/v1/users", json=body).status_code for _ in range(21)]
            assert 429 in statuses

    async def verify_persisted_values() -> None:
        connection = await asyncpg.connect(database_url, timeout=5)
        try:
            assert await connection.fetchval(
                "SELECT tenant_id FROM human_users WHERE subject = 'new@example.test'"
            ) == tenant_id
            stored_digest = await connection.fetchval(
                "SELECT digest FROM api_keys WHERE prefix = $1", issued_key.split("_", 3)[2]
            )
            assert stored_digest == digest_key(issued_key, pepper)
            assert issued_key.encode() not in stored_digest
        finally:
            await connection.close()

    asyncio.run(verify_persisted_values())


def test_identity_migration_round_trip_revokes_old_grants(database_url: str) -> None:
    env = os.environ | {"MIGRATION_DATABASE_URL": database_url.replace("postgresql://", "postgresql+asyncpg://", 1)}
    subprocess.run([sys.executable, "-m", "alembic", "downgrade", "0002"], env=env, check=True, timeout=60)

    async def verify_downgrade() -> None:
        connection = await asyncpg.connect(database_url, timeout=5)
        try:
            assert not await connection.fetchval("SELECT has_table_privilege('sentinel_app', 'organizations', 'SELECT')")
        finally:
            await connection.close()

    asyncio.run(verify_downgrade())
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], env=env, check=True, timeout=60)
