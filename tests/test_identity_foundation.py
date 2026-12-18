"""Exercise the first M1 migration against an isolated PostgreSQL instance."""

import asyncio
import os
import subprocess
import sys
import time
from contextlib import asynccontextmanager, contextmanager
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Annotated
from uuid import UUID, uuid4

import asyncpg
import httpx
import pytest
import redis
from fastapi import Depends
from fastapi.testclient import TestClient
from testcontainers.core.container import DockerContainer
from typer.testing import CliRunner

from sentinel.app import create_app
from sentinel.audit import api as audit_api
from sentinel.audit import batch as audit_batch
from sentinel.audit.batch import AuditEntry
from sentinel.audit.queue import AuditQueue
from sentinel.audit.reader import list_audit_events
from sentinel.audit.worker import AuditWorker
from sentinel.audit.writer import AuditConflict, write_audit_event
from sentinel.cli import app as cli_app
from sentinel.identity import admin as identity_admin
from sentinel.identity import auth as identity_auth
from sentinel.identity.auth import Principal
from sentinel.identity.keys import digest_key, generate_key


@contextmanager
def _disposable_database():  # type: ignore[no-untyped-def]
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


@pytest.fixture(scope="module")
def database_url():  # type: ignore[no-untyped-def]
    with _disposable_database() as url:
        yield url


@pytest.fixture
def empty_database_url():  # type: ignore[no-untyped-def]
    with _disposable_database() as url:
        yield url


@pytest.mark.asyncio
@pytest.mark.inv
async def test_audit_events_tenant_isolation_and_append_only(database_url: str) -> None:
    connection = await asyncpg.connect(database_url, timeout=5)
    tenant_a, tenant_b, event_id = uuid4(), uuid4(), uuid4()
    principal = Principal(tenant_a, uuid4(), "admin", None, uuid4(), ("admin",))
    try:
        table = await connection.fetchrow(
            "SELECT c.relrowsecurity, c.relforcerowsecurity, pg_get_userbyid(c.relowner) AS owner "
            "FROM pg_class c WHERE c.oid = 'public.audit_events'::regclass"
        )
        assert table is not None
        assert table["relrowsecurity"] and table["relforcerowsecurity"]
        assert table["owner"] == "sentinel_migrator"
        payload_type = await connection.fetchval(
            "SELECT data_type FROM information_schema.columns "
            "WHERE table_schema = 'public' AND table_name = 'audit_events' AND column_name = 'payload'"
        )
        assert payload_type == "jsonb"
        nullable = await connection.fetchval(
            "SELECT is_nullable FROM information_schema.columns "
            "WHERE table_schema = 'public' AND table_name = 'audit_events' AND column_name = 'created_at'"
        )
        assert nullable == "NO"
        index = await connection.fetchval(
            "SELECT indexdef FROM pg_indexes WHERE schemaname = 'public' "
            "AND tablename = 'audit_events' AND indexname = 'ix_audit_events_tenant_created_id'"
        )
        assert index is not None and "(tenant_id, created_at, id)" in index
        await connection.execute(
            "INSERT INTO organizations (id, name, status) VALUES ($1, $2, 'active'), ($3, $4, 'active')",
            tenant_a, str(tenant_a), tenant_b, str(tenant_b),
        )
        async with connection.transaction():
            await connection.execute("SET LOCAL ROLE sentinel_app")
            await connection.execute("SELECT set_config('app.tenant_id', $1, true)", str(tenant_a))
            await write_audit_event(connection, principal, event_id, "policy_decision", None, {"event": "deny"})
            assert await connection.fetchval("SELECT count(*) FROM audit_events WHERE id = $1", event_id) == 1
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                async with connection.transaction():
                    await connection.execute("UPDATE audit_events SET event_type = 'tool_call' WHERE id = $1", event_id)
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                async with connection.transaction():
                    await connection.execute("DELETE FROM audit_events WHERE id = $1", event_id)
        async with connection.transaction():
            await connection.execute("SET LOCAL ROLE sentinel_app")
            await connection.execute("SELECT set_config('app.tenant_id', $1, true)", str(tenant_b))
            assert await connection.fetchval("SELECT count(*) FROM audit_events WHERE id = $1", event_id) == 0
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                async with connection.transaction():
                    await write_audit_event(connection, principal, uuid4(), "tool_call", None, {})
        async with connection.transaction():
            await connection.execute("SET LOCAL ROLE sentinel_app")
            assert await connection.fetchval("SELECT count(*) FROM audit_events WHERE id = $1", event_id) == 0
    finally:
        await connection.close()


@pytest.mark.asyncio
@pytest.mark.inv
async def test_audit_retention_worker_cannot_delete_recent_events(database_url: str) -> None:
    connection = await asyncpg.connect(database_url, timeout=5)
    tenants, events = [uuid4(), uuid4()], [uuid4(), uuid4(), uuid4()]
    transaction = connection.transaction()
    await transaction.start()
    try:
        async with connection.transaction():
            await connection.execute(
                "INSERT INTO organizations (id, name, status) VALUES ($1, $2, 'active'), ($3, $4, 'active')",
                tenants[0], str(tenants[0]), tenants[1], str(tenants[1]),
            )
            for event_id, tenant, age in zip(events, [tenants[0], tenants[1], tenants[0]], [91, 91, 89], strict=True):
                await connection.execute(
                    "INSERT INTO audit_events (id, tenant_id, event_type, payload, created_at) "
                    "VALUES ($1, $2, 'policy_decision', '{}'::jsonb, now() - $3 * interval '1 day')",
                    event_id, tenant, age,
                )
            async with connection.transaction():
                await connection.execute("SET LOCAL ROLE sentinel_worker")
                visible = await connection.fetch("SELECT id FROM audit_events WHERE id = ANY($1::uuid[])", events)
                assert {row["id"] for row in visible} == set(events[:2])
                result = await connection.execute("DELETE FROM audit_events WHERE id = ANY($1::uuid[])", events)
                assert result == "DELETE 2"
            await connection.execute("RESET ROLE")
            assert await connection.fetchval("SELECT count(*) FROM audit_events WHERE id = $1", events[2]) == 1
    finally:
        await transaction.rollback()
        await connection.close()


@pytest.mark.asyncio
@pytest.mark.inv
async def test_audit_pages_preserve_ties_and_isolate_tenants(database_url: str) -> None:
    connection = await asyncpg.connect(database_url, timeout=5)
    tenant_a, tenant_b = uuid4(), uuid4()
    ids = sorted((uuid4(), uuid4(), uuid4()), reverse=True)
    stamp = datetime(2025, 1, 1, tzinfo=UTC)
    principal = Principal(tenant_a, uuid4(), "admin", None, uuid4(), ("admin",))
    try:
        await connection.execute(
            "INSERT INTO organizations (id, name, status) VALUES ($1, $2, 'active'), ($3, $4, 'active')",
            tenant_a, str(tenant_a), tenant_b, str(tenant_b),
        )
        for event_id, tenant in [(event_id, tenant_a) for event_id in ids] + [(uuid4(), tenant_b)]:
            await connection.execute(
                "INSERT INTO audit_events (id, tenant_id, event_type, payload, created_at) "
                "VALUES ($1, $2, 'policy_decision', jsonb_build_object('reasons', "
                "jsonb_build_array('EXPLICIT_DENY')), $3)", event_id, tenant, stamp,
            )
        async with connection.transaction():
            await connection.execute("SET LOCAL ROLE sentinel_app")
            await connection.execute("SELECT set_config('app.tenant_id', $1, true)", str(tenant_a))
            first = await list_audit_events(connection, principal, 2)
            assert [row["id"] for row in first] == ids[:2]
            second = await list_audit_events(connection, principal, 2, (first[-1]["created_at"], first[-1]["id"]))
            assert [row["id"] for row in second] == ids[2:]
            assert not await list_audit_events(connection, principal, 2, (second[-1]["created_at"], second[-1]["id"]))
            filtered = await list_audit_events(connection, principal, 10, reason="EXPLICIT_DENY")
            assert [row["id"] for row in filtered] == ids
            assert not await list_audit_events(connection, principal, 10, reason="MATCHING_ALLOW")
    finally:
        await connection.close()


@pytest.mark.asyncio
@pytest.mark.inv
async def test_audit_endpoint_reads_only_authenticated_tenant(
    database_url: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    connection = await asyncpg.connect(database_url, timeout=5)
    tenant_a, tenant_b = uuid4(), uuid4()
    event_a, event_b = uuid4(), uuid4()
    principal = Principal(tenant_a, uuid4(), "admin", None, uuid4(), ("admin",))
    try:
        await connection.execute(
            "INSERT INTO organizations (id, name, status) VALUES ($1, $2, 'active'), ($3, $4, 'active')",
            tenant_a, str(tenant_a), tenant_b, str(tenant_b),
        )
        for event_id, tenant in ((event_a, tenant_a), (event_b, tenant_b)):
            await connection.execute(
                "INSERT INTO audit_events (id, tenant_id, event_type, payload) "
                "VALUES ($1, $2, 'policy_decision', '{\"decision\":\"deny\"}'::jsonb)", event_id, tenant,
            )

        @asynccontextmanager
        async def transaction(current: Principal):  # type: ignore[no-untyped-def]
            async with connection.transaction():
                await connection.execute("SET LOCAL ROLE sentinel_app")
                await connection.execute("SELECT set_config('app.tenant_id', $1, true)", str(current.tenant_id))
                yield connection

        monkeypatch.setattr(audit_api, "tenant_transaction", transaction)
        app = create_app()
        app.dependency_overrides[identity_auth.authenticate] = lambda: principal
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            response = await client.get("/admin/v1/audit-events")
        assert response.status_code == 200
        assert [event["id"] for event in response.json()["events"]] == [str(event_a)]
        assert response.json()["events"][0]["payload"] == {"decision": "deny"}
    finally:
        await connection.close()


@pytest.mark.asyncio
async def test_audit_batch_rolls_back_all_events_on_database_failure(
    database_url: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    connection = await asyncpg.connect(database_url, timeout=5)
    tenant_id, duplicate_id = uuid4(), uuid4()
    principal = Principal(tenant_id, uuid4(), "admin", None, uuid4(), ("admin",))
    try:
        await connection.execute(
            "INSERT INTO organizations (id, name, status) VALUES ($1, $2, 'active')", tenant_id, str(tenant_id),
        )

        @asynccontextmanager
        async def transaction(current: Principal):  # type: ignore[no-untyped-def]
            async with connection.transaction():
                await connection.execute("SET LOCAL ROLE sentinel_app")
                await connection.execute("SELECT set_config('app.tenant_id', $1, true)", str(current.tenant_id))
                yield connection

        monkeypatch.setattr(audit_batch, "tenant_transaction", transaction)
        events = [AuditEntry(duplicate_id, "tool_call", None, {"password": "hidden"}),
                  AuditEntry(duplicate_id, "tool_call", None, {})]
        with pytest.raises(AuditConflict):
            await audit_batch.write_audit_batch(principal, events)
        assert await connection.fetchval("SELECT count(*) FROM audit_events WHERE id = $1", duplicate_id) == 0
        await audit_batch.write_audit_batch(principal, events[:1])
        stored = await connection.fetchval("SELECT payload::text FROM audit_events WHERE id = $1", duplicate_id)
        assert "hidden" not in stored and "[REDACTED]" in stored
    finally:
        await connection.close()


@pytest.mark.asyncio
@pytest.mark.inv
async def test_audit_worker_persists_and_acknowledges_for_trusted_tenant(
    database_url: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    connection = await asyncpg.connect(database_url, timeout=5)
    tenant_id, event_id = uuid4(), uuid4()
    principal = Principal(tenant_id, uuid4(), "admin", None, uuid4(), ("admin",))
    try:
        await connection.execute(
            "INSERT INTO organizations (id, name, status) VALUES ($1, $2, 'active')", tenant_id, str(tenant_id),
        )

        @asynccontextmanager
        async def transaction(current: Principal):  # type: ignore[no-untyped-def]
            async with connection.transaction():
                await connection.execute("SET LOCAL ROLE sentinel_app")
                await connection.execute("SELECT set_config('app.tenant_id', $1, true)", str(current.tenant_id))
                yield connection

        monkeypatch.setattr(audit_batch, "tenant_transaction", transaction)
        queue = AuditQueue(1)
        await queue.submit({"event_id": str(event_id), "event_type": "tool_call", "argument_hash": None,
                            "payload": {"password": "private"}}, critical=False)
        worker = AuditWorker(queue, principal, 1)
        await worker.run_once()
        await asyncio.wait_for(queue.join(), timeout=1)
        row = await connection.fetchrow("SELECT tenant_id, payload::text AS payload FROM audit_events WHERE id = $1", event_id)
        assert row is not None and row["tenant_id"] == tenant_id
        assert "private" not in row["payload"] and "[REDACTED]" in row["payload"]
        assert worker.pending is None
    finally:
        await connection.close()


@pytest.mark.asyncio
@pytest.mark.inv
async def test_audit_replay_matches_and_cross_tenant_collisions_fail(database_url: str) -> None:
    connection = await asyncpg.connect(database_url, timeout=5)
    tenant_a, tenant_b, event_id = uuid4(), uuid4(), uuid4()
    principal_a = Principal(tenant_a, uuid4(), "admin", None, uuid4(), ("admin",))
    principal_b = Principal(tenant_b, uuid4(), "admin", None, uuid4(), ("admin",))
    try:
        await connection.execute(
            "INSERT INTO organizations (id, name, status) VALUES ($1, $2, 'active'), ($3, $4, 'active')",
            tenant_a, str(tenant_a), tenant_b, str(tenant_b),
        )
        async with connection.transaction():
            await connection.execute("SET LOCAL ROLE sentinel_app")
            await connection.execute("SELECT set_config('app.tenant_id', $1, true)", str(tenant_a))
            await write_audit_event(connection, principal_a, event_id, "tool_call", None, {"result": "ok"})
            await write_audit_event(connection, principal_a, event_id, "tool_call", None, {"result": "ok"})
            with pytest.raises(AuditConflict):
                await write_audit_event(connection, principal_a, event_id, "tool_call", None, {"result": "different"})
            assert await connection.fetchval("SELECT count(*) FROM audit_events WHERE id = $1", event_id) == 1
        async with connection.transaction():
            await connection.execute("SET LOCAL ROLE sentinel_app")
            await connection.execute("SELECT set_config('app.tenant_id', $1, true)", str(tenant_b))
            with pytest.raises((AuditConflict, asyncpg.InsufficientPrivilegeError)):
                async with connection.transaction():
                    await write_audit_event(connection, principal_b, event_id, "tool_call", None, {"result": "ok"})
    finally:
        await connection.close()


def test_audit_migration_downgrade_upgrade_round_trip(database_url: str) -> None:
    env = os.environ | {"MIGRATION_DATABASE_URL": database_url.replace("postgresql://", "postgresql+asyncpg://", 1)}
    for revision in ("0004", "head"):
        command = "downgrade" if revision == "0004" else "upgrade"
        subprocess.run([sys.executable, "-m", "alembic", command, revision], env=env, check=True, timeout=60)


@pytest.mark.asyncio
async def test_FR_AUTH_02_bootstrap_creates_admin_once(
    empty_database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    database_url = empty_database_url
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
        redis_host = redis_container.get_container_host_ip()
        for _ in range(30):
            try:
                redis_client = redis.Redis(host=redis_host, port=int(redis_port), socket_connect_timeout=1)
                try:
                    if redis_client.ping():
                        break
                finally:
                    redis_client.close()
            except redis.exceptions.RedisError:
                time.sleep(1)
        else:
            pytest.fail("Redis did not become ready")
        monkeypatch.setenv("DATABASE_URL", database_url.replace("test_admin:test_password", "sentinel_app:test_app_password"))
        monkeypatch.setenv("REDIS_URL", f"redis://{redis_host}:{redis_port}/0")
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
                "/admin/v1/policies", "/admin/v1/policies/validate", "/admin/v1/policies/dry-run",
                f"/admin/v1/policies/{user_id}/activate", f"/admin/v1/policies/{user_id}/rollback",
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


@pytest.mark.asyncio
async def test_policy_versions_are_tenant_isolated_and_immutable(database_url: str) -> None:
    connection = await asyncpg.connect(database_url, timeout=5)
    tenant_a, tenant_b, user_a, set_a, set_b, version_a = (uuid4() for _ in range(6))
    try:
        for tenant in (tenant_a, tenant_b):
            await connection.execute("INSERT INTO organizations (id, name, status) VALUES ($1, $2, 'active')", tenant, str(tenant))
        await connection.execute(
            "INSERT INTO human_users (id, tenant_id, subject, display_name, status) VALUES ($1, $2, 'policy-admin', 'Admin', 'active')",
            user_a, tenant_a,
        )
        await connection.execute(
            "INSERT INTO policy_sets (id, tenant_id, name) VALUES ($1, $2, 'set-a'), ($3, $4, 'set-b')",
            set_a, tenant_a, set_b, tenant_b,
        )
        await connection.execute(
            "INSERT INTO policy_versions (id, tenant_id, policy_set_id, version, document, created_by) "
            "VALUES ($1, $2, $3, 1, '{}'::jsonb, $4)", version_a, tenant_a, set_a, user_a,
        )
        event_a = uuid4()
        await connection.execute(
            "INSERT INTO policy_events (id, tenant_id, policy_set_id, version_id, action, actor_id, document_hash, diff_hash) "
            "VALUES ($1, $2, $3, $4, 'upload', $5, 'hash', 'diff')", event_a, tenant_a, set_a, version_a, user_a,
        )
        incident_a = uuid4()
        await connection.execute(
            "INSERT INTO policy_incidents (id, tenant_id, policy_set_id, version_id, user_id, code) "
            "VALUES ($1, $2, $3, $4, $5, 'COND_ERROR')", incident_a, tenant_a, set_a, version_a, user_a,
        )
        with pytest.raises(asyncpg.RaiseError):
            await connection.execute("UPDATE policy_versions SET document = '{\"changed\": true}' WHERE id = $1", version_a)
        async with connection.transaction():
            await connection.execute("SET LOCAL ROLE sentinel_app")
            await connection.execute("SELECT set_config('app.tenant_id', $1, true)", str(tenant_b))
            assert await connection.fetchval("SELECT count(*) FROM policy_versions WHERE id = $1", version_a) == 0
            assert await connection.fetchval("SELECT count(*) FROM policy_sets WHERE id = $1", set_a) == 0
            assert await connection.fetchval("SELECT count(*) FROM policy_events WHERE id = $1", event_a) == 0
            assert await connection.fetchval("SELECT count(*) FROM policy_incidents WHERE id = $1", incident_a) == 0
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                async with connection.transaction():
                    await connection.execute(
                        "INSERT INTO policy_sets (id, tenant_id, name) VALUES ($1, $2, 'wrong')", uuid4(), tenant_a
                    )
            with pytest.raises(asyncpg.ForeignKeyViolationError):
                async with connection.transaction():
                    await connection.execute("UPDATE policy_sets SET active_version_id = $1 WHERE id = $2", version_a, set_b)
    finally:
        await connection.close(timeout=2)


def test_policy_admin_upload_activate_and_tenant_isolation(database_url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi import HTTPException

    from sentinel.identity.admin import admin_principal
    from sentinel.identity.policy_store import (
        evaluate_stored_policy,
        load_policy_version,
    )

    tenant_a, tenant_b, user_a, user_b = (uuid4() for _ in range(4))

    async def seed() -> None:
        connection = await asyncpg.connect(database_url, timeout=5)
        try:
            await connection.execute("ALTER ROLE sentinel_app PASSWORD 'test_app_password'")
            for tenant, user in ((tenant_a, user_a), (tenant_b, user_b)):
                await connection.execute("INSERT INTO organizations (id, name, status) VALUES ($1, $2, 'active')", tenant, str(tenant))
                await connection.execute(
                    "INSERT INTO human_users (id, tenant_id, subject, display_name, status) VALUES ($1, $2, 'admin', 'Admin', 'active')",
                    user, tenant,
                )
        finally:
            await connection.close()

    asyncio.run(seed())
    monkeypatch.setenv("DATABASE_URL", database_url.replace("test_admin:test_password", "sentinel_app:test_app_password"))
    principal = identity_auth.Principal(tenant_a, uuid4(), "admin", None, user_a, ("admin",))
    app = create_app()
    app.dependency_overrides[admin_principal] = lambda: principal
    source = "version: 1\nname: support\nrules: [{id: r, scope: tenant, effect: allow, tools: [read]}]\n"
    with TestClient(app) as client:
        assert client.post("/admin/v1/policies/validate", json={"source": source}).status_code == 200
        simulated = client.post("/admin/v1/policies/dry-run", json={
            "source": source, "tool": "read", "arguments": {}, "argument_schema": {"type": "object"},
        })
        assert simulated.status_code == 200
        assert simulated.json()["decision"] == "allow"
        first = client.post("/admin/v1/policies", json={"source": source})
        assert first.status_code == 201, first.text
        second = client.post("/admin/v1/policies", json={"source": source})
        assert second.status_code == 201, second.text
        assert second.json()["version"] == 2
        set_id = first.json()["policy_set_id"]
        first_id = first.json()["version_id"]
        second_id = second.json()["version_id"]
        assert client.post(f"/admin/v1/policies/{set_id}/rollback", json={"version_id": first_id}).status_code == 409
        assert client.post(f"/admin/v1/policies/{set_id}/activate", json={"version_id": second_id}).status_code == 200
        assert client.post(f"/admin/v1/policies/{set_id}/rollback", json={"version_id": first_id}).status_code == 200
        assert client.post(f"/admin/v1/policies/{set_id}/rollback", json={"version_id": second_id}).status_code == 409
        loaded = asyncio.run(load_policy_version(principal, UUID(set_id)))
        assert loaded.version_id == UUID(first_id)
        assert loaded.policy.name == "support"
        evaluated = asyncio.run(evaluate_stored_policy(principal, UUID(set_id), "read", {}, {"type": "object"}, {}))
        assert evaluated.authorization is not None
        assert evaluated.authorization.policy_version == first_id

        skip_source = """
version: 1
name: skip-test
rules:
  - {id: allow, scope: tenant, effect: allow, tools: [read]}
  - id: signal-deny
    scope: tenant
    effect: deny
    tools: [read]
    when: {signal: risk, gt: 5}
    on_unavailable: skip
    justification: approved exception
"""
        skip_upload = client.post("/admin/v1/policies", json={"source": skip_source})
        assert skip_upload.status_code == 201, skip_upload.text
        skip_set = skip_upload.json()["policy_set_id"]
        skip_version = skip_upload.json()["version_id"]
        assert client.post(f"/admin/v1/policies/{skip_set}/activate", json={"version_id": skip_version}).status_code == 200
        skipped = asyncio.run(evaluate_stored_policy(principal, UUID(skip_set), "read", {}, {"type": "object"}, {}))
        assert skipped.authorization is not None
        assert skipped.incidents == ("COND_ERROR",)

        async def verify_incident() -> None:
            connection = await asyncpg.connect(database_url, timeout=5)
            try:
                count = await connection.fetchval("SELECT count(*) FROM policy_incidents WHERE tenant_id = $1 AND version_id = $2",
                                                  tenant_a, UUID(skip_version))
                assert count == 1
            finally:
                await connection.close()

        asyncio.run(verify_incident())

        async def set_incident_permission(allow: bool) -> None:
            connection = await asyncpg.connect(database_url, timeout=5)
            try:
                statement = ("GRANT INSERT ON policy_incidents TO sentinel_app" if allow
                             else "REVOKE INSERT ON policy_incidents FROM sentinel_app")
                await connection.execute(statement)
            finally:
                await connection.close()

        asyncio.run(set_incident_permission(False))
        try:
            with pytest.raises(HTTPException) as incident_failure:
                asyncio.run(evaluate_stored_policy(principal, UUID(skip_set), "read", {}, {"type": "object"}, {}))
            assert incident_failure.value.detail == "POLICY_UNAVAILABLE"
        finally:
            asyncio.run(set_incident_permission(True))

        async def revoke_version() -> None:
            connection = await asyncpg.connect(database_url, timeout=5)
            try:
                await connection.execute("UPDATE policy_versions SET revoked_at = now() WHERE id = $1", UUID(second_id))
            finally:
                await connection.close()

        asyncio.run(revoke_version())
        assert client.post(f"/admin/v1/policies/{set_id}/activate", json={"version_id": second_id}).status_code == 409
        with pytest.raises(HTTPException) as revoked:
            asyncio.run(load_policy_version(principal, UUID(set_id), UUID(second_id)))
        assert revoked.value.detail == "POLICY_REVOKED"
        principal = identity_auth.Principal(tenant_b, uuid4(), "admin", None, user_b, ("admin",))
        assert client.post(f"/admin/v1/policies/{set_id}/activate", json={"version_id": first_id}).status_code == 404
        with pytest.raises(HTTPException) as unavailable:
            asyncio.run(load_policy_version(principal, UUID(set_id), UUID(first_id)))
        assert unavailable.value.detail == "POLICY_UNAVAILABLE"

    async def verify_audit() -> None:
        connection = await asyncpg.connect(database_url, timeout=5)
        try:
            events = await connection.fetch("SELECT action, document_hash, diff_hash FROM policy_events WHERE tenant_id = $1 AND policy_set_id = $2",
                                            tenant_a, UUID(set_id))
            assert sorted(event["action"] for event in events) == ["activate", "rollback", "upload", "upload"]
            assert len({event["document_hash"] for event in events}) == 1
            assert all(len(event["diff_hash"]) == 64 for event in events)
        finally:
            await connection.close()

    asyncio.run(verify_audit())
