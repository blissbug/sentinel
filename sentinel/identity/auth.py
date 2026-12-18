"""Authenticate API keys before establishing tenant-scoped database access."""

import asyncio
import hashlib
import os
import re
import time
from collections.abc import AsyncIterator
from contextlib import suppress
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

import asyncpg
import redis.asyncio as redis
import structlog
from fastapi import Header, HTTPException, Request
from redis.exceptions import RedisError

from sentinel.identity.keys import verify_key
from sentinel.metrics import AUTH_FAILURES
from sentinel.redis_keys import auth_failures

_KEY = re.compile(r"snl_(exec|admin)_([A-Za-z0-9]{12})_[A-Za-z0-9_-]{43}=")
_DUMMY_DIGEST = bytes(32)
_FAILURE_LIMIT = 20
_FAILURE_WINDOW = 60
_KEY_CACHE: dict[tuple[str, str], tuple[float, asyncpg.Record]] = {}
_RECORD_FAILURE = """
local n = redis.call('INCR', KEYS[1])
if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return n
"""


@dataclass(frozen=True)
class Principal:
    tenant_id: UUID
    key_id: UUID
    kind: str
    agent_id: UUID | None
    user_id: UUID | None
    roles: tuple[str, ...]


current_principal: ContextVar[Principal | None] = ContextVar("principal", default=None)


async def authenticate(request: Request, authorization: str | None = Header(default=None)) -> AsyncIterator[Principal]:
    """Authenticate a key, then bind its principal for this request only."""
    database_url = os.getenv("DATABASE_URL")
    redis_url = os.getenv("REDIS_URL")
    pepper = os.getenv("SENTINEL_KEY_PEPPER", "").encode("utf-8")
    if not database_url or not redis_url or len(pepper) < 32:
        raise HTTPException(503, "Authentication unavailable")

    address = request.client.host if request.client else "unknown"
    throttle_key = auth_failures(address)
    if "x-tenant-id" in request.headers:
        structlog.get_logger(__name__).warning("Ignored client-supplied tenant header")
    client = None
    connection = None
    try:
        client = redis.from_url(redis_url)
        async with asyncio.timeout(5):
            if int(await client.get(throttle_key) or 0) >= _FAILURE_LIMIT:
                raise HTTPException(429, "Authentication rate limit exceeded")

            raw_key = authorization[7:] if authorization and authorization.startswith("Bearer ") else ""
            match = _KEY.fullmatch(raw_key)
            connection = await asyncpg.connect(database_url)
            role = await connection.fetchrow(
                "SELECT current_user AS name, r.rolsuper, r.rolbypassrls "
                "FROM pg_roles r WHERE r.rolname = current_user"
            )
            if role is None or role["name"] != "sentinel_app" or role["rolsuper"] or role["rolbypassrls"]:
                raise HTTPException(503, "Authentication unavailable")
            try:
                ttl = float(os.getenv("SENTINEL_KEY_CACHE_SECONDS", "5"))
            except ValueError:
                raise HTTPException(503, "Authentication unavailable") from None
            if not 0 <= ttl <= 5:
                raise HTTPException(503, "Authentication unavailable")
            cache_key = (hashlib.sha256(database_url.encode()).hexdigest(), match[2] if match else "")
            cached = _KEY_CACHE.get(cache_key)
            record = cached[1] if ttl and cached and time.monotonic() - cached[0] < ttl else None
            if record is None:
                record = await connection.fetchrow("SELECT * FROM auth.lookup_key($1)", match[2] if match else "")
                if record is not None and ttl:
                    if len(_KEY_CACHE) >= 4096:
                        _KEY_CACHE.clear()
                    _KEY_CACHE[cache_key] = (time.monotonic(), record)
            candidate_digest = record["digest"] if record else _DUMMY_DIGEST
            valid = verify_key(raw_key, pepper, candidate_digest)
            now = datetime.now(UTC)
            if (
                not match or not record or not valid or record["kind"] != match[1]
                or record["revoked_at"] is not None
                or (record["expires_at"] is not None and record["expires_at"] <= now)
            ):
                AUTH_FAILURES.inc()
                await client.eval(_RECORD_FAILURE, 1, throttle_key, _FAILURE_WINDOW)
                raise HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"})

            async with connection.transaction():
                await connection.execute("SELECT set_config('app.tenant_id', $1, true)", str(record["tenant_id"]))
                tenant_active = await connection.fetchval(
                    "SELECT status = 'active' FROM organizations WHERE id = $1", record["tenant_id"]
                )
                if record["kind"] == "admin":
                    active = await connection.fetchval(
                        "SELECT status = 'active' FROM human_users WHERE tenant_id = $1 AND id = $2",
                        record["tenant_id"], record["user_id"],
                    )
                    role_rows = await connection.fetch(
                        "SELECT role FROM human_roles WHERE tenant_id = $1 AND user_id = $2",
                        record["tenant_id"], record["user_id"],
                    )
                    roles = tuple(row["role"] for row in role_rows)
                else:
                    agent = await connection.fetchrow(
                        "SELECT a.status = 'active' AND u.status = 'active' AS active, a.roles FROM agents a "
                        "JOIN human_users u ON (u.tenant_id, u.id) = (a.tenant_id, a.owner_user_id) "
                        "WHERE a.tenant_id = $1 AND a.id = $2",
                        record["tenant_id"], record["agent_id"],
                    )
                    active = agent is not None and agent["active"]
                    roles = tuple(agent["roles"]) if agent else ()
                if not tenant_active or not active or (record["kind"] == "admin" and not roles):
                    AUTH_FAILURES.inc()
                    await client.eval(_RECORD_FAILURE, 1, throttle_key, _FAILURE_WINDOW)
                    raise HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"})
                principal = Principal(
                    record["tenant_id"], record["key_id"], record["kind"],
                    record["agent_id"], record["user_id"], roles,
                )
    except (asyncpg.PostgresError, RedisError, OSError, TimeoutError, ValueError):
        raise HTTPException(503, "Authentication unavailable") from None
    finally:
        if connection is not None:
            with suppress(asyncpg.PostgresError, OSError, TimeoutError):
                await connection.close(timeout=2)
        if client is not None:
            with suppress(RedisError, OSError, TimeoutError):
                async with asyncio.timeout(2):
                    await client.aclose()

    token = current_principal.set(principal)
    try:
        yield principal
    finally:
        current_principal.reset(token)


def require_admin(principal: Principal) -> Principal:
    """Allow only a human admin key with the admin role."""
    if principal.kind != "admin" or "admin" not in principal.roles:
        raise HTTPException(403, "Forbidden")
    return principal


def require_exec(principal: Principal) -> Principal:
    """Allow only an agent execution key."""
    if principal.kind != "exec":
        raise HTTPException(403, "Forbidden")
    return principal
