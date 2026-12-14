"""Tenant-scoped database transactions for authenticated principals."""

import asyncio
import os
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager, suppress

import asyncpg
from fastapi import HTTPException

from sentinel.identity.auth import Principal


@asynccontextmanager
async def tenant_transaction(principal: Principal) -> AsyncGenerator[asyncpg.Connection]:
    """Set the authenticated tenant locally for the duration of one transaction."""
    url = os.getenv("DATABASE_URL")
    if not url:
        raise HTTPException(503, "Database unavailable")
    connection = None
    try:
        async with asyncio.timeout(5):
            connection = await asyncpg.connect(url)
            role = await connection.fetchrow(
                "SELECT current_user AS name, r.rolsuper, r.rolbypassrls "
                "FROM pg_roles r WHERE r.rolname = current_user"
            )
            if role is None or role["name"] != "sentinel_app" or role["rolsuper"] or role["rolbypassrls"]:
                raise HTTPException(503, "Database unavailable")
            async with connection.transaction():
                await connection.execute("SELECT set_config('app.tenant_id', $1, true)", str(principal.tenant_id))
                yield connection
    except (asyncpg.PostgresConnectionError, OSError, TimeoutError):
        raise HTTPException(503, "Database unavailable") from None
    finally:
        if connection is not None:
            with suppress(asyncpg.PostgresError, OSError, TimeoutError):
                await connection.close(timeout=2)
