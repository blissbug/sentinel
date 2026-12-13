"""Dependency probes used by the readiness endpoint."""

import asyncio
import os

import asyncpg
import redis.asyncio as redis
from redis.exceptions import RedisError


async def check_postgres() -> bool:
    """Check PostgreSQL with DATABASE_URL, closing the connection afterward."""
    url = os.getenv("DATABASE_URL")
    if not url:
        return False

    try:
        async with asyncio.timeout(2):
            conn = await asyncpg.connect(dsn=url)
            try:
                return bool(await conn.fetchval("SELECT 1") == 1)
            finally:
                await conn.close()
    except (asyncpg.PostgresError, OSError, ValueError, TimeoutError):
        return False


async def check_redis() -> bool:
    """Check Redis with REDIS_URL, closing the client afterward."""
    url = os.getenv("REDIS_URL")
    if not url:
        return False

    try:
        async with asyncio.timeout(2):
            client = redis.from_url(url)
            try:
                return bool(await client.ping())
            finally:
                await client.aclose()
    except (RedisError, OSError, ValueError, TimeoutError):
        return False
