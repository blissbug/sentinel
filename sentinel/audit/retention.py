"""Remove expired audit records using the separately authorized worker role."""

import asyncio
import os
from contextlib import suppress

import asyncpg


async def purge_expired_audit(database_url: str) -> None:
    """Delete records older than 90 days, or raise without masking a failure.

    The URL must authenticate as the restricted, non-bypass sentinel_worker.
    Database RLS independently enforces the same age boundary. Callers must
    schedule this operation outside the API process and handle failures.
    """
    connection = None
    try:
        async with asyncio.timeout(30):
            connection = await asyncpg.connect(database_url, timeout=5)
            role = await connection.fetchrow(
                "SELECT current_user AS name, r.rolsuper, r.rolbypassrls "
                "FROM pg_roles r WHERE r.rolname = current_user"
            )
            if role is None or role["name"] != "sentinel_worker" or role["rolsuper"] or role["rolbypassrls"]:
                raise RuntimeError("invalid audit retention role")
            await connection.execute("DELETE FROM audit_events WHERE created_at < now() - interval '90 days'")
    finally:
        if connection is not None:
            with suppress(asyncpg.PostgresError, OSError, TimeoutError):
                await connection.close(timeout=2)


async def run_retention_worker(database_url: str) -> None:
    """Run retention daily in a separate process; propagate failures to the supervisor."""
    while True:
        await purge_expired_audit(database_url)
        await asyncio.sleep(24 * 60 * 60)


def main() -> None:
    """Start with dedicated worker credentials without exposing errors or URLs."""
    database_url = os.environ.get("AUDIT_WORKER_DATABASE_URL")
    if not database_url:
        raise SystemExit("Audit worker database configuration is required")
    try:
        asyncio.run(run_retention_worker(database_url))
    except Exception:  # noqa: BLE001 - database errors may include connection secrets
        raise SystemExit("Audit retention worker failed") from None


if __name__ == "__main__":
    main()
