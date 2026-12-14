"""Local bootstrap commands; credentials are returned once to the operator."""

import asyncio
import os
from uuid import uuid4

import asyncpg
import typer

from sentinel.identity.keys import digest_key, generate_key

app = typer.Typer()


@app.callback()
def cli() -> None:
    """Sentinel operator commands."""


async def bootstrap(
    database_url: str, pepper: bytes, organization: str, subject: str, *, require_empty: bool = True
) -> str:
    """Create an organization, human administrator and admin key atomically."""
    connection = await asyncpg.connect(database_url, timeout=5, command_timeout=5)
    try:
        async with connection.transaction():
            await connection.execute("SELECT pg_advisory_xact_lock(1936027244)")
            if require_empty and await connection.fetchval("SELECT EXISTS (SELECT 1 FROM organizations)"):
                raise ValueError("Bootstrap requires an empty installation")
            tenant_id, user_id, key_id = uuid4(), uuid4(), uuid4()
            key = generate_key("admin")
            prefix = key.split("_", 3)[2]
            await connection.execute(
                "INSERT INTO organizations (id, name, status) VALUES ($1, $2, 'active')", tenant_id, organization
            )
            await connection.execute(
                "INSERT INTO human_users (id, tenant_id, subject, display_name, status) "
                "VALUES ($1, $2, $3, $3, 'active')", user_id, tenant_id, subject,
            )
            await connection.execute(
                "INSERT INTO human_roles (tenant_id, user_id, role, granted_by) VALUES ($1, $2, 'admin', $2)",
                tenant_id, user_id,
            )
            await connection.execute(
                "INSERT INTO api_keys (id, tenant_id, kind, user_id, prefix, digest, created_by) "
                "VALUES ($1, $2, 'admin', $3, $4, $5, $3)",
                key_id, tenant_id, user_id, prefix, digest_key(key, pepper),
            )
        return key
    finally:
        await connection.close(timeout=2)


def _create_organization(organization: str, subject: str, *, require_empty: bool) -> None:
    url = os.getenv("BOOTSTRAP_DATABASE_URL", "")
    pepper = os.getenv("SENTINEL_KEY_PEPPER", "").encode("utf-8")
    if not url or len(pepper) < 32 or not organization.strip() or not subject.strip():
        raise typer.BadParameter("Bootstrap URL, organization, subject and a pepper of at least 32 bytes are required")
    try:
        key = asyncio.run(bootstrap(url, pepper, organization, subject, require_empty=require_empty))
    except (asyncpg.PostgresError, OSError, TimeoutError, ValueError):
        typer.echo("Organization setup failed; check the database and bootstrap settings.", err=True)
        raise typer.Exit(1) from None
    typer.echo(f"Save this admin key now; it cannot be retrieved later: {key}")


@app.command()
def init(organization: str, subject: str) -> None:
    """Create the first administrator in an empty installation."""
    _create_organization(organization, subject, require_empty=True)


@app.command("add-org")
def add_org(organization: str, subject: str) -> None:
    """Create another organization using the privileged operator connection."""
    _create_organization(organization, subject, require_empty=False)


if __name__ == "__main__":
    app()
