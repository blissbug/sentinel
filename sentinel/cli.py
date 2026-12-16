"""Local bootstrap commands; credentials are returned once to the operator."""

import asyncio
import json
import os
from pathlib import Path
from uuid import UUID, uuid4

import asyncpg
import httpx
import typer
from pydantic import BaseModel, ConfigDict, ValidationError

from sentinel.identity.keys import digest_key, generate_key
from sentinel.policy.compiler import PolicyCompileError, compile_policy
from sentinel.policy.evaluate import PolicyPrincipal, evaluate_policy
from sentinel.policy.lint import lint_warnings
from sentinel.policy.loading import MAX_POLICY_BYTES, PolicyLoadError, load_policy

app = typer.Typer()
policy_app = typer.Typer(help="Validate and manage policy documents.")
app.add_typer(policy_app, name="policy")


@app.callback()
def cli() -> None:
    """Sentinel operator commands."""


@policy_app.command("validate")
def validate_policy(path: str) -> None:
    """Check a policy file's syntax, schema and implemented semantic checks."""
    try:
        with Path(path).open("rb") as policy_file:
            source = policy_file.read(MAX_POLICY_BYTES + 1).decode("utf-8")
        document = load_policy(source)
        compiled = compile_policy(document)
    except (OSError, UnicodeError, PolicyLoadError, PolicyCompileError):
        typer.echo("Policy validation failed.", err=True)
        raise typer.Exit(1) from None
    typer.echo(f"Policy '{compiled.name}' passed the current validation checks.")
    for warning in lint_warnings(document):
        typer.echo(f"Warning [{warning.rule_id}]: {warning.message}")


class PolicyTestInput(BaseModel):
    """Inputs for local policy testing; not an authenticated API request."""

    model_config = ConfigDict(extra="forbid", strict=True)
    tenant_id: str
    tool: str
    roles: list[str] = []
    user_id: str | None = None
    agent_id: str | None = None
    arguments: dict[str, object]
    argument_schema: dict[str, object]
    signals: dict[str, object] = {}
    resource_field: str | None = None


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")


@policy_app.command("test")
def test_policy(path: str, request_path: str) -> None:
    """Evaluate one local JSON request and print the preliminary explain trace."""
    try:
        with Path(path).open("rb") as policy_file:
            source = policy_file.read(MAX_POLICY_BYTES + 1).decode("utf-8")
        with Path(request_path).open("rb") as request_file:
            request_bytes = request_file.read(MAX_POLICY_BYTES + 1)
        if len(request_bytes) > MAX_POLICY_BYTES:
            raise ValueError("request is too large")
        data = json.loads(request_bytes, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
        request = PolicyTestInput.model_validate(data)
        policy = compile_policy(load_policy(source))
        principal = PolicyPrincipal(request.tenant_id, request.user_id, request.agent_id, tuple(request.roles))
        outcome = evaluate_policy(policy, principal, request.tool, request.arguments, request.argument_schema, request.signals,
                                  resource_field=request.resource_field)
    except (OSError, UnicodeError, ValueError, ValidationError, PolicyCompileError):
        typer.echo("Policy test failed to load input.", err=True)
        raise typer.Exit(1) from None
    typer.echo(json.dumps({"decision": outcome.decision.value, "reasons": outcome.reasons, "redact": outcome.redact,
                           "incidents": outcome.incidents,
                           "matched_rule_ids": outcome.matched_rule_ids, "policy_version": outcome.policy_version,
                           "explain": [{"rule": rule, "condition": result.value} for rule, result in outcome.explain]}))


@policy_app.command("apply")
def apply_policy(path: str) -> None:
    """Upload and activate a validated policy through the configured admin API."""
    base_url = os.getenv("SENTINEL_API_URL", "http://127.0.0.1:8080").rstrip("/")
    key = os.getenv("SENTINEL_ADMIN_KEY", "")
    if not key:
        typer.echo("SENTINEL_ADMIN_KEY is required.", err=True)
        raise typer.Exit(1)
    try:
        url = httpx.URL(base_url)
        if (url.scheme not in ("http", "https") or not url.host or url.username or url.password
                or url.query or url.fragment or url.path not in ("", "/")
                or (url.scheme == "http" and url.host not in ("localhost", "127.0.0.1", "::1"))):
            raise ValueError("API URL must use HTTPS except for local development")
        with Path(path).open("rb") as policy_file:
            source = policy_file.read(MAX_POLICY_BYTES + 1).decode("utf-8")
        compile_policy(load_policy(source))
        with httpx.Client(timeout=5, follow_redirects=False, headers={"Authorization": f"Bearer {key}"}) as client:
            upload = client.post(f"{base_url}/admin/v1/policies", json={"source": source})
            upload.raise_for_status()
            data = upload.json()
            set_id, version_id = UUID(data["policy_set_id"]), UUID(data["version_id"])
            activation = client.post(f"{base_url}/admin/v1/policies/{set_id}/activate", json={"version_id": str(version_id)})
            activation.raise_for_status()
    except (OSError, UnicodeError, ValueError, TypeError, KeyError, httpx.HTTPError, httpx.InvalidURL):
        typer.echo("Policy apply failed. If upload succeeded, its inactive version remains stored.", err=True)
        raise typer.Exit(1) from None
    typer.echo(f"Activated policy version {version_id}.")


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
