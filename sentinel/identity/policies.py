"""Tenant-scoped policy upload and version activation endpoints."""

import difflib
import hashlib
import json
from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from sentinel.audit.metrics import observe_policy_decision
from sentinel.audit.producer import enqueue_policy_decision
from sentinel.db.session import tenant_transaction
from sentinel.identity.admin import Admin
from sentinel.metrics import POLICY_EVALUATION_DURATION
from sentinel.policy.compiler import PolicyCompileError, compile_policy
from sentinel.policy.evaluate import PolicyPrincipal, evaluate_policy
from sentinel.policy.lint import lint_warnings
from sentinel.policy.loading import PolicyLoadError, load_policy
from sentinel.policy.schema import PolicyDocument

router = APIRouter(prefix="/admin/v1/policies")


class PolicyInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str = Field(min_length=1, max_length=256 * 1024)


class ActivationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version_id: UUID


class DryRunInput(PolicyInput):
    tool: str = Field(min_length=1, max_length=512)
    roles: list[str] = Field(default_factory=list, max_length=100)
    arguments: dict[str, object]
    argument_schema: dict[str, object]
    signals: dict[str, object] = Field(default_factory=dict)
    resource_field: str | None = None


def _validated(source: str) -> tuple[str, str]:
    try:
        policy = load_policy(source)
        compile_policy(policy)
        document = policy.model_dump_json()
    except (PolicyLoadError, PolicyCompileError, ValueError):
        raise HTTPException(422, "Policy validation failed") from None
    return policy.name, document


def _document_hash(document: str) -> str:
    normalized = json.dumps(json.loads(document), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _diff_hash(before: str | None, after: str) -> str:
    previous = "" if before is None else json.dumps(json.loads(before), sort_keys=True, indent=2, ensure_ascii=False)
    current = json.dumps(json.loads(after), sort_keys=True, indent=2, ensure_ascii=False)
    diff = "".join(difflib.unified_diff(previous.splitlines(keepends=True), current.splitlines(keepends=True)))
    return hashlib.sha256(diff.encode("utf-8")).hexdigest()


@router.post("/validate")
async def validate_policy(data: PolicyInput, principal: Admin) -> dict[str, object]:
    """Validate without storing or activating a policy."""
    name, document = _validated(data.source)
    warnings = lint_warnings(PolicyDocument.model_validate_json(document))
    return {"name": name, "status": "valid", "warnings": [
        {"rule": issue.rule_id, "message": issue.message} for issue in warnings
    ]}


@router.post("/dry-run")
async def dry_run_policy(data: DryRunInput, principal: Admin, request: Request) -> dict[str, object]:
    """Simulate a policy using the authenticated tenant and supplied test inputs."""
    _validated(data.source)
    policy = compile_policy(load_policy(data.source))
    simulated = PolicyPrincipal(str(principal.tenant_id), str(principal.user_id), roles=tuple(data.roles))
    with POLICY_EVALUATION_DURATION.time():
        outcome = evaluate_policy(policy, simulated, data.tool, data.arguments, data.argument_schema, data.signals,
                                  resource_field=data.resource_field)
    try:
        await enqueue_policy_decision(request.app.state.audit_runtime, principal, outcome)
        observe_policy_decision(outcome)
    except (RuntimeError, ValueError):
        raise HTTPException(503, "Audit unavailable") from None
    return {"decision": outcome.decision.value, "reasons": outcome.reasons, "redact": outcome.redact,
            "incidents": outcome.incidents,
            "matched_rule_ids": outcome.matched_rule_ids, "policy_version": outcome.policy_version,
            "explain": [{"rule": rule, "condition": result.value} for rule, result in outcome.explain]}


@router.post("", status_code=201)
async def upload_policy(data: PolicyInput, principal: Admin) -> dict[str, str | int]:
    """Create an immutable version, without activating it."""
    name, document = _validated(data.source)
    if principal.user_id is None:
        raise HTTPException(403, "Forbidden")
    set_id, version_id = uuid4(), uuid4()
    digest = _document_hash(document)
    async with tenant_transaction(principal) as connection:
        await connection.execute(
            "INSERT INTO policy_sets (id, tenant_id, name) VALUES ($1, $2, $3) "
            "ON CONFLICT (tenant_id, name) DO NOTHING", set_id, principal.tenant_id, name,
        )
        set_id = await connection.fetchval(
            "SELECT id FROM policy_sets WHERE tenant_id = $1 AND name = $2 FOR UPDATE", principal.tenant_id, name,
        )
        version = await connection.fetchval(
            "SELECT COALESCE(MAX(version), 0) + 1 FROM policy_versions WHERE tenant_id = $1 AND policy_set_id = $2",
            principal.tenant_id, set_id,
        )
        previous = await connection.fetchval(
            "SELECT document::text FROM policy_versions WHERE tenant_id = $1 AND policy_set_id = $2 "
            "ORDER BY version DESC LIMIT 1", principal.tenant_id, set_id,
        )
        await connection.execute(
            "INSERT INTO policy_versions (id, tenant_id, policy_set_id, version, document, created_by) "
            "VALUES ($1, $2, $3, $4, $5::jsonb, $6)",
            version_id, principal.tenant_id, set_id, version, document, principal.user_id,
        )
        await connection.execute(
            "INSERT INTO policy_events (id, tenant_id, policy_set_id, version_id, action, actor_id, document_hash, diff_hash) "
            "VALUES ($1, $2, $3, $4, 'upload', $5, $6, $7)",
            uuid4(), principal.tenant_id, set_id, version_id, principal.user_id, digest, _diff_hash(previous, document),
        )
    return {"policy_set_id": str(set_id), "version_id": str(version_id), "version": version}


async def _activate(set_id: UUID, version_id: UUID, principal: Admin, action: str) -> dict[str, str]:
    if principal.user_id is None:
        raise HTTPException(403, "Forbidden")
    async with tenant_transaction(principal) as connection:
        policy_set = await connection.fetchrow(
            "SELECT id, active_version_id FROM policy_sets WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
            principal.tenant_id, set_id,
        )
        if policy_set is None:
            raise HTTPException(404, "Policy set not found")
        version = await connection.fetchrow(
            "SELECT document::text AS document, version, revoked_at FROM policy_versions "
            "WHERE tenant_id = $1 AND policy_set_id = $2 AND id = $3 FOR UPDATE",
            principal.tenant_id, set_id, version_id,
        )
        if version is None:
            raise HTTPException(404, "Policy version not found")
        if version["revoked_at"] is not None:
            raise HTTPException(409, "Policy version revoked")
        previous = None
        if policy_set["active_version_id"] is not None:
            previous = await connection.fetchval(
                "SELECT document::text FROM policy_versions WHERE tenant_id = $1 AND policy_set_id = $2 AND id = $3",
                principal.tenant_id, set_id, policy_set["active_version_id"],
            )
        if action == "rollback":
            current_id = policy_set["active_version_id"]
            if current_id is None:
                raise HTTPException(409, "No active policy version")
            current = await connection.fetchval(
                "SELECT version FROM policy_versions WHERE tenant_id = $1 AND policy_set_id = $2 AND id = $3",
                principal.tenant_id, set_id, current_id,
            )
            if current is None or version["version"] >= current:
                raise HTTPException(409, "Rollback requires an older version")
        await connection.execute(
            "UPDATE policy_sets SET active_version_id = $1 WHERE tenant_id = $2 AND id = $3",
            version_id, principal.tenant_id, set_id,
        )
        digest = _document_hash(version["document"])
        await connection.execute(
            "INSERT INTO policy_events (id, tenant_id, policy_set_id, version_id, action, actor_id, document_hash, diff_hash) "
            "VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            uuid4(), principal.tenant_id, set_id, version_id, action, principal.user_id, digest,
            _diff_hash(previous, version["document"]),
        )
    return {"policy_set_id": str(set_id), "active_version_id": str(version_id)}


@router.post("/{set_id}/activate")
async def activate_policy(set_id: UUID, data: ActivationInput, principal: Admin) -> dict[str, str]:
    return await _activate(set_id, data.version_id, principal, "activate")


@router.post("/{set_id}/rollback")
async def rollback_policy(set_id: UUID, data: ActivationInput, principal: Admin) -> dict[str, str]:
    return await _activate(set_id, data.version_id, principal, "rollback")
