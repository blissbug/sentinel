"""Load tenant-scoped active or pinned policy versions without stale fallback."""

import copy
from collections.abc import Mapping
from dataclasses import dataclass
from uuid import UUID, uuid4

import asyncpg
from fastapi import HTTPException
from pydantic import ValidationError

from sentinel.db.session import tenant_transaction
from sentinel.identity.auth import Principal
from sentinel.policy.arguments import (
    ArgumentsInvalid,
    canonicalize_arguments,
    parse_arguments,
)
from sentinel.policy.combine import Decision
from sentinel.policy.compiler import CompiledPolicy, PolicyCompileError, compile_policy
from sentinel.policy.evaluate import (
    PolicyOutcome,
    PolicyPrincipal,
    _evaluate_policy,
    evaluate_policy,
)
from sentinel.policy.schema import PolicyDocument


@dataclass(frozen=True, slots=True)
class LoadedPolicy:
    """A compiled policy together with the exact version it came from."""

    version_id: UUID
    policy: CompiledPolicy


async def load_policy_version(principal: Principal, set_id: UUID, version_id: UUID | None = None) -> LoadedPolicy:
    """Load the active or requested pinned version, rejecting missing or revoked versions.

    This is a database-time check, not the per-call Redis revocation hook
    required for governed execution in the later governance milestone.
    """
    async with tenant_transaction(principal) as connection:
        if version_id is None:
            version_id = await connection.fetchval(
                "SELECT active_version_id FROM policy_sets WHERE tenant_id = $1 AND id = $2",
                principal.tenant_id, set_id,
            )
        if version_id is None:
            raise HTTPException(503, "POLICY_UNAVAILABLE")
        row = await connection.fetchrow(
            "SELECT document::text AS document, revoked_at FROM policy_versions "
            "WHERE tenant_id = $1 AND policy_set_id = $2 AND id = $3",
            principal.tenant_id, set_id, version_id,
        )
        if row is None:
            raise HTTPException(503, "POLICY_UNAVAILABLE")
        if row["revoked_at"] is not None:
            raise HTTPException(503, "POLICY_REVOKED")
        try:
            compiled = compile_policy(PolicyDocument.model_validate_json(row["document"]))
        except (ValidationError, PolicyCompileError, ValueError):
            raise HTTPException(503, "POLICY_UNAVAILABLE") from None
        return LoadedPolicy(version_id, compiled)


async def evaluate_stored_policy(
    principal: Principal,
    set_id: UUID,
    tool: str,
    arguments: Mapping[str, object],
    argument_schema: Mapping[str, object],
    signals: Mapping[str, object],
    *,
    version_id: UUID | None = None,
    resource_field: str | None = None,
) -> PolicyOutcome:
    """Evaluate a tenant-loaded version and persist incidents before issuing a capability.

    Forwarding still requires the later per-call revocation and obligation checks.
    """
    loaded = await load_policy_version(principal, set_id, version_id)
    policy_principal = PolicyPrincipal(
        str(principal.tenant_id), str(principal.user_id) if principal.user_id else None,
        str(principal.agent_id) if principal.agent_id else None, principal.roles,
    )
    try:
        arguments_copy = parse_arguments(canonicalize_arguments(arguments))
        signals_copy = copy.deepcopy(dict(signals))
        schema_copy = copy.deepcopy(dict(argument_schema))
    except (ArgumentsInvalid, TypeError, ValueError, RecursionError):
        return PolicyOutcome(Decision.DENY, ("ARGS_INVALID",), policy_version=str(loaded.version_id))
    outcome = evaluate_policy(loaded.policy, policy_principal, tool, arguments_copy, schema_copy, signals_copy,
                              resource_field=resource_field, policy_version=str(loaded.version_id))
    if not outcome.incidents:
        return outcome
    if (principal.user_id is None) == (principal.agent_id is None):
        raise HTTPException(503, "POLICY_UNAVAILABLE")
    try:
        async with tenant_transaction(principal) as connection:
            row = await connection.fetchrow(
                "SELECT revoked_at FROM policy_versions WHERE tenant_id = $1 AND policy_set_id = $2 AND id = $3 FOR SHARE",
                principal.tenant_id, set_id, loaded.version_id,
            )
            if row is None or row["revoked_at"] is not None:
                raise HTTPException(503, "POLICY_REVOKED")
            await connection.execute(
                "INSERT INTO policy_incidents (id, tenant_id, policy_set_id, version_id, user_id, agent_id, code) "
                "VALUES ($1, $2, $3, $4, $5, $6, 'COND_ERROR')",
                uuid4(), principal.tenant_id, set_id, loaded.version_id, principal.user_id, principal.agent_id,
            )
    except asyncpg.PostgresError:
        raise HTTPException(503, "POLICY_UNAVAILABLE") from None
    if outcome.decision is not Decision.ALLOW:
        return outcome
    return _evaluate_policy(loaded.policy, policy_principal, tool, arguments_copy, schema_copy, signals_copy,
                            resource_field=resource_field, policy_version=str(loaded.version_id), incident_recorded=True)
