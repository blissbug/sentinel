"""Administrative endpoints for tenant-scoped identities."""

import os
from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

import asyncpg
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator

from sentinel.db.session import tenant_transaction
from sentinel.identity.auth import Principal, authenticate, require_admin
from sentinel.identity.keys import digest_key, generate_key

router = APIRouter(prefix="/admin/v1")


async def admin_principal(principal: Annotated[Principal, Depends(authenticate)]) -> Principal:
    return require_admin(principal)


Admin = Annotated[Principal, Depends(admin_principal)]


class UserInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    subject: str = Field(min_length=1, max_length=320)
    display_name: str = Field(min_length=1, max_length=200)


class RoleInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Literal["admin", "approver", "auditor"]


class AgentInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=200)
    owner_user_id: UUID
    roles: list[Annotated[str, Field(min_length=1, max_length=100)]] = Field(default_factory=list, max_length=100)


class KeyInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["exec", "admin"]
    agent_id: UUID | None = None
    user_id: UUID | None = None
    expires_at: datetime | None = None

    @field_validator("expires_at")
    @classmethod
    def expiry_must_be_future(cls, value: datetime | None) -> datetime | None:
        if value is not None and (value.utcoffset() is None or value <= datetime.now(UTC)):
            raise ValueError("expiry must be a future timezone-aware timestamp")
        return value


@router.post("/users", status_code=201)
async def create_user(data: UserInput, principal: Admin) -> dict[str, UUID]:
    user_id = uuid4()
    try:
        async with tenant_transaction(principal) as connection:
            await connection.execute(
                "INSERT INTO human_users (id, tenant_id, subject, display_name, status) "
                "VALUES ($1, $2, $3, $4, 'active')",
                user_id, principal.tenant_id, data.subject, data.display_name,
            )
    except asyncpg.UniqueViolationError:
        raise HTTPException(409, "User already exists") from None
    return {"id": user_id}


@router.post("/users/{user_id}/roles", status_code=201)
async def grant_role(user_id: UUID, data: RoleInput, principal: Admin) -> dict[str, str]:
    try:
        async with tenant_transaction(principal) as connection:
            await connection.execute(
                "INSERT INTO human_roles (tenant_id, user_id, role, granted_by) VALUES ($1, $2, $3, $4)",
                principal.tenant_id, user_id, data.role, principal.user_id,
            )
    except (asyncpg.UniqueViolationError, asyncpg.ForeignKeyViolationError):
        raise HTTPException(409, "Role or user invalid") from None
    return {"role": data.role}


@router.post("/agents", status_code=201)
async def create_agent(data: AgentInput, principal: Admin) -> dict[str, UUID]:
    agent_id = uuid4()
    try:
        async with tenant_transaction(principal) as connection:
            await connection.execute(
                "INSERT INTO agents (id, tenant_id, name, roles, owner_user_id) VALUES ($1, $2, $3, $4, $5)",
                agent_id, principal.tenant_id, data.name, data.roles, data.owner_user_id,
            )
    except (asyncpg.UniqueViolationError, asyncpg.ForeignKeyViolationError):
        raise HTTPException(409, "Agent or owner invalid") from None
    return {"id": agent_id}


@router.post("/api-keys", status_code=201)
async def create_key(data: KeyInput, principal: Admin, response: Response) -> dict[str, str]:
    if (data.kind == "exec" and (data.agent_id is None or data.user_id is not None)) or (
        data.kind == "admin" and (data.user_id is None or data.agent_id is not None)
    ):
        raise HTTPException(422, "Key must belong to the specified principal kind")
    pepper = os.getenv("SENTINEL_KEY_PEPPER", "").encode("utf-8")
    if len(pepper) < 32:
        raise HTTPException(503, "Authentication unavailable")
    for _ in range(3):
        key = generate_key(data.kind)
        prefix = key.split("_", 3)[2]
        key_id = uuid4()
        try:
            async with tenant_transaction(principal) as connection:
                await connection.execute(
                    "INSERT INTO api_keys (id, tenant_id, kind, agent_id, user_id, prefix, digest, expires_at, created_by) "
                    "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
                    key_id, principal.tenant_id, data.kind, data.agent_id, data.user_id,
                    prefix, digest_key(key, pepper), data.expires_at, principal.user_id,
                )
        except asyncpg.UniqueViolationError:
            continue
        except asyncpg.ForeignKeyViolationError:
            raise HTTPException(409, "Key owner invalid") from None
        response.headers["Cache-Control"] = "no-store"
        return {"id": str(key_id), "prefix": prefix, "secret": key}
    raise HTTPException(503, "Unable to issue key")


@router.post("/api-keys/{key_id}/revoke")
async def revoke_key(key_id: UUID, principal: Admin) -> dict[str, str]:
    async with tenant_transaction(principal) as connection:
        result = await connection.execute(
            "UPDATE api_keys SET revoked_at = COALESCE(revoked_at, now()) WHERE tenant_id = $1 AND id = $2",
            principal.tenant_id, key_id,
        )
    if result == "UPDATE 0":
        raise HTTPException(404, "Key not found")
    return {"status": "revoked"}
