"""Strict data models for policy documents."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def _valid_scope(scope: str) -> bool:
    return scope == "tenant" or any(scope.startswith(prefix) and len(scope) > len(prefix) for prefix in ("role:", "agent:"))


class PolicyDefaults(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    decision: Literal["deny"] = "deny"
    fail_mode: Literal["closed"] = "closed"
    approval_ttl: str | None = None


class LoopLimits(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    same_call_max: int | None = Field(default=None, ge=1)
    cycle_len_max: int | None = Field(default=None, ge=1)


class ScopeLimits(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, allow_inf_nan=False)

    scope: str = Field(min_length=1, max_length=256)
    max_tool_calls: int | None = Field(default=None, ge=1)
    max_tokens: int | None = Field(default=None, ge=1)
    max_cost_usd: float | None = Field(default=None, ge=0)
    deadline_s: int | None = Field(default=None, ge=1)
    rate_per_min: int | None = Field(default=None, ge=1)
    loop: LoopLimits | None = None

    @field_validator("scope")
    @classmethod
    def validate_scope(cls, value: str) -> str:
        if not _valid_scope(value):
            raise ValueError("scope must be tenant, role:NAME or agent:ID")
        return value


class PolicyRule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    id: str = Field(min_length=1, max_length=128)
    scope: str = Field(min_length=1, max_length=256)
    effect: Literal["allow", "deny", "require_approval"]
    tools: tuple[str, ...] = Field(min_length=1)
    resource: object | None = None
    when: dict[str, object] | None = None
    bind_args: dict[str, str] = Field(default_factory=dict)
    obligations: dict[str, object] = Field(default_factory=dict)
    justification: str | None = None
    description: str | None = None
    on_unavailable: Literal["match", "skip"] = "match"

    @field_validator("tools", mode="before")
    @classmethod
    def tools_as_tuple(cls, value: object) -> object:
        return tuple(value) if isinstance(value, list) else value

    @model_validator(mode="after")
    def validate_scope(self) -> "PolicyRule":
        if not _valid_scope(self.scope):
            raise ValueError("scope must be tenant, role:NAME or agent:ID")
        if any(not tool for tool in self.tools):
            raise ValueError("tool names must not be empty")
        return self


class PolicyDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    version: Literal[1]
    name: str = Field(min_length=1, max_length=128)
    roles: tuple[str, ...] = ()
    defaults: PolicyDefaults = Field(default_factory=PolicyDefaults)
    limits: tuple[ScopeLimits, ...] = ()
    detectors: dict[str, object] = Field(default_factory=dict)
    rules: tuple[PolicyRule, ...]

    @field_validator("roles", "limits", "rules", mode="before")
    @classmethod
    def sequences_as_tuples(cls, value: object) -> object:
        return tuple(value) if isinstance(value, list) else value

    @model_validator(mode="after")
    def unique_rule_ids(self) -> "PolicyDocument":
        identifiers = [rule.id for rule in self.rules]
        if len(identifiers) != len(set(identifiers)):
            raise ValueError("duplicate rule id")
        return self
