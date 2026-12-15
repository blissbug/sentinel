"""Compile validated policies into immutable rule snapshots."""

import json
from dataclasses import dataclass

from sentinel.policy.expressions import ExpressionError, normalize_condition
from sentinel.policy.lint import lint_policy
from sentinel.policy.schema import PolicyDocument


class PolicyCompileError(ValueError):
    """A policy cannot be safely compiled."""


@dataclass(frozen=True, slots=True)
class CompiledRule:
    """Immutable snapshot of one rule; JSON strings preserve nested data."""

    id: str
    scope: str
    effect: str
    tools: tuple[str, ...]
    condition_json: str | None
    resource_json: str | None
    bindings: tuple[tuple[str, str], ...]
    obligations_json: str
    on_unavailable: str


@dataclass(frozen=True, slots=True)
class CompiledPolicy:
    """An immutable policy snapshot independent of its source model."""

    name: str
    rules: tuple[CompiledRule, ...]
    tool_index: tuple[tuple[str, tuple[int, ...]], ...]
    requires_governance: bool
    limits_json: str
    detectors_json: str


def _snapshot(value: object) -> str:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise PolicyCompileError("policy contains unsupported values") from exc


def compile_policy(policy: PolicyDocument) -> CompiledPolicy:
    """Lint and snapshot a policy without storing mutable model objects.

    Compilation alone does not authorize requests. Tool indexing and the full
    decision pipeline remain separate work.
    """
    issues = lint_policy(policy)
    if issues:
        raise PolicyCompileError("policy failed semantic lint")
    try:
        rules = tuple(
            CompiledRule(
            id=rule.id,
            scope=rule.scope,
            effect=rule.effect,
            tools=rule.tools,
            condition_json=_snapshot(normalize_condition(rule.when)) if rule.when is not None else None,
            resource_json=_snapshot(rule.resource) if rule.resource is not None else None,
            bindings=tuple(sorted(rule.bind_args.items())),
            obligations_json=_snapshot(rule.obligations),
            on_unavailable=rule.on_unavailable,
            )
            for rule in policy.rules
        )
    except ExpressionError as exc:
        raise PolicyCompileError("invalid policy condition") from exc
    index: dict[str, list[int]] = {}
    for position, rule in enumerate(rules):
        for tool in rule.tools:
            index.setdefault(tool, []).append(position)
    tool_index = tuple((pattern, tuple(positions)) for pattern, positions in sorted(index.items()))
    return CompiledPolicy(name=policy.name, rules=rules, tool_index=tool_index,
                          requires_governance=bool(policy.limits or policy.detectors),
                          limits_json=_snapshot([limit.model_dump(exclude_none=True) for limit in policy.limits]),
                          detectors_json=_snapshot(policy.detectors))
