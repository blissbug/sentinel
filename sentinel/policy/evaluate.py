"""Initial fail-closed policy decision pipeline for supported rules."""

import fnmatch
import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, replace
from uuid import UUID

from jsonschema import Draft202012Validator  # type: ignore[import-untyped]
from jsonschema.exceptions import SchemaError  # type: ignore[import-untyped]
from referencing.exceptions import Unresolvable

from sentinel.policy.arguments import (
    ArgumentsInvalid,
    canonicalize_arguments,
    parse_arguments,
)
from sentinel.policy.bindings import BindingConflict, bind_policy_paths
from sentinel.policy.combine import Decision, EvaluatedRule, RuleEffect, combine_rules
from sentinel.policy.compiler import CompiledPolicy
from sentinel.policy.conditions import ConditionResult, evaluate_condition


class Authorized:
    """Opaque result of a successful, version-pinned policy evaluation.

    Python's module privacy is a convention: trusted in-process code must not
    construct or modify capabilities. The gateway must still recheck version
    revocation and enforce obligations before any upstream call.
    """

    __slots__ = ("_arguments", "_redact", "_tenant", "_tool", "_version")
    _tenant: str
    _tool: str
    _version: str
    _arguments: bytes
    _redact: tuple[str, ...]

    def __init__(self) -> None:
        raise TypeError("authorization capabilities are issued by the policy engine")

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("authorization capabilities are immutable")

    @property
    def tenant_id(self) -> str:
        return self._tenant

    @property
    def tool(self) -> str:
        return self._tool

    @property
    def policy_version(self) -> str:
        return self._version

    @property
    def canonical_arguments(self) -> bytes:
        return self._arguments

    @property
    def argument_hash(self) -> str:
        return hashlib.sha256(self.canonical_arguments).hexdigest()

    @property
    def redact(self) -> tuple[str, ...]:
        return self._redact


@dataclass(frozen=True, slots=True)
class PolicyPrincipal:
    """Identity supplied by the authenticated caller, never request arguments."""

    tenant_id: str
    user_id: str | None = None
    agent_id: str | None = None
    roles: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class PolicyOutcome:
    """A preliminary decision, reason codes and per-rule condition results."""

    decision: Decision
    reasons: tuple[str, ...]
    explain: tuple[tuple[str, ConditionResult], ...] = ()
    redact: tuple[str, ...] = ()
    authorization: Authorized | None = None
    incidents: tuple[str, ...] = ()
    matched_rule_ids: tuple[str, ...] = ()
    policy_version: str | None = None


def _unsafe_schema(value: object) -> bool:
    if isinstance(value, dict):
        if any(key in value for key in ("$id", "$dynamicRef", "pattern", "patternProperties", "format")):
            return True
        if "$ref" in value and (not isinstance(value["$ref"], str) or not value["$ref"].startswith("#/")):
            return True
        return any(_unsafe_schema(child) for child in value.values())
    if isinstance(value, list):
        return any(_unsafe_schema(child) for child in value)
    return False


def _has_unavailable_signal(value: object, signals: Mapping[str, object]) -> bool:
    if isinstance(value, dict):
        reference = value.get("ref")
        if isinstance(reference, str) and reference.startswith("signal."):
            name = reference.removeprefix("signal.")
            return name not in signals or signals[name] is None
        return any(_has_unavailable_signal(child, signals) for child in value.values())
    if isinstance(value, list):
        return any(_has_unavailable_signal(child, signals) for child in value)
    return False


def _add_argument_references(value: object, arguments: Mapping[str, object], context: dict[str, object]) -> None:
    if isinstance(value, dict):
        reference = value.get("ref")
        if isinstance(reference, str) and reference.startswith("arg."):
            current: object = arguments
            for part in reference.removeprefix("arg.").split("."):
                if not isinstance(current, Mapping) or part not in current:
                    return
                current = current[part]
            context[reference] = current
        else:
            for child in value.values():
                _add_argument_references(child, arguments, context)
    elif isinstance(value, list):
        for child in value:
            _add_argument_references(child, arguments, context)


def _has_condition_error(condition: object, context: Mapping[str, object]) -> bool:
    if isinstance(condition, dict) and len(condition) == 1:
        operator, value = next(iter(condition.items()))
        if operator in ("all", "any") and isinstance(value, list):
            return any(_has_condition_error(child, context) for child in value)
        if operator == "not":
            return _has_condition_error(value, context)
    return evaluate_condition(condition, context) is ConditionResult.ERROR


def _evaluate_policy(
    policy: CompiledPolicy,
    principal: PolicyPrincipal,
    tool: str,
    arguments: Mapping[str, object],
    argument_schema: Mapping[str, object],
    signals: Mapping[str, object],
    *,
    resource_field: str | None = None,
    policy_version: str | None = None,
    incident_recorded: bool = False,
) -> PolicyOutcome:
    """Evaluate supported rules after trusted binding and final schema validation.

    This preliminary engine supports a trusted top-level resource field and
    string glob matchers and unions supported redaction obligations. It denies
    other resource matchers or obligations and schema features requiring a safe
    resolver. A condition error is reported as an incident; an authorization
    capability is withheld until incident persistence is integrated.
    It does not construct an authorization token or forward tool requests.
    """
    deny = PolicyOutcome(Decision.DENY, ("POLICY_UNAVAILABLE",))
    try:
        if policy_version is not None:
            policy_version = str(UUID(policy_version))
        if policy.requires_governance:
            return deny
        positions = {position for pattern, indexes in policy.tool_index if fnmatch.fnmatchcase(tool, pattern)
                     for position in indexes}
        selected = tuple(rule for position, rule in enumerate(policy.rules) if position in positions and
            (rule.scope == "tenant" or rule.scope.removeprefix("role:") in principal.roles
             and rule.scope.startswith("role:") or rule.scope.startswith("agent:")
             and rule.scope.removeprefix("agent:") == principal.agent_id))
        obligations: dict[str, tuple[str, ...]] = {}
        for rule in selected:
            value = json.loads(rule.obligations_json)
            if not isinstance(value, dict) or any(key != "redact" for key in value):
                return deny
            redact = value.get("redact", [])
            if not isinstance(redact, list) or len(redact) > 100 or any(
                not isinstance(item, str) or not item for item in redact
            ):
                return deny
            obligations[rule.id] = tuple(redact)
        identities: dict[str, object] = {
            "tenant_id": principal.tenant_id, "user_id": principal.user_id,
            "agent_id": principal.agent_id, "roles": principal.roles,
        }
        bindings = tuple((target, identities[source.removeprefix("$identity.")])
                         for rule in selected for target, source in rule.bindings)
        if any(value is None for _, value in bindings):
            return PolicyOutcome(Decision.DENY, ("BINDING_CONFLICT",))
        canonicalize_arguments(arguments)
        bound = bind_policy_paths(arguments, bindings)
        bound_bytes = canonicalize_arguments(bound)
        bound = parse_arguments(bound_bytes)
        if not isinstance(argument_schema, dict) or _unsafe_schema(argument_schema):
            return deny
        Draft202012Validator.check_schema(argument_schema)
        if not Draft202012Validator(argument_schema).is_valid(bound):
            return PolicyOutcome(Decision.DENY, ("ARGS_INVALID",))
        if any(rule.resource_json is not None for rule in selected):
            resource = bound.get(resource_field) if resource_field is not None else None
            if not isinstance(resource, str):
                return PolicyOutcome(Decision.DENY, ("RESOURCE_OUT_OF_SCOPE",))
            applicable = []
            for rule in selected:
                if rule.resource_json is None:
                    applicable.append(rule)
                    continue
                pattern = json.loads(rule.resource_json)
                if not isinstance(pattern, str):
                    return deny
                if fnmatch.fnmatchcase(resource, pattern):
                    applicable.append(rule)
            selected = tuple(applicable)
        context = {f"signal.{key}": value for key, value in signals.items()}
        evaluated: list[EvaluatedRule] = []
        explain: list[tuple[str, ConditionResult]] = []
        redact_union: set[str] = set()
        matched_rule_ids: list[str] = []
        encountered_error = False
        for rule in selected:
            condition = json.loads(rule.condition_json) if rule.condition_json is not None else None
            if condition is not None:
                _add_argument_references(condition, bound, context)
            unavailable = condition is not None and _has_unavailable_signal(condition, signals)
            failed = condition is not None and (unavailable or _has_condition_error(condition, context))
            encountered_error = encountered_error or failed
            if failed:
                result = ConditionResult.ERROR
            else:
                result = ConditionResult.TRUE if condition is None else evaluate_condition(condition, context)
            match_result = ConditionResult.FALSE if unavailable and rule.on_unavailable == "skip" else result
            evaluated.append(EvaluatedRule(RuleEffect(rule.effect), match_result))
            matched = match_result is ConditionResult.TRUE or (
                match_result is ConditionResult.ERROR and rule.effect in ("deny", "require_approval")
            )
            if matched:
                matched_rule_ids.append(rule.id)
            explain.append((rule.id, result))
            if matched and rule.effect in ("allow", "require_approval"):
                redact_union.update(obligations[rule.id])
        decision = combine_rules(evaluated)
        reasons: tuple[str, ...]
        if decision is Decision.DENY:
            explicit = any(rule.effect is RuleEffect.DENY and rule.condition is not ConditionResult.FALSE
                           for rule in evaluated)
            reasons = ("EXPLICIT_DENY" if explicit else "NO_MATCHING_ALLOW",)
        elif decision is Decision.REQUIRE_APPROVAL:
            reasons = ("APPROVAL_REQUIRED",)
        else:
            reasons = ("MATCHING_ALLOW",)
        if any(result is ConditionResult.ERROR for _, result in explain):
            reasons += ("COND_ERROR",)
        redact = tuple(sorted(redact_union))
        authorization = None
        if decision is Decision.ALLOW and policy_version is not None and (not encountered_error or incident_recorded):
            authorization = object.__new__(Authorized)
            object.__setattr__(authorization, "_tenant", principal.tenant_id)
            object.__setattr__(authorization, "_tool", tool)
            object.__setattr__(authorization, "_version", policy_version)
            object.__setattr__(authorization, "_arguments", bound_bytes)
            object.__setattr__(authorization, "_redact", redact)
        incidents = ("COND_ERROR",) if encountered_error else ()
        return PolicyOutcome(decision, reasons, tuple(explain), redact, authorization, incidents,
                             tuple(matched_rule_ids), policy_version)
    except BindingConflict:
        return PolicyOutcome(Decision.DENY, ("BINDING_CONFLICT",))
    except ArgumentsInvalid:
        return PolicyOutcome(Decision.DENY, ("ARGS_INVALID",))
    except (TypeError, ValueError, KeyError, RecursionError, SchemaError, Unresolvable):
        return deny


def evaluate_policy(
    policy: CompiledPolicy,
    principal: PolicyPrincipal,
    tool: str,
    arguments: Mapping[str, object],
    argument_schema: Mapping[str, object],
    signals: Mapping[str, object],
    *,
    resource_field: str | None = None,
    policy_version: str | None = None,
) -> PolicyOutcome:
    """Evaluate without assuming an incident has already been persisted."""
    outcome = _evaluate_policy(policy, principal, tool, arguments, argument_schema, signals,
                               resource_field=resource_field, policy_version=policy_version)
    try:
        version = str(UUID(policy_version)) if policy_version is not None else None
    except (ValueError, TypeError, AttributeError):
        version = None
    return replace(outcome, policy_version=version)
