"""Semantic checks applied before a policy can be compiled."""

from dataclasses import dataclass

import re2  # type: ignore[import-untyped]

from sentinel.policy.schema import PolicyDocument

_IDENTITY_FIELDS = frozenset({"tenant_id", "user_id", "agent_id", "roles"})


@dataclass(frozen=True)
class LintIssue:
    """A policy validation finding tied to one rule."""

    rule_id: str
    message: str


def _references(value: object, key: str) -> bool:
    if isinstance(value, dict):
        return key in value or any(_references(child, key) for child in value.values())
    if isinstance(value, (list, tuple)):
        return any(_references(child, key) for child in value)
    return False


def _regex_patterns(value: object) -> list[object]:
    if isinstance(value, dict):
        found = [value["regex"]] if "regex" in value else []
        return found + [pattern for child in value.values() for pattern in _regex_patterns(child)]
    if isinstance(value, (list, tuple)):
        return [pattern for child in value for pattern in _regex_patterns(child)]
    return []


def lint_policy(policy: PolicyDocument) -> tuple[LintIssue, ...]:
    """Return semantic errors; callers must reject a policy with any errors."""
    issues: list[LintIssue] = []
    bindings: dict[tuple[str, str, str], tuple[str, str]] = {}
    for rule in policy.rules:
        def error(message: str, rule_id: str = rule.id) -> None:
            issues.append(LintIssue(rule_id, message))

        if (rule.effect == "allow" and any(any(char in tool for char in "*?[") for tool in rule.tools)
                and (not rule.justification or not rule.justification.strip())):
            error("wildcard allow requires justification")
        if rule.bind_args and _references(rule.when, "arg"):
            error("binding rules cannot depend on arguments")
        for target, source in rule.bind_args.items():
            if not target or not source.startswith("$identity.") or source.removeprefix("$identity.") not in _IDENTITY_FIELDS:
                error("binding must use a known identity field")
            for tool in rule.tools:
                key = (rule.scope, tool, target)
                previous = bindings.get(key)
                if previous is not None and previous[0] != source:
                    error(f"binding conflicts with rule {previous[1]}")
                else:
                    bindings[key] = (source, rule.id)
        if rule.on_unavailable == "skip":
            if rule.effect not in ("deny", "require_approval") or not _references(rule.when, "signal"):
                error("skip requires a restrictive rule with a signal")
            if not rule.justification or not rule.justification.strip():
                error("skip requires justification")
        for pattern in _regex_patterns(rule.when):
            if not isinstance(pattern, str) or len(pattern) > 1024:
                error("invalid regex pattern")
                continue
            options = re2.Options()
            options.log_errors = False
            try:
                re2.compile(pattern, options=options)
            except (re2.error, UnicodeError):
                error("invalid regex pattern")
    return tuple(issues)


def lint_warnings(policy: PolicyDocument) -> tuple[LintIssue, ...]:
    """Report rules certainly shadowed by an unconditional deny.

    This deliberately reports only exact pattern coverage; overlapping globs
    require catalog-aware analysis and are not assumed to be equivalent.
    """
    warnings: list[LintIssue] = []
    deny_rules = [rule for rule in policy.rules if rule.effect == "deny" and rule.when is None
                  and rule.resource is None]
    for rule in policy.rules:
        if rule.effect not in ("allow", "require_approval"):
            continue
        for deny in deny_rules:
            if (deny.scope == "tenant" or deny.scope == rule.scope) and set(rule.tools).issubset(deny.tools):
                warnings.append(LintIssue(rule.id, f"unreachable because of deny rule {deny.id}"))
                break
    return tuple(warnings)
