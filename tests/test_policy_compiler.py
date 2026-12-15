"""Tests for immutable, linted policy snapshots."""

from dataclasses import FrozenInstanceError

import pytest

from sentinel.policy.compiler import PolicyCompileError, compile_policy
from sentinel.policy.schema import PolicyDocument


def sample(when: dict[str, object] | None = None) -> PolicyDocument:
    return PolicyDocument.model_validate({
        "version": 1, "name": "support", "rules": [{
            "id": "read", "scope": "tenant", "effect": "allow", "tools": ["read"], "when": when,
        }],
    })


def test_compiled_snapshot_is_independent_of_source_mutation() -> None:
    document = sample({"arg": "resource", "eq": "public"})
    compiled = compile_policy(document)
    assert compiled.tool_index == (("read", (0,)),)
    assert document.rules[0].when is not None
    document.rules[0].when["eq"] = "private"
    assert compiled.rules[0].condition_json == '{"eq":[{"ref":"arg.resource"},"public"]}'
    with pytest.raises(FrozenInstanceError):
        compiled.name = "changed"  # type: ignore[misc]


def test_rejects_lint_errors_and_non_json_values() -> None:
    wildcard = PolicyDocument.model_validate({
        "version": 1, "name": "x", "rules": [{"id": "r", "scope": "tenant", "effect": "allow", "tools": ["*"]}],
    })
    with pytest.raises(PolicyCompileError):
        compile_policy(wildcard)
    with pytest.raises(PolicyCompileError):
        compile_policy(sample({"arg": "x", "eq": float("nan")}))


def test_rejects_unknown_or_invalid_conditions() -> None:
    for condition in ({"arg": "x", "wat": 1}, {"arg": "x", "regex": "["}, {"arg": "x"}):
        with pytest.raises(PolicyCompileError):
            compile_policy(sample(condition))
