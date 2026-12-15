"""Security-relevant semantic lint checks."""

from sentinel.policy.lint import lint_policy, lint_warnings
from sentinel.policy.schema import PolicyDocument


def policy(rule: dict[str, object]) -> PolicyDocument:
    return PolicyDocument.model_validate({"version": 1, "name": "test", "rules": [rule]})


def test_wildcard_allow_requires_justification() -> None:
    rule: dict[str, object] = {"id": "r", "scope": "tenant", "effect": "allow", "tools": ["*"]}
    assert lint_policy(policy(rule))
    rule["justification"] = "documented need"
    assert not lint_policy(policy(rule))


def test_character_class_wildcard_also_requires_justification() -> None:
    rule: dict[str, object] = {"id": "r", "scope": "tenant", "effect": "allow", "tools": ["read_[ab]"]}
    assert lint_policy(policy(rule))


def test_bindings_must_be_known_and_not_depend_on_args() -> None:
    rule: dict[str, object] = {
        "id": "r", "scope": "tenant", "effect": "allow", "tools": ["x"],
        "bind_args": {"tenant_id": "$identity.not_real"}, "when": {"arg": "tenant_id", "eq": "x"},
    }
    assert len(lint_policy(policy(rule))) == 2


def test_skip_needs_restrictive_signal_and_justification() -> None:
    rule: dict[str, object] = {
        "id": "r", "scope": "tenant", "effect": "deny", "tools": ["x"],
        "on_unavailable": "skip", "when": {"signal": "risk", "gt": 0.5},
    }
    assert lint_policy(policy(rule))
    rule["justification"] = "approved fallback"
    assert not lint_policy(policy(rule))
    rule["effect"] = "allow"
    assert lint_policy(policy(rule))


def test_re2_rejects_unsupported_patterns() -> None:
    rule: dict[str, object] = {
        "id": "r", "scope": "tenant", "effect": "deny", "tools": ["x"],
        "when": {"arg": "email", "regex": r"(a+)\1"},
    }
    assert lint_policy(policy(rule))


def test_conflicting_bindings_on_same_scope_and_tool_are_rejected() -> None:
    document = PolicyDocument.model_validate({
        "version": 1, "name": "test", "rules": [
            {"id": "first", "scope": "tenant", "effect": "allow", "tools": ["x"],
             "bind_args": {"owner": "$identity.tenant_id"}},
            {"id": "second", "scope": "tenant", "effect": "allow", "tools": ["x"],
             "bind_args": {"owner": "$identity.user_id"}},
        ],
    })
    assert any("conflicts" in issue.message for issue in lint_policy(document))


def test_unconditional_tenant_deny_warns_about_unreachable_approval() -> None:
    document = PolicyDocument.model_validate({
        "version": 1, "name": "test", "rules": [
            {"id": "deny", "scope": "tenant", "effect": "deny", "tools": ["export"]},
            {"id": "approval", "scope": "role:lead", "effect": "require_approval", "tools": ["export"]},
        ],
    })
    assert [(issue.rule_id, issue.message) for issue in lint_warnings(document)] == [
        ("approval", "unreachable because of deny rule deny")
    ]
