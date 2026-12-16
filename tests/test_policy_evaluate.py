"""Exercise policy selection, trusted binding, and fail-closed decisions."""

import hashlib
from pathlib import Path

import pytest

from sentinel.policy.combine import Decision
from sentinel.policy.compiler import compile_policy
from sentinel.policy.evaluate import Authorized, PolicyPrincipal, evaluate_policy
from sentinel.policy.loading import load_policy

SCHEMA: dict[str, object] = {
    "type": "object", "properties": {"tenant_id": {"type": "string"}},
    "required": ["tenant_id"], "additionalProperties": False,
}
POLICY = """
version: 1
name: test
rules:
  - id: allow
    scope: role:support
    effect: allow
    tools: [read]
    bind_args: {tenant_id: "$identity.tenant_id"}
  - id: deny-risk
    scope: tenant
    effect: deny
    tools: [read]
    when: {signal: risk, gt: 5}
"""


def test_policy_binds_before_schema_validation_and_applies_rules() -> None:
    policy = compile_policy(load_policy(POLICY))
    principal = PolicyPrincipal("acme", roles=("support",))
    assert evaluate_policy(policy, principal, "read", {}, SCHEMA, {"risk": 1}).decision is Decision.ALLOW
    denied = evaluate_policy(policy, principal, "read", {}, SCHEMA, {"risk": 10})
    assert denied.decision is Decision.DENY
    assert "EXPLICIT_DENY" in denied.reasons
    unavailable = evaluate_policy(policy, principal, "read", {}, SCHEMA, {})
    assert unavailable.decision is Decision.DENY
    assert "COND_ERROR" in unavailable.reasons
    assert evaluate_policy(policy, principal, "read", {}, SCHEMA, {"risk": None}).decision is Decision.DENY


def test_decision_reports_matched_rules_and_version_even_on_early_denial() -> None:
    policy = compile_policy(load_policy(POLICY))
    principal = PolicyPrincipal("acme", roles=("support",))
    version = "00000000-0000-0000-0000-000000000001"
    allowed = evaluate_policy(policy, principal, "read", {}, SCHEMA, {"risk": 1}, policy_version=version)
    assert allowed.matched_rule_ids == ("allow",)
    assert allowed.reasons == ("MATCHING_ALLOW",)
    assert allowed.policy_version == version
    denied = evaluate_policy(policy, principal, "read", {}, SCHEMA, {}, policy_version=version)
    assert denied.matched_rule_ids == ("allow", "deny-risk")
    assert denied.policy_version == version
    conflict = evaluate_policy(policy, principal, "read", {"tenant_id": "other"}, SCHEMA, {}, policy_version=version)
    assert conflict.reasons == ("BINDING_CONFLICT",)
    assert conflict.matched_rule_ids == ()
    assert conflict.policy_version == version


def test_approval_decision_has_reason_and_matched_rule() -> None:
    policy = compile_policy(load_policy(POLICY.replace("effect: deny", "effect: require_approval")))
    outcome = evaluate_policy(policy, PolicyPrincipal("acme", roles=("support",)), "read", {}, SCHEMA, {"risk": 10})
    assert outcome.decision is Decision.REQUIRE_APPROVAL
    assert outcome.reasons == ("APPROVAL_REQUIRED",)
    assert outcome.matched_rule_ids == ("allow", "deny-risk")


def test_approval_condition_error_keeps_redaction_obligation() -> None:
    source = POLICY.replace("effect: deny", "effect: require_approval").replace(
        "when: {signal: risk, gt: 5}",
        "when: {signal: risk, gt: 5}\n    obligations: {redact: [secrets]}",
    )
    policy = compile_policy(load_policy(source))
    outcome = evaluate_policy(policy, PolicyPrincipal("acme", roles=("support",)), "read", {}, SCHEMA, {})
    assert outcome.decision is Decision.REQUIRE_APPROVAL
    assert outcome.redact == ("secrets",)
    assert "COND_ERROR" in outcome.reasons


def test_cross_tenant_binding_and_invalid_schema_fail_closed() -> None:
    policy = compile_policy(load_policy(POLICY))
    principal = PolicyPrincipal("acme", roles=("support",))
    conflict = evaluate_policy(policy, principal, "read", {"tenant_id": "other"}, SCHEMA, {"risk": 1})
    assert conflict.decision is Decision.DENY
    assert conflict.reasons == ("BINDING_CONFLICT",)
    assert evaluate_policy(policy, principal, "read", {}, {"$ref": "https://example.test/x"}, {}).decision is Decision.DENY
    assert evaluate_policy(policy, principal, "read", {"extra": 1}, SCHEMA, {"risk": 1}).decision is Decision.DENY


def test_local_schema_reference_is_allowed_but_external_resolution_is_denied() -> None:
    policy = compile_policy(load_policy(POLICY))
    principal = PolicyPrincipal("acme", roles=("support",))
    schema: dict[str, object] = {
        "type": "object", "$defs": {"tenant": {"type": "string"}},
        "properties": {"tenant_id": {"$ref": "#/$defs/tenant"}}, "required": ["tenant_id"],
    }
    assert evaluate_policy(policy, principal, "read", {}, schema, {"risk": 1}).decision is Decision.ALLOW
    schema["$id"] = "https://untrusted.example/schema"
    assert evaluate_policy(policy, principal, "read", {}, schema, {"risk": 1}).decision is Decision.DENY
    assert evaluate_policy(policy, principal, "read", {}, {"$ref": "#/$defs/missing"}, {"risk": 1}).decision is Decision.DENY


def test_no_matching_allow_denies() -> None:
    policy = compile_policy(load_policy(POLICY))
    outcome = evaluate_policy(policy, PolicyPrincipal("acme"), "read", {"tenant_id": "acme"}, SCHEMA, {"risk": 1})
    assert outcome.decision is Decision.DENY
    assert "NO_MATCHING_ALLOW" in outcome.reasons


def test_nested_condition_error_cannot_be_hidden_by_false_operand() -> None:
    source = POLICY.replace("when: {signal: risk, gt: 5}",
                            "when: {all: [{arg: tenant_id, eq: other}, {arg: missing, eq: value}]}")
    policy = compile_policy(load_policy(source))
    outcome = evaluate_policy(policy, PolicyPrincipal("acme", roles=("support",)), "read", {}, SCHEMA, {})
    assert outcome.decision is Decision.DENY
    assert "COND_ERROR" in outcome.reasons


def test_nonfinite_signal_cannot_disable_a_deny() -> None:
    source = POLICY.replace("when: {signal: risk, gt: 5}", "when: {signal: risk, eq: 5.0}")
    policy = compile_policy(load_policy(source))
    outcome = evaluate_policy(policy, PolicyPrincipal("acme", roles=("support",)), "read", {}, SCHEMA,
                              {"risk": float("nan")})
    assert outcome.decision is Decision.DENY
    assert "COND_ERROR" in outcome.reasons


def test_resource_matcher_uses_only_the_trusted_extraction_field() -> None:
    source = """
version: 1
name: resources
rules:
  - {id: read-public, scope: tenant, effect: allow, tools: [read], resource: "public/*"}
"""
    policy = compile_policy(load_policy(source))
    principal = PolicyPrincipal("acme")
    schema = {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}
    assert evaluate_policy(policy, principal, "read", {"path": "public/a"}, schema, {}, resource_field="path").decision is Decision.ALLOW
    assert evaluate_policy(policy, principal, "read", {"path": "private/a"}, schema, {}, resource_field="path").decision is Decision.DENY
    missing = evaluate_policy(policy, principal, "read", {"path": "public/a"}, schema, {})
    assert missing.reasons == ("RESOURCE_OUT_OF_SCOPE",)


def test_justified_skip_reports_incident_and_withholds_capability() -> None:
    source = POLICY.replace("when: {signal: risk, gt: 5}",
                            "on_unavailable: skip\n    justification: approved exception\n    when: {signal: risk, gt: 5}")
    policy = compile_policy(load_policy(source))
    principal = PolicyPrincipal("acme", roles=("support",))
    skipped = evaluate_policy(policy, principal, "read", {}, SCHEMA, {}, policy_version="00000000-0000-0000-0000-000000000001")
    assert skipped.decision is Decision.ALLOW
    assert skipped.incidents == ("COND_ERROR",)
    assert skipped.authorization is None
    malformed = evaluate_policy(policy, principal, "read", {}, SCHEMA, {"risk": "wrong type"})
    assert malformed.decision is Decision.DENY


def test_support_demo_golden_decisions() -> None:
    source = Path("examples/policies/support.yaml").read_text(encoding="utf-8")
    policy = compile_policy(load_policy(source))
    principal = PolicyPrincipal("acme", roles=("support_agent",))
    assert evaluate_policy(policy, principal, "get_customer", {}, SCHEMA, {}).decision is Decision.ALLOW
    assert evaluate_policy(policy, principal, "get_order", {}, SCHEMA, {}).decision is Decision.ALLOW
    assert evaluate_policy(policy, principal, "export_customer_data", {}, {"type": "object"}, {}).decision is Decision.DENY
    assert evaluate_policy(policy, principal, "unknown_tool", {}, {"type": "object"}, {}).decision is Decision.DENY
    spoof = evaluate_policy(policy, principal, "get_customer", {"tenant_id": "globex"}, SCHEMA, {})
    assert spoof.reasons == ("BINDING_CONFLICT",)


def test_redaction_obligations_are_unioned_and_unknown_obligations_deny() -> None:
    source = """
version: 1
name: redact
rules:
  - {id: one, scope: tenant, effect: allow, tools: [read], obligations: {redact: [secrets, pii.card]}}
  - {id: two, scope: tenant, effect: allow, tools: [read], obligations: {redact: [secrets, pii.ssn]}}
"""
    principal = PolicyPrincipal("acme")
    outcome = evaluate_policy(compile_policy(load_policy(source)), principal, "read", {}, {"type": "object"}, {})
    assert outcome.decision is Decision.ALLOW
    assert outcome.redact == ("pii.card", "pii.ssn", "secrets")
    unsupported = source.replace("redact: [secrets, pii.card]", "inspect: true")
    outcome = evaluate_policy(compile_policy(load_policy(unsupported)), principal, "read", {}, {"type": "object"}, {})
    assert outcome.decision is Decision.DENY


def test_unavailable_governance_limits_fail_closed() -> None:
    source = POLICY + "\nlimits: [{scope: 'role:support', max_tool_calls: 20}]\n"
    policy = compile_policy(load_policy(source))
    outcome = evaluate_policy(policy, PolicyPrincipal("acme", roles=("support",)), "read", {}, SCHEMA, {"risk": 1})
    assert outcome.decision is Decision.DENY
    assert outcome.reasons == ("POLICY_UNAVAILABLE",)


def test_only_pinned_allow_issues_a_capability_for_the_bound_arguments() -> None:
    policy = compile_policy(load_policy(POLICY))
    principal = PolicyPrincipal("acme", roles=("support",))
    with pytest.raises(TypeError):
        Authorized()
    simulation = evaluate_policy(policy, principal, "read", {}, SCHEMA, {"risk": 1})
    assert simulation.authorization is None
    allowed = evaluate_policy(policy, principal, "read", {}, SCHEMA, {"risk": 1},
                              policy_version="00000000-0000-0000-0000-000000000001")
    assert allowed.authorization is not None
    assert allowed.authorization.canonical_arguments == b'{"tenant_id":"acme"}'
    assert allowed.authorization.policy_version == "00000000-0000-0000-0000-000000000001"
    with pytest.raises(AttributeError):
        allowed.authorization.tool = "another-tool"  # type: ignore[misc]
    denied = evaluate_policy(policy, principal, "read", {}, SCHEMA, {"risk": 10},
                             policy_version="00000000-0000-0000-0000-000000000001")
    assert denied.authorization is None


def test_overlapping_tool_patterns_do_not_duplicate_rules() -> None:
    source = """
version: 1
name: overlap
rules:
  - id: read
    scope: tenant
    effect: allow
    tools: [read, 'read*']
    justification: example
"""
    outcome = evaluate_policy(compile_policy(load_policy(source)), PolicyPrincipal("acme"),
                              "read", {}, {"type": "object"}, {})
    assert outcome.decision is Decision.ALLOW
    assert len(outcome.explain) == 1


def test_nested_binding_is_validated_before_condition_evaluation() -> None:
    source = """
version: 1
name: nested
rules:
  - {id: bind, scope: tenant, effect: allow, tools: [read], bind_args: {customer.tenant_id: "$identity.tenant_id"}}
  - {id: deny, scope: tenant, effect: deny, tools: [read], when: {arg: customer.tenant_id, eq: globex}}
"""
    schema = {"type": "object", "properties": {"customer": {"type": "object",
              "properties": {"tenant_id": {"type": "string"}}, "required": ["tenant_id"]}},
              "required": ["customer"]}
    policy = compile_policy(load_policy(source))
    principal = PolicyPrincipal("acme")
    assert evaluate_policy(policy, principal, "read", {}, schema, {}).decision is Decision.ALLOW
    conflict = evaluate_policy(policy, principal, "read", {"customer": {"tenant_id": "globex"}}, schema, {})
    assert conflict.reasons == ("BINDING_CONFLICT",)


def test_INV_05_denied_request_never_receives_authorization_capability() -> None:
    policy = compile_policy(load_policy(POLICY))
    outcome = evaluate_policy(policy, PolicyPrincipal("acme", roles=("support",)), "read", {}, SCHEMA,
                              {"risk": 10}, policy_version="00000000-0000-0000-0000-000000000001")
    assert outcome.decision is Decision.DENY
    assert outcome.authorization is None


def test_INV_07_capability_hash_covers_the_validated_bound_arguments() -> None:
    policy = compile_policy(load_policy(POLICY))
    original: dict[str, object] = {}
    outcome = evaluate_policy(policy, PolicyPrincipal("acme", roles=("support",)), "read", original, SCHEMA,
                              {"risk": 1}, policy_version="00000000-0000-0000-0000-000000000001")
    assert outcome.authorization is not None
    original["tenant_id"] = "other"
    assert outcome.authorization.canonical_arguments == b'{"tenant_id":"acme"}'
    assert outcome.authorization.argument_hash == hashlib.sha256(b'{"tenant_id":"acme"}').hexdigest()


def test_INV_08_conflicting_binding_never_receives_a_capability() -> None:
    policy = compile_policy(load_policy(POLICY))
    outcome = evaluate_policy(policy, PolicyPrincipal("acme", roles=("support",)), "read",
                              {"tenant_id": "other"}, SCHEMA, {"risk": 1},
                              policy_version="00000000-0000-0000-0000-000000000001")
    assert outcome.reasons == ("BINDING_CONFLICT",)
    assert outcome.authorization is None
