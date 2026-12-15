"""Policy input validation must reject ambiguous and unsafe documents."""

from pathlib import Path

import pytest

from sentinel.policy.lint import lint_policy
from sentinel.policy.loading import MAX_POLICY_BYTES, PolicyLoadError, load_policy

VALID = """
version: 1
name: support
roles: [support_agent]
defaults: {decision: deny, fail_mode: closed}
rules:
  - id: read
    scope: role:support_agent
    effect: allow
    tools: [get_customer]
"""


def test_loads_strict_policy() -> None:
    policy = load_policy(VALID)
    assert policy.name == "support"
    assert policy.rules[0].tools == ("get_customer",)


def test_demo_policy_loads_and_passes_initial_lint() -> None:
    source = Path("examples/policies/support.yaml").read_text(encoding="utf-8")
    policy = load_policy(source)
    assert not lint_policy(policy)


def test_policy_limits_are_parsed_and_invalid_limits_rejected() -> None:
    policy = load_policy(VALID + "\nlimits: [{scope: 'role:support_agent', max_tool_calls: 20, max_cost_usd: 0.5}]\n")
    assert policy.limits[0].max_tool_calls == 20
    with pytest.raises(PolicyLoadError):
        load_policy(VALID + "\nlimits: [{scope: tenant, max_tool_calls: -1}]\n")


@pytest.mark.parametrize(
    "source",
    [
        VALID + "name: shadowed\n",
        VALID + "unknown: value\n",
        VALID.replace("decision: deny", "decision: allow"),
        VALID.replace("scope: role:support_agent", "scope: role:"),
        VALID.replace("effect: allow", "effect: surprise"),
        VALID.replace("tools: [get_customer]", "tools: []"),
        VALID + "  - id: read\n    scope: tenant\n    effect: deny\n    tools: [x]\n",
        "version: 1\nname: &name test\nrules: []\nroles: [*name]\n",
        "version: 1\nname: test\nrules: []\n---\nversion: 1\nname: other\nrules: []\n",
        "version: 1\nname: !!python/object/apply:os.system ['echo unsafe']\nrules: []\n",
        "x" * (MAX_POLICY_BYTES + 1),
    ],
)
def test_rejects_invalid_or_unsafe_policy(source: str) -> None:
    with pytest.raises(PolicyLoadError):
        load_policy(source)
