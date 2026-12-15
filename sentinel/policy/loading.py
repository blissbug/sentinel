"""Load policy YAML with bounded, unambiguous syntax."""

import yaml  # type: ignore[import-untyped]
from pydantic import ValidationError
from yaml.events import AliasEvent  # type: ignore[import-untyped]

from sentinel.policy.schema import PolicyDocument

MAX_POLICY_BYTES = 256 * 1024


class PolicyLoadError(ValueError):
    """Policy text is invalid or violates the supported schema."""


class _StrictLoader(yaml.SafeLoader):  # type: ignore[misc]
    def compose_node(self, parent: object, index: object) -> object:
        if self.check_event(AliasEvent):
            raise PolicyLoadError("YAML aliases are not allowed")
        return super().compose_node(parent, index)

    def construct_mapping(self, node: object, deep: bool = False) -> dict[str, object]:
        mapping: dict[str, object] = {}
        for key_node, value_node in node.value:  # type: ignore[attr-defined]
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in mapping:
                raise PolicyLoadError("YAML mapping keys must be unique strings")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def load_policy(source: str) -> PolicyDocument:
    """Parse one bounded YAML document; reject aliases, duplicates and unknown fields."""
    try:
        if len(source.encode("utf-8")) > MAX_POLICY_BYTES:
            raise PolicyLoadError("policy is too large")
        data = yaml.load(source, Loader=_StrictLoader)
        return PolicyDocument.model_validate(data)
    except (yaml.YAMLError, ValidationError, UnicodeError, RecursionError) as exc:
        raise PolicyLoadError("invalid policy document") from exc
