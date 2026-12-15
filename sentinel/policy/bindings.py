"""Helpers for checking conflicts in trusted argument bindings."""

import math
from collections.abc import Iterable, Mapping
from enum import Enum

from sentinel.policy.arguments import canonicalize_arguments, parse_arguments


class BindingCheck(Enum):
    """The initial binding check either accepts or rejects a set of bindings."""

    OK = "ok"
    CONFLICT = "conflict"


class BindingConflict(ValueError):
    """Trusted bindings disagree with one another or the client request."""


def check_binding_conflicts(
    arguments: Mapping[str, object], bindings: Iterable[tuple[str, object]]
) -> BindingCheck:
    """Check top-level trusted scalar bindings without changing the input.

    Each (field, value) binding is selected by a later policy-binding phase.
    A field must be a nonempty string and a value must be None, bool, int,
    finite float, or str. Reject malformed or unsupported bindings as CONFLICT.

    Repeated bindings for the same field must have identical types and values.
    When the client supplied that field, it must also have the same type and
    value as the trusted binding. Missing fields may be bound. Do not treat a
    missing field as the same as a field containing None. Never mutate inputs.

    This check alone does not bind values, authorize requests, handle nested
    paths or select rules. Full binding and reason codes are integration work.
    """
    trusted_bindings: dict[str, object] = {}
    for binding in bindings:
        if not isinstance(binding, tuple) or len(binding) != 2:
            return BindingCheck.CONFLICT
        
        binding_key = binding[0]
        if not isinstance(binding_key, str) or not binding_key.strip():
            return BindingCheck.CONFLICT
        
        binding_value = binding[1]

        if (
            binding_value is None
            or isinstance(binding_value, (bool, str, int))
            or (isinstance(binding_value, float) and math.isfinite(binding_value))
        ):
            if binding_key in trusted_bindings:
                existing_binding = trusted_bindings[binding_key]
                if type(existing_binding) != type(binding_value):
                    return BindingCheck.CONFLICT
                if existing_binding != binding_value:
                    return BindingCheck.CONFLICT
            trusted_bindings[binding_key] = binding_value
        else:
            return BindingCheck.CONFLICT

    #check client args 
    for args in arguments:
        if args in trusted_bindings:
            if type(arguments[args]) != type(trusted_bindings[args]):
                return BindingCheck.CONFLICT
            if arguments[args] != trusted_bindings[args]:
                return BindingCheck.CONFLICT
    return BindingCheck.OK


def bind_trusted_arguments(
    arguments: Mapping[str, object], bindings: Iterable[tuple[str, object]]
) -> dict[str, object]:
    """Return a new top-level argument mapping with validated trusted values.

    Bindings are materialized once so generators are safe. A conflicting or
    malformed binding fails closed; caller must still validate the resulting
    arguments against the tool schema before authorization or forwarding.
    """
    selected = tuple(bindings)
    if check_binding_conflicts(arguments, selected) is BindingCheck.CONFLICT:
        raise BindingConflict("trusted argument binding conflict")
    result = dict(arguments)
    result.update(selected)
    return result


def bind_policy_paths(
    arguments: Mapping[str, object], bindings: Iterable[tuple[str, object]]
) -> dict[str, object]:
    """Bind trusted scalar values to dotted object paths on an isolated JSON copy.

    Missing intermediate objects are created. Non-object intermediates,
    conflicting client values, overlapping scalar paths, invalid paths and
    conflicting trusted values are rejected instead of being overwritten.
    """
    selected = tuple(bindings)
    if check_binding_conflicts({}, selected) is BindingCheck.CONFLICT:
        raise BindingConflict("trusted argument binding conflict")
    result = parse_arguments(canonicalize_arguments(arguments))
    for path, value in selected:
        parts = path.split(".")
        if len(parts) > 32 or any(not part.strip() for part in parts):
            raise BindingConflict("invalid binding path")
        current = result
        for part in parts[:-1]:
            if part not in current:
                current[part] = {}
            nested = current[part]
            if not isinstance(nested, dict):
                raise BindingConflict("binding path is not an object")
            current = nested
        field = parts[-1]
        if field in current and (type(current[field]) is not type(value) or current[field] != value):
            raise BindingConflict("trusted argument binding conflict")
        current[field] = value
    return result

        
        
