"""Acceptance tests for the initial trusted-binding conflict check."""

from typing import cast

import pytest

from sentinel.policy.bindings import (
    BindingCheck,
    BindingConflict,
    bind_policy_paths,
    bind_trusted_arguments,
    check_binding_conflicts,
)


def test_missing_field_can_be_bound_without_mutating_arguments() -> None:
    arguments: dict[str, object] = {"query": "hello"}
    assert check_binding_conflicts(arguments, [("tenant_id", "acme")]) is BindingCheck.OK
    assert arguments == {"query": "hello"}


def test_matching_client_and_duplicate_bindings_are_accepted() -> None:
    bindings = iter([("tenant_id", "acme"), ("tenant_id", "acme")])
    assert check_binding_conflicts({"tenant_id": "acme"}, bindings) is BindingCheck.OK


def test_conflicting_bindings_are_rejected() -> None:
    assert check_binding_conflicts({}, [("tenant_id", "acme"), ("tenant_id", "other")]) is BindingCheck.CONFLICT


def test_conflicting_client_value_is_rejected() -> None:
    assert check_binding_conflicts({"tenant_id": "other"}, [("tenant_id", "acme")]) is BindingCheck.CONFLICT


def test_missing_and_none_are_distinct() -> None:
    assert check_binding_conflicts({}, [("field", None)]) is BindingCheck.OK
    assert check_binding_conflicts({"field": None}, [("field", "value")]) is BindingCheck.CONFLICT


def test_values_must_match_type_as_well_as_value() -> None:
    assert check_binding_conflicts({"field": True}, [("field", 1)]) is BindingCheck.CONFLICT
    assert check_binding_conflicts({}, [("field", True), ("field", 1)]) is BindingCheck.CONFLICT


def test_no_bindings_are_valid() -> None:
    assert check_binding_conflicts({"field": "value"}, []) is BindingCheck.OK


def test_unsupported_binding_values_and_empty_fields_are_rejected() -> None:
    assert check_binding_conflicts({}, [("", "value")]) is BindingCheck.CONFLICT
    assert check_binding_conflicts({}, [("field", ["value"])]) is BindingCheck.CONFLICT
    assert check_binding_conflicts({}, [("field", float("nan"))]) is BindingCheck.CONFLICT
    assert check_binding_conflicts({}, [("field", {})]) is BindingCheck.CONFLICT


def test_malformed_binding_entries_are_rejected() -> None:
    for malformed in (None, "ab", ("one",), ("one", "two", "three")):
        binding = cast(tuple[str, object], malformed)
        assert check_binding_conflicts({}, [binding]) is BindingCheck.CONFLICT


def test_bind_returns_new_arguments_and_consumes_generator_once() -> None:
    arguments: dict[str, object] = {"query": "invoices"}
    result = bind_trusted_arguments(arguments, iter([("tenant_id", "acme")]))
    assert result == {"query": "invoices", "tenant_id": "acme"}
    assert arguments == {"query": "invoices"}


def test_binding_conflict_never_overwrites_client_input() -> None:
    arguments = {"tenant_id": "other"}
    with pytest.raises(BindingConflict):
        bind_trusted_arguments(arguments, [("tenant_id", "acme")])
    assert arguments == {"tenant_id": "other"}


def test_nested_policy_binding_isolated_copy_and_conflicts() -> None:
    arguments: dict[str, object] = {"customer": {"query": "invoices"}}
    bound = bind_policy_paths(arguments, [("customer.tenant_id", "acme")])
    assert bound == {"customer": {"query": "invoices", "tenant_id": "acme"}}
    assert arguments == {"customer": {"query": "invoices"}}
    with pytest.raises(BindingConflict):
        bind_policy_paths({"customer": {"tenant_id": "other"}}, [("customer.tenant_id", "acme")])
    with pytest.raises(BindingConflict):
        bind_policy_paths({}, [("customer", "value"), ("customer.tenant_id", "acme")])


@pytest.mark.parametrize("path", [".tenant", "customer.", "customer..tenant", " ", ".".join(["x"] * 33)])
def test_invalid_nested_paths_are_rejected(path: str) -> None:
    with pytest.raises(BindingConflict):
        bind_policy_paths({}, [(path, "acme")])


@pytest.mark.parametrize("bindings", [
    [("customer", "value"), ("customer.tenant_id", "acme")],
    [("customer.tenant_id", "acme"), ("customer", "value")],
])
def test_overlapping_nested_bindings_are_rejected_in_both_orders(bindings: list[tuple[str, str]]) -> None:
    with pytest.raises(BindingConflict):
        bind_policy_paths({}, bindings)


def test_nested_binding_cannot_traverse_client_scalar() -> None:
    with pytest.raises(BindingConflict):
        bind_policy_paths({"customer": "not an object"}, [("customer.tenant_id", "acme")])
