"""Reject mismatched duplicates when reconciling audit events."""

from uuid import UUID

import pytest

from sentinel.audit.batch import AuditEntry
from sentinel.audit.reconcile import same_audit_event
from sentinel.identity.auth import Principal

TENANT = UUID(int=1)
EVENT_ID = UUID(int=2)
PRINCIPAL = Principal(TENANT, UUID(int=3), "admin", None, UUID(int=4), ("admin",))
EXPECTED = AuditEntry(EVENT_ID, "tool_call", None, {"z": 3, "password": "private", "flag": True})
STORED: dict[str, object] = {
    "id": EVENT_ID, "tenant_id": TENANT, "event_type": "tool_call", "argument_hash": None,
    "payload": {"flag": True, "password": "[REDACTED]", "z": 3},
}


def test_same_event_allows_key_order_and_compares_redacted_data() -> None:
    assert same_audit_event(PRINCIPAL, EXPECTED, STORED)
    assert EXPECTED.payload["password"] == "private"


@pytest.mark.parametrize("changes", [
    {"tenant_id": UUID(int=9)}, {"id": UUID(int=9)}, {"event_type": "policy_decision"},
    {"argument_hash": "a" * 64}, {"payload": {"flag": True, "password": "private", "z": 3}},
    {"payload": {"flag": 1, "password": "[REDACTED]", "z": 3}},
    {"payload": {"flag": True, "password": "[REDACTED]", "z": float("nan")}},
])
def test_mismatched_or_invalid_stored_values_do_not_match(changes: dict[str, object]) -> None:
    assert not same_audit_event(PRINCIPAL, EXPECTED, STORED | changes)


def test_missing_field_does_not_match() -> None:
    stored = {key: value for key, value in STORED.items() if key != "argument_hash"}
    assert not same_audit_event(PRINCIPAL, EXPECTED, stored)


def test_extra_database_columns_do_not_prevent_matching() -> None:
    assert same_audit_event(PRINCIPAL, EXPECTED, STORED | {"created_at": "ignored"})


def test_invalid_expected_payload_returns_false() -> None:
    invalid = AuditEntry(EVENT_ID, "tool_call", None, {"value": object()})
    assert not same_audit_event(PRINCIPAL, invalid, STORED)
