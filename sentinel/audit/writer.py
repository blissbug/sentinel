"""Write audit events inside a transaction owned by the caller."""

import json
import re
from typing import Literal
from uuid import UUID

import asyncpg

from sentinel.dlp.redactor import redact
from sentinel.identity.auth import Principal

AuditEventType = Literal["policy_decision", "tool_call"]


class AuditConflict(ValueError):
    """An event ID is already occupied by a different or inaccessible event."""


async def write_audit_event(
    connection: asyncpg.Connection,
    principal: Principal,
    event_id: UUID,
    event_type: AuditEventType,
    argument_hash: str | None,
    payload: dict[str, object],
) -> None:
    """Insert one redacted event using the caller's existing transaction.

    Accept only the declared event types and a lowercase 64-character SHA-256
    hex digest or None. Redact the payload before serializing it as JSON. Insert
    id, tenant_id, event_type, argument_hash, and payload into audit_events,
    deriving tenant_id from principal. Do not open, commit, or roll back a
    transaction here. Propagate validation, redaction, and database errors.

    Payloads must contain approved audit metadata, not raw request bodies or
    tool arguments. Migration 0005 provides the audit_events table.
    A repeated ID is accepted only when the stored event exactly matches the
    authenticated tenant and the redacted event; otherwise raise AuditConflict.
    """
    if event_type not in ("policy_decision", "tool_call"):
        raise ValueError("invalid audit event type")
    if argument_hash is not None and (
        not isinstance(argument_hash, str) or re.fullmatch(r"[0-9a-f]{64}", argument_hash) is None
    ):
        raise ValueError("invalid argument hash")
    redacted_payload = json.dumps(redact(payload), allow_nan=False)
    inserted_id = await connection.fetchval(
        "INSERT INTO audit_events (id, tenant_id, event_type, argument_hash, payload) "
        "VALUES ($1, $2, $3, $4, $5::jsonb) ON CONFLICT (id) DO NOTHING RETURNING id",
        event_id, principal.tenant_id, event_type, argument_hash, redacted_payload,
    )

    if inserted_id is not None:
        return

    from sentinel.audit.batch import AuditEntry
    from sentinel.audit.reconcile import same_audit_event

    result = await connection.fetchrow(
        "SELECT id, tenant_id, event_type, argument_hash, payload::text AS payload "
        "FROM audit_events WHERE tenant_id = $1 AND id = $2",
        principal.tenant_id, event_id,
    )
    if result is None:
        raise AuditConflict("audit event ID is unavailable")
    stored_event = dict(result)
    try:
        stored_event["payload"] = json.loads(stored_event["payload"])
    except (KeyError, TypeError, ValueError, RecursionError):
        raise AuditConflict("invalid stored audit event") from None
    expected = AuditEntry(event_id, event_type, argument_hash, payload)
    if not same_audit_event(principal, expected, stored_event):
        raise AuditConflict("audit event ID conflicts with existing event")
