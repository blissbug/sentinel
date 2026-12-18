"""Persist a collected audit batch for one trusted tenant."""

from collections.abc import Sequence
from typing import cast
from uuid import UUID

from sentinel.audit.batch import AuditEntry, write_audit_batch
from sentinel.audit.queue import AuditQueue
from sentinel.audit.writer import AuditEventType
from sentinel.identity.auth import Principal
from sentinel.metrics import AUDIT_WRITE_DURATION


async def flush_audit_batch(
    queue: AuditQueue, principal: Principal, events: Sequence[dict[str, object]]
) -> None:
    """Persist collected events, then mark each one done.

    The caller supplies a trusted principal for a queue dedicated to that
    tenant. Each event must contain exactly event_id (UUID string), event_type
    (policy_decision or tool_call), argument_hash (string or None), and payload
    (dict). Validate and convert the entire batch to AuditEntry objects before
    writing; reject invalid values with ValueError. Call write_audit_batch once.
    Only after it returns successfully, call queue.task_done once per event.

    Empty batches do nothing. On validation or persistence failure, propagate
    the error without marking any events done; the caller retains the batch for
    a retry. Do not read tenant identity from an event or log event contents.
    """
    if not events:
        return

    audit_events: list[AuditEntry] = []
    for event in events:
        if set(event) != {"event_id", "event_type", "argument_hash", "payload"}:
            raise ValueError("invalid audit event fields")
        event_id, event_type = event["event_id"], event["event_type"]
        argument_hash, payload = event["argument_hash"], event["payload"]
        if (not isinstance(event_id, str)
                or not isinstance(event_type, str) or event_type not in ("policy_decision", "tool_call")
                or (argument_hash is not None and not isinstance(argument_hash, str))
                or not isinstance(payload, dict)):
            raise ValueError("invalid audit event")
        try:
            event_uuid = UUID(event_id)
        except ValueError:
            raise ValueError("invalid audit event id") from None
        audit_events.append(AuditEntry(event_uuid, cast(AuditEventType, event_type), argument_hash, payload))

    with AUDIT_WRITE_DURATION.time():
        await write_audit_batch(principal, audit_events)
    for _ in audit_events:
        queue.task_done()

