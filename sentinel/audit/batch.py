"""Persist a batch of audit events for one authenticated tenant."""

from collections.abc import Sequence
from dataclasses import dataclass
from uuid import UUID

from sentinel.audit.writer import AuditEventType, write_audit_event
from sentinel.db.session import tenant_transaction
from sentinel.identity.auth import Principal


@dataclass(frozen=True)
class AuditEntry:
    """One event's approved metadata; never put raw request or tool arguments here."""

    event_id: UUID
    event_type: AuditEventType
    argument_hash: str | None
    payload: dict[str, object]


async def write_audit_batch(principal: Principal, events: Sequence[AuditEntry]) -> None:
    """Persist all events together in one tenant-scoped transaction.

    An empty batch does nothing. For a non-empty batch, open one
    tenant_transaction(principal), then await write_audit_event for every entry
    in order using the same connection and principal. Let failures propagate
    so the transaction rolls back. Returning means the transaction committed.

    The queue worker calls this through flush_audit_batch.
    """
    if not events:
        return

    async with tenant_transaction(principal) as connection:
        for entry in events:
            await write_audit_event(connection,principal,entry.event_id,entry.event_type,entry.argument_hash,entry.payload)
