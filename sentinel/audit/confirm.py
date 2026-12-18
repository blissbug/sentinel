"""Check whether a tenant's expected audit batch is already present."""

import json
from collections.abc import Sequence

from sentinel.audit.batch import AuditEntry
from sentinel.audit.reconcile import same_audit_event
from sentinel.db.session import tenant_transaction
from sentinel.identity.auth import Principal


async def confirm_audit_batch(principal: Principal, events: Sequence[AuditEntry]) -> bool:
    """Return True only if every unique event is stored exactly as expected.

    False means the batch was not confirmed, not that retrying is safe: the
    original transaction could still be in flight. Database errors propagate.
    """
    if not events or len({entry.event_id for entry in events}) != len(events):
        return False
    async with tenant_transaction(principal) as connection:
        rows = await connection.fetch(
            "SELECT id, tenant_id, event_type, argument_hash, payload::text AS payload "
            "FROM audit_events WHERE tenant_id = $1 AND id = ANY($2::uuid[])",
            principal.tenant_id, [entry.event_id for entry in events],
        )
    if len(rows) != len(events):
        return False
    by_id = {row["id"]: row for row in rows}
    for entry in events:
        row = by_id.get(entry.event_id)
        if row is None:
            return False
        try:
            stored = dict(row)
            stored["payload"] = json.loads(stored["payload"])
        except (TypeError, ValueError, RecursionError):
            return False
        if not same_audit_event(principal, entry, stored):
            return False
    return True
