"""Read audit events from a caller-owned tenant transaction."""

from datetime import datetime
from uuid import UUID

import asyncpg

from sentinel.audit.producer import ALLOWED_REASON_CODES
from sentinel.identity.auth import Principal

AuditCursor = tuple[datetime, UUID]


async def list_audit_events(
    connection: asyncpg.Connection,
    principal: Principal,
    limit: int,
    before: AuditCursor | None = None,
    reason: str | None = None,
) -> list[asyncpg.Record]:
    """Return one newest-first page of the authenticated tenant's audit events.

    Require an integer limit from 1 to 100 (booleans are not valid). A cursor,
    when supplied, contains a timezone-aware created_at and event UUID; reject
    invalid cursor values with ValueError. Select only principal.tenant_id,
    order by created_at DESC, id DESC, and return rows strictly before the
    cursor using the same pair of columns. Apply the limit in SQL. Optionally
    filter for one approved reason code in the stored reasons array.

    Use the caller's transaction and let database errors propagate.
    """
    if not isinstance(limit,int) or isinstance(limit,bool) or limit<1 or limit>100:
        raise ValueError
    if reason is not None and reason not in ALLOWED_REASON_CODES:
        raise ValueError("invalid audit reason")
    dtm = None
    event = None
    if before is not None:
        if not isinstance(before,tuple) or len(before) != 2:
            raise ValueError
        dtm = before[0]
        event = before[1]
        if not isinstance(dtm,datetime) or not isinstance(event,UUID) or dtm.utcoffset() is None:
            raise ValueError

    rows: list[asyncpg.Record] = await connection.fetch(
        "SELECT * FROM audit_events WHERE tenant_id = $1 "
        "AND ($2::timestamptz IS NULL OR (created_at, id) < ($2, $3)) "
        "AND ($5::text IS NULL OR (payload->'reasons') ? $5::text) "
        "ORDER BY created_at DESC, id DESC LIMIT $4",
        principal.tenant_id, dtm, event, limit, reason,
    )

    return rows
        


