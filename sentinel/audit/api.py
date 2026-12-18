"""Administrative audit event queries."""

import json
from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query

from sentinel.audit.producer import ALLOWED_REASON_CODES
from sentinel.audit.reader import list_audit_events
from sentinel.db.session import tenant_transaction
from sentinel.identity.admin import Admin

router = APIRouter(prefix="/admin/v1")


@router.get("/audit-events",status_code=200)
async def get_audit_events(
    principal: Admin,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    before_created_at: datetime | None = None,
    before_id: UUID | None = None,
    reason: str | None = None,
) -> dict[str, object]:
    """Return a page of the authenticated tenant's stored audit events.

    Require both cursor parameters together, with a timezone-aware timestamp;
    otherwise respond with HTTP 400. Query within tenant_transaction(principal)
    using list_audit_events. Return events containing id, event_type,
    argument_hash, payload (decoded JSON), and created_at. If the returned page
    is full, next_cursor contains the final event's created_at and id; otherwise
    it is None. An optional reason must be an approved code. Do not log
    request data or bypass the admin dependency.

    The router is registered with the application factory.
    """
    if reason is not None and reason not in ALLOWED_REASON_CODES:
        raise HTTPException(status_code=400, detail="Invalid reason code")
    if (not before_created_at and before_id) or (before_created_at and not before_id):
        raise HTTPException(status_code=400,detail="Invalid cursor values.")
    if before_created_at is None and before_id is None:
        cursor = None
    else:
        if not isinstance(before_created_at,datetime) or not isinstance(before_id,UUID) or before_created_at.utcoffset() is None:
            raise HTTPException(status_code=400,detail="Invalid cursor values.")
        else:
            cursor=(before_created_at,before_id)

    async with tenant_transaction(principal) as db:
        rows = await list_audit_events(db,principal,limit,cursor,reason)
        events: list[dict[str, object]] = []   
        result_cursor = None    
        if rows is not None:
            for row in rows:
                event = {
                    "id":row["id"],
                    "event_type":row["event_type"],
                    "argument_hash":row["argument_hash"],
                    "payload":json.loads(row["payload"]),
                    "created_at":row["created_at"]
                }
                events.append(event)
            if len(events) == limit:
                result_cursor = {
                    "created_at":events[-1]["created_at"],
                    "id":events[-1]["id"]
                }
    return {
        "events":events,
        "next_cursor":result_cursor
    }
            

    
