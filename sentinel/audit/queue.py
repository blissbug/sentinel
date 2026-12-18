"""Bounded queue for redacted audit metadata awaiting persistence."""

import asyncio
import threading
from typing import cast
from weakref import WeakSet

from prometheus_client import Counter, Gauge

from sentinel.dlp.redactor import redact

AUDIT_EVENTS_DROPPED = Counter(
    "sentinel_audit_events_dropped", "Non-critical audit events dropped because the queue is full."
)
AUDIT_QUEUE_DEPTH = Gauge("sentinel_audit_queue_depth", "Audit events waiting in in-process queues.")
_queues: WeakSet[asyncio.Queue[dict[str, object]]] = WeakSet()
_queues_lock = threading.Lock()


def _queue_depth() -> int:
    with _queues_lock:
        return sum(queue.qsize() for queue in _queues)


AUDIT_QUEUE_DEPTH.set_function(_queue_depth)


class AuditQueue:
    """Queue redacted metadata; durable write-ahead events use the writer directly."""

    def __init__(self, capacity: int) -> None:
        """Require a positive integer capacity; reject booleans with ValueError."""
        if not isinstance(capacity,int) or isinstance(capacity,bool) or capacity <= 0:
            raise ValueError
        self.queue:asyncio.Queue[dict[str, object]] = asyncio.Queue(maxsize=capacity)
        with _queues_lock:
            _queues.add(self.queue)

    async def submit(self, event: dict[str, object], *, critical: bool) -> bool:
        """Redact before enqueueing; never mutate the supplied event.

        If the queue is full, return False for non-critical events; critical
        submissions wait for space. Return True once queued. Propagate redaction
        errors. Events must contain approved metadata, not raw request bodies or
        tool arguments. Being queued does not mean an event is persisted.
        """
        redacted_event:dict[str, object] = cast(dict[str, object], redact(event))
        if critical:
            await self.queue.put(redacted_event)
        else:
            try:
                self.queue.put_nowait(redacted_event)
            except asyncio.QueueFull:
                AUDIT_EVENTS_DROPPED.inc()
                return False
        return True

    async def get(self) -> dict[str, object]:
        """Wait for and remove the oldest queued event."""
        return await self.queue.get()

    async def get_batch(self, max_items: int) -> list[dict[str, object]]:
        """Wait for one event, then take available events up to max_items.

        Reject non-positive, non-integer and boolean sizes with ValueError.
        After the first event, do not wait for the queue to fill. Returned
        events remain unfinished until the caller calls task_done for each.
        """
        if not isinstance(max_items,int) or isinstance(max_items,bool) or max_items <= 0:
            raise ValueError

        events = []
        event = await self.queue.get()
        events.append(event)

        while len(events) < max_items:
            try:
                event = self.queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            events.append(event)

        return events
            
    def task_done(self) -> None:
        """Mark one retrieved event as processed."""
        return self.queue.task_done()

    async def join(self) -> None:
        """Wait until all queued events have been marked processed."""
        return await self.queue.join()
