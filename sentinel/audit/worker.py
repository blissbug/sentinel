"""One-tenant audit worker with an in-memory pending batch."""

import asyncio

from fastapi import HTTPException

from sentinel.audit.flush import flush_audit_batch
from sentinel.audit.queue import AuditQueue
from sentinel.identity.auth import Principal


class AuditWorker:
    """Process one trusted tenant's dedicated queue with one runner at a time."""

    def __init__(self, queue: AuditQueue, principal: Principal, batch_size: int) -> None:
        if not isinstance(batch_size, int) or isinstance(batch_size, bool) or batch_size < 1:
            raise ValueError("batch_size must be a positive integer")
        self.queue = queue
        self.principal = principal
        self.batch_size = batch_size
        self.pending: list[dict[str, object]] | None = None

    async def run_once(self) -> None:
        """Collect one batch if needed and attempt to flush it once.

        Save a newly collected batch in self.pending before awaiting the flush.
        Pass the queue, trusted principal and pending batch to flush_audit_batch.
        Clear self.pending only after the flush succeeds. If it raises or the
        task is cancelled, propagate the error and leave the batch available to
        the caller. A later call uses that same batch before collecting another.

    The supervisor handles bounded retries; callers must not run concurrent
    cycles on this worker. Event IDs must remain unchanged across retries.
        """
        if self.pending is None:
            res = await self.queue.get_batch(self.batch_size)
            self.pending = res

        await flush_audit_batch(self.queue,self.principal,self.pending)

        self.pending = None


async def _run_with_retry(worker: AuditWorker) -> None:
    """Retry a retained batch after a temporary database-unavailable response."""
    for attempt in range(3):
        try:
            await worker.run_once()
            return
        except HTTPException as exc:
            if exc.status_code != 503 or worker.pending is None or attempt == 2:
                raise
            await asyncio.sleep(0.1 * (2 ** attempt))


async def run_audit_worker(worker: AuditWorker, stop: asyncio.Event) -> None:
    """Run sequential cycles until asked to stop, without losing an active batch.

    Return immediately if stop is already set. While running, wait for either
    a cycle or stop. When stop arrives, cancel a cycle waiting for its first
    queue item, but allow a cycle with worker.pending set to finish. Propagate
    worker errors. On external cancellation, clean up child tasks and propagate
    cancellation; a cancelled flush may have an uncertain commit outcome.
    Retry a retained batch at most twice after database-unavailable responses;
    other failures and exhausted retries stop the worker.

    Only one supervisor may operate a worker. Producers must be stopped before
    the caller asks this supervisor to stop.
    """
    if stop.is_set():
        return

    stop_task = asyncio.create_task(stop.wait())
    cycle_task: asyncio.Task[None] | None = None
    try:
        while not stop.is_set():
            cycle_task = asyncio.create_task(_run_with_retry(worker))
            done, _ = await asyncio.wait({cycle_task, stop_task}, return_when=asyncio.FIRST_COMPLETED)
            if cycle_task in done:
                cycle_task.result()
            if stop_task in done:
                if cycle_task not in done:
                    if cycle_task.done():
                        cycle_task.result()
                    elif worker.pending is None:
                        cycle_task.cancel()
                        await asyncio.gather(cycle_task, return_exceptions=True)
                    else:
                        await cycle_task
                return
    finally:
        tasks = [stop_task] if cycle_task is None else [stop_task, cycle_task]
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
