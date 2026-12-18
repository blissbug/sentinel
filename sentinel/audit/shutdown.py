"""Wait for audit work to finish during a controlled shutdown."""

import asyncio
import math

from sentinel.audit.queue import AuditQueue


async def wait_for_audit_drain(queue: AuditQueue, timeout: float) -> None:
    """Wait for queued work to be acknowledged, with a finite timeout.

    Reject booleans, non-numeric values, non-finite numbers, and values at or
    below zero with ValueError. Await queue.join() using the timeout and let
    TimeoutError propagate. This function does not stop producers or workers,
    mark events done, or make queued events durable.
    """
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0 or not math.isfinite(timeout):
        raise ValueError("timeout must be a positive finite number")
    await asyncio.wait_for(queue.join(), timeout=timeout)


async def shutdown_audit_worker(
    queue: AuditQueue, stop: asyncio.Event, worker_task: asyncio.Task[None], timeout: float
) -> None:
    """Drain a stopped producer's queue, signal the worker, then await it.

    Use one positive finite timeout for the whole operation. Monitor the drain
    and worker concurrently so a failed or unexpectedly stopped worker cannot
    leave shutdown waiting for an undrainable queue. Signal stop after the queue
    drains; on errors, cancellation or timeout, signal stop in cleanup too.
    Clean up any drain-wait task. Propagate worker errors and TimeoutError.

    Never mark events done or cancel worker_task here; callers must retain the
    task and decide how to handle an unfinished or uncertain database write.
    Producers must already be stopped.
    """
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0 or not math.isfinite(timeout):
        raise ValueError("timeout must be a positive finite number")
    queue_task = asyncio.create_task(queue.join())

    try:
        async with asyncio.timeout(timeout):
            done,_ = await asyncio.wait([queue_task,worker_task],return_when=asyncio.FIRST_COMPLETED)

            if worker_task in done:
                worker_task.result()
                raise RuntimeError("worker stopped before queue drained")

            if queue_task in done:
                stop.set()
                await asyncio.shield(worker_task)
    finally:
        stop.set()
        if not queue_task.done():
            queue_task.cancel()
        await asyncio.gather(queue_task, return_exceptions=True)
