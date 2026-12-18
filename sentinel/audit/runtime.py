"""Own the background audit workers for one application instance."""

import asyncio
import math
from dataclasses import dataclass
from uuid import UUID

from sentinel.audit.registry import AuditWorkerRegistry
from sentinel.audit.shutdown import shutdown_audit_worker
from sentinel.audit.worker import AuditWorker, run_audit_worker
from sentinel.identity.auth import Principal


@dataclass(frozen=True)
class WorkerHandle:
    """Keep the worker, its stop signal and its running task together."""

    worker: AuditWorker
    stop: asyncio.Event
    task: asyncio.Task[None]


class AuditRuntime:
    """Own at most one background worker per authenticated tenant."""

    def __init__(self, registry: AuditWorkerRegistry) -> None:
        self.registry = registry
        self._handles: dict[UUID, WorkerHandle] = {}
        self._closing = False

    def get_or_start(self, principal: Principal) -> AuditWorker:
        """Return the tenant worker, starting its supervisor once if needed.

        Reject calls after shutdown begins. Reuse a running worker for the same
        tenant; if its task has already stopped, raise RuntimeError instead of
        returning a dead worker or starting an unreviewed retry. For a new
        tenant, get a worker from the bounded registry, create its stop event
        and supervisor task, and store all three in a WorkerHandle.

        Principal must come from authentication. Call on the owning event loop.
        """
        if self._closing:
            raise RuntimeError

        if principal.tenant_id in self._handles:
            handle = self._handles[principal.tenant_id]
            if handle.task.done():
                if not handle.task.cancelled():
                    handle.task.exception()
                raise RuntimeError("audit worker stopped")
            return handle.worker
        else:
            worker = self.registry.get_or_create(principal)
            stop = asyncio.Event()

            task = asyncio.create_task(run_audit_worker(worker,stop))

            handle = WorkerHandle(worker,stop,task)
            self._handles[principal.tenant_id] = handle

            return worker

    async def shutdown(self, timeout: float) -> None:
        """Close submissions, drain all tenant workers concurrently, and stop them.

        Reject invalid, non-positive or non-finite timeouts before closing.
        Set _closing before awaiting anything. Run shutdown_audit_worker for
        every handle concurrently, with the same timeout. Wait for all cleanup
        attempts even if one fails, then propagate a failure. Signal every stop
        event during cleanup, including on external cancellation. Do not mark
        events done, discard handles, or cancel worker tasks here.

        Producers holding existing queues must already have stopped; rejecting
        get_or_start alone does not prevent direct submissions to those queues.
        """
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0 or not math.isfinite(timeout):
            raise ValueError("timeout must be a positive finite number")

        self._closing = True
        shutdown_calls = []
        for handle in self._handles.values():
            shutdown = shutdown_audit_worker(handle.worker.queue,handle.stop,handle.task,timeout)
            shutdown_calls.append(shutdown)

        try:
            results = await asyncio.gather(*shutdown_calls,return_exceptions=True)

            for res in results:
                if isinstance(res,BaseException):
                    raise res    
        finally:
            for handle in self._handles.values():
                handle.stop.set()


