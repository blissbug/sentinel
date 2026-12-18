"""Bounded registry of audit workers keyed by trusted tenant identity."""

from uuid import UUID

from sentinel.audit.queue import AuditQueue
from sentinel.audit.worker import AuditWorker
from sentinel.identity.auth import Principal


class AuditWorkerRegistry:
    """Create separate workers and queues for authenticated tenants.

    Callers must supply an authenticated principal. This in-process registry
    must only be accessed on its owning event loop; it does not start workers.
    """

    def __init__(self, *, max_tenants: int, queue_capacity: int, batch_size: int) -> None:
        for value in (max_tenants, queue_capacity, batch_size):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError("registry limits must be positive integers")
        self._max_tenants = max_tenants
        self._queue_capacity = queue_capacity
        self._batch_size = batch_size
        self._workers: dict[UUID, AuditWorker] = {}

    def get_or_create(self, principal: Principal) -> AuditWorker:
        """Return the tenant's worker, rejecting new tenants when at capacity."""
        worker = self._workers.get(principal.tenant_id)
        if worker is not None:
            return worker
        if len(self._workers) >= self._max_tenants:
            raise RuntimeError("audit tenant capacity reached")
        worker = AuditWorker(AuditQueue(self._queue_capacity), principal, self._batch_size)
        self._workers[principal.tenant_id] = worker
        return worker

    def workers(self) -> tuple[AuditWorker, ...]:
        """Return the currently registered workers for lifecycle management."""
        return tuple(self._workers.values())
