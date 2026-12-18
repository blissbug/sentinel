"""Tenant workers must not share queues or grow without a bound."""

from uuid import UUID

import pytest

from sentinel.audit.registry import AuditWorkerRegistry
from sentinel.identity.auth import Principal


def principal(tenant: int, key: int = 3) -> Principal:
    return Principal(UUID(int=tenant), UUID(int=key), "admin", None, UUID(int=4), ("admin",))


def test_workers_are_reused_within_tenant_and_separated_across_tenants() -> None:
    registry = AuditWorkerRegistry(max_tenants=2, queue_capacity=3, batch_size=2)
    first = registry.get_or_create(principal(1))
    assert registry.get_or_create(principal(1, 5)) is first
    other = registry.get_or_create(principal(2))
    assert first is not other and first.queue is not other.queue
    assert [worker.principal.tenant_id for worker in registry.workers()] == [UUID(int=1), UUID(int=2)]


def test_tenant_capacity_rejects_new_tenants_without_replacing_existing_workers() -> None:
    registry = AuditWorkerRegistry(max_tenants=1, queue_capacity=2, batch_size=1)
    first = registry.get_or_create(principal(1))
    with pytest.raises(RuntimeError, match="capacity"):
        registry.get_or_create(principal(2))
    assert registry.workers() == (first,)


@pytest.mark.parametrize("value", [0, -1, True])
@pytest.mark.parametrize("field", ["max_tenants", "queue_capacity", "batch_size"])
def test_invalid_registry_limits_are_rejected(field: str, value: int) -> None:
    settings = {"max_tenants": 1, "queue_capacity": 1, "batch_size": 1}
    settings[field] = value
    with pytest.raises(ValueError):
        AuditWorkerRegistry(**settings)
