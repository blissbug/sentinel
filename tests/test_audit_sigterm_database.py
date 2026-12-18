"""Exercise real database persistence after a POSIX shutdown signal."""

import asyncio
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from sentinel.db.session import tenant_transaction
from sentinel.identity.auth import Principal


@pytest.mark.skipif(os.name != "posix", reason="SIGTERM handling requires POSIX")
def test_sigterm_persists_inflight_batch(tmp_path: Path) -> None:
    tenant = os.getenv("SENTINEL_SIGTERM_TENANT_ID")
    if not tenant or not os.getenv("DATABASE_URL"):
        pytest.skip("requires a dedicated test tenant and application database URL")
    tenant_id, event_id = UUID(tenant), uuid4()
    script = '''
import asyncio, os
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import UUID
import uvicorn
from sentinel.app import create_app
from sentinel.audit import worker as worker_module
from sentinel.identity.auth import Principal

original_flush = worker_module.flush_audit_batch
async def slow_flush(queue, principal, events):
    Path(os.environ["AUDIT_TEST_STARTED"]).write_text("started")
    await asyncio.sleep(1)
    await original_flush(queue, principal, events)
worker_module.flush_audit_batch = slow_flush
app = create_app()
original_lifespan = app.router.lifespan_context
@asynccontextmanager
async def lifespan(app):
    async with original_lifespan(app):
        principal = Principal(UUID(os.environ["AUDIT_TEST_TENANT"]), UUID(int=2), "admin", None, UUID(int=3), ("admin",))
        worker = app.state.audit_runtime.get_or_start(principal)
        await worker.queue.submit({"event_id": os.environ["AUDIT_TEST_EVENT"], "event_type": "policy_decision",
                                   "argument_hash": None, "payload": {"decision": "allow", "reasons": ["MATCHING_ALLOW"]}},
                                  critical=False)
        yield
app.router.lifespan_context = lifespan
uvicorn.run(app, host="127.0.0.1", port=int(os.environ["AUDIT_TEST_PORT"]), access_log=False)
'''
    started = tmp_path / "started"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = os.environ | {"AUDIT_TEST_STARTED": str(started), "AUDIT_TEST_PORT": str(port),
                        "AUDIT_TEST_TENANT": str(tenant_id), "AUDIT_TEST_EVENT": str(event_id)}
    process = subprocess.Popen([sys.executable, "-c", script], env=env, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 15
        while not started.exists() and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        assert started.exists(), "audit flush did not start"
        process.terminate()
        process.wait(timeout=10)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)

    async def event_exists() -> bool:
        principal = Principal(tenant_id, UUID(int=2), "admin", None, UUID(int=3), ("admin",))
        async with tenant_transaction(principal) as connection:
            return bool(await connection.fetchval("SELECT EXISTS(SELECT 1 FROM audit_events WHERE id = $1)", event_id))

    assert asyncio.run(event_exists()), "audit event was not persisted"
