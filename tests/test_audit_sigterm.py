"""A real SIGTERM should drain an in-flight audit batch on POSIX."""

import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest


@pytest.mark.skipif(os.name != "posix", reason="SIGTERM handling requires a POSIX process")
def test_sigterm_drains_inflight_batch(tmp_path: Path) -> None:
    script = '''
import asyncio, os
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import UUID
import uvicorn
from sentinel.app import create_app
from sentinel.audit import worker as worker_module
from sentinel.identity.auth import Principal

started = Path(os.environ["AUDIT_TEST_STARTED"])
persisted = Path(os.environ["AUDIT_TEST_PERSISTED"])
async def flush(queue, principal, events):
    started.write_text("started")
    await asyncio.sleep(1)
    persisted.write_text(str(len(events)))
    for event in events:
        queue.task_done()
worker_module.flush_audit_batch = flush
app = create_app()
original = app.router.lifespan_context
@asynccontextmanager
async def lifespan(app):
    async with original(app):
        principal = Principal(UUID(int=1), UUID(int=2), "admin", None, UUID(int=3), ("admin",))
        worker = app.state.audit_runtime.get_or_start(principal)
        await worker.queue.submit({"event": "test"}, critical=False)
        yield
app.router.lifespan_context = lifespan
uvicorn.run(app, host="127.0.0.1", port=int(os.environ["AUDIT_TEST_PORT"]), access_log=False)
'''
    started, persisted = tmp_path / "started", tmp_path / "persisted"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = os.environ | {"AUDIT_TEST_STARTED": str(started), "AUDIT_TEST_PERSISTED": str(persisted),
                        "AUDIT_TEST_PORT": str(port)}
    process = subprocess.Popen([sys.executable, "-c", script], env=env, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 15
        while not started.exists() and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        assert started.exists(), "audit flush did not start"
        process.terminate()
        process.wait(timeout=10)
        assert persisted.read_text() == "1"
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
