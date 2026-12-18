"""Exercise the actual Docker logging configuration in a separate process."""

import subprocess
import sys


def test_logging_config_redacts_controlled_server_and_root_handlers() -> None:
    script = '''
import json, logging, logging.config
from pathlib import Path
logging.config.dictConfig(json.loads(Path("logging.json").read_text()))
logging.getLogger("uvicorn.error").error("server %s", "sentinel-canary-secret")
try:
    raise ValueError("sentinel-canary-secret")
except ValueError:
    logging.getLogger("example").exception("root %s", "sentinel-canary-secret")
logging.getLogger("uvicorn.access").info("path sentinel-canary-secret")
'''
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=True, timeout=10)
    output = result.stdout + result.stderr
    assert "server [REDACTED]" in output
    assert "root [REDACTED]" in output
    assert "sentinel-canary-secret" not in output
    assert "Traceback" not in output
    assert "path " not in output
