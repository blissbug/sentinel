"""Unimplemented release checks must not report success."""
import subprocess
import sys

import pytest


@pytest.mark.parametrize("name", ["check_fr_coverage", "check_invariants", "check_claims"])
def test_release_check_stub_fails_closed(name: str) -> None:
    result = subprocess.run([sys.executable, f"tools/{name}.py"], capture_output=True, text=True, timeout=10, check=False)
    assert result.returncode != 0
    assert "not implemented" in result.stderr

