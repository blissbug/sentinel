"""Check sensitive values cannot reach Sentinel's structured log output."""

import structlog

from sentinel.app import create_app
from sentinel.dlp.redactor import CANARY, REDACTED


def test_structured_log_redacts_nested_values_and_messages(capsys: object) -> None:
    create_app()
    key = f"snl_exec_{'a' * 12}_{'b' * 43}="
    structlog.get_logger().info(f"credential {key} {CANARY}", details={"password": "hidden-value"})
    output = capsys.readouterr().out  # type: ignore[attr-defined]
    assert key not in output
    assert CANARY not in output
    assert "hidden-value" not in output
    assert REDACTED in output


def test_unredactable_event_is_withheld(capsys: object) -> None:
    create_app()
    structlog.get_logger().info("private-event", details=object())
    output = capsys.readouterr().out  # type: ignore[attr-defined]
    assert "private-event" not in output
    assert "log event withheld" in output
