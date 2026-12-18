"""Standard logging must not forward credentials in controlled messages."""

import logging
import sys

from sentinel.logging_filter import RedactingLogFilter


def record(message: object, args: tuple[object, ...] = ()) -> logging.LogRecord:
    return logging.LogRecord("sentinel.test", logging.INFO, __file__, 1, message, args, None)


def test_rendered_message_is_redacted_and_arguments_cleared() -> None:
    entry = record("request failed: %s", ("sentinel-canary-secret",))
    assert RedactingLogFilter().filter(entry)
    assert entry.getMessage() == "request failed: [REDACTED]"
    assert not entry.args


def test_traceback_and_stack_are_removed() -> None:
    entry = record("safe message")
    try:
        raise ValueError("sentinel-canary-secret")
    except ValueError:
        entry.exc_info = sys.exc_info()
    entry.exc_text = "sentinel-canary-secret"
    entry.stack_info = "sentinel-canary-secret"
    assert RedactingLogFilter().filter(entry)
    assert entry.exc_info is None
    assert entry.exc_text is None
    assert entry.stack_info is None


def test_unrenderable_message_is_withheld() -> None:
    entry = record("%d", ("sentinel-canary-secret",))
    entry.exc_text = "sentinel-canary-secret"
    entry.stack_info = "sentinel-canary-secret"
    assert RedactingLogFilter().filter(entry)
    assert entry.getMessage() == "log event withheld: redaction failed"
    assert not entry.args
    assert entry.exc_text is None
    assert entry.stack_info is None


def test_sentinel_key_is_redacted_in_formatted_message() -> None:
    key = f"snl_exec_{'a' * 12}_{'b' * 43}="
    entry = record("credential: %s", (key,))
    assert RedactingLogFilter().filter(entry)
    assert entry.getMessage() == "credential: [REDACTED]"
