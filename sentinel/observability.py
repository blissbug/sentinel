"""Structured application logging with a fail-closed redaction processor."""

from typing import cast

import structlog
from structlog.typing import EventDict, WrappedLogger

from sentinel.correlation import request_id
from sentinel.dlp.redactor import redact


def redact_event(_logger: WrappedLogger, _method: str, event: EventDict) -> EventDict:
    """Remove sensitive values before a structured event is rendered."""
    try:
        current_id = request_id.get()
        if current_id is not None:
            event["request_id"] = current_id
        return cast(EventDict, redact(event))
    except (TypeError, RecursionError):
        return {"event": "log event withheld: redaction failed"}


def configure_logging() -> None:
    """Configure Sentinel's structured application logs."""
    structlog.configure(processors=[redact_event, structlog.processors.JSONRenderer()])
