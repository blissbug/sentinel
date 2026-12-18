"""Filter standard-library log records before they reach a controlled sink."""

import logging

from sentinel.dlp.redactor import redact


class RedactingLogFilter(logging.Filter):
    """Sanitize the message and remove unsanitized traceback and stack data.

    Only use it with a formatter that emits the sanitized message and fixed
    metadata, not arbitrary extras. The Docker logging configuration uses it.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        """Sanitize a record in place and allow the sanitized record through.

        Render the message with record.getMessage(), redact the resulting text,
        and replace record.msg with the sanitized string. Clear record.args so
        the formatter cannot interpolate the old arguments again. Remove
        record.exc_info, record.exc_text and record.stack_info: they can contain
        unredacted data and are not needed by the controlled formatter.

        If rendering or redaction fails, replace the message with the fixed
        text 'log event withheld: redaction failed' and clear the same fields.
        Return True in both cases. Never include the original error in output.
        """

        try:
            message = record.getMessage()
            record.msg = redact(message)
        except Exception:  # noqa: BLE001 - logging must withhold any message it cannot safely process
            record.msg = "log event withheld: redaction failed"
        record.args = ()
        record.exc_info = None
        record.exc_text = None
        record.stack_info = None
        return True


