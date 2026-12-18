"""Request correlation IDs for structured application logging."""

import re
from contextvars import ContextVar
from time import perf_counter
from uuid import uuid4

from fastapi import Request, Response
from starlette.middleware.base import RequestResponseEndpoint

from sentinel.metrics import HTTP_DURATION, HTTP_IN_FLIGHT

request_id: ContextVar[str | None] = ContextVar("request_id", default=None)


async def correlation_middleware(request: Request, call_next: RequestResponseEndpoint) -> Response:
    """Set a safe request ID while handling this request and return it in a header.

    Accept X-Request-ID only if it consists of 1-64 ASCII letters, digits,
    dots, underscores or hyphens. Otherwise generate uuid4().hex. Set the
    request_id context variable, call the next handler, put the chosen ID in
    the response's X-Request-ID header and return the response. Restore the
    previous context even when the handler raises. Do not log rejected headers.

    The application registers this middleware for HTTP requests.
    """
    incoming = request.headers.get("X-Request-ID")
    chosen_id = incoming if incoming and re.fullmatch(r"[A-Za-z0-9._-]{1,64}", incoming) else uuid4().hex
    token = request_id.set(chosen_id)
    started = perf_counter()
    HTTP_IN_FLIGHT.inc()
    try:
        response = await call_next(request)
        response.headers["X-Request-ID"] = chosen_id
        return response
    finally:
        HTTP_DURATION.observe(perf_counter() - started)
        HTTP_IN_FLIGHT.dec()
        request_id.reset(token)


