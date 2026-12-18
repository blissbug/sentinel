"""HTTP metrics must be bounded and cleaned up on errors."""

import pytest
from fastapi import Request, Response
from prometheus_client import REGISTRY

from sentinel.correlation import correlation_middleware


@pytest.mark.asyncio
@pytest.mark.parametrize("fails", [False, True])
async def test_request_metrics_record_success_and_failure(fails: bool) -> None:
    request = Request({"type": "http", "method": "GET", "path": "/private-canary", "headers": []})
    before_in_flight = REGISTRY.get_sample_value("sentinel_http_in_flight")
    before_count = REGISTRY.get_sample_value("sentinel_http_duration_seconds_count")
    assert before_in_flight is not None and before_count is not None

    async def handler(request: Request) -> Response:
        assert REGISTRY.get_sample_value("sentinel_http_in_flight") == before_in_flight + 1
        if fails:
            raise RuntimeError("expected")
        return Response()

    if fails:
        with pytest.raises(RuntimeError):
            await correlation_middleware(request, handler)
    else:
        await correlation_middleware(request, handler)
    assert REGISTRY.get_sample_value("sentinel_http_in_flight") == before_in_flight
    assert REGISTRY.get_sample_value("sentinel_http_duration_seconds_count") == before_count + 1


def test_http_metrics_have_no_request_specific_labels() -> None:
    metric = next(metric for metric in REGISTRY.collect() if metric.name == "sentinel_http_duration_seconds")
    assert all("private-canary" not in str(sample.labels) for sample in metric.samples)
