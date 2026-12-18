"""Low-cardinality metrics for currently implemented processing stages."""

from prometheus_client import Counter, Gauge, Histogram

HTTP_IN_FLIGHT = Gauge("sentinel_http_in_flight", "HTTP requests currently being handled.")
HTTP_DURATION = Histogram("sentinel_http_duration_seconds", "Time spent handling an HTTP request.")
POLICY_EVALUATION_DURATION = Histogram(
    "sentinel_policy_evaluation_duration_seconds", "Time spent evaluating a dry-run policy."
)
AUDIT_WRITE_DURATION = Histogram("sentinel_audit_write_duration_seconds", "Time spent writing an audit batch.")
AUTH_FAILURES = Counter("sentinel_auth_failures", "Rejected authentication attempts.")
