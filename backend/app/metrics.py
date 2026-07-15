"""Prometheus metrics used by the HTTP observability middleware."""

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest


HTTP_REQUESTS_TOTAL = Counter(
    "droponce_http_requests_total",
    "Total number of HTTP requests handled by DropOnce.",
    labelnames=("method", "route", "status"),
)

HTTP_ERRORS_TOTAL = Counter(
    "droponce_http_errors_total",
    "Total number of HTTP responses with a status code of 400 or greater.",
    labelnames=("method", "route", "status"),
)

HTTP_REQUEST_DURATION_SECONDS = Histogram(
    "droponce_http_request_duration_seconds",
    "Time spent handling HTTP requests.",
    labelnames=("method", "route"),
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
)


def observe_http_request(
    *,
    method: str,
    route: str,
    status_code: int,
    duration_seconds: float,
) -> None:
    status = str(status_code)

    HTTP_REQUESTS_TOTAL.labels(
        method=method,
        route=route,
        status=status,
    ).inc()

    HTTP_REQUEST_DURATION_SECONDS.labels(
        method=method,
        route=route,
    ).observe(duration_seconds)

    if status_code >= 400:
        HTTP_ERRORS_TOTAL.labels(
            method=method,
            route=route,
            status=status,
        ).inc()


def render_metrics() -> bytes:
    return generate_latest()


METRICS_CONTENT_TYPE = CONTENT_TYPE_LATEST
