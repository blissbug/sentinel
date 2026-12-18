"""FastAPI application entry point."""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Response, status
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from sentinel import readiness
from sentinel.audit.api import router as audit_router
from sentinel.audit.registry import AuditWorkerRegistry
from sentinel.audit.runtime import AuditRuntime
from sentinel.correlation import correlation_middleware
from sentinel.identity.admin import router as admin_router
from sentinel.identity.policies import router as policy_router
from sentinel.observability import configure_logging


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
    """Own the audit runtime and drain its workers on application shutdown."""
    runtime = AuditRuntime(AuditWorkerRegistry(max_tenants=64, queue_capacity=256, batch_size=32))
    app.state.audit_runtime = runtime
    try:
        yield
    finally:
        await runtime.shutdown(timeout=5)


def create_app() -> FastAPI:
    """Create an app with the lifespan and a GET /healthz endpoint.

    The health endpoint returns HTTP 200 and the JSON object {"status": "ok"}.
    It reports process health and does not check external dependencies.
    """
    configure_logging()
    app = FastAPI(lifespan=lifespan)
    app.middleware("http")(correlation_middleware)
    app.include_router(admin_router)
    app.include_router(audit_router)
    app.include_router(policy_router)
    @app.get("/healthz",status_code=status.HTTP_200_OK)
    def health() -> dict[str,str]:
        return {
            "status":"ok"
        }

    @app.get("/readyz",status_code=status.HTTP_200_OK)
    async def ready(response: Response) -> dict[str, bool]:
        redis = await readiness.check_redis()
        postgres = await readiness.check_postgres()
        if redis and postgres:
            return {
                "redis":redis,
                "postgres":postgres
            }
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {
            "redis":redis,
            "postgres":postgres
        }

    @app.get("/metrics")
    def metrics() -> Response:
        return Response(content=generate_latest(), headers={"Content-Type": CONTENT_TYPE_LATEST})

    return app


