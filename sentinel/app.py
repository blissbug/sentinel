"""FastAPI application entry point."""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Response, status
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from sentinel import readiness
from sentinel.identity.admin import router as admin_router
from sentinel.identity.policies import router as policy_router
from sentinel.observability import configure_logging


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
    """Manage resources for the lifetime of the application.

    M0 starts with no resources here; later work will add startup and shutdown.
    """
    yield  # Makes this an async generator for asynccontextmanager.


def create_app() -> FastAPI:
    """Create an app with the lifespan and a GET /healthz endpoint.

    The health endpoint returns HTTP 200 and the JSON object {"status": "ok"}.
    It reports process health and does not check external dependencies.
    """
    configure_logging()
    app = FastAPI(lifespan=lifespan)
    app.include_router(admin_router)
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


