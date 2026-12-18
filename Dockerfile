FROM python:3.12-slim AS builder
WORKDIR /app
RUN pip install --no-cache-dir uv
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

FROM python:3.12-slim
WORKDIR /app
RUN useradd --create-home --uid 10001 sentinel
COPY --from=builder /app/.venv /app/.venv
COPY sentinel ./sentinel
COPY logging.json ./
COPY alembic.ini ./
COPY alembic ./alembic
USER sentinel
EXPOSE 8080
CMD ["/app/.venv/bin/uvicorn", "sentinel.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8080", "--workers", "1", "--log-config", "logging.json", "--no-access-log"]
