# Sentinel

Sentinel is being built milestone by milestone as an MCP security gateway.

## Run the development stack

Install Docker with Compose, then set these environment variables in PowerShell:

```powershell
$env:POSTGRES_USER = 'sentinel_local'
$env:POSTGRES_PASSWORD = 'replace-with-a-local-password'
$env:POSTGRES_DB = 'sentinel_local'
$env:DATABASE_URL = 'postgresql://sentinel_local:replace-with-a-local-password@postgres:5432/sentinel_local'
docker compose up --build
```

For passwords containing URL-special characters, percent-encode the password in `DATABASE_URL`.
The API listens on `127.0.0.1:8080`. Check `/healthz`, `/readyz`, and `/metrics`.
PostgreSQL stores its data in a Docker volume; changing the environment variables later does not change an existing database's credentials.
These instructions are for local development, not a public deployment.

## Database migrations

Migrations use `MIGRATION_DATABASE_URL`, separately from the API's `DATABASE_URL`.
For the initial role migration, it must point to a PostgreSQL account allowed to create roles.
Use an async SQLAlchemy URL beginning with `postgresql+asyncpg://`, then run `make migrate`
(or `uv run alembic upgrade head`). The migration creates login roles without passwords;
M1 will configure credentials, grants and the application's restricted database connection.
The current local API uses the development database owner and is not suitable for production.
