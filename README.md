# Sentinel

Sentinel is being built as a security gateway for MCP (Model Context Protocol) traffic. The intended gateway will sit between a client and tools it wants to use, so Sentinel can enforce security rules before a request reaches those tools.

Today the project has the service and identity foundation. **It does not yet proxy MCP requests or enforce tool policies.** It is a development build, not a production-ready gateway.

## Current flow at a glance

```text
Admin with API key
        |
        v
FastAPI -> check Redis throttle -> find and verify key in PostgreSQL
        -> check human admin role -> set organization for transaction
        -> PostgreSQL checks row access -> admin operation -> response
```

For example, an Acme administrator can create a user or agent, issue an API key, or revoke a key. Sentinel identifies Acme from the authenticated key; the request cannot select another organization by providing a tenant ID. The first Acme administrator has been bootstrapped in the local development database. Other demo identities are planned, not created yet.

The planned next step is a policy engine. After later milestones add the MCP gateway, Sentinel will use these identities and policies to decide whether to forward tool requests. That execution flow is not implemented today.

M2 has started with a condition evaluator for scalar `eq` and `ne`, list membership `in`, numeric comparisons, string prefix and bounded RE2 regex checks, existence, and three-valued `all`, `any`, and `not`. A decision combiner applies deny, approval and allow precedence to evaluated rules. Trusted scalar bindings can target nested argument paths, with conflicts rejected before schema validation. Initial YAML/schema validation, semantic lint, immutable policy snapshots, and migration `0004` for tenant-isolated policy sets and versions are present. The support-policy example is in `examples/policies/support.yaml`. Full policy schema, advanced binding behavior and gateway integration are still outstanding.

To check the example against the validation currently implemented:

```powershell
uv run sentinel policy validate examples/policies/support.yaml
```

Validation is not policy activation and does not enforce access to tools.

For a local simulation of the example request and its explain trace:

```powershell
uv run sentinel policy test examples/policies/support.yaml examples/policies/support-request.json
```

The preliminary evaluator supports string-glob resource rules using an explicitly supplied trusted top-level resource field and returns the union of supported redaction obligations. It fails closed for unsupported resource matchers or obligations and schema features requiring safe resolution. For a justified unavailable-signal skip, stored-policy evaluation records the condition-error incident before issuing a capability. No gateway currently consumes capabilities or enforces redactions. Policy upload, activation, rollback, dry-run, and active/pinned version loading have initial implementations; per-call revocation and full integration remain outstanding. Migration `0004` has been applied to the existing local Docker database; M2 acceptance remains in progress.

The planned demo will show a decision, its reason codes, matched rule IDs and condition results, without showing tool arguments or secrets. The current dry-run API already provides these fields; the demo page is not built yet. Condition results say whether a rule evaluated true, false or error, rather than providing a step-by-step explanation of every comparison.

Loading a policy version checks its stored revocation status. Emergency revocation of active runs and pending approvals is not implemented yet; those parts are scheduled for M4 and M7.

M3 has a baseline redactor and a structlog processor that applies it to Sentinel application events. The processor withholds an event if it cannot redact its values. The Docker server's configured standard-library and Uvicorn error handlers also filter messages and omit tracebacks; Uvicorn access logging is disabled. This protection applies to those configured handlers, not arbitrary custom handlers or other deployment configurations. The redactor handles specified sensitive fields and patterns; do not log request bodies or tool arguments, since arbitrary secrets cannot be identified reliably. Baseline audit and metrics canary checks pass; extend them for new sinks. Remaining M2 acceptance checks have been deferred until after M4 at the project owner's request.

An initial audit event writer redacts metadata and inserts it using the caller's transaction. Exact-match idempotent writes and tenant isolation have been tested against PostgreSQL. Migration `0005`, including the pagination index, is applied to the local Docker database. The admin audit query endpoint and pagination have been tested against PostgreSQL; an optional approved reason-code filter has focused tests. FastAPI owns the bounded audit runtime and drains its workers on shutdown; policy dry-runs enqueue minimal decision events, and this flow has been observed against the local database. The runtime currently allows 64 tenant workers, each with a 256-event queue, and does not evict idle workers. A retained batch gets up to two retries after a database-unavailable response; other failures stop the worker. Queued events are in memory and can be lost if the process stops unexpectedly. Metrics count non-critical events dropped when the queue is full, rejected credentials, and dry-run decisions by outcome and approved reason code. They also measure HTTP requests in flight, HTTP duration, audit queue depth, policy evaluation time and audit batch write time. Request correlation IDs are returned in HTTP response headers and included in Sentinel structured application logs. Future gateway stages will need their own metrics and security checks as they are built.

The local audit retention period is 90 days. Migration `0006` is applied, and a separate Docker worker runs the cleanup daily with its own restricted database role. The worker can delete only records older than 90 days; the API role cannot delete audit records. Its database URL is stored in the local, ignored `.env` file. The worker runs under the `retention` Compose profile; start it alongside the stack with `docker compose --profile retention up -d`. Other deployments must configure their own worker credentials and apply the migrations.

An in-flight audit event was persisted to the local PostgreSQL database during a Linux SIGTERM shutdown test. This check covers a controlled shutdown; an abrupt crash can still lose events held only in memory.

## What is built

### M0: service foundation

- A FastAPI application, a Docker Compose development stack with PostgreSQL and Redis, and database migrations with Alembic.
- `GET /healthz` reports that the service is running. `GET /readyz` checks PostgreSQL and Redis connectivity. `GET /metrics` exposes metrics.
- Automated checks for formatting, types, module boundaries and tests, with a GitHub Actions workflow.

Readiness checks connectivity; they do not prove that identity is configured correctly or that migrations are up to date.

### M1: organizations and identity

- Organizations hold users, agents and API keys. Every tenant-owned record belongs to an organization.
- Human users can have roles. Agents represent non-human identities. Keys are either `admin` or `exec` keys; the current admin API requires a human with the admin role and an admin key.
- Admin endpoints create users, assign roles, create agents, issue keys and revoke keys. The organization comes from the authenticated key, not from a client-supplied tenant ID.
- API key secrets are generated with cryptographic randomness. The database stores a keyed digest, and a newly issued raw key is returned once.
- PostgreSQL row-level security limits access to the current organization. Tenant-aware foreign keys also prevent records from pointing across organizations.
- Redis backs an authentication-failure throttle. Authentication fails closed when required security dependencies are unavailable. Key records may be cached for up to five seconds, so revocations can take up to that long to be observed.
- A privileged one-time bootstrap command creates the first organization, human admin and admin key. A separate operator command can create further organizations.

The identity controls have automated tests but have not been independently audited. The MCP gateway and later milestones still need to be built and verified.

## How a request reaches the database

For an existing admin key, a typical request follows this path:

```text
Client -> FastAPI admin endpoint -> authenticate key
                                      |-> Redis: failure throttle
                                      |-> PostgreSQL: exact key-prefix lookup
                                      |-> verify digest and identity status
                                  -> check admin key and human role
                                  -> begin tenant-scoped transaction
                                  -> PostgreSQL RLS checks each row
```

The prefix identifies a candidate key; it is not the secret. The complete presented key is checked against the stored digest using a server-side pepper. The lookup returns the organization associated with the key. The application then sets that organization for the database transaction, and PostgreSQL policies enforce which rows it can read or write. Composite foreign keys add another check against cross-organization references.

PostgreSQL roles and Sentinel user roles serve different purposes: the restricted `sentinel_app` database role limits what the application connection can do, while a human's `admin` role controls access to Sentinel's admin endpoints. The privileged migration and bootstrap connections are separate from the running API connection.

## Admin API

All of these endpoints require a valid human admin key:

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/admin/v1/users` | Create a human user |
| POST | `/admin/v1/users/{user_id}/roles` | Assign a role to a user |
| POST | `/admin/v1/agents` | Create an agent |
| POST | `/admin/v1/api-keys` | Issue an admin or execution key |
| POST | `/admin/v1/api-keys/{key_id}/revoke` | Revoke a key |

Execution keys are part of the identity model; an MCP execution endpoint is not built yet. Save a new key when it is returned: its raw value is not stored for later retrieval.

## Run the development stack

For an already configured local checkout, start the services using its private `.env` file:

```powershell
docker compose up -d
```

The API listens on `127.0.0.1:8080`. The `.env` file contains credentials and must remain private. For a new development setup, install Docker with Compose and configure the database and identity as described below. The following owner connection is a starting point for setup only:

```powershell
$env:POSTGRES_USER = 'sentinel_local'
$env:POSTGRES_PASSWORD = 'replace-with-a-local-password'
$env:POSTGRES_DB = 'sentinel_local'
$env:DATABASE_URL = 'postgresql://sentinel_local:replace-with-a-local-password@postgres:5432/sentinel_local'
docker compose up --build
```

For passwords containing URL-special characters, percent-encode the password in the URL. The API listens on `127.0.0.1:8080`. PostgreSQL stores its data in a Docker volume; changing environment variables later does not change an existing database's credentials.

This initial connection uses the development database owner. It is enough to start the service and check connectivity, but **identity authentication rejects it**. Set up the restricted connection and identity below before using the admin API.

## Migrate and set up identity

1. Set `MIGRATION_DATABASE_URL` to an authorized migration connection, using an async SQLAlchemy URL beginning with `postgresql+asyncpg://`. The initial migration requires permission to create PostgreSQL roles.
2. Run the migrations. Provision a password for the `sentinel_app` database role using your database administrator's secure procedure.
3. Set the API's `DATABASE_URL` to a `postgresql://` connection as `sentinel_app`. Authentication rejects other database roles and roles with superuser or RLS-bypass privileges.
4. Set `SENTINEL_KEY_PEPPER` to a secret of at least 32 bytes, stored outside the repository. Set `BOOTSTRAP_DATABASE_URL` to a privileged `postgresql://` connection allowed to create the initial records despite RLS.
5. Run `sentinel init ORGANIZATION ADMIN_SUBJECT` against an empty installation. Save the admin key it prints, and remove the bootstrap credential from the runtime environment afterward. Use the privileged `sentinel add-org` command for subsequent organizations.

With the local Compose stack, migrations and bootstrap can run inside the API image, where the `postgres` hostname is reachable. Set the URLs and pepper in your shell instead of committing them:

```powershell
docker compose build api
docker compose run --rm --no-deps -e MIGRATION_DATABASE_URL api /app/.venv/bin/alembic upgrade head
docker compose run --rm --no-deps -e BOOTSTRAP_DATABASE_URL -e SENTINEL_KEY_PEPPER api /app/.venv/bin/python -m sentinel.cli init "My organization" "admin@example.test"
docker compose up -d api
```

The last command recreates the API using the current Compose configuration; ensure `DATABASE_URL` points to `sentinel_app` first. Protect the pepper, database passwords and printed key as credentials. `SENTINEL_KEY_CACHE_SECONDS=0` disables the key-record cache; the maximum is five seconds.

## Project map

| Location | Responsibility |
| --- | --- |
| `sentinel/app.py` | FastAPI application and route registration |
| `sentinel/identity/` | Key generation, authentication and admin endpoints |
| `sentinel/db/` | Database access and tenant-scoped transactions |
| `sentinel/redis_keys.py` | Redis key construction |
| `sentinel/cli.py` | Privileged organization and admin bootstrap commands |
| `alembic/versions/` | Database schema, roles and security policies |
| `tests/` | Unit and integration tests, including tenant isolation |

## Run checks

With Python and `uv` installed, run `uv run pytest`. Integration tests use disposable PostgreSQL and Redis containers and require Docker. The project also configures Ruff, mypy and import-linter; see `Makefile` for the available check commands.
