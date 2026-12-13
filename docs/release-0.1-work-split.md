# Sentinel Release 0.1 Work Split

- **Goal:** A secure MCP gateway and a minimal public sandbox demo.
- **Workflow:** Codex scaffolds your tasks with interfaces, hints, docstrings and acceptance tests. You implement them; Codex reviews correctness and performance, then completes integration and coverage.
- **Gate:** Codex verifies each milestone's acceptance criteria before moving on. Security invariants are never skipped and benchmark results are measured.

## M0 - Project setup

- ✅ Create the Python environment and install dependencies using the provided instructions - **Codex**.
- ✅ Implement the FastAPI app factory, lifespan and `/healthz` endpoint from a scaffold - **You**.
- ✅ Configure Docker Compose services for the API, PostgreSQL and Redis from a scaffold - **You**.
- ✅ Implement `/readyz` dependency checks using the provided interfaces and tests - **You**, with Codex completing error handling and integration.
- ✅ Scaffold the project, configuration, endpoint tests and Compose structure; explain how they fit together - **Codex**.
- 🟡 Complete migration setup, metrics, Dockerfile, CI, tooling and remaining tests; review your setup and verify the stack - **Codex**. Local checks pass; hosted CI and the exact Make targets still need verification.

## M1 - Identity and tenant isolation

- Implement API key generation and verification against the supplied interface and security tests - **You**.
- Choose the initial admin identity and demo users - **You**.
- Scaffold key handling and explain hashing, constant-time comparison and secret handling - **You**.
- Build identities, roles, authentication, admin endpoints, RLS and tenant-aware foreign keys - **You**.
- Review key handling; test isolation, spoofing, permissions and revocation - **Codex**.

## M2 - Policy engine

- Implement the three-valued condition evaluator against the supplied acceptance tests - **You**.
- Choose the demo's allowed and denied tools and resources - **You**.
- Scaffold the evaluator and explain TRUE, FALSE and ERROR behavior - **Codex**.
- Build policy loading, bindings, deny precedence, versioning, CLI and example policies - **Codex**.
- Review the evaluator and run precedence, property and security tests - **Codex**.

## M3 - Audit and observability

- Implement the baseline log redactor against canary tests - **You**.
- Decide which decision details appear in the demo - **You**.
- Scaffold the redactor and explain which inputs and sinks it must cover - **Codex**.
- Build audit storage, querying, metrics, queue handling and graceful shutdown - **Codex**.
- Review the redactor and test audit persistence, isolation and secret leakage - **Codex**.

## M4 - Execution governance

- Implement server-side run limit validation and clamping against the supplied tests - **You**.
- Choose sensible demo limits - **You**.
- Scaffold the limit interface and explain client requests versus server maxima - **Codex**.
- Build atomic Redis reservations, rate limits, deadlines, recovery, reconciliation and revocation - **Codex**.
- Review limit handling and test concurrency, crashes, state loss and no refund after forwarding - **Codex**.

## M5 - MCP gateway

- Implement tool-list filtering using the supplied policy interface and tests - **You**.
- Review MCP limitations and choose the demo tools - **You**.
- Scaffold filtering and explain identity, tool visibility and authorization - **Codex**.
- Run the SDK spike; build upstream registry, credential protection, catalog, session binding and call pipeline - **Codex**.
- Review filtering; test real clients, session isolation, schema validation and failure paths - **Codex**.

## M6 - Demo and release

- Implement one demo scenario and its expected protected and unprotected outcomes - **Codex**.
- Choose hosting, complete required account steps and review the demo - **You**.
- Scaffold the scenario and explain the runner and sandbox boundaries - **Codex**.
- Build the remaining scenarios, isolated sandbox, demo API and minimal results page - **Codex**.
- Run release acceptance and security checks; record real benchmark results and limitations - **Codex**.
- Prepare deployment, quick-start instructions and release artifacts - **Codex**.

## Later releases

- Approvals, LLM proxy, streaming redaction and full playground - **Release 0.2**.
- Model evaluation, advanced observability, SDK and integrations - **Release 0.3**.
