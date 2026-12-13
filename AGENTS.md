# Sentinel working rules

- Follow the user's instructions and complete each milestone's acceptance checks before advancing.
- Authorization is deterministic and never delegated to a model or classifier.
- Tenant-owned tables require RLS, tenant-aware foreign keys and cross-tenant tests. Build Redis keys centrally.
- Validate, authorize, hash and forward the same bound arguments. Reservation transitions belong in Lua.
- Fail closed on security dependency failures; never refund calls that may have been forwarded.
- Avoid blocking I/O in async code, set network timeouts and manage background tasks in the app lifespan.
- Never log keys, request bodies or tool arguments without the redactor; expand canary tests for new paths.
- Never invent benchmark results or security claims; preserve raw evidence for measured claims.
- Record ambiguous security decisions in docs/decisions and choose the more restrictive behavior.
- Test requirements and invariants, run lint, typecheck and tests, and update the changelog.
