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
- Treat 400 lines as the maximum added or changed in one work step. Break complex work into smaller steps and verify each step before continuing.
- Keep the milestone work split current: mark tasks clearly complete only after their checks pass, and respect the user's current assignments and delegations.
- For coding assigned to the user, scaffold interfaces, dependencies, type hints, docstrings and acceptance tests; explain the behavior and Python concepts without giving the complete implementation. Review their work for correctness and performance before completing integration and coverage.
- Explain changes in each file in normal language, including what changed, why, how it works and relevant design alternatives.
- Keep the README understandable and current about what is built and what remains. Keep docs/ and CHANGELOG.md local and untracked unless the user says otherwise.

