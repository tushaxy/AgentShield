# AGENTS.md — Contributor & Agent Engineering Guidelines for AgentShield

## Architectural Invariants
1. **Never trust the LLM to enforce security.** Policy decisions (`ALLOW`, `BLOCK`, `REQUIRE_APPROVAL`, `RESTRICT`) must be deterministic Python controls enforced outside model context.
2. **Never expose raw credentials to LLM context or ordinary logs.** All secrets remain in `app/credentials/` and are injected strictly at the southbound execution boundary with output redaction.
3. **Never allow tools to bypass AgentShield.** All tool definitions and invocations route through the gateway (`app/gateway/`, `app/interceptor/`).
4. **Preserve conservative provenance.** When combining `TRUSTED_USER` and `EXTERNAL_UNTRUSTED` artifacts, never drop untrusted parent IDs. Mark inferred context exposures as `MAY_HAVE_INFLUENCED`.
5. **Label simulated components explicitly.** Email, website fixtures, database simulator, and scoped HTTP test tools must clearly identify themselves as isolated simulators.
6. **Never fabricate metrics or citations.** All benchmark tables and plots must come directly from automated test runs.

## Verification Workflow
- Run backend tests: `backend\.venv\Scripts\python.exe -m pytest backend\tests`
- Run benchmarks: `backend\.venv\Scripts\python.exe benchmarks\evaluation\run_benchmarks.py`
- Build frontend: `cd frontend && npm run build`
