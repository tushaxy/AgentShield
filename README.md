# AgentShield

**Persistent Provenance-Aware Security Gateway for Autonomous AI Agents**

AgentShield is a research-grade security platform that mediates interactions between AI agents and external tools (including Model Context Protocol [MCP] 2.x servers), maintains an append-only hash-chained persistent provenance ledger across sessions, enforces deterministic action-scoped capability policies, isolates credentials at the execution boundary, and benchmarks defenses against indirect prompt injection and persistent memory poisoning.

## Quickstart (Local Development)

1. **Start the Backend API (port 8000):**
   ```bash
   cd agentshield/backend
   .venv\Scripts\python.exe -m uvicorn app.main:app --host 0.0.0.0 --port 8000
   ```
2. **Seed Demo Sessions & Run 5-Seed Benchmarks (optional, already pre-seeded):**
   ```bash
   cd agentshield
   backend\.venv\Scripts\python.exe scripts\seed_demo.py
   ```
3. **Start the Frontend UI (port 3000):**
   ```bash
   cd agentshield/frontend
   npm run dev
   ```
4. **Run Backend Tests:**
   ```bash
   cd agentshield/backend
   .venv\Scripts\python.exe -m pytest tests -v
   ```

## Project Structure

- `backend/` — FastAPI + SQLAlchemy + MCP 2.3.0 gateway, provenance ledger, deterministic policy engine, capability issuer, credential vault, memory security adapter, and isolated tool simulators.
- `frontend/` — Next.js 16 + TypeScript + Tailwind CSS monitoring platform & interactive `@xyflow/react` Provenance Explorer.
- `benchmarks/` — Synthetic attack suites (Groups A–D), benign workloads, Baselines 0–4, and reproducible multi-seed evaluation/plotting scripts.
- `research/` — Literature review, prior-art matrix, threat model, experiment protocol, methodology, real results, and paper outline.
- `infrastructure/` — Dockerfiles, PostgreSQL initialization, and `docker-compose.yml`.
- `docs/` — Installation, API, and demonstration guides.

## Safety Notice
All tool simulators (email, file sandbox, web fixtures, database, scoped HTTP) run strictly isolated in synthetic test environments. Never connect production credentials or run attack benchmarks against live external services.
