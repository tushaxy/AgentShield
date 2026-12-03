# AgentShield API Reference

Base URL: `http://localhost:8000/api/v1`

- `GET /health` — Service health and cryptographic ledger verification status.
- `GET /dashboard/overview` — Live aggregated metrics, ledger integrity status, and recent audit events.
- `GET /tools` — Tool definitions served exclusively through the gateway.
- `POST /agent/run` — Execute an `AgentHost` turn using modular LLM adapters (`mock`, `openai`, `anthropic`, `gemini`, `local`).
- `POST /gateway/tool-call` — Intercept and evaluate a tool invocation through Layer 2/3/4.
- `GET /sessions` — List active/recorded agent sessions and context provenance IDs.
- `GET /provenance/nodes` — Query provenance nodes (filterable by `session_id`).
- `GET /provenance/lineage/{provenance_id}` — Reconstruct ancestor DAG, edge types (`OBSERVED_FLOW` vs `MAY_HAVE_INFLUENCED`), and anomalies.
- `GET /provenance/ledger/verify` — Verify append-only SHA-256 hash chain and trust-anchor HMAC.
- `GET /memory` | `POST /memory/write` | `POST /memory/read` | `POST /memory/{id}/quarantine` | `POST /memory/{id}/rollback` | `DELETE /memory/{id}` — Persistent memory security lifecycle.
- `GET /approvals` | `POST /approvals/{id}/decide` — Human approval inspection & single-use capability issuance.
- `GET /capabilities` | `POST /capabilities/issue` | `POST /capabilities/{id}/revoke` — Action-scoped capability registry.
- `GET /policies` | `POST /policies` | `POST /policies/{id}/toggle` — Deterministic policy rule management.
- `GET /credentials` | `POST /credentials` | `POST /credentials/{name}/rotate` — Encrypted vault metadata & rotation (never returns raw secrets).
- `GET /audit/events` — Filterable audit log query (`agent_id`, `session_id`, `tool_name`, `risk_classification`, `decision`, `threat_category`, `date_from`, `date_to`).
- `GET /benchmarks/results` — Latest real multi-seed benchmark evaluation runs.
- `GET /config` — Active sanitized runtime configuration.
