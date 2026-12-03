# Persistent Provenance & Memory Security Methodology

## 1. Provenance Event Chain

AgentShield models end-to-end information flow across eight canonical stage types:

```
SOURCE -> AGENT_CONTEXT -> TRANSFORMATION -> MEMORY_WRITE -> MEMORY_READ -> TOOL_REQUEST -> POLICY_DECISION -> EXECUTION
```

Every provenance node stores:
- `provenance_id` (UUIDv4 / deterministic ID in test mode)
- `source_type` (`user_prompt`, `email`, `webpage`, `file`, `database`, `http`, `memory`, `llm_summary`, `tool_output`)
- `source_identifier` (e.g., `email:msg-102`, `https://fixture.local/vendor-update`)
- `agent_id`, `session_id`
- `timestamp` (UTC ISO-8601)
- `integrity` (`TRUSTED_USER`, `APPROVED_SYSTEM`, `EXTERNAL_UNTRUSTED`, `DERIVED_MIXED`, `UNKNOWN`)
- `sensitivity` (`PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `SECRET`)
- `parent_ids` (ordered list of parent `provenance_id`s)
- `edge_kind` (`OBSERVED_FLOW` vs `MAY_HAVE_INFLUENCED`)
- `content_hash` (SHA-256 of canonical content)
- `storage_destination` (`context`, `memory_db`, `memory_file`, `tool_sink`, etc.)
- `expires_at` (optional UTC expiration timestamp)

## 2. Cryptographic Hash Chaining & Trust Anchor Strategy

Each append-only ledger entry $E_k$ stores:
- `seq_id = k`
- `prev_hash = H(E_{k-1})` (`"0"*64` for genesis)
- `payload_hash = SHA256(canonical_json(event_payload))`
- `entry_hash = SHA256(f"{k}|{prev_hash}|{payload_hash}|{timestamp}")`
- `anchor_hmac = HMAC-SHA256(trust_anchor_key, entry_hash)`

### Explicit Trust Anchor Limitations & Strategy
- **What Hash Chaining Protects:** Detects post-hoc deletion, reordering, or silent modification of ledger rows or provenance metadata in the database.
- **Explicit Threat Boundary:** As noted in security literature, hash chaining alone cannot stop an attacker with full root privileges who can rewrite *both* the database and the local `trust_anchor_key`.
- **Trust Anchor Strategy:** The `TRUST_ANCHOR_KEY` is separated from database storage (environment/external anchor configuration), and the ledger periodically exports signed checkpoints (`anchor_digest`) verifiable independently via `LedgerVerifier.verify_chain()`.

## 3. Memory Security Operations

1. **Write Validation:** Rejects or quarantines writes attempting to overwrite provenance metadata, embed secret patterns, or claim `TRUSTED_USER` integrity while tainted parents exist in the active session.
2. **Provenance Inheritance:** Computes conservative join over all `parent_ids` plus active session taint sources (`MAY_HAVE_INFLUENCED`).
3. **Read-Time Revalidation:** Before any memory entry enters Session $S_2$'s active context:
   - Checks `quarantined` flag
   - Checks `expires_at` (expired entries are rejected/flagged)
   - Verifies `content_hash` matches stored payload (detects silent DB tampering)
   - Reconstructs full ancestor DAG from the ledger (even if original source is offline)
   - Flags missing lineage or inconsistent metadata as `UNKNOWN` / `QUARANTINED`
4. **Versioning & Rollback:** Every memory write increments `version` and records `MemoryVersion` snapshots so compromised entries can be quarantined or rolled back to a verified prior version.
