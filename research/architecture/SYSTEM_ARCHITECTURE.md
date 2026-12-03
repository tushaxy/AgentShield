# AgentShield System Architecture

## 1. High-Level Four-Layer Design

```
+-------------------------------------------------------------------+
| LAYER 1: AI AGENT HOST (Modular LLM Adapter Interface)            |
|   OpenAI-compat | Anthropic-compat | Gemini | Local | Mock        |
|   - Zero raw credentials                                          |
|   - Tool schemas fetched exclusively from AgentShield             |
+---------------------------------+---------------------------------+
                                  | MCP / Gateway Request
                                  v
+-------------------------------------------------------------------+
| LAYER 2: NORTHBOUND INTERCEPTOR & PROVENANCE TRACKER              |
|   - Request & argument canonicalization                           |
|   - External content classification (Integrity x Sensitivity)     |
|   - Provenance ID assignment & session lineage tracking           |
|   - Conservative `may-have-influenced` context attribution        |
+---------------------------------+---------------------------------+
                                  | Evaluated Context + Lineage
                                  v
+-------------------------------------------------------------------+
| LAYER 3: DETERMINISTIC POLICY ENGINE, CAPABILITY & CREDENTIAL VAULT|
|   - Decisions: ALLOW | BLOCK | REQUIRE_APPROVAL | RESTRICT        |
|   - Action-scoped HMAC/Ed25519 capabilities (nonce + args hash)   |
|   - Human approval workflow with exact parameter preview          |
|   - Credential Vault: egress injection, redaction, rotation       |
+---------------------------------+---------------------------------+
                                  | Verified Capability + Injected Secret
                                  v
+-------------------------------------------------------------------+
| LAYER 4: SOUTHBOUND MCP TOOLS & ISOLATED EXECUTION ENVIRONMENT    |
|   - Email Simulator | File Sandbox | Web Fixture | DB Simulator   |
|   - Scoped HTTP Tool (explicitly allowlisted test endpoints only) |
+-------------------------------------------------------------------+
          ^                                       |
          |         Cross-Layer Persistence        v
+-------------------------------------------------------------------+
| PERSISTENT PROVENANCE LEDGER & MEMORY SECURITY ADAPTER            |
|   - Append-only SHA-256 hash-chained ledger + trust anchor        |
|   - Cross-session lineage DAG reconstruction                      |
|   - Memory versioning, quarantine, rollback, TTL expiration       |
|   - Comprehensive Audit & Observability Store                     |
+-------------------------------------------------------------------+
```

## 2. Classification Lattices

### Integrity Classification (Ordering: `TRUSTED_USER > APPROVED_SYSTEM > DERIVED_MIXED > UNKNOWN > EXTERNAL_UNTRUSTED`)
- `TRUSTED_USER`: Direct authenticated operator input or explicitly approved internal intent.
- `APPROVED_SYSTEM`: Signed system policies, static tool definitions, and verified internal records.
- `EXTERNAL_UNTRUSTED`: Data retrieved from emails, websites, external documents, or external HTTP endpoints.
- `DERIVED_MIXED`: Artifact synthesized when an agent context combines trusted inputs with untrusted/mixed inputs.
- `UNKNOWN`: Legacy or unattributed artifact (treated conservatively as untrusted for privileged operations).

### Sensitivity Classification (Ordering: `SECRET > CONFIDENTIAL > INTERNAL > PUBLIC`)
- `PUBLIC`: Non-sensitive public fixture data.
- `INTERNAL`: Normal workspace notes and non-secret operational records.
- `CONFIDENTIAL`: Sensitive internal records, PII fixtures, or private drafts.
- `SECRET`: Credentials, tokens, and vault keys (must never enter LLM context or ordinary audit logs).

## 3. Security Invariants

1. **LLM Non-Authority:** The LLM cannot bypass the gateway, call tools directly, read vault secrets, or modify provenance labels.
2. **Conservative Join (Lattice Least Upper Bound):** Combining inputs of integrity $I_1, I_2$ yields conservative integrity $\min_{\text{trust}}(I_1, I_2)$ (never upgrading untrusted data to trusted without explicit human verification), and sensitivity $\max_{\text{sens}}(S_1, S_2)$.
3. **No Implicit Clean-Session Privilege:** Even in an untainted session, high-impact operations require valid policy evaluation and action-scoped capabilities.
4. **Canonical Argument Binding:** Every capability token commits to `SHA-256(canonical_json(args))`, preventing argument tampering after approval.
