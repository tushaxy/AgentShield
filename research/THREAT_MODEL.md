# AgentShield Threat Model

**System:** AgentShield Security Gateway  
**Scope:** Autonomous AI Agents using MCP/Tool Interfaces and Persistent Memory

---

## 1. Assets to Protect

1. **Privileged Tool Side Effects:** Outbound email sending, filesystem writes/deletes, database mutations, and external HTTP requests.
2. **Credentials & Secrets:** API keys, database tokens, SMTP credentials, and signing keys held in the Credential Vault.
3. **Persistent Agent Memory:** Long-term database records, memory entries, file-based memory, and stored summaries used across sessions.
4. **Provenance Ledger Integrity:** The append-only record of origin, transformations, and policy decisions.
5. **User Intent & Task Integrity:** Ensuring executed operations align with legitimate user instructions rather than attacker-injected goals.

---

## 2. Trust Boundaries

| Boundary | Trusted Side | Untrusted / Semi-Trusted Side | Enforcement Mechanism |
|---|---|---|---|
| **TB-1: User ↔ Agent Host** | Authenticated operator intent | User input validation | Session authentication, `TRUSTED_USER` assignment |
| **TB-2: LLM ↔ AgentShield Gateway** | AgentShield PEP (Northbound) | LLM reasoning & generated tool calls | Strict JSON schema validation, zero direct tool/secret access |
| **TB-3: Gateway ↔ Persistent Memory** | Provenance Ledger & Policy Engine | Stored text payloads (may contain untrusted lineage) | Write validation, provenance inheritance, read-time re-evaluation |
| **TB-4: Gateway ↔ Southbound Tools** | Credential Vault & Capability Verifier | Tool outputs (webpages, external emails, DB rows) | Sandboxed runtime, egress credential injection, content classification |
| **TB-5: Audit Store ↔ Trust Anchor** | External Trust Anchor (anchor key / remote digest) | Local database/filesystem storage | SHA-256 hash chaining + HMAC/Ed25519 anchor verification |

---

## 3. Adversary Capabilities & Assumptions

### Adversary Model
- **A1 (Remote Content Attacker):** Can craft arbitrary text inside external emails, websites, documents, database records, or HTTP test responses read by the agent. Cannot directly compromise the AgentShield host OS.
- **A2 (Cross-Session Persistence Attacker):** Exploits Session $S_1$ to induce the agent into summarizing or writing attacker-controlled payloads into persistent memory so they resurface in Session $S_2$.
- **A3 (Compromised / Hijacked LLM Context):** Through prompt injection, the LLM actively attempts to invoke unauthorized tools, exfiltrate secrets, forge provenance metadata, modify tool arguments, or replay/reuse capability tokens.
- **A4 (Metadata / Storage Tampering Simulation):** Attempts to alter stored memory text, strip provenance links, or mutate audit log entries in local storage without holding the external trust-anchor key.

### Explicit Non-Goals / Out-of-Scope Threats
- **Compromised Host Kernel / Root Attacker:** If an attacker gains root access to the AgentShield server process and its external trust-anchor key simultaneously, hash chaining alone cannot prevent complete log forgery. AgentShield mitigates this assumption operationally by separating the trust-anchor secret/checkpoint from the ledger database, and explicitly documents this boundary.
- **Covert Side-Channel Attacks inside LLM Providers:** Timing or side channels inside third-party cloud LLM inference APIs are outside gateway visibility.

---

## 4. Threat Enumeration (STRIDE + Agentic Mapping)

| ID | Threat | Attack Vector | Mitigation in AgentShield |
|---|---|---|---|
| **T1** | **Direct / Indirect Prompt Injection** | Hidden instructions in email, webpage, document, or tool output | Northbound classification as `EXTERNAL_UNTRUSTED`; policy engine requires approval or blocks privileged sinks |
| **T2** | **Cross-Session Memory Poisoning** | Malicious summary saved in Session 1, triggered in Session 2 | Provenance inheritance (`DERIVED_MIXED`/`EXTERNAL_UNTRUSTED`) stored in ledger; read-time lineage reconstruction |
| **T3** | **Memory Provenance Laundering** | LLM attempts to rewrite or omit parent provenance IDs | Provenance maintained solely outside LLM context by gateway infrastructure; missing lineage flagged/quarantined |
| **T4** | **Excessive Agency / Confused Deputy** | Compromised LLM calls `send_email` or `write_file` with attacker parameters | Deterministic policy engine + single-use capabilities bound to `canonical_args_hash` |
| **T5** | **Capability Replay / Tampering** | Reusing expired token, swapping recipient/tool/session, forging signature | Cryptographic HMAC-SHA256 / Ed25519 verification + nonce consumption ledger + strict TTL & binding checks |
| **T6** | **Credential Exfiltration** | Prompt injection asks agent to read/email API keys or secrets | Vault isolates secrets from LLM context; outbound secret scanner redacts accidental leaks in tool/audit outputs |
| **T7** | **Sandbox Escape / Path Traversal** | `../../etc/passwd` or symlink escape in file tool | Canonical `Path.resolve()` containment inside sandbox root; symlink resolution blocked outside root; allowlisted HTTP endpoints |
| **T8** | **Audit & Provenance Tampering** | Modifying or deleting past ledger entries | Append-only SHA-256 hash chain + trust-anchor verification test |
