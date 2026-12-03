# Prior-Art Matrix & Patentability Investigation

> **Notice:** This document provides an objective technical prior-art comparison for academic positioning and preliminary patentability triage. It does **not** constitute legal advice or a formal Freedom-to-Operate (FTO) opinion, and it explicitly avoids claiming novelty or patentability for mechanisms already disclosed in literature or patent filings.

---

## 1. Prior-Art Comparison Matrix

| System / Filing | Gateway / Proxy Mediation | In-Session Taint / Provenance | Cross-Session Persistent Memory Provenance | Action-Scoped Argument-Bound Capabilities | Tamper-Evident Append-Only Ledger + Rollback | Credential Vault Injection at Egress |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| **Static Tool Allowlists / RBAC** | Partial | No | No | No (role-scoped) | No | Sometimes |
| **LLM Guardrail Proxies** (e.g., WitnessAI / prompt classifiers) | Yes | Heuristic | No | No | Audit logs only | Partial |
| **Dual-LLM Pattern** (Willison, 2023) | Logical split | Conceptual | No | No | No | No |
| **CaMeL** (Debenedetti et al., 2025) | Custom interpreter | Yes (data + control) | Limited / in-plan | Yes (data capabilities) | No | No |
| **FIDES / CaMeLoT / Multi-CaMeL** (2025–2026) | Plan / step interpreter | Yes (IFLC) | Limited | Partial | No | No |
| **AM-Sentry / GhostWriter** (2026) | Memory middleware | Retrieval screen | Partial (write/read policy) | No | No | No |
| **PPMF** (arXiv:2607.29167, 2026) | Memory firewall | Yes (non-amplification) | Yes (memory provenance) | Partial (confirmation labels) | Partial | No |
| **PACE / Sleeper Channels** (2026) | Runtime / OS gate | Yes | Yes (sleeper channels) | Yes (action-instance digest) | Audit log | Partial |
| **Enterprise AI Gateway Patents** (Cloud/API vendors, 2023–2026) | Yes (PEP proxy) | Taint tags disclosed | Mostly stateless/session | Capability tokens disclosed | Standard logging | Yes |
| **AgentShield (Proposed Prototype)** | **Yes (MCP + HTTP PEP)** | **Yes (Integrity × Sensitivity)** | **Yes (Full lineage DAG + TTL + Quarantine)** | **Yes (HMAC/Ed25519 + canonical arg hash + nonce)** | **Yes (SHA-256 chain + external anchor + memory rollback)** | **Yes (Egress-only injection + redaction)** |

---

## 2. Patent Landscape Summary

Searches of public patent literature and defensive disclosures (TDCommons, USPTO/Google Patents publications from cloud hyperscalers and AI security vendors) show dense prior art covering:

1. **AI Proxy / Policy Enforcement Gateways** sitting between an LLM client and downstream tools/APIs.
2. **Taint/Provenance Tagging** attached to retrieved documents or tool outputs to flag indirect prompt injection.
3. **Single-Use / Scoped Capability Tokens** authorizing individual API calls or tool actions.
4. **Secret Redaction & Outbound Credential Injection** at API egress boundaries.

Consequently, **broad claims** to "an AI security gateway," "taint tracking for prompt injection," or "capability tokens for AI tool calls" are **not novel** and face strong anticipation/obviousness rejections (35 U.S.C. §§ 102/103) under existing literature (CaMeL, PPMF, PACE) and published patent applications.

---

## 3. Research Hypotheses for Potential Narrow Differentiation (Unverified)

If further novelty searches (USPTO, EPO, WIPO, arXiv) were conducted by patent counsel, any narrow technical differentiation would need to center on **specific system-level combinations** currently framed only as **research hypotheses**:

- **Hypothesis N1 — Dual-Lattice Cross-Session Lineage Reconciliation with Mandatory Quarantine & Rollback:** Combining separate Integrity and Sensitivity lattices across a hash-chained append-only ledger where cross-session memory retrieval triggers deterministic lineage reconstruction, missing/expired-lineage detection, and atomic versioned rollback of poisoned memory entries *before* context injection.
- **Hypothesis N2 — Conservative `may-have-influenced` Context-Window Attribution Bound to Canonicalized Action Capabilities:** Explicitly distinguishing directly derived hash lineages from conservative context-exposure edges when computing whether a pending `REQUIRE_APPROVAL` human confirmation UI must surface untrusted historical sessions and bind the human attestation to a canonicalized JSON argument hash + single-use nonce.
- **Hypothesis N3 — MCP Protocol-Boundary Credential Isolation Coupled to Provenance-Gated Capabilities:** Enforcing that neither the MCP host/LLM nor the memory store ever observes raw credentials, injecting secrets strictly at the southbound tool boundary *only after* verifying both provenance-derived policy and a valid unconsumed capability token.

**Conclusion:** Prior to any patent filing, a formal professional prior-art search specifically targeting 2025–2026 arXiv preprints (`PPMF`, `PACE`, `Sleeper Channels`, `CaMeL`) and defensive publications is mandatory. Academic publication and open benchmarking remain the primary validated outputs of this project.
