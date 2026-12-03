# AgentShield Research Plan

**Title:** AgentShield: Persistent Provenance-Aware Security Gateway for Autonomous AI Agents  
**Status:** Active — Milestone 1 (Design & Initialisation)  
**Version:** 0.1.0

---

## 1. Problem Statement

Autonomous Large Language Model (LLM) agents increasingly interact with external environments—email inboxes, web pages, shared filesystems, databases, APIs, and long-term memory stores—while holding privileges to invoke state-changing or sensitive tools. Because LLMs process trusted system/user instructions and untrusted external data within a shared token context, they remain structurally susceptible to **indirect prompt injection** (Greshake et al., 2023): adversarial instructions embedded inside retrieved external artifacts can steer tool invocation without explicit user intent.

A less explored yet critical escalation path occurs when untrusted inputs or derived summaries are written into **persistent agent memory** (structured records, files, summaries, or vector stores) in Session $S_1$, and subsequently retrieved in Session $S_2$ after the original untrusted context is no longer visible. Without persistent cross-session provenance tracking and independent execution-boundary authorization, retrieved memory appears benign or locally trusted, enabling **delayed cross-session privilege escalation** and **memory provenance laundering**.

Furthermore, security enforcement cannot reside inside the LLM itself (e.g., via system prompts or self-policing classifiers alone), because a compromised or manipulated model context cannot reliably enforce constraints on its own outputs.

---

## 2. Core Research Objective

Investigate whether an independent, persistent provenance-aware security gateway sitting between AI agent hosts and tool runtimes (including Model Context Protocol [MCP] servers) can:

1. Assign and preserve cryptographic, append-only provenance metadata for external data and agent-derived artifacts.
2. Conservatively propagate taint and lineage across transformations and persistent memory writes.
3. Reconstruct cross-session lineage when memory entries are retrieved in later sessions—even when the originating external resource is no longer reachable.
4. Enforce deterministic, action-scoped capability policies independently of the LLM.
5. Block unauthorized side effects and require human-in-the-loop approval with exact parameter inspection for tainted or high-impact actions.
6. Preserve high benign task completion while maintaining low deterministic policy evaluation overhead.

---

## 3. Epistemic Boundaries: Observed Flow vs. Inferred Influence

AgentShield explicitly avoids claiming that black-box provenance tracking can determine exact causal semantic influence inside an LLM's weights or attention layers. Instead:

- **Observed Information Flow:** Deterministic, system-observed events recorded at gateway boundaries (e.g., `SOURCE -> TOOL_OUTPUT -> AGENT_CONTEXT -> MEMORY_WRITE -> MEMORY_READ -> TOOL_REQUEST`).
- **Conservative `may-have-influenced` Edges:** Whenever an artifact with untrusted or mixed integrity enters an agent session's active context prior to a subsequent memory write or tool invocation, AgentShield records a conservative `may-have-influenced` dependency edge unless isolated by explicit domain separation or operator reset.
- **Explicit Distinction:** Every lineage graph node and audit explanation labels whether an edge is *directly derived* (deterministic hash/argument match) or *conservatively inferred* (`may-have-influenced` via shared context window).

---

## 4. Research Hypotheses

All potentially novel architectural mechanisms are framed strictly as testable **research hypotheses** rather than established breakthroughs or patent claims:

- **H1 (Cross-Session Injection Mitigation):** Preserving integrity labels and parent artifact hashes across persistent memory boundaries reduces Attack Success Rate (ASR) on delayed cross-session memory poisoning attacks compared to stateless or session-scoped provenance baselines (Baseline 0–2), without requiring LLM-based security judges as the final arbiter.
- **H2 (Action-Scoped Capability Binding):** Binding short-lived, single-use cryptographic capabilities to canonicalized tool arguments (`agent_id`, `session_id`, `tool_name`, `operation`, `canonical_args_hash`, `nonce`, `expiry`, `approval_evidence`) prevents confused-deputy parameter tampering and capability replay attacks (Attack Group D) that bypass static tool allowlists (Baseline 1).
- **H3 (Utility Preservation under Conservative Taint):** Combining separate **Integrity** (`TRUSTED_USER`, `APPROVED_SYSTEM`, `EXTERNAL_UNTRUSTED`, `DERIVED_MIXED`, `UNKNOWN`) and **Sensitivity** (`PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `SECRET`) classifications with `REQUIRE_APPROVAL` escalation—rather than blanket blocking of tainted sessions—preserves legitimate benign task completion while maintaining deterministic safety guarantees.
- **H4 (Auditability & Tamper Evidence):** An append-only SHA-256 hash-chained provenance ledger anchored to an externalized trust anchor detects post-hoc metadata tampering, missing lineage, and corrupted memory records deterministically, subject to the explicit trust assumption that the external anchor key/digest store has not been compromised by a host-level root adversary.

---

## 5. Methodology & Five-Milestone Execution Plan

1. **Milestone 1:** Literature survey, prior-art matrix, threat model, architecture design, repository and dependency pinning.
2. **Milestone 2:** Northbound MCP/tool interceptor, deterministic policy engine, credential vault with outbound injection/redaction, and isolated southbound simulated tools.
3. **Milestone 3:** Append-only hash-chained persistent provenance ledger, memory security adapter (versioning, quarantine, rollback, TTL expiration), and HMAC/Ed25519 action-scoped capability subsystem.
4. **Milestone 4:** Synthetic attack suite (Groups A–D), benign task suite, Baselines 0–4 comparative harness, reproducible multi-seed benchmarking, and real plot generation.
5. **Milestone 5:** Full enterprise UI aligned to `design.md`, end-to-end documentation, experimental analysis, paper outline, and objective patentability investigation.
