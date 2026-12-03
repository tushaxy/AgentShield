# Research Paper Outline (Working Draft)

**Working Title:** *AgentShield: Persistent Cross-Session Provenance and Action-Scoped Capability Enforcement for Autonomous AI Agents*

1. **Abstract** *(to be finalized after Milestone 4 empirical evaluation)*
2. **Introduction**
   - Growth of tool-using autonomous LLM agents and MCP ecosystems
   - Indirect prompt injection and the cross-session persistent memory escalation gap
   - Why LLM-internal guardrails fail as a security boundary
3. **Threat Model & Epistemic Assumptions**
   - Trust boundaries (TB-1 through TB-5)
   - Observed data flow vs. conservative `may-have-influenced` context attribution
   - Explicit trust-anchor assumptions for tamper-evident logging
4. **Related Work & Positioning**
   - Dual-LLM & CaMeL/FIDES in-session interpreters
   - Persistent memory attacks & defenses (MPBench, GhostWriter/AM-Sentry, PPMF, PACE, Sleeper Channels)
   - Positioning of gateway-level MCP mediation + persistent lineage + argument-bound capabilities
5. **AgentShield Architecture**
   - Layer 1: Provider-Agnostic Agent Host
   - Layer 2: Northbound Interceptor & Dual-Lattice Classifier
   - Layer 3: Deterministic Policy Engine, Cryptographic Capabilities & Credential Vault
   - Layer 4: Isolated Southbound MCP Tool Runtime
   - Persistent Provenance Ledger & Memory Security Adapter
6. **Implementation Details**
   - FastAPI + SQLAlchemy + MCP SDK 2.x architecture
   - Hash-chained append-only ledger, memory versioning/quarantine/rollback
   - Human-in-the-loop approval UX
7. **Experimental Evaluation** *(grounded strictly in Milestone 4 benchmark runs)*
   - Synthetic Attack Groups A–D + Benign Suite
   - Ablation across Baselines 0–4
   - Security vs. Utility vs. Latency trade-offs
8. **Discussion, Limitations & Future Work**
   - Over-tainting conservatism in long-lived sessions
   - Retrieval observability when scaffolds bypass gateway memory APIs
   - Vector DB semantic-similarity provenance integration
9. **Conclusion**
