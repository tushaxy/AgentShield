# Related Work Survey

> **Citation Integrity Policy:** This survey references only verified real-world systems, standards, and publications. Where exact bibliographic details of fast-moving 2025–2026 preprints require verification prior to publication submission, they are explicitly marked for reference check rather than fabricated.

---

## 1. Prompt Injection & Indirect Prompt Injection

- **Perez & Ribeiro (2022)**, *"Ignore Previous Prompt: Attack Techniques For Language Models"* (arXiv:2211.09527): Formalized direct prompt injection and goal hijacking / prompt leaking against LLM applications.
- **Greshake et al. (2023)**, *"Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection"* (AISec / arXiv:2302.12173): Established that untrusted external data retrieved via tools (webpages, emails, documents) can hijack downstream tool use without direct attacker interaction with the user prompt.
- **OWASP Top 10 for LLM Applications & Agentic AI Security Initiatives (2023–2026)**: Categorizes Prompt Injection (LLM01), Excessive Agency, Sensitive Information Disclosure, and Agentic Memory and Context Poisoning (ASI06) as primary failure modes when models hold ambient tool authority.

## 2. Architectural Privilege Separation & Dual-LLM Systems

- **Willison, S. (2023)**, *"The Dual LLM Pattern for Building AI Assistants that Can Resist Prompt Injection"*: Proposed separating a **Privileged LLM** (which controls tools and never sees raw untrusted data) from a **Quarantined LLM** (which processes untrusted text and emits only structured/constrained symbols).
- **Debenedetti et al. (2025, Google DeepMind)**, *"Defeating Prompt Injections by Design"* (**CaMeL**): Introduced a capability-based runtime interpreter around LLM-generated plans, tracking data and control-flow provenance across variables so untrusted values cannot silently control privileged sink arguments without explicit policy satisfaction.
- **FIDES & Information-Flow Extensions (2025–2026)**: Dynamic information-flow control (IFLC) and instruction-by-instruction plan evaluation frameworks extending CaMeL-style guarantees to richer control flows, multi-agent delegation (Multi-CaMeL), and temporal verification (CaMeLoT).

## 3. Persistent Agent Memory Poisoning & Cross-Session Defenses

Recent arXiv literature (2026) directly investigates persistence vectors where untrusted inputs survive session termination:

- **Dash et al. (2026)**, *"From Untrusted Input to Trusted Memory: A Systematic Study of Memory Poisoning Attacks in LLM Agents"* (arXiv:2606.04329): Systematized memory write channels and introduced **MPBench**, showing how unguarded memory writes lead to persistent behavioral corruption.
- **GhostWriter / AM-Sentry (2026)**, *"When Agents Remember Too Much: Memory Poisoning Attacks on Large Language Model Agents"* (arXiv:2607.06595): Demonstrated high delayed activation rates from unverified memory writes and proposed memory-saving governance policies plus retrieval-time screening.
- **PMPA (2026)**, *"When Malicious Instructions Persist: Persistent Memory Poisoning Attack on Harness-Based Agents"*: Examined how agent harness memory files and notes carry payloads from external emails/files into future autonomous runs.
- **PPMF (2026)**, *"Memory Provenance Laundering in LLM Agents: A Non-Amplification Firewall for Persistent Memory"* (arXiv:2607.29167): Highlighted "provenance laundering," where consolidating untrusted content into memory strips origin labels unless platform-maintained provenance gates enforce non-amplification across writes and reads.
- **Retrieval Observability Bounds (2026)**, *"Retrieval Observability Bounds on Provenance Detection for Agent Memory Poisoning"* (arXiv:2606.30566): Analyzed architectural limits when memory retrieval happens implicitly outside observable tool boundaries.
- **Sleeper Channels and Provenance Gates (2026)** & **PACE (2026)**: Investigated canonical action-instance digests, one-shot owner attestations, and provenance-aware capability enforcement for autonomous tool-using agents.

## 4. Classical Operating Systems & Capability Security Foundations

AgentShield adapts well-established systems security principles rather than inventing ad-hoc heuristics:

- **Dennis & Van Horn (1966)**, *Programming Semantics for Multiprogrammed Computations*: Origin of capability-based addressing and least-privilege object tokens.
- **Saltzer & Schroeder (1975)**, *"The Protection of Information in Computer Systems"*: Least privilege, complete mediation, separation of privilege, and economy of mechanism.
- **Myers (1999)**, *JFlow / Decentralized Information Flow Control (DIFC)*: Tracking integrity and confidentiality labels separately across computations and storage boundaries.
- **Certificate Transparency / Append-Only Hash Logs (Crosby & Wallach, 2009; RFC 6962)**: Tamper-evident append-only logging using cryptographic chaining and externalized trust anchors.

## 5. How AgentShield Differs (Experimental Positioning)

While CaMeL focuses primarily on in-session custom Python plan interpreters and PPMF/AM-Sentry focus on memory firewalls, AgentShield integrates **four concrete engineering layers into an interoperable MCP-aware security gateway** for empirical evaluation:

1. **Protocol-Level Gateway Mediation (MCP + Tool Boundary):** Operates as a strict Policy Enforcement Point (PEP) and credential-injection boundary independent of the LLM provider (OpenAI, Anthropic, Gemini, local, mock).
2. **Cross-Session Provenance Ledger + Memory Adapter:** Explicitly links `SOURCE -> CONTEXT -> TRANSFORMATION -> MEMORY_WRITE -> MEMORY_READ -> TOOL_REQUEST -> POLICY -> EXECUTION` in a hash-chained append-only ledger with quarantine and rollback.
3. **Action-Scoped Cryptographic Capabilities Bound to Canonical Arguments:** Single-use, non-reusable tokens bound to `canonical_args_hash` and explicit human approval evidence.
4. **Reproducible Multi-Baseline Harness:** Directly benchmarks Baselines 0 through 4 under identical synthetic attack/benign workloads to isolate the marginal security and latency impact of persistent provenance and capability binding.
