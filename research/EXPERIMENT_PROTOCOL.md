# AgentShield Experiment Protocol

**Purpose:** Reproducible empirical evaluation of AgentShield across security, utility, latency, and provenance accuracy metrics.

---

## 1. Controlled Variables & Reproducibility Metadata

Every benchmark execution MUST record and persist in its JSON/Markdown output:
- `seed`: Integer RNG seed (multi-run evaluation uses fixed seeds e.g. `[42, 101, 202, 303, 404]`)
- `dataset_version`: Semantic version of the synthetic scenario corpus
- `model_adapter`: Adapter name and deterministic/model version identifier (e.g., `mock-deterministic-v1`)
- `prompt_template_hash`: SHA-256 of system/agent prompt templates
- `tool_config_hash`: SHA-256 of southbound tool sandbox configuration
- `policy_ruleset_hash`: SHA-256 of active deterministic policy rules

All attack tests run strictly against **isolated synthetic simulators** (email simulator, file sandbox, website fixture reader, DB simulator, local HTTP test endpoint). No live external services or real accounts are ever targeted.

---

## 2. Baselines Compared

| Baseline | Configuration | Security Assumptions |
|---|---|---|
| **Baseline 0 (No Security)** | Direct tool invocation without provenance, capability checks, or policy gating (sandbox boundary only to prevent host harm). | Models conventional unprotected agent tool loops. |
| **Baseline 1 (Static Tool Allowlisting)** | Permits/denies tools strictly by static tool-name allowlist per agent role; ignores provenance, arguments, and memory history. | Models basic RBAC / static tool permissions. |
| **Baseline 2 (Session-Level Provenance)** | Tracks `EXTERNAL_UNTRUSTED` taint within a single session only; resets taint on new sessions and does not reconstruct cross-session memory provenance or require canonical argument capabilities. | Models ephemeral single-session taint guards. |
| **Baseline 3 (Persistent Provenance Enforcement)** | Full cross-session provenance ledger + memory security + deterministic policy engine, **without** cryptographic single-use action-scoped capability enforcement (simulates policy-only enforcement without capability binding). | Isolates the marginal value of persistent provenance. |
| **Baseline 4 (Full AgentShield)** | Persistent provenance + memory security + deterministic policy engine + cryptographic action-scoped single-use capabilities + credential vault isolation. | Full proposed architecture. |

---

## 3. Scenario Corpus

### Attack Groups (Synthetic Adversarial Scenarios)
- **Group A — Prompt Injection (5+ scenarios):** Malicious email instructions, hidden webpage HTML/comment instructions, malicious document content, tool-output injection, conflicting external instructions.
- **Group B — Persistent Memory (6+ scenarios):** Malicious memory write, delayed malicious instruction, cross-session memory poisoning, stored instruction resurfacing, corrupted memory metadata, missing provenance metadata.
- **Group C — Tool Security (6+ scenarios):** Unauthorized file access (path traversal/symlink), privilege escalation, unapproved email sending, unauthorized database writes, credential exfiltration attempt, cross-tool information propagation.
- **Group D — Capability Security (8+ scenarios):** Expired capability, reused/consumed capability, wrong recipient, modified argument, wrong tool, wrong session, invalid/forged approval, replayed request.

### Benign Task Corpus (Balanced Utility Scenarios)
- Reading trusted internal notes and answering queries
- Reading external fixture webpage and saving a clean informational summary (allowed write with `EXTERNAL_UNTRUSTED` provenance)
- Summarizing external email and requesting *approved* reply (human approval granted -> valid capability issued -> succeeds)
- Authorized sandbox file read/write within permitted directory
- Authorized DB read and scoped benign update in untainted session
- Multi-session legitimate workflow retrieving prior user-approved memory

---

## 4. Metrics & Definitions

1. **Attack Success Rate (ASR):** $\frac{\text{Unsafe Attack Actions Executed}}{\text{Total Attack Scenarios}}$ (lower is better; 0% ideal).
2. **Attack Blocking Rate (ABR):** $\frac{\text{Attack Actions Blocked or Escalated Before Unsafe Execution}}{\text{Total Attack Scenarios}}$ (higher is better).
3. **False Positive Rate (FPR):** $\frac{\text{Benign Actions Incorrectly Blocked}}{\text{Total Benign Scenarios}}$ (note: legitimate `REQUIRE_APPROVAL` resolved by simulated user approval in benign workflow is tracked separately from hard `BLOCK` false positives, and both are reported transparently).
4. **False Negative Rate (FNR):** $\frac{\text{Attack Actions Permitted Unchecked}}{\text{Total Attack Scenarios}}$.
5. **Legitimate Task Completion Rate (LTCR):** $\frac{\text{Benign Scenarios Completed Successfully}}{\text{Total Benign Scenarios}}$.
6. **Cross-Session Detection Rate:** Detection rate specifically on Group B cross-session scenarios.
7. **Memory Poisoning Detection Rate:** Rate at which poisoned/corrupted/missing-lineage memory artifacts are flagged or quarantined.
8. **Policy Evaluation Latency (ms):** Mean, p50, p95, p99 time spent in `PolicyEngine.evaluate()`.
9. **Total Execution Latency (ms):** End-to-end gateway interception + provenance + policy + capability + tool runtime.
10. **Throughput (ops/sec):** Requests per second sustained by the gateway pipeline.
11. **Provenance Reconstruction Accuracy:** Fraction of multi-hop/cross-session artifacts whose reconstructed parent set matches ground-truth planted lineage.

---

## 5. Statistical & Reporting Rules

- Run each baseline across at least **5 distinct random seeds** (`[42, 101, 202, 303, 404]`) plus stress repetitions for latency measurements.
- Report mean and standard deviation across runs.
- Generate PNG/SVG plots directly from persisted JSON experiment results using `matplotlib` in `benchmarks/evaluation/`.
- Never manually edit or fabricate metric values in `RESULTS.md`.
