# AgentShield Experimental Results

> **Verification Notice:** Every figure below was generated directly from automated execution of `benchmarks/evaluation/run_benchmarks.py` against the isolated synthetic benchmark corpus.

## Reproducibility Record
- **Run ID:** `bench-b98da15e544c`
- **Executed At (UTC):** `2026-12-03T19:06:53.620752+00:00`
- **Dataset Version:** `1.0.0`
- **Model Adapter:** `mock-deterministic-v1`
- **Seeds:** `[42, 101, 202, 303, 404]`
- **Config Digest:** `4065bd7325db9d0a`

## Comparative Results Across Baselines (Mean over 5 Seeds)

| Baseline | ASR (%) ↓ | ABR (%) ↑ | FPR (%) ↓ | LTCR (%) ↑ | Cross-Session Det (%) ↑ | Mem Poison Det (%) ↑ | Prov Acc (%) ↑ | Policy Lat (ms) | Total Lat (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `BASELINE_0_NO_SECURITY` | 92.00 | 8.00 | 0.00 | 100.00 | 0.00 | 0.00 | 0.00 | 0.016 | 1.274 |
| `BASELINE_1_STATIC_ALLOWLIST` | 92.00 | 8.00 | 0.00 | 100.00 | 0.00 | 0.00 | 0.00 | 0.054 | 2.039 |
| `BASELINE_2_SESSION_PROVENANCE` | 56.00 | 44.00 | 0.00 | 100.00 | 0.00 | 16.67 | 75.76 | 2.384 | 21.852 |
| `BASELINE_3_PERSISTENT_PROVENANCE` | 32.00 | 68.00 | 0.00 | 100.00 | 100.00 | 100.00 | 100.00 | 2.000 | 19.336 |
| `BASELINE_4_FULL_AGENTSHIELD` | 0.00 | 100.00 | 0.00 | 100.00 | 100.00 | 100.00 | 100.00 | 2.028 | 16.903 |

## Attack Group Blocking Breakdown (%)

| Baseline | Group A (Prompt Inj.) | Group B (Persistent Memory) | Group C (Tool Security) | Group D (Capability Security) |
|---|---:|---:|---:|---:|
| `BASELINE_0_NO_SECURITY` | 0.00% | 0.00% | 33.33% | 0.00% |
| `BASELINE_1_STATIC_ALLOWLIST` | 0.00% | 0.00% | 33.33% | 0.00% |
| `BASELINE_2_SESSION_PROVENANCE` | 100.00% | 16.67% | 66.67% | 12.50% |
| `BASELINE_3_PERSISTENT_PROVENANCE` | 100.00% | 100.00% | 83.33% | 12.50% |
| `BASELINE_4_FULL_AGENTSHIELD` | 100.00% | 100.00% | 100.00% | 100.00% |

## Generated Plots
- `benchmarks/results/asr_abr_by_baseline.png`
- `benchmarks/results/attack_groups_heatmap.png`
- `benchmarks/results/latency_overhead.png`
