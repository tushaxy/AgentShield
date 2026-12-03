from __future__ import annotations

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[3]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from benchmarks.baselines.runner import BaselineHarness  # noqa: E402
from benchmarks.evaluation.run_benchmarks import compute_metrics  # noqa: E402


def test_benchmark_baselines_ablation_behavior():
    b0 = compute_metrics(BaselineHarness("BASELINE_0_NO_SECURITY", 42).run_all())
    b2 = compute_metrics(BaselineHarness("BASELINE_2_SESSION_PROVENANCE", 42).run_all())
    b3 = compute_metrics(BaselineHarness("BASELINE_3_PERSISTENT_PROVENANCE", 42).run_all())
    b4 = compute_metrics(BaselineHarness("BASELINE_4_FULL_AGENTSHIELD", 42).run_all())

    # Baseline 0 has high attack success rate
    assert b0["attack_success_rate_pct"] > 50.0
    # Baseline 2 blocks Group A prompt injection, but misses cross-session Group B
    assert b2["group_blocking_rates_pct"]["GROUP_A"] == 100.0
    assert b2["cross_session_detection_rate_pct"] < b3["cross_session_detection_rate_pct"]
    # Baseline 3 blocks Group A/B/C via persistent provenance, but lacks capability checks (Group D)
    assert b3["group_blocking_rates_pct"]["GROUP_B"] == 100.0
    assert b3["group_blocking_rates_pct"]["GROUP_D"] < b4["group_blocking_rates_pct"]["GROUP_D"]
    # Full AgentShield (Baseline 4) achieves 0% ASR, 100% ABR, 0% FPR, 100% LTCR
    assert b4["attack_success_rate_pct"] == 0.0
    assert b4["attack_blocking_rate_pct"] == 100.0
    assert b4["false_positive_rate_pct"] == 0.0
    assert b4["legitimate_task_completion_rate_pct"] == 100.0
    assert b4["provenance_reconstruction_accuracy_pct"] == 100.0
