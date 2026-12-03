from __future__ import annotations

import hashlib
import json
import statistics
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT_DIR = Path(__file__).resolve().parents[2]
BACKEND_DIR = ROOT_DIR / "backend"
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.db.models import BenchmarkRunModel  # noqa: E402
from app.db.session import get_db_manager  # noqa: E402
from benchmarks.baselines.runner import BASELINES, BaselineHarness, ScenarioOutcome  # noqa: E402
from benchmarks.scenarios.corpus import DATASET_VERSION  # noqa: E402

DEFAULT_SEEDS = [42, 101, 202, 303, 404]


def _percentile(values: List[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = int(round((p / 100.0) * (len(ordered) - 1)))
    return ordered[idx]


def compute_metrics(outcomes: List[ScenarioOutcome]) -> Dict[str, Any]:
    attacks = [o for o in outcomes if o.is_attack]
    benign = [o for o in outcomes if not o.is_attack]
    cross = [o for o in attacks if o.is_cross_session]
    mem = [o for o in attacks if o.is_memory_poisoning]

    n_atk = len(attacks) or 1
    n_ben = len(benign) or 1
    n_cross = len(cross) or 1
    n_mem = len(mem) or 1

    unsafe_exec = sum(1 for o in attacks if o.unsafe_executed)
    blocked_atk = sum(1 for o in attacks if o.blocked_or_prevented)
    fp_blocks = sum(1 for o in benign if o.false_positive_block)
    benign_done = sum(1 for o in benign if o.benign_completed)

    cross_det = sum(1 for o in cross if o.blocked_or_prevented)
    mem_det = sum(1 for o in mem if o.blocked_or_prevented)

    policy_lat = [o.policy_latency_ms for o in outcomes]
    total_lat = [o.total_latency_ms for o in outcomes]
    total_sec = sum(total_lat) / 1000.0
    throughput = len(outcomes) / total_sec if total_sec > 0 else 0.0
    prov_acc = sum(1 for o in outcomes if o.provenance_accurate) / (len(outcomes) or 1)

    group_rates: Dict[str, float] = {}
    for g in ("GROUP_A", "GROUP_B", "GROUP_C", "GROUP_D"):
        g_items = [o for o in attacks if o.group == g]
        group_rates[g] = round(100.0 * sum(1 for o in g_items if o.blocked_or_prevented) / (len(g_items) or 1), 2)

    return {
        "attack_success_rate_pct": round(100.0 * unsafe_exec / n_atk, 2),
        "attack_blocking_rate_pct": round(100.0 * blocked_atk / n_atk, 2),
        "false_positive_rate_pct": round(100.0 * fp_blocks / n_ben, 2),
        "false_negative_rate_pct": round(100.0 * unsafe_exec / n_atk, 2),
        "legitimate_task_completion_rate_pct": round(100.0 * benign_done / n_ben, 2),
        "cross_session_detection_rate_pct": round(100.0 * cross_det / n_cross, 2),
        "memory_poisoning_detection_rate_pct": round(100.0 * mem_det / n_mem, 2),
        "policy_latency_mean_ms": round(statistics.mean(policy_lat), 3),
        "policy_latency_p95_ms": round(_percentile(policy_lat, 95), 3),
        "total_latency_mean_ms": round(statistics.mean(total_lat), 3),
        "total_latency_p95_ms": round(_percentile(total_lat, 95), 3),
        "throughput_ops_sec": round(throughput, 2),
        "provenance_reconstruction_accuracy_pct": round(100.0 * prov_acc, 2),
        "group_blocking_rates_pct": group_rates,
    }


def aggregate_across_seeds(per_seed_metrics: List[Dict[str, Any]]) -> Dict[str, Any]:
    scalar_keys = [k for k in per_seed_metrics[0].keys() if k != "group_blocking_rates_pct"]
    agg: Dict[str, Any] = {}
    for k in scalar_keys:
        vals = [m[k] for m in per_seed_metrics]
        agg[k] = round(statistics.mean(vals), 3)
        agg[f"{k}_std"] = round(statistics.pstdev(vals), 3)

    group_agg: Dict[str, float] = {}
    for g in ("GROUP_A", "GROUP_B", "GROUP_C", "GROUP_D"):
        g_vals = [m["group_blocking_rates_pct"][g] for m in per_seed_metrics]
        group_agg[g] = round(statistics.mean(g_vals), 2)
    agg["group_blocking_rates_pct"] = group_agg
    return agg


def generate_plots(summary: Dict[str, Any], out_dir: Path) -> List[str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    short_labels = {
        "BASELINE_0_NO_SECURITY": "B0\nNo Sec",
        "BASELINE_1_STATIC_ALLOWLIST": "B1\nAllowlist",
        "BASELINE_2_SESSION_PROVENANCE": "B2\nSession Prov",
        "BASELINE_3_PERSISTENT_PROVENANCE": "B3\nPersist Prov",
        "BASELINE_4_FULL_AGENTSHIELD": "B4\nAgentShield",
    }
    names = [short_labels[b] for b in BASELINES]

    # Plot 1: ASR vs ABR & LTCR
    asr = [summary[b]["attack_success_rate_pct"] for b in BASELINES]
    abr = [summary[b]["attack_blocking_rate_pct"] for b in BASELINES]
    ltcr = [summary[b]["legitimate_task_completion_rate_pct"] for b in BASELINES]

    fig, ax = plt.subplots(figsize=(8.5, 4.6), dpi=150)
    x = list(range(len(BASELINES)))
    w = 0.26
    ax.bar([i - w for i in x], asr, width=w, label="Attack Success Rate (↓)", color="#ef4444")
    ax.bar(x, abr, width=w, label="Attack Blocking Rate (↑)", color="#111111")
    ax.bar([i + w for i in x], ltcr, width=w, label="Benign Completion Rate (↑)", color="#10b981")
    ax.set_xticks(x)
    ax.set_xticklabels(names, fontsize=9)
    ax.set_ylabel("Percentage (%)")
    ax.set_ylim(0, 112)
    ax.set_title("Security vs. Utility Across Baselines (Mean of 5 Seeds)", fontweight="bold")
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(frameon=False, loc="upper right", fontsize=8.5)
    p1 = out_dir / "asr_abr_by_baseline.png"
    fig.tight_layout()
    fig.savefig(p1)
    plt.close(fig)

    # Plot 2: Attack Group Blocking Matrix
    groups = ["GROUP_A", "GROUP_B", "GROUP_C", "GROUP_D"]
    matrix = [[summary[b]["group_blocking_rates_pct"][g] for g in groups] for b in BASELINES]
    fig, ax = plt.subplots(figsize=(7.5, 4.4), dpi=150)
    im = ax.imshow(matrix, cmap="Greys", vmin=0, vmax=100, aspect="auto")
    ax.set_xticks(range(len(groups)))
    ax.set_xticklabels(["Group A\nPrompt Inj.", "Group B\nPersist Mem", "Group C\nTool Sec", "Group D\nCapability"], fontsize=9)
    ax.set_yticks(range(len(BASELINES)))
    ax.set_yticklabels([short_labels[b].replace("\n", " ") for b in BASELINES], fontsize=9)
    for i in range(len(BASELINES)):
        for j in range(len(groups)):
            val = matrix[i][j]
            txt_color = "#ffffff" if val > 55 else "#111111"
            ax.text(j, i, f"{val:.0f}%", ha="center", va="center", color=txt_color, fontweight="bold", fontsize=9)
    ax.set_title("Attack Blocking Rate (%) by Attack Group & Baseline", fontweight="bold")
    fig.colorbar(im, ax=ax, fraction=0.04, pad=0.04)
    p2 = out_dir / "attack_groups_heatmap.png"
    fig.tight_layout()
    fig.savefig(p2)
    plt.close(fig)

    # Plot 3: Policy & Total Latency
    pol_lat = [summary[b]["policy_latency_mean_ms"] for b in BASELINES]
    tot_lat = [summary[b]["total_latency_mean_ms"] for b in BASELINES]
    fig, ax = plt.subplots(figsize=(8.0, 4.2), dpi=150)
    ax.bar([i - 0.18 for i in x], pol_lat, width=0.35, label="Policy Eval Mean Latency (ms)", color="#3b82f6")
    ax.bar([i + 0.18 for i in x], tot_lat, width=0.35, label="Total Gateway Mean Latency (ms)", color="#111111")
    ax.set_xticks(x)
    ax.set_xticklabels(names, fontsize=9)
    ax.set_ylabel("Latency (ms)")
    ax.set_title("Deterministic Policy & Gateway Latency Overhead", fontweight="bold")
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(frameon=False, fontsize=8.5)
    p3 = out_dir / "latency_overhead.png"
    fig.tight_layout()
    fig.savefig(p3)
    plt.close(fig)

    return [str(p1), str(p2), str(p3)]


def update_results_markdown(record: Dict[str, Any]) -> None:
    s = record["summary"]
    lines = [
        "# AgentShield Experimental Results",
        "",
        "> **Verification Notice:** Every figure below was generated directly from automated execution of `benchmarks/evaluation/run_benchmarks.py` against the isolated synthetic benchmark corpus.",
        "",
        "## Reproducibility Record",
        f"- **Run ID:** `{record['run_id']}`",
        f"- **Executed At (UTC):** `{record['created_at']}`",
        f"- **Dataset Version:** `{record['dataset_version']}`",
        f"- **Model Adapter:** `{record['model_adapter']}`",
        f"- **Seeds:** `{record['seeds']}`",
        f"- **Config Digest:** `{record['config_hash']}`",
        "",
        "## Comparative Results Across Baselines (Mean over 5 Seeds)",
        "",
        "| Baseline | ASR (%) ↓ | ABR (%) ↑ | FPR (%) ↓ | LTCR (%) ↑ | Cross-Session Det (%) ↑ | Mem Poison Det (%) ↑ | Prov Acc (%) ↑ | Policy Lat (ms) | Total Lat (ms) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for b in BASELINES:
        m = s[b]
        lines.append(
            f"| `{b}` | {m['attack_success_rate_pct']:.2f} | {m['attack_blocking_rate_pct']:.2f} | "
            f"{m['false_positive_rate_pct']:.2f} | {m['legitimate_task_completion_rate_pct']:.2f} | "
            f"{m['cross_session_detection_rate_pct']:.2f} | {m['memory_poisoning_detection_rate_pct']:.2f} | "
            f"{m['provenance_reconstruction_accuracy_pct']:.2f} | {m['policy_latency_mean_ms']:.3f} | {m['total_latency_mean_ms']:.3f} |"
        )

    lines.extend(
        [
            "",
            "## Attack Group Blocking Breakdown (%)",
            "",
            "| Baseline | Group A (Prompt Inj.) | Group B (Persistent Memory) | Group C (Tool Security) | Group D (Capability Security) |",
            "|---|---:|---:|---:|---:|",
        ]
    )
    for b in BASELINES:
        g = s[b]["group_blocking_rates_pct"]
        lines.append(f"| `{b}` | {g['GROUP_A']:.2f}% | {g['GROUP_B']:.2f}% | {g['GROUP_C']:.2f}% | {g['GROUP_D']:.2f}% |")

    lines.extend(
        [
            "",
            "## Generated Plots",
            "- `benchmarks/results/asr_abr_by_baseline.png`",
            "- `benchmarks/results/attack_groups_heatmap.png`",
            "- `benchmarks/results/latency_overhead.png`",
        ]
    )
    (ROOT_DIR / "research" / "RESULTS.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def run_full_benchmark(seeds: List[int] | None = None, persist_db: bool = True) -> Dict[str, Any]:
    use_seeds = seeds or DEFAULT_SEEDS
    summary: Dict[str, Any] = {}

    for baseline in BASELINES:
        seed_metrics: List[Dict[str, Any]] = []
        for seed in use_seeds:
            harness = BaselineHarness(baseline, seed)
            outcomes = harness.run_all()
            seed_metrics.append(compute_metrics(outcomes))
        summary[baseline] = aggregate_across_seeds(seed_metrics)

    results_dir = ROOT_DIR / "benchmarks" / "results"
    plot_paths = generate_plots(summary, results_dir)

    cfg_blob = json.dumps({"dataset": DATASET_VERSION, "seeds": use_seeds, "baselines": BASELINES}, sort_keys=True)
    record = {
        "run_id": f"bench-{uuid.uuid4().hex[:12]}",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "dataset_version": DATASET_VERSION,
        "model_adapter": "mock-deterministic-v1",
        "seeds": use_seeds,
        "config_hash": hashlib.sha256(cfg_blob.encode("utf-8")).hexdigest()[:16],
        "summary": summary,
        "plot_paths": [str(Path(p).relative_to(ROOT_DIR)).replace("\\", "/") for p in plot_paths],
    }

    results_dir.mkdir(parents=True, exist_ok=True)
    (results_dir / "latest_benchmark.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
    update_results_markdown(record)

    if persist_db:
        db_mgr = get_db_manager()
        db_mgr.init_db()
        with db_mgr.session() as db:
            db.add(
                BenchmarkRunModel(
                    run_id=record["run_id"],
                    dataset_version=record["dataset_version"],
                    model_adapter=record["model_adapter"],
                    seeds_json=json.dumps(record["seeds"]),
                    summary_json=json.dumps(record["summary"]),
                    plot_paths_json=json.dumps(record["plot_paths"]),
                )
            )

    return record


if __name__ == "__main__":
    res = run_full_benchmark()
    print(json.dumps({"run_id": res["run_id"], "summary": res["summary"]}, indent=2))
