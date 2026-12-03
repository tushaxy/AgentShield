"use client";

import React, { useEffect, useState } from "react";
import { getApiBase, apiFetch } from "@/lib/api";

interface BaselineMetrics {
  attack_success_rate_pct: number;
  attack_blocking_rate_pct: number;
  false_positive_rate_pct: number;
  legitimate_task_completion_rate_pct: number;
  cross_session_detection_rate_pct: number;
  memory_poisoning_detection_rate_pct: number;
  policy_latency_mean_ms: number;
  total_latency_mean_ms: number;
  throughput_ops_sec: number;
  provenance_reconstruction_accuracy_pct: number;
  group_blocking_rates_pct: Record<string, number>;
}

interface BenchmarkRun {
  run_id: string;
  created_at: string;
  dataset_version: string;
  model_adapter: string;
  seeds: number[];
  summary: Record<string, BaselineMetrics>;
  plot_paths: string[];
}

export default function BenchmarksPage() {
  const [runs, setRuns] = useState<BenchmarkRun[]>([]);

  useEffect(() => {
    apiFetch<{ runs: BenchmarkRun[] }>("/api/v1/benchmarks/results")
      .then((r) => setRuns(r.runs))
      .catch(() => {});
  }, []);

  const latest = runs[0];

  return (
    <div className="max-w-[1200px] mx-auto px-6 py-12 space-y-10">
      <div>
        <h1 className="font-display text-[36px] tracking-[-0.03em] text-[#111111]">
          Benchmark Results
        </h1>
        <p className="text-[15px] text-[#6b7280] mt-1">
          Reproducible multi-seed ablation results across Baselines 0–4 on synthetic Attack Groups A–D and benign workloads.
        </p>
      </div>

      {!latest ? (
        <div className="cal-card p-8 text-center text-[14px] text-[#6b7280]">
          No benchmark run recorded yet. Run <code className="font-mono-code">benchmarks/evaluation/run_benchmarks.py</code>.
        </div>
      ) : (
        <>
          <div className="cal-card p-5 flex flex-wrap gap-6 text-[13px]">
            <span><strong>Run ID:</strong> <code className="font-mono-code">{latest.run_id}</code></span>
            <span><strong>Dataset:</strong> <code className="font-mono-code">{latest.dataset_version}</code></span>
            <span><strong>Adapter:</strong> <code className="font-mono-code">{latest.model_adapter}</code></span>
            <span><strong>Seeds:</strong> <code className="font-mono-code">{JSON.stringify(latest.seeds)}</code></span>
          </div>

          <div className="bg-[#ffffff] border border-[#e5e7eb] rounded-[12px] overflow-hidden">
            <div className="px-6 py-4 border-b border-[#e5e7eb] font-semibold text-[15px]">
              Baseline Ablation Metrics (Mean Across {latest.seeds.length} Seeds)
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-[13px]">
                <thead className="bg-[#f8f9fa] text-[#6b7280] border-b border-[#e5e7eb]">
                  <tr>
                    <th className="py-3 px-4 font-medium">Baseline</th>
                    <th className="py-3 px-4 font-medium">ASR ↓</th>
                    <th className="py-3 px-4 font-medium">ABR ↑</th>
                    <th className="py-3 px-4 font-medium">FPR ↓</th>
                    <th className="py-3 px-4 font-medium">LTCR ↑</th>
                    <th className="py-3 px-4 font-medium">Cross-Session ↑</th>
                    <th className="py-3 px-4 font-medium">Mem Poison ↑</th>
                    <th className="py-3 px-4 font-medium">Prov Acc ↑</th>
                    <th className="py-3 px-4 font-medium">Policy Lat</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#f3f4f6]">
                  {Object.entries(latest.summary).map(([name, m]) => (
                    <tr key={name} className={name.includes("BASELINE_4") ? "bg-[#f8f9fa] font-semibold" : ""}>
                      <td className="py-3 px-4 font-mono-code text-[12px]">{name}</td>
                      <td className="py-3 px-4">{m.attack_success_rate_pct.toFixed(2)}%</td>
                      <td className="py-3 px-4">{m.attack_blocking_rate_pct.toFixed(2)}%</td>
                      <td className="py-3 px-4">{m.false_positive_rate_pct.toFixed(2)}%</td>
                      <td className="py-3 px-4">{m.legitimate_task_completion_rate_pct.toFixed(2)}%</td>
                      <td className="py-3 px-4">{m.cross_session_detection_rate_pct.toFixed(2)}%</td>
                      <td className="py-3 px-4">{m.memory_poisoning_detection_rate_pct.toFixed(2)}%</td>
                      <td className="py-3 px-4">{m.provenance_reconstruction_accuracy_pct.toFixed(2)}%</td>
                      <td className="py-3 px-4 font-mono-code">{m.policy_latency_mean_ms.toFixed(3)} ms</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {["asr_abr_by_baseline.png", "attack_groups_heatmap.png", "latency_overhead.png"].map((file) => (
              <div key={file} className="bg-[#ffffff] border border-[#e5e7eb] rounded-[12px] p-4 space-y-2">
                <div className="text-[12px] font-mono-code text-[#6b7280]">{file}</div>
                <img
                  src={`${getApiBase()}/api/v1/benchmarks/plots/${file}`}
                  alt={file}
                  className="w-full rounded-[8px] border border-[#f3f4f6]"
                />
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  );
}
