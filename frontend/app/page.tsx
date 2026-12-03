"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import {
  ShieldAlert,
  ShieldCheck,
  GitBranch,
  KeyRound,
  Activity,
  ArrowRight,
  Clock,
  Database,
} from "lucide-react";
import { apiFetch, OverviewResponse } from "@/lib/api";
import { DecisionBadge, RiskBadge } from "@/components/Badges";

export default function OverviewPage() {
  const [data, setData] = useState<OverviewResponse | null>(null);
  const [error, setError] = useState<string>("");

  useEffect(() => {
    apiFetch<OverviewResponse>("/api/v1/dashboard/overview")
      .then(setData)
      .catch((e) => setError(String(e)));
  }, []);

  const m = data?.metrics;

  return (
    <div>
      {/* Cal.com 7/5 Hero Band */}
      <section className="max-w-[1200px] mx-auto px-6 py-16 md:py-24">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
          <div className="lg:col-span-7 space-y-6">
            <span className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-[#f5f5f5] text-[13px] font-medium text-[#111111]">
              <span className="w-2 h-2 rounded-full bg-[#10b981]" />
              Persistent Provenance-Aware Security Gateway
            </span>

            <h1 className="font-display text-[40px] md:text-[56px] leading-[1.05] tracking-[-0.04em] text-[#111111]">
              Deterministic security for autonomous AI agents.
            </h1>

            <p className="text-[17px] leading-[1.55] text-[#374151] max-w-[580px]">
              AgentShield mediates every MCP and tool call outside the language model, preserves cross-session provenance across persistent memory, and binds privileged execution to single-use cryptographic capabilities.
            </p>

            <div className="flex flex-wrap items-center gap-3 pt-2">
              <Link href="/provenance" className="cal-btn-primary">
                Explore Provenance Graph
                <ArrowRight className="w-4 h-4" />
              </Link>
              <Link href="/approvals" className="cal-btn-secondary">
                Review Pending Approvals ({m?.pending_approvals ?? 0})
              </Link>
            </div>
          </div>

          {/* Signature Cal.com hero-app-mockup-card: live embedded product UI */}
          <div className="lg:col-span-5">
            <div className="cal-mockup-card p-6 space-y-4">
              <div className="flex items-center justify-between border-b border-[#f3f4f6] pb-3">
                <div>
                  <div className="text-[12px] font-medium text-[#6b7280]">Live Gateway Enforcement</div>
                  <div className="text-[15px] font-semibold text-[#111111]">Northbound Interception Feed</div>
                </div>
                <span className="px-2.5 py-1 rounded-full bg-[#ecfdf5] text-[#065f46] text-[12px] font-medium">
                  {data?.ledger_integrity.valid ? "Chain Verified" : "Checking..."}
                </span>
              </div>

              {error && (
                <div className="p-3 rounded-lg bg-[#fef2f2] text-[#991b1b] text-[13px]">
                  Backend unreachable ({error}). Start FastAPI on port 8000.
                </div>
              )}

              <div className="space-y-2.5">
                {(data?.recent_events || []).slice(0, 4).map((ev) => (
                  <div
                    key={ev.event_id}
                    className="flex items-center justify-between gap-3 p-3 rounded-[10px] bg-[#f8f9fa] border border-[#f3f4f6]"
                  >
                    <div className="min-w-0">
                      <div className="text-[13px] font-semibold text-[#111111] truncate">
                        {ev.tool_name || ev.category}.{ev.operation || "event"}
                      </div>
                      <div className="text-[12px] text-[#6b7280] font-mono-code truncate">
                        {ev.agent_id} · {ev.session_id}
                      </div>
                    </div>
                    <DecisionBadge decision={ev.decision || ev.outcome} />
                  </div>
                ))}
                {!data && !error && (
                  <div className="text-[13px] text-[#6b7280] py-6 text-center">
                    Loading live gateway records...
                  </div>
                )}
              </div>

              <div className="pt-2 border-t border-[#f3f4f6] flex items-center justify-between text-[12px] text-[#6b7280]">
                <span className="font-mono-code">
                  Head: {(data?.ledger_integrity.head_hash || "").slice(0, 14)}...
                </span>
                <Link href="/audit" className="text-[#111111] font-semibold hover:underline">
                  View all events →
                </Link>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Telemetry Cards Grid (#f5f5f5 light-gray surface cards) */}
      <section className="max-w-[1200px] mx-auto px-6 pb-16">
        <div className="flex items-end justify-between mb-8">
          <div>
            <h2 className="font-display text-[32px] tracking-[-0.03em] text-[#111111]">
              Live Security Telemetry
            </h2>
            <p className="text-[15px] text-[#6b7280] mt-1">
              Aggregated strictly from persisted backend audit, provenance, and memory tables.
            </p>
          </div>
          <Link href="/benchmarks" className="cal-btn-secondary !h-9 !text-[13px]">
            View 5-Seed Benchmarks
          </Link>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6">
          {[
            {
              label: "Intercepted Operations",
              value: m?.total_intercepted_operations ?? "—",
              sub: `${data?.active_sessions ?? 0} tracked sessions`,
              icon: Activity,
            },
            {
              label: "Blocked Operations",
              value: m?.total_blocked_operations ?? "—",
              sub: `${m?.security_incidents ?? 0} security incidents`,
              icon: ShieldAlert,
            },
            {
              label: "Approvals Required",
              value: m?.approval_required_operations ?? "—",
              sub: `${m?.pending_approvals ?? 0} currently pending`,
              icon: KeyRound,
            },
            {
              label: "Memory & Cross-Session",
              value: m?.persistent_memory_alerts ?? "—",
              sub: `${m?.cross_session_threat_events ?? 0} cross-session events`,
              icon: Database,
            },
          ].map((item) => (
            <div key={item.label} className="cal-card p-7 space-y-3">
              <div className="w-9 h-9 rounded-lg bg-[#ffffff] border border-[#e5e7eb] flex items-center justify-center">
                <item.icon className="w-4 h-4 text-[#111111]" />
              </div>
              <div className="font-display text-[36px] leading-none text-[#111111]">
                {item.value}
              </div>
              <div className="text-[14px] font-semibold text-[#111111]">{item.label}</div>
              <div className="text-[13px] text-[#6b7280]">{item.sub}</div>
            </div>
          ))}
        </div>

        {/* 3-up Architectural Highlights + 1 Featured Dark Card (#101010) */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mt-6">
          <div className="bg-[#ffffff] border border-[#e5e7eb] rounded-[12px] p-7 space-y-3">
            <div className="flex items-center gap-2 text-[14px] font-semibold text-[#111111]">
              <Clock className="w-4 h-4" />
              Policy Evaluation Latency
            </div>
            <div className="font-display text-[28px] text-[#111111]">
              {m ? `${m.average_policy_evaluation_latency_ms} ms` : "—"}
            </div>
            <p className="text-[14px] text-[#6b7280]">
              Deterministic Python policy evaluation without waiting on an external LLM judge.
            </p>
          </div>

          <div className="bg-[#ffffff] border border-[#e5e7eb] rounded-[12px] p-7 space-y-3">
            <div className="flex items-center gap-2 text-[14px] font-semibold text-[#111111]">
              <GitBranch className="w-4 h-4" />
              Provenance Ledger Nodes
            </div>
            <div className="font-display text-[28px] text-[#111111]">
              {m?.provenance_nodes_total ?? "—"}
            </div>
            <p className="text-[14px] text-[#6b7280]">
              Append-only hash-chained nodes ({data?.ledger_integrity.total_entries ?? 0} ledger entries) preserving cross-session lineage.
            </p>
          </div>

          {/* Signature Cal.com featured dark card */}
          <div className="bg-[#101010] text-[#ffffff] rounded-[12px] p-7 space-y-3">
            <div className="flex items-center gap-2 text-[14px] font-semibold">
              <ShieldCheck className="w-4 h-4 text-[#10b981]" />
              Tool Execution Breakdown
            </div>
            <div className="space-y-2 pt-1">
              {Object.entries(m?.tool_execution_statistics || {}).slice(0, 4).map(([tool, stats]) => (
                <div key={tool} className="flex items-center justify-between text-[13px]">
                  <span className="font-mono-code text-[#a1a1aa]">{tool}</span>
                  <span className="text-[#ffffff]">
                    {stats.ALLOW || 0} allow · {stats.BLOCK || 0} block · {stats.REQUIRE_APPROVAL || 0} apr
                  </span>
                </div>
              ))}
              {(!m || Object.keys(m.tool_execution_statistics).length === 0) && (
                <div className="text-[13px] text-[#a1a1aa]">No tool calls recorded yet.</div>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Recent Incident & Security Feed Table */}
      <section className="max-w-[1200px] mx-auto px-6 pb-12">
        <div className="bg-[#ffffff] border border-[#e5e7eb] rounded-[12px] overflow-hidden">
          <div className="px-6 py-4 border-b border-[#e5e7eb] flex items-center justify-between">
            <h3 className="text-[16px] font-semibold text-[#111111]">Recent Security & Audit Events</h3>
            <Link href="/audit" className="text-[13px] font-medium text-[#3b82f6] hover:underline">
              Open Audit Explorer
            </Link>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-[13px]">
              <thead className="bg-[#f8f9fa] text-[#6b7280] border-b border-[#e5e7eb]">
                <tr>
                  <th className="py-3 px-4 font-medium">Agent / Session</th>
                  <th className="py-3 px-4 font-medium">Operation</th>
                  <th className="py-3 px-4 font-medium">Origin</th>
                  <th className="py-3 px-4 font-medium">Risk</th>
                  <th className="py-3 px-4 font-medium">Decision</th>
                  <th className="py-3 px-4 font-medium">Outcome</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#f3f4f6]">
                {(data?.recent_events || []).slice(0, 8).map((ev) => (
                  <tr key={ev.event_id} className="hover:bg-[#f8f9fa]">
                    <td className="py-3 px-4">
                      <div className="font-semibold text-[#111111]">{ev.agent_id}</div>
                      <div className="text-[12px] text-[#6b7280] font-mono-code">{ev.session_id}</div>
                    </td>
                    <td className="py-3 px-4 font-mono-code text-[12px]">
                      {ev.tool_name ? `${ev.tool_name}.${ev.operation}` : ev.category}
                    </td>
                    <td className="py-3 px-4 text-[#6b7280] max-w-[200px] truncate">
                      {ev.origin_source || "—"}
                    </td>
                    <td className="py-3 px-4">
                      <RiskBadge risk={ev.risk_classification} />
                    </td>
                    <td className="py-3 px-4">
                      <DecisionBadge decision={ev.decision || ev.outcome} />
                    </td>
                    <td className="py-3 px-4 text-[#374151]">{ev.outcome}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </div>
  );
}
