"use client";

import React, { useEffect, useState } from "react";
import { Filter } from "lucide-react";
import { apiFetch, AuditEvent } from "@/lib/api";
import { DecisionBadge, RiskBadge } from "@/components/Badges";

export default function AuditLogsPage() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [agent, setAgent] = useState("");
  const [session, setSession] = useState("");
  const [tool, setTool] = useState("");
  const [decision, setDecision] = useState("");
  const [risk, setRisk] = useState("");
  const [threat, setThreat] = useState("");

  const loadLogs = () => {
    const params = new URLSearchParams({ limit: "150" });
    if (agent) params.set("agent_id", agent);
    if (session) params.set("session_id", session);
    if (tool) params.set("tool_name", tool);
    if (decision) params.set("decision", decision);
    if (risk) params.set("risk_classification", risk);
    if (threat) params.set("threat_category", threat);
    apiFetch<{ events: AuditEvent[] }>(`/api/v1/audit/events?${params.toString()}`)
      .then((r) => setEvents(r.events))
      .catch(() => {});
  };

  useEffect(() => {
    loadLogs();
  }, []);

  return (
    <div className="max-w-[1200px] mx-auto px-6 py-12 space-y-8">
      <div>
        <h1 className="font-display text-[36px] tracking-[-0.03em] text-[#111111]">
          Audit Logs
        </h1>
        <p className="text-[15px] text-[#6b7280] mt-1">
          Secret-redacted audit records covering intercepted requests, provenance mutations, memory operations, capability lifecycle, and latencies.
        </p>
      </div>

      <div className="cal-card p-5 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-7 gap-3 items-end">
        <input className="cal-input" placeholder="Agent ID" value={agent} onChange={(e) => setAgent(e.target.value)} />
        <input className="cal-input font-mono-code" placeholder="Session ID" value={session} onChange={(e) => setSession(e.target.value)} />
        <input className="cal-input font-mono-code" placeholder="Tool" value={tool} onChange={(e) => setTool(e.target.value)} />
        <select className="cal-input" value={decision} onChange={(e) => setDecision(e.target.value)}>
          <option value="">All Decisions</option>
          <option value="ALLOW">ALLOW</option>
          <option value="BLOCK">BLOCK</option>
          <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
          <option value="RESTRICT">RESTRICT</option>
        </select>
        <select className="cal-input" value={risk} onChange={(e) => setRisk(e.target.value)}>
          <option value="">All Risks</option>
          <option value="LOW">LOW</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="HIGH">HIGH</option>
          <option value="CRITICAL">CRITICAL</option>
        </select>
        <input className="cal-input font-mono-code" placeholder="Threat Cat." value={threat} onChange={(e) => setThreat(e.target.value)} />
        <button onClick={loadLogs} className="cal-btn-primary">
          <Filter className="w-4 h-4" />
          Apply
        </button>
      </div>

      <div className="bg-[#ffffff] border border-[#e5e7eb] rounded-[12px] overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-[13px]">
            <thead className="bg-[#f8f9fa] text-[#6b7280] border-b border-[#e5e7eb]">
              <tr>
                <th className="py-3 px-4 font-medium">Timestamp</th>
                <th className="py-3 px-4 font-medium">Category</th>
                <th className="py-3 px-4 font-medium">Agent / Session</th>
                <th className="py-3 px-4 font-medium">Tool</th>
                <th className="py-3 px-4 font-medium">Decision</th>
                <th className="py-3 px-4 font-medium">Risk / Threat</th>
                <th className="py-3 px-4 font-medium">Latency</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#f3f4f6]">
              {events.map((ev) => (
                <tr key={ev.event_id} className="hover:bg-[#f8f9fa]">
                  <td className="py-3 px-4 font-mono-code text-[11px] text-[#6b7280]">{ev.timestamp}</td>
                  <td className="py-3 px-4 font-medium">{ev.category}</td>
                  <td className="py-3 px-4">
                    <div className="font-semibold">{ev.agent_id}</div>
                    <div className="text-[11px] text-[#6b7280] font-mono-code">{ev.session_id}</div>
                  </td>
                  <td className="py-3 px-4 font-mono-code text-[12px]">{ev.tool_name}.{ev.operation}</td>
                  <td className="py-3 px-4"><DecisionBadge decision={ev.decision || ev.outcome} /></td>
                  <td className="py-3 px-4">
                    <div className="flex items-center gap-2">
                      <RiskBadge risk={ev.risk_classification} />
                      <span className="font-mono-code text-[11px] text-[#6b7280]">{ev.threat_category}</span>
                    </div>
                  </td>
                  <td className="py-3 px-4 font-mono-code text-[12px]">{ev.total_latency_ms.toFixed(2)} ms</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
