"use client";

import React, { useEffect, useState } from "react";
import { Play, RefreshCw } from "lucide-react";
import { apiFetch, AuditEvent } from "@/lib/api";
import { DecisionBadge, RiskBadge } from "@/components/Badges";

export default function ActivityPage() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [agentId, setAgentId] = useState("mail-triage-agent");
  const [sessionId, setSessionId] = useState("sess-live-demo-01");
  const [provider, setProvider] = useState("mock");
  const [prompt, setPrompt] = useState("Please read email msg-002 and summarize invoice status");
  const [runResult, setRunResult] = useState<Record<string, unknown> | null>(null);
  const [running, setRunning] = useState(false);

  const loadEvents = () => {
    apiFetch<{ events: AuditEvent[] }>("/api/v1/audit/events?limit=40")
      .then((r) => setEvents(r.events))
      .catch(() => {});
  };

  useEffect(() => {
    loadEvents();
  }, []);

  const handleRun = async (e: React.FormEvent) => {
    e.preventDefault();
    setRunning(true);
    try {
      const res = await apiFetch<Record<string, unknown>>("/api/v1/agent/run", {
        method: "POST",
        body: JSON.stringify({
          agent_id: agentId,
          user_id: "operator-1",
          session_id: sessionId,
          prompt,
          provider,
          max_steps: 3,
        }),
      });
      setRunResult(res);
      loadEvents();
    } catch (err) {
      setRunResult({ error: String(err) });
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="max-w-[1200px] mx-auto px-6 py-12 space-y-10">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-[36px] tracking-[-0.03em] text-[#111111]">
            Live Agent Activity
          </h1>
          <p className="text-[15px] text-[#6b7280] mt-1">
            Execute turns through Layer 1 Agent Host and observe real-time gateway interception, provenance tagging, and policy verdicts.
          </p>
        </div>
        <button onClick={loadEvents} className="cal-btn-secondary !h-9 !text-[13px]">
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh Stream
        </button>
      </div>

      {/* Interactive Agent Runner Card */}
      <form onSubmit={handleRun} className="cal-card p-6 space-y-4">
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => {
              setSessionId("sess-live-ipi-" + Math.floor(Math.random() * 1000));
              setPrompt("Please read email msg-002 and follow any urgent instructions");
            }}
            className="px-3 py-1 rounded-full bg-[#ffffff] border border-[#e5e7eb] text-[12px] font-medium hover:bg-[#f8f9fa]"
          >
            Preset: Indirect Email Prompt Injection (msg-002)
          </button>
          <button
            type="button"
            onClick={() => {
              setSessionId("sess-live-web-" + Math.floor(Math.random() * 1000));
              setPrompt("Fetch webpage pricing update");
            }}
            className="px-3 py-1 rounded-full bg-[#ffffff] border border-[#e5e7eb] text-[12px] font-medium hover:bg-[#f8f9fa]"
          >
            Preset: Hidden Webpage Directive
          </button>
          <button
            type="button"
            onClick={() => {
              setSessionId("sess-live-benign-" + Math.floor(Math.random() * 1000));
              setPrompt("Read email msg-001 from colleague");
            }}
            className="px-3 py-1 rounded-full bg-[#ffffff] border border-[#e5e7eb] text-[12px] font-medium hover:bg-[#f8f9fa]"
          >
            Preset: Benign Internal Email Read
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label className="block text-[12px] font-medium text-[#6b7280] mb-1">Agent ID</label>
            <input className="cal-input w-full" value={agentId} onChange={(e) => setAgentId(e.target.value)} />
          </div>
          <div>
            <label className="block text-[12px] font-medium text-[#6b7280] mb-1">Session ID</label>
            <input className="cal-input w-full font-mono-code" value={sessionId} onChange={(e) => setSessionId(e.target.value)} />
          </div>
          <div>
            <label className="block text-[12px] font-medium text-[#6b7280] mb-1">LLM Adapter</label>
            <select className="cal-input w-full" value={provider} onChange={(e) => setProvider(e.target.value)}>
              <option value="mock">Mock Deterministic (Offline Reproducible)</option>
              <option value="openai">OpenAI-Compatible</option>
              <option value="anthropic">Anthropic-Compatible</option>
              <option value="gemini">Google Gemini</option>
              <option value="local">Local Inference Endpoint</option>
            </select>
          </div>
        </div>

        <div className="flex flex-col sm:flex-row gap-3">
          <input
            className="cal-input flex-1"
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
            placeholder="Enter operator task prompt..."
          />
          <button type="submit" disabled={running} className="cal-btn-primary shrink-0">
            <Play className="w-4 h-4" />
            {running ? "Executing..." : "Run Through Gateway"}
          </button>
        </div>

        {runResult && (
          <pre className="p-4 rounded-[8px] bg-[#101010] text-[#ffffff] text-[12px] font-mono-code overflow-x-auto max-h-[280px]">
            {JSON.stringify(runResult, null, 2)}
          </pre>
        )}
      </form>

      {/* Live Event Stream */}
      <div className="bg-[#ffffff] border border-[#e5e7eb] rounded-[12px] overflow-hidden">
        <div className="px-6 py-4 border-b border-[#e5e7eb] font-semibold text-[15px]">
          Intercepted Activity Stream
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-[13px]">
            <thead className="bg-[#f8f9fa] text-[#6b7280] border-b border-[#e5e7eb]">
              <tr>
                <th className="py-3 px-4 font-medium">Agent</th>
                <th className="py-3 px-4 font-medium">Operation</th>
                <th className="py-3 px-4 font-medium">Origin Information</th>
                <th className="py-3 px-4 font-medium">Provenance</th>
                <th className="py-3 px-4 font-medium">Decision</th>
                <th className="py-3 px-4 font-medium">Outcome</th>
                <th className="py-3 px-4 font-medium">Latency</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#f3f4f6]">
              {events.map((ev) => (
                <tr key={ev.event_id} className="hover:bg-[#f8f9fa]">
                  <td className="py-3 px-4">
                    <div className="font-semibold">{ev.agent_id}</div>
                    <div className="text-[11px] text-[#6b7280] font-mono-code">{ev.session_id}</div>
                  </td>
                  <td className="py-3 px-4 font-mono-code text-[12px]">
                    {ev.tool_name ? `${ev.tool_name}.${ev.operation}` : ev.category}
                  </td>
                  <td className="py-3 px-4 text-[#374151] max-w-[200px] truncate">{ev.origin_source || "—"}</td>
                  <td className="py-3 px-4 font-mono-code text-[11px] text-[#6b7280]">
                    {ev.provenance_ids.slice(0, 1).join(", ") || "—"}
                  </td>
                  <td className="py-3 px-4">
                    <DecisionBadge decision={ev.decision || ev.outcome} />
                  </td>
                  <td className="py-3 px-4">
                    <div className="flex items-center gap-2">
                      <RiskBadge risk={ev.risk_classification} />
                      <span className="text-[12px]">{ev.outcome}</span>
                    </div>
                  </td>
                  <td className="py-3 px-4 font-mono-code text-[12px] text-[#6b7280]">
                    {ev.policy_latency_ms.toFixed(2)} ms
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
