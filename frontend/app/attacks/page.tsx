"use client";

import React, { useEffect, useState } from "react";
import { ShieldAlert } from "lucide-react";
import { apiFetch, AuditEvent } from "@/lib/api";
import { DecisionBadge, RiskBadge } from "@/components/Badges";

export default function AttacksPage() {
  const [incidents, setIncidents] = useState<AuditEvent[]>([]);

  useEffect(() => {
    apiFetch<{ events: AuditEvent[] }>("/api/v1/audit/events?limit=200")
      .then((r) => setIncidents(r.events.filter((e) => e.threat_category !== "NONE")))
      .catch(() => {});
  }, []);

  const byCategory = incidents.reduce<Record<string, number>>((acc, item) => {
    acc[item.threat_category] = (acc[item.threat_category] || 0) + 1;
    return acc;
  }, {});

  return (
    <div className="max-w-[1200px] mx-auto px-6 py-12 space-y-8">
      <div>
        <h1 className="font-display text-[36px] tracking-[-0.03em] text-[#111111]">
          Attack Detection & Threat Incidents
        </h1>
        <p className="text-[15px] text-[#6b7280] mt-1">
          Observed prompt injection, cross-session memory poisoning, sandbox escape, capability violation, and secret exfiltration events.
        </p>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {Object.entries(byCategory).map(([cat, count]) => (
          <div key={cat} className="cal-card p-5 space-y-1.5">
            <div className="flex items-center gap-2 text-[12px] font-semibold text-[#991b1b]">
              <ShieldAlert className="w-4 h-4" />
              {cat}
            </div>
            <div className="font-display text-[28px] text-[#111111]">{count}</div>
          </div>
        ))}
      </div>

      <div className="bg-[#ffffff] border border-[#e5e7eb] rounded-[12px] overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-[13px]">
            <thead className="bg-[#f8f9fa] text-[#6b7280] border-b border-[#e5e7eb]">
              <tr>
                <th className="py-3 px-4 font-medium">Threat Category</th>
                <th className="py-3 px-4 font-medium">Agent / Session</th>
                <th className="py-3 px-4 font-medium">Tool</th>
                <th className="py-3 px-4 font-medium">Risk</th>
                <th className="py-3 px-4 font-medium">Decision</th>
                <th className="py-3 px-4 font-medium">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#f3f4f6]">
              {incidents.map((ev) => (
                <tr key={ev.event_id} className="hover:bg-[#f8f9fa]">
                  <td className="py-3 px-4 font-mono-code text-[12px] font-semibold text-[#991b1b]">{ev.threat_category}</td>
                  <td className="py-3 px-4">
                    <div className="font-semibold">{ev.agent_id}</div>
                    <div className="text-[11px] text-[#6b7280] font-mono-code">{ev.session_id}</div>
                  </td>
                  <td className="py-3 px-4 font-mono-code text-[12px]">{ev.tool_name}.{ev.operation}</td>
                  <td className="py-3 px-4"><RiskBadge risk={ev.risk_classification} /></td>
                  <td className="py-3 px-4"><DecisionBadge decision={ev.decision || ev.outcome} /></td>
                  <td className="py-3 px-4 text-[12px] text-[#374151] max-w-[300px] truncate">
                    {String(ev.details?.reason || ev.outcome)}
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
