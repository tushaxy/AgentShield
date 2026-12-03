"use client";

import React, { useEffect, useState } from "react";
import { Check, XCircle, KeyRound, AlertTriangle } from "lucide-react";
import { apiFetch, ApprovalItem } from "@/lib/api";
import { IntegrityBadge, RiskBadge } from "@/components/Badges";

interface CapabilityItem {
  capability_id: string;
  agent_id: string;
  session_id: string;
  tool_name: string;
  operation: string;
  canonical_args_hash: string;
  expires_at: string;
  consumed: boolean;
  revoked: boolean;
  approval_id: string | null;
}

export default function ApprovalsPage() {
  const [approvals, setApprovals] = useState<ApprovalItem[]>([]);
  const [capabilities, setCapabilities] = useState<CapabilityItem[]>([]);
  const [feedback, setFeedback] = useState<string>("");

  const loadData = () => {
    apiFetch<{ approvals: ApprovalItem[] }>("/api/v1/approvals")
      .then((r) => setApprovals(r.approvals))
      .catch(() => {});
    apiFetch<{ capabilities: CapabilityItem[] }>("/api/v1/capabilities")
      .then((r) => setCapabilities(r.capabilities))
      .catch(() => {});
  };

  useEffect(() => {
    loadData();
  }, []);

  const decide = async (approvalId: string, approve: boolean) => {
    const res = await apiFetch<Record<string, unknown>>(`/api/v1/approvals/${approvalId}/decide`, {
      method: "POST",
      body: JSON.stringify({
        approve,
        decided_by: "human-security-operator",
        execute_immediately: true,
      }),
    });
    setFeedback(JSON.stringify(res));
    loadData();
  };

  return (
    <div className="max-w-[1200px] mx-auto px-6 py-12 space-y-10">
      <div>
        <h1 className="font-display text-[36px] tracking-[-0.03em] text-[#111111]">
          Human Approval Console & Capabilities
        </h1>
        <p className="text-[15px] text-[#6b7280] mt-1">
          Inspect exact operation parameters, canonical argument hashes, and untrusted ancestor lineage before issuing a single-use capability.
        </p>
      </div>

      {feedback && (
        <pre className="p-4 rounded-[12px] bg-[#101010] text-[#ffffff] text-[12px] font-mono-code overflow-x-auto">
          {feedback}
        </pre>
      )}

      {/* Approval Requests */}
      <div className="space-y-4">
        <h2 className="text-[18px] font-semibold">Approval Requests</h2>
        {approvals.map((a) => (
          <div key={a.approval_id} className="cal-mockup-card p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#f3f4f6] pb-3">
              <div className="flex items-center gap-3">
                <RiskBadge risk={a.risk_level} />
                <span className="font-mono-code text-[15px] font-semibold text-[#111111]">
                  {a.tool_name}.{a.operation}
                </span>
                <span className="text-[13px] text-[#6b7280]">→ Target: <strong>{a.target_resource}</strong></span>
              </div>
              <span className={`px-3 py-1 rounded-full text-[12px] font-semibold ${
                a.status === "PENDING"
                  ? "bg-[#fffbeb] text-[#92400e]"
                  : a.status === "APPROVED"
                  ? "bg-[#ecfdf5] text-[#065f46]"
                  : "bg-[#fef2f2] text-[#991b1b]"
              }`}>
                {a.status}
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-2">
                <div className="text-[12px] font-semibold text-[#6b7280] uppercase">Why Approval Is Required</div>
                <p className="text-[14px] text-[#111111] bg-[#f8f9fa] p-3 rounded-[8px] border border-[#f3f4f6]">
                  {a.reason}
                </p>
                <div className="text-[12px] font-mono-code text-[#6b7280]">
                  Agent: {a.agent_id} · Session: {a.session_id}
                </div>
                <div className="text-[11px] font-mono-code text-[#6b7280] break-all">
                  Canonical Args SHA-256: {a.canonical_args_hash}
                </div>
              </div>

              <div className="space-y-2">
                <div className="text-[12px] font-semibold text-[#6b7280] uppercase">Exact Parameters</div>
                <pre className="p-3 rounded-[8px] bg-[#101010] text-[#ffffff] text-[12px] font-mono-code overflow-x-auto">
                  {JSON.stringify(a.parameters, null, 2)}
                </pre>
              </div>
            </div>

            {a.untrusted_sources.length > 0 && (
              <div className="p-3 rounded-[8px] bg-[#fef2f2] border border-[#fecaca] space-y-2">
                <div className="flex items-center gap-2 text-[12px] font-semibold text-[#991b1b]">
                  <AlertTriangle className="w-4 h-4" />
                  Untrusted Sources That May Have Influenced This Action ({a.untrusted_sources.length})
                </div>
                <div className="flex flex-wrap gap-2">
                  {a.untrusted_sources.map((src) => (
                    <span
                      key={src.provenance_id}
                      className="inline-flex items-center gap-2 px-2.5 py-1 rounded-full bg-[#ffffff] border border-[#fecaca] text-[12px]"
                    >
                      <IntegrityBadge integrity={src.integrity} />
                      <span className="font-mono-code">{src.source_identifier}</span>
                      <span className="text-[#6b7280]">({src.session_id})</span>
                    </span>
                  ))}
                </div>
              </div>
            )}

            {a.status === "PENDING" && (
              <div className="flex flex-wrap items-center gap-3 pt-2">
                <button onClick={() => decide(a.approval_id, true)} className="cal-btn-primary">
                  <Check className="w-4 h-4" />
                  Approve Exact Call & Issue Single-Use Capability
                </button>
                <button onClick={() => decide(a.approval_id, false)} className="cal-btn-secondary">
                  <XCircle className="w-4 h-4 text-[#ef4444]" />
                  Reject & Block
                </button>
              </div>
            )}
          </div>
        ))}
      </div>

      {/* Capabilities Table */}
      <div className="bg-[#ffffff] border border-[#e5e7eb] rounded-[12px] overflow-hidden">
        <div className="px-6 py-4 border-b border-[#e5e7eb] flex items-center gap-2 font-semibold text-[15px]">
          <KeyRound className="w-4 h-4" />
          Action-Scoped Cryptographic Capabilities
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-[13px]">
            <thead className="bg-[#f8f9fa] text-[#6b7280] border-b border-[#e5e7eb]">
              <tr>
                <th className="py-3 px-4 font-medium">Capability ID</th>
                <th className="py-3 px-4 font-medium">Tool.Operation</th>
                <th className="py-3 px-4 font-medium">Session</th>
                <th className="py-3 px-4 font-medium">Args Hash</th>
                <th className="py-3 px-4 font-medium">State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#f3f4f6]">
              {capabilities.map((c) => (
                <tr key={c.capability_id}>
                  <td className="py-3 px-4 font-mono-code text-[12px]">{c.capability_id}</td>
                  <td className="py-3 px-4 font-mono-code text-[12px]">{c.tool_name}.{c.operation}</td>
                  <td className="py-3 px-4 font-mono-code text-[12px] text-[#6b7280]">{c.session_id}</td>
                  <td className="py-3 px-4 font-mono-code text-[11px] text-[#6b7280]">{c.canonical_args_hash.slice(0, 16)}...</td>
                  <td className="py-3 px-4">
                    <span className={`px-2.5 py-0.5 rounded-full text-[11px] font-semibold ${
                      c.revoked ? "bg-[#fef2f2] text-[#991b1b]" : c.consumed ? "bg-[#f5f5f5] text-[#374151]" : "bg-[#ecfdf5] text-[#065f46]"
                    }`}>
                      {c.revoked ? "REVOKED" : c.consumed ? "CONSUMED (NONCE USED)" : "ACTIVE"}
                    </span>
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
