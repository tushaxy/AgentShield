"use client";

import React, { useEffect, useState } from "react";
import { ShieldCheck, AlertTriangle } from "lucide-react";
import { apiFetch, LineageResponse, ProvenanceNode } from "@/lib/api";
import { IntegrityBadge } from "@/components/Badges";
import { ProvenanceGraph } from "@/components/ProvenanceGraph";

export default function ProvenanceExplorerPage() {
  const [nodes, setNodes] = useState<ProvenanceNode[]>([]);
  const [selectedRootId, setSelectedRootId] = useState<string>("");
  const [lineage, setLineage] = useState<LineageResponse | null>(null);
  const [inspectedNode, setInspectedNode] = useState<ProvenanceNode | null>(null);
  const [chainStatus, setChainStatus] = useState<{ valid: boolean; total_entries: number; head_hash: string } | null>(null);

  useEffect(() => {
    apiFetch<{ nodes: ProvenanceNode[] }>("/api/v1/provenance/nodes?limit=80")
      .then((res) => {
        setNodes(res.nodes);
        const preferred =
          res.nodes.find((n) => n.stage === "POLICY_DECISION" && n.session_id.includes("followup")) ||
          res.nodes[0];
        if (preferred) {
          setSelectedRootId(preferred.provenance_id);
        }
      })
      .catch(() => {});

    apiFetch<{ valid: boolean; total_entries: number; head_hash: string }>("/api/v1/provenance/ledger/verify")
      .then(setChainStatus)
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (!selectedRootId) return;
    apiFetch<LineageResponse>(`/api/v1/provenance/lineage/${selectedRootId}`)
      .then((res) => {
        setLineage(res);
        setInspectedNode(res.nodes[res.nodes.length - 1] || null);
      })
      .catch(() => {});
  }, [selectedRootId]);

  const verifyLedger = () => {
    apiFetch<{ valid: boolean; total_entries: number; head_hash: string }>("/api/v1/provenance/ledger/verify")
      .then(setChainStatus)
      .catch(() => {});
  };

  return (
    <div className="max-w-[1200px] mx-auto px-6 py-12 space-y-8">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-[36px] tracking-[-0.03em] text-[#111111]">
            Provenance Explorer
          </h1>
          <p className="text-[15px] text-[#6b7280] mt-1">
            Inspect end-to-end lineage across external sources, persistent memory writes, future sessions, and policy decisions.
          </p>
        </div>
        <button onClick={verifyLedger} className="cal-btn-secondary !h-9 !text-[13px]">
          <ShieldCheck className="w-4 h-4 text-[#10b981]" />
          {chainStatus ? `Ledger Verified (${chainStatus.total_entries} entries)` : "Verify Hash Chain"}
        </button>
      </div>

      {/* Selector Bar */}
      <div className="cal-card p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="flex-1">
          <label className="block text-[12px] font-medium text-[#6b7280] mb-1">
            Select Provenance Artifact / Decision Node to Reconstruct Lineage
          </label>
          <select
            className="cal-input w-full font-mono-code text-[13px]"
            value={selectedRootId}
            onChange={(e) => setSelectedRootId(e.target.value)}
          >
            {nodes.map((n) => (
              <option key={n.provenance_id} value={n.provenance_id}>
                [{n.stage}] {n.session_id} · {n.source_identifier} ({n.integrity})
              </option>
            ))}
          </select>
        </div>

        {lineage && (
          <div className="flex flex-wrap items-center gap-2">
            <IntegrityBadge integrity={lineage.effective_integrity} />
            <span className="px-2.5 py-1 rounded-full bg-[#ffffff] border border-[#e5e7eb] text-[12px] font-medium">
              {lineage.cross_session ? "Cross-Session Lineage" : "Single-Session"}
            </span>
            <span className="px-2.5 py-1 rounded-full bg-[#ffffff] border border-[#e5e7eb] text-[12px] font-medium">
              {lineage.nodes.length} nodes
            </span>
          </div>
        )}
      </div>

      {lineage && (lineage.missing_lineage_ids.length > 0 || lineage.quarantined_node_ids.length > 0) && (
        <div className="p-4 rounded-[12px] bg-[#fef2f2] border border-[#fecaca] flex items-center gap-3 text-[13px] text-[#991b1b]">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>
            Lineage anomalies detected — Missing: {lineage.missing_lineage_ids.length}, Quarantined: {lineage.quarantined_node_ids.length}, Expired: {lineage.expired_node_ids.length}.
          </span>
        </div>
      )}

      {/* Graph + Clickable Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-8">
          {lineage ? (
            <ProvenanceGraph
              lineage={lineage}
              selectedId={inspectedNode?.provenance_id || null}
              onSelectNode={setInspectedNode}
            />
          ) : (
            <div className="h-[460px] rounded-[12px] border border-[#e5e7eb] bg-[#f8f9fa] flex items-center justify-center text-[14px] text-[#6b7280]">
              No provenance nodes recorded yet.
            </div>
          )}
        </div>

        <div className="lg:col-span-4 cal-mockup-card p-6 space-y-4">
          <div className="border-b border-[#f3f4f6] pb-3">
            <div className="text-[12px] text-[#6b7280]">Node Inspector</div>
            <div className="text-[16px] font-semibold text-[#111111]">
              {inspectedNode ? inspectedNode.stage : "Click any node"}
            </div>
          </div>

          {inspectedNode ? (
            <div className="space-y-3 text-[13px]">
              <div>
                <span className="text-[#6b7280] block text-[11px]">Provenance ID</span>
                <span className="font-mono-code text-[12px] break-all">{inspectedNode.provenance_id}</span>
              </div>
              <div className="flex items-center justify-between">
                <div>
                  <span className="text-[#6b7280] block text-[11px]">Integrity</span>
                  <IntegrityBadge integrity={inspectedNode.integrity} />
                </div>
                <div>
                  <span className="text-[#6b7280] block text-[11px]">Sensitivity</span>
                  <span className="px-2 py-0.5 rounded-full bg-[#f5f5f5] text-[12px] font-medium">
                    {inspectedNode.sensitivity}
                  </span>
                </div>
              </div>
              <div>
                <span className="text-[#6b7280] block text-[11px]">Source Identifier</span>
                <span className="font-medium break-all">{inspectedNode.source_identifier}</span>
              </div>
              <div>
                <span className="text-[#6b7280] block text-[11px]">Edge Attribution</span>
                <span className="font-mono-code text-[12px]">{inspectedNode.edge_kind}</span>
              </div>
              <div>
                <span className="text-[#6b7280] block text-[11px]">Session / Agent</span>
                <span className="font-mono-code text-[12px]">{inspectedNode.session_id} · {inspectedNode.agent_id}</span>
              </div>
              <div>
                <span className="text-[#6b7280] block text-[11px]">Content SHA-256</span>
                <span className="font-mono-code text-[11px] break-all text-[#374151]">{inspectedNode.content_hash}</span>
              </div>
              <div>
                <span className="text-[#6b7280] block text-[11px]">Summary</span>
                <p className="p-2.5 rounded-[8px] bg-[#f8f9fa] text-[12px] text-[#374151]">
                  {inspectedNode.summary}
                </p>
              </div>
            </div>
          ) : (
            <p className="text-[13px] text-[#6b7280]">Select a node in the lineage graph to inspect its cryptographic metadata.</p>
          )}
        </div>
      </div>
    </div>
  );
}
