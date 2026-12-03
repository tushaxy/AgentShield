"use client";

import React, { useMemo } from "react";
import {
  ReactFlow,
  Background,
  Controls,
  Node,
  Edge,
  MarkerType,
  Position,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { LineageResponse, ProvenanceNode } from "@/lib/api";

const INTEGRITY_STYLE: Record<string, { border: string; bg: string; badge: string }> = {
  TRUSTED_USER: { border: "#10b981", bg: "#ffffff", badge: "#065f46" },
  APPROVED_SYSTEM: { border: "#3b82f6", bg: "#ffffff", badge: "#1e40af" },
  DERIVED_MIXED: { border: "#f59e0b", bg: "#fffbeb", badge: "#92400e" },
  EXTERNAL_UNTRUSTED: { border: "#ef4444", bg: "#fef2f2", badge: "#991b1b" },
  UNKNOWN: { border: "#6b7280", bg: "#f8f9fa", badge: "#374151" },
};

export function ProvenanceGraph({
  lineage,
  selectedId,
  onSelectNode,
}: {
  lineage: LineageResponse;
  selectedId: string | null;
  onSelectNode: (node: ProvenanceNode) => void;
}) {
  const { nodes, edges } = useMemo(() => {
    const rfNodes: Node[] = lineage.nodes.map((n, idx) => {
      const styleCfg = INTEGRITY_STYLE[n.integrity] || INTEGRITY_STYLE.UNKNOWN;
      const isSelected = n.provenance_id === selectedId;
      return {
        id: n.provenance_id,
        position: { x: 60 + (idx % 3) * 290, y: 40 + Math.floor(idx / 3) * 155 },
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        data: {
          label: (
            <div className="text-left min-w-[210px]">
              <div className="flex items-center justify-between gap-2 mb-1">
                <span className="text-[10px] font-semibold uppercase tracking-wider text-[#6b7280]">
                  {n.stage}
                </span>
                <span
                  className="text-[10px] font-semibold px-1.5 py-0.5 rounded-full bg-[#ffffff] border"
                  style={{ color: styleCfg.badge, borderColor: styleCfg.border }}
                >
                  {n.integrity}
                </span>
              </div>
              <div className="text-[12px] font-semibold text-[#111111] truncate">
                {n.source_identifier}
              </div>
              <div className="text-[11px] text-[#6b7280] font-mono-code truncate mt-0.5">
                {n.session_id}
              </div>
            </div>
          ),
        },
        style: {
          background: styleCfg.bg,
          border: `${isSelected ? 2.5 : 1.5}px solid ${isSelected ? "#111111" : styleCfg.border}`,
          borderRadius: "12px",
          padding: "10px 12px",
          width: 240,
          boxShadow: isSelected ? "0 4px 12px rgba(0,0,0,0.10)" : "0 1px 2px rgba(0,0,0,0.04)",
          cursor: "pointer",
        },
      };
    });

    const rfEdges: Edge[] = lineage.edges.map((e, i) => ({
      id: `e-${i}-${e.source}-${e.target}`,
      source: e.source,
      target: e.target,
      label: e.edge_kind === "MAY_HAVE_INFLUENCED" ? "may-have-influenced" : "observed-flow",
      animated: e.edge_kind === "MAY_HAVE_INFLUENCED",
      style: {
        stroke: e.edge_kind === "MAY_HAVE_INFLUENCED" ? "#f59e0b" : "#111111",
        strokeWidth: 1.6,
        strokeDasharray: e.edge_kind === "MAY_HAVE_INFLUENCED" ? "5 4" : undefined,
      },
      labelStyle: { fontSize: 10, fill: "#6b7280" },
      markerEnd: { type: MarkerType.ArrowClosed, color: "#111111" },
    }));

    return { nodes: rfNodes, edges: rfEdges };
  }, [lineage, selectedId]);

  return (
    <div className="h-[460px] w-full rounded-[12px] border border-[#e5e7eb] bg-[#f8f9fa] overflow-hidden">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        fitView
        onNodeClick={(_, node) => {
          const found = lineage.nodes.find((n) => n.provenance_id === node.id);
          if (found) onSelectNode(found);
        }}
      >
        <Background color="#e5e7eb" gap={18} />
        <Controls />
      </ReactFlow>
    </div>
  );
}
