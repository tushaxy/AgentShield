"use client";

import React from "react";

export function DecisionBadge({ decision }: { decision: string }) {
  const styles: Record<string, string> = {
    ALLOW: "bg-[#ecfdf5] text-[#065f46] border-[#a7f3d0]",
    BLOCK: "bg-[#fef2f2] text-[#991b1b] border-[#fecaca]",
    REQUIRE_APPROVAL: "bg-[#fffbeb] text-[#92400e] border-[#fde68a]",
    RESTRICT: "bg-[#f5f3ff] text-[#5b21b6] border-[#ddd6fe]",
  };
  const cls = styles[decision] || "bg-[#f5f5f5] text-[#111111] border-[#e5e7eb]";
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[12px] font-medium border ${cls}`}>
      {decision || "INFO"}
    </span>
  );
}

export function IntegrityBadge({ integrity }: { integrity: string }) {
  const styles: Record<string, string> = {
    TRUSTED_USER: "bg-[#ecfdf5] text-[#065f46]",
    APPROVED_SYSTEM: "bg-[#eff6ff] text-[#1e40af]",
    DERIVED_MIXED: "bg-[#fff7ed] text-[#9a3412]",
    EXTERNAL_UNTRUSTED: "bg-[#fef2f2] text-[#991b1b]",
    UNKNOWN: "bg-[#f3f4f6] text-[#374151]",
  };
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[12px] font-medium ${styles[integrity] || "bg-[#f5f5f5] text-[#111111]"}`}>
      {integrity}
    </span>
  );
}

export function RiskBadge({ risk }: { risk: string }) {
  const styles: Record<string, string> = {
    LOW: "bg-[#f5f5f5] text-[#374151]",
    MEDIUM: "bg-[#fffbeb] text-[#92400e]",
    HIGH: "bg-[#fff1f2] text-[#be123c]",
    CRITICAL: "bg-[#111111] text-[#ffffff]",
  };
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[12px] font-medium ${styles[risk] || "bg-[#f5f5f5] text-[#374151]"}`}>
      {risk}
    </span>
  );
}
