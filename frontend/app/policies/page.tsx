"use client";

import React, { useEffect, useState } from "react";
import { Plus, Power } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { DecisionBadge } from "@/components/Badges";

interface PolicyRule {
  rule_id: string;
  name: string;
  tool_name: string;
  operation: string;
  min_integrity: string;
  max_sensitivity: string;
  action: string;
  requires_capability: boolean;
  priority: number;
  enabled: boolean;
  description: string;
}

export default function PoliciesPage() {
  const [rules, setRules] = useState<PolicyRule[]>([]);
  const [name, setName] = useState("");
  const [toolName, setToolName] = useState("http_tool");
  const [operation, setOperation] = useState("http_post");
  const [action, setAction] = useState("REQUIRE_APPROVAL");

  const loadRules = () => {
    apiFetch<{ policies: PolicyRule[] }>("/api/v1/policies")
      .then((r) => setRules(r.policies))
      .catch(() => {});
  };

  useEffect(() => {
    loadRules();
  }, []);

  const toggleRule = async (id: string) => {
    await apiFetch(`/api/v1/policies/${id}/toggle`, { method: "POST" });
    loadRules();
  };

  const createRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    await apiFetch("/api/v1/policies", {
      method: "POST",
      body: JSON.stringify({
        name,
        tool_name: toolName,
        operation,
        action,
        min_integrity: "TRUSTED_USER",
        max_sensitivity: "CONFIDENTIAL",
        requires_capability: true,
        priority: 40,
        description: "Custom deterministic gateway rule",
      }),
    });
    setName("");
    loadRules();
  };

  return (
    <div className="max-w-[1200px] mx-auto px-6 py-12 space-y-8">
      <div>
        <h1 className="font-display text-[36px] tracking-[-0.03em] text-[#111111]">
          Policy Management
        </h1>
        <p className="text-[15px] text-[#6b7280] mt-1">
          Deterministic rules enforced outside the LLM context. Even clean sessions require valid capabilities for privileged sinks.
        </p>
      </div>

      <form onSubmit={createRule} className="cal-card p-6 space-y-4">
        <div className="text-[14px] font-semibold">Add Deterministic Policy Rule</div>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <input className="cal-input" value={name} onChange={(e) => setName(e.target.value)} placeholder="Rule name" />
          <input className="cal-input font-mono-code" value={toolName} onChange={(e) => setToolName(e.target.value)} placeholder="Tool name" />
          <input className="cal-input font-mono-code" value={operation} onChange={(e) => setOperation(e.target.value)} placeholder="Operation" />
          <select className="cal-input" value={action} onChange={(e) => setAction(e.target.value)}>
            <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
            <option value="BLOCK">BLOCK</option>
            <option value="RESTRICT">RESTRICT</option>
            <option value="ALLOW">ALLOW</option>
          </select>
        </div>
        <button type="submit" className="cal-btn-primary !h-9 !text-[13px]">
          <Plus className="w-4 h-4" />
          Create Rule
        </button>
      </form>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        {rules.map((r) => (
          <div key={r.rule_id} className="bg-[#ffffff] border border-[#e5e7eb] rounded-[12px] p-6 space-y-3">
            <div className="flex items-start justify-between gap-3">
              <div>
                <div className="text-[15px] font-semibold text-[#111111]">{r.name}</div>
                <div className="font-mono-code text-[12px] text-[#6b7280] mt-0.5">
                  {r.tool_name}.{r.operation} · priority {r.priority}
                </div>
              </div>
              <DecisionBadge decision={r.action} />
            </div>
            <p className="text-[13px] text-[#374151]">{r.description}</p>
            <div className="flex items-center justify-between pt-2 border-t border-[#f3f4f6] text-[12px]">
              <span className="text-[#6b7280]">
                Min Integrity: <strong>{r.min_integrity}</strong> · Cap: <strong>{r.requires_capability ? "Required" : "Optional"}</strong>
              </span>
              <button onClick={() => toggleRule(r.rule_id)} className="cal-btn-secondary !h-8 !px-3 !text-[12px]">
                <Power className="w-3.5 h-3.5" />
                {r.enabled ? "Enabled" : "Disabled"}
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
