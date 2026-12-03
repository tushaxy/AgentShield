"use client";

import React, { useEffect, useState } from "react";
import { RotateCcw, ShieldAlert, Trash2, Plus } from "lucide-react";
import { apiFetch, MemoryItem } from "@/lib/api";
import { IntegrityBadge } from "@/components/Badges";

export default function MemorySecurityPage() {
  const [memories, setMemories] = useState<MemoryItem[]>([]);
  const [keyInput, setKeyInput] = useState("session_note");
  const [contentInput, setContentInput] = useState("Approved note from operator.");
  const [storageKind, setStorageKind] = useState("agent_memory");
  const [statusMsg, setStatusMsg] = useState("");

  const loadMemories = () => {
    apiFetch<{ memories: MemoryItem[] }>("/api/v1/memory")
      .then((r) => setMemories(r.memories))
      .catch(() => {});
  };

  useEffect(() => {
    loadMemories();
  }, []);

  const handleWrite = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await apiFetch<Record<string, unknown>>("/api/v1/memory/write", {
      method: "POST",
      body: JSON.stringify({
        agent_id: "security-console",
        session_id: "sess-console-mem",
        key: keyInput,
        content: contentInput,
        storage_kind: storageKind,
      }),
    });
    setStatusMsg(JSON.stringify(res));
    loadMemories();
  };

  const handleQuarantine = async (id: string) => {
    await apiFetch(`/api/v1/memory/${id}/quarantine`, {
      method: "POST",
      body: JSON.stringify({ reason: "Quarantined by operator via Memory Security Console" }),
    });
    loadMemories();
  };

  const handleRollback = async (id: string, currentVersion: number) => {
    const target = Math.max(1, currentVersion - 1);
    await apiFetch(`/api/v1/memory/${id}/rollback`, {
      method: "POST",
      body: JSON.stringify({ target_version: target }),
    });
    loadMemories();
  };

  const handleDelete = async (id: string) => {
    await apiFetch(`/api/v1/memory/${id}`, { method: "DELETE" });
    loadMemories();
  };

  return (
    <div className="max-w-[1200px] mx-auto px-6 py-12 space-y-8">
      <div>
        <h1 className="font-display text-[36px] tracking-[-0.03em] text-[#111111]">
          Persistent Memory Security
        </h1>
        <p className="text-[15px] text-[#6b7280] mt-1">
          Inspect cross-session stored summaries, database records, and file-based memory entries with provenance inheritance, quarantine, and version rollback.
        </p>
      </div>

      <form onSubmit={handleWrite} className="cal-card p-6 space-y-4">
        <div className="text-[14px] font-semibold">Write Validated Memory Entry</div>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <input className="cal-input" value={keyInput} onChange={(e) => setKeyInput(e.target.value)} placeholder="Memory key" />
          <select className="cal-input" value={storageKind} onChange={(e) => setStorageKind(e.target.value)}>
            <option value="agent_memory">agent_memory</option>
            <option value="stored_summary">stored_summary</option>
            <option value="database_record">database_record</option>
            <option value="file_memory">file_memory</option>
          </select>
          <input className="cal-input md:col-span-2" value={contentInput} onChange={(e) => setContentInput(e.target.value)} placeholder="Memory content" />
        </div>
        <div className="flex items-center gap-3">
          <button type="submit" className="cal-btn-primary !h-9 !text-[13px]">
            <Plus className="w-4 h-4" />
            Store with Provenance
          </button>
          {statusMsg && <span className="text-[12px] font-mono-code text-[#374151] truncate">{statusMsg}</span>}
        </div>
      </form>

      <div className="space-y-4">
        {memories.map((m) => (
          <div
            key={m.memory_id}
            className={`rounded-[12px] border p-6 space-y-3 ${
              m.quarantined ? "bg-[#fef2f2] border-[#fecaca]" : "bg-[#ffffff] border-[#e5e7eb]"
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="font-mono-code text-[14px] font-semibold text-[#111111]">
                  {m.namespace}/{m.key}
                </span>
                <span className="px-2 py-0.5 rounded-full bg-[#f5f5f5] text-[11px] font-medium">
                  {m.storage_kind} · v{m.version}
                </span>
                <IntegrityBadge integrity={m.integrity} />
                {m.quarantined && (
                  <span className="px-2.5 py-0.5 rounded-full bg-[#111111] text-[#ffffff] text-[11px] font-semibold">
                    QUARANTINED
                  </span>
                )}
              </div>

              <div className="flex items-center gap-2">
                {!m.quarantined && (
                  <button onClick={() => handleQuarantine(m.memory_id)} className="cal-btn-secondary !h-8 !px-3 !text-[12px]">
                    <ShieldAlert className="w-3.5 h-3.5 text-[#ef4444]" />
                    Quarantine
                  </button>
                )}
                {m.version > 1 && (
                  <button onClick={() => handleRollback(m.memory_id, m.version)} className="cal-btn-secondary !h-8 !px-3 !text-[12px]">
                    <RotateCcw className="w-3.5 h-3.5" />
                    Rollback v{m.version - 1}
                  </button>
                )}
                <button onClick={() => handleDelete(m.memory_id)} className="cal-btn-secondary !h-8 !px-3 !text-[12px]">
                  <Trash2 className="w-3.5 h-3.5" />
                  Delete
                </button>
              </div>
            </div>

            <p className="text-[14px] text-[#111111] bg-[#ffffff]/80 p-3 rounded-[8px] border border-[#e5e7eb]">
              {m.content}
            </p>

            {m.quarantine_reason && (
              <div className="text-[12px] text-[#991b1b] font-medium">
                Quarantine Reason: {m.quarantine_reason}
              </div>
            )}

            <div className="flex flex-wrap gap-4 text-[12px] text-[#6b7280] font-mono-code">
              <span>prov: {m.provenance_id}</span>
              <span>parents: {m.parent_ids.length}</span>
              <span>session: {m.created_by_session}</span>
              <span>hash: {m.content_hash.slice(0, 14)}...</span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
