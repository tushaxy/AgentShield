"use client";

import React, { useEffect, useState } from "react";
import { Key, RefreshCw, Plus } from "lucide-react";
import { apiFetch } from "@/lib/api";

interface CredentialMeta {
  secret_name: string;
  tool_name: string;
  version: number;
  active: boolean;
  created_at: string;
  rotated_at: string;
  masked_preview: string;
}

export default function CredentialsPage() {
  const [creds, setCreds] = useState<CredentialMeta[]>([]);
  const [secretName, setSecretName] = useState("");
  const [toolName, setToolName] = useState("http_tool");
  const [secretValue, setSecretValue] = useState("");

  const loadCreds = () => {
    apiFetch<{ credentials: CredentialMeta[] }>("/api/v1/credentials")
      .then((r) => setCreds(r.credentials))
      .catch(() => {});
  };

  useEffect(() => {
    loadCreds();
  }, []);

  const rotate = async (name: string) => {
    await apiFetch(`/api/v1/credentials/${name}/rotate`, { method: "POST" });
    loadCreds();
  };

  const store = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!secretName || !secretValue) return;
    await apiFetch("/api/v1/credentials", {
      method: "POST",
      body: JSON.stringify({
        secret_name: secretName,
        tool_name: toolName,
        plaintext_value: secretValue,
      }),
    });
    setSecretName("");
    setSecretValue("");
    loadCreds();
  };

  return (
    <div className="max-w-[1200px] mx-auto px-6 py-12 space-y-8">
      <div>
        <h1 className="font-display text-[36px] tracking-[-0.03em] text-[#111111]">
          Credential Vault
        </h1>
        <p className="text-[15px] text-[#6b7280] mt-1">
          Fernet-encrypted secret isolation. Credentials are injected strictly at the southbound execution boundary and never enter LLM context or ordinary logs.
        </p>
      </div>

      <form onSubmit={store} className="cal-card p-6 space-y-4">
        <div className="text-[14px] font-semibold">Store Encrypted Tool Credential</div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <input className="cal-input font-mono-code" value={secretName} onChange={(e) => setSecretName(e.target.value)} placeholder="SECRET_NAME" />
          <input className="cal-input font-mono-code" value={toolName} onChange={(e) => setToolName(e.target.value)} placeholder="Bound tool (e.g. http_tool)" />
          <input type="password" className="cal-input" value={secretValue} onChange={(e) => setSecretValue(e.target.value)} placeholder="Secret value (never logged)" />
        </div>
        <button type="submit" className="cal-btn-primary !h-9 !text-[13px]">
          <Plus className="w-4 h-4" />
          Encrypt & Store in Vault
        </button>
      </form>

      <div className="bg-[#ffffff] border border-[#e5e7eb] rounded-[12px] overflow-hidden">
        <table className="w-full text-left border-collapse text-[13px]">
          <thead className="bg-[#f8f9fa] text-[#6b7280] border-b border-[#e5e7eb]">
            <tr>
              <th className="py-3 px-4 font-medium">Secret Name</th>
              <th className="py-3 px-4 font-medium">Bound Tool</th>
              <th className="py-3 px-4 font-medium">Preview</th>
              <th className="py-3 px-4 font-medium">Version</th>
              <th className="py-3 px-4 font-medium">Last Rotated</th>
              <th className="py-3 px-4 font-medium text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#f3f4f6]">
            {creds.map((c) => (
              <tr key={c.secret_name}>
                <td className="py-3 px-4 font-mono-code font-semibold flex items-center gap-2">
                  <Key className="w-3.5 h-3.5 text-[#6b7280]" />
                  {c.secret_name}
                </td>
                <td className="py-3 px-4 font-mono-code">{c.tool_name}</td>
                <td className="py-3 px-4 font-mono-code text-[#6b7280]">{c.masked_preview}</td>
                <td className="py-3 px-4">v{c.version}</td>
                <td className="py-3 px-4 text-[#6b7280] text-[12px]">{c.rotated_at}</td>
                <td className="py-3 px-4 text-right">
                  <button onClick={() => rotate(c.secret_name)} className="cal-btn-secondary !h-8 !px-3 !text-[12px]">
                    <RefreshCw className="w-3.5 h-3.5" />
                    Rotate
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
