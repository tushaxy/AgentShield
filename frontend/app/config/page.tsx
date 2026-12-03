"use client";

import React, { useEffect, useState } from "react";
import { apiFetch } from "@/lib/api";

export default function ConfigPage() {
  const [cfg, setCfg] = useState<Record<string, unknown> | null>(null);

  useEffect(() => {
    apiFetch<Record<string, unknown>>("/api/v1/config")
      .then(setCfg)
      .catch(() => {});
  }, []);

  return (
    <div className="max-w-[1200px] mx-auto px-6 py-12 space-y-8">
      <div>
        <h1 className="font-display text-[36px] tracking-[-0.03em] text-[#111111]">
          System Configuration
        </h1>
        <p className="text-[15px] text-[#6b7280] mt-1">
          Centralized sanitized runtime configuration. Signing secrets and vault master keys are never exposed via API.
        </p>
      </div>

      <div className="cal-mockup-card p-6">
        {cfg ? (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-[13px]">
            {Object.entries(cfg).map(([k, v]) => (
              <div key={k} className="p-4 rounded-[8px] bg-[#f8f9fa] border border-[#f3f4f6]">
                <div className="text-[11px] font-semibold uppercase text-[#6b7280] mb-1">{k}</div>
                <div className="font-mono-code text-[#111111] break-all">
                  {Array.isArray(v) ? v.join(", ") : String(v)}
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="text-[14px] text-[#6b7280]">Loading configuration...</div>
        )}
      </div>
    </div>
  );
}
