"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { ShieldCheck, ShieldOff, Menu, X, Lock } from "lucide-react";
import { apiFetch, OverviewResponse } from "@/lib/api";

const PILLAR_TABS = [
  { label: "Overview", href: "/" },
  { label: "Activity", href: "/activity" },
  { label: "Gateway", href: "/gateway" },
  { label: "Provenance", href: "/provenance" },
  { label: "Memory", href: "/memory" },
];

const SECONDARY_LINKS = [
  { label: "Approvals", href: "/approvals" },
  { label: "Policies", href: "/policies" },
  { label: "Credentials", href: "/credentials" },
  { label: "Attacks", href: "/attacks" },
  { label: "Audit Logs", href: "/audit" },
  { label: "Benchmarks", href: "/benchmarks" },
  { label: "Config", href: "/config" },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [pendingCount, setPendingCount] = useState<number>(0);
  const [ledgerValid, setLedgerValid] = useState<boolean | null>(null);
  const [protectionOn, setProtectionOn] = useState<boolean>(true);

  useEffect(() => {
    let mounted = true;
    apiFetch<OverviewResponse>("/api/v1/dashboard/overview")
      .then((res) => {
        if (!mounted) return;
        setPendingCount(res.metrics.pending_approvals);
        setLedgerValid(res.ledger_integrity.valid);
      })
      .catch(() => {
        if (mounted) setLedgerValid(null);
      });
    apiFetch<{ protection_enabled: boolean }>("/api/v1/desktop/status")
      .then((s) => {
        if (mounted) setProtectionOn(s.protection_enabled);
      })
      .catch(() => {});
    return () => {
      mounted = false;
    };
  }, [pathname]);

  const toggleProtection = async () => {
    try {
      const res = await apiFetch<{ protection_enabled: boolean }>("/api/v1/desktop/toggle", {
        method: "POST",
      });
      setProtectionOn(res.protection_enabled);
    } catch {
      // ignore if backend offline
    }
  };

  return (
    <div className="min-h-screen flex flex-col bg-[#ffffff] text-[#111111]">
      {/* Cal.com-inspired 64px top-nav */}
      <header className="sticky top-0 z-40 bg-[#ffffff]/95 backdrop-blur border-b border-[#e5e7eb]">
        <div className="max-w-[1200px] mx-auto px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-6">
            <Link href="/" className="flex items-center gap-2.5 shrink-0">
              <span className="w-8 h-8 rounded-full bg-[#111111] text-[#ffffff] flex items-center justify-center">
                <ShieldCheck className="w-4 h-4" />
              </span>
              <span className="font-display text-[19px] tracking-tight text-[#111111]">
                agentshield
              </span>
            </Link>

            {/* Signature Cal.com nav-pill-group */}
            <nav className="hidden lg:flex items-center bg-[#f8f9fa] p-[6px] rounded-full border border-[#f3f4f6]">
              {PILLAR_TABS.map((item) => {
                const active = pathname === item.href;
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    className={`px-3.5 py-1.5 rounded-full text-[13px] font-medium transition-all ${
                      active
                        ? "bg-[#ffffff] text-[#111111] shadow-xs"
                        : "text-[#6b7280] hover:text-[#111111]"
                    }`}
                  >
                    {item.label}
                  </Link>
                );
              })}
            </nav>
          </div>

          <div className="hidden md:flex items-center gap-2.5">
            <button
              type="button"
              onClick={toggleProtection}
              title="Toggle AgentShield Gateway Protection ON/OFF"
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-[12px] font-semibold border transition-colors cursor-pointer ${
                protectionOn
                  ? "bg-[#ecfdf5] text-[#065f46] border-[#a7f3d0] hover:bg-[#d1fae5]"
                  : "bg-[#fef2f2] text-[#991b1b] border-[#fecaca] hover:bg-[#fee2e2]"
              }`}
            >
              {protectionOn ? <ShieldCheck className="w-3.5 h-3.5" /> : <ShieldOff className="w-3.5 h-3.5" />}
              {protectionOn ? "Protection ON" : "Protection PAUSED"}
            </button>
            <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-[#f5f5f5] text-[12px] font-medium text-[#374151]">
              <Lock className="w-3.5 h-3.5 text-[#10b981]" />
              {ledgerValid === null ? "Gateway" : ledgerValid ? "Ledger Verified" : "Ledger Alert"}
            </span>
            <Link
              href="/approvals"
              className="cal-btn-secondary !h-9 !px-3.5 !text-[13px]"
            >
              Approvals
              {pendingCount > 0 && (
                <span className="px-1.5 py-0.5 text-[11px] rounded-full bg-[#fb923c] text-[#111111] font-semibold">
                  {pendingCount}
                </span>
              )}
            </Link>
            <Link href="/activity" className="cal-btn-primary !h-9 !px-4 !text-[13px]">
              Run Agent
            </Link>
          </div>

          <button
            className="lg:hidden w-9 h-9 rounded-full border border-[#e5e7eb] flex items-center justify-center"
            onClick={() => setMobileOpen(!mobileOpen)}
            aria-label="Toggle Menu"
          >
            {mobileOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
          </button>
        </div>

        {/* Secondary crisp horizontal bar for all 11 platform modules */}
        <div className="border-t border-[#f3f4f6] bg-[#ffffff]">
          <div className="max-w-[1200px] mx-auto px-6 py-2 flex items-center gap-2 overflow-x-auto">
            {SECONDARY_LINKS.map((item) => {
              const active = pathname === item.href;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  className={`px-3 py-1 rounded-md text-[13px] font-medium whitespace-nowrap transition-colors ${
                    active
                      ? "bg-[#111111] text-[#ffffff]"
                      : "text-[#6b7280] hover:text-[#111111] hover:bg-[#f8f9fa]"
                  }`}
                >
                  {item.label}
                </Link>
              );
            })}
          </div>
        </div>

        {mobileOpen && (
          <div className="lg:hidden border-t border-[#e5e7eb] bg-[#ffffff] px-6 py-4 space-y-2">
            {[...PILLAR_TABS, ...SECONDARY_LINKS].map((item) => (
              <Link
                key={item.href}
                href={item.href}
                onClick={() => setMobileOpen(false)}
                className={`block px-3 py-2 rounded-md text-[14px] font-medium ${
                  pathname === item.href ? "bg-[#f5f5f5] text-[#111111]" : "text-[#6b7280]"
                }`}
              >
                {item.label}
              </Link>
            ))}
          </div>
        )}
      </header>

      <main className="flex-1">{children}</main>

      {/* Signature Cal.com Dark Footer (#101010) */}
      <footer className="bg-[#101010] text-[#a1a1aa] py-16 mt-20">
        <div className="max-w-[1200px] mx-auto px-6 grid grid-cols-1 md:grid-cols-4 gap-8">
          <div>
            <div className="flex items-center gap-2.5 text-[#ffffff] mb-3">
              <span className="w-7 h-7 rounded-full bg-[#1a1a1a] border border-[#27272a] flex items-center justify-center">
                <ShieldCheck className="w-4 h-4" />
              </span>
              <span className="font-display text-[18px] tracking-tight">agentshield</span>
            </div>
            <p className="text-[13px] leading-relaxed text-[#a1a1aa]">
              Persistent provenance-aware security gateway for autonomous AI agents. Independent deterministic enforcement outside LLM context.
            </p>
          </div>

          <div>
            <h4 className="text-[#ffffff] text-[13px] font-semibold mb-3">Gateway Layers</h4>
            <ul className="space-y-2 text-[13px]">
              <li><Link href="/activity" className="hover:text-[#ffffff]">Live Agent Activity</Link></li>
              <li><Link href="/gateway" className="hover:text-[#ffffff]">Tool Gateway & MCP</Link></li>
              <li><Link href="/approvals" className="hover:text-[#ffffff]">Human Approvals</Link></li>
              <li><Link href="/credentials" className="hover:text-[#ffffff]">Credential Vault</Link></li>
            </ul>
          </div>

          <div>
            <h4 className="text-[#ffffff] text-[13px] font-semibold mb-3">Provenance & Policy</h4>
            <ul className="space-y-2 text-[13px]">
              <li><Link href="/provenance" className="hover:text-[#ffffff]">Provenance Explorer</Link></li>
              <li><Link href="/memory" className="hover:text-[#ffffff]">Memory Security</Link></li>
              <li><Link href="/policies" className="hover:text-[#ffffff]">Policy Management</Link></li>
              <li><Link href="/attacks" className="hover:text-[#ffffff]">Attack Detection</Link></li>
            </ul>
          </div>

          <div>
            <h4 className="text-[#ffffff] text-[13px] font-semibold mb-3">Evaluation & Ops</h4>
            <ul className="space-y-2 text-[13px]">
              <li><Link href="/benchmarks" className="hover:text-[#ffffff]">Benchmark Results</Link></li>
              <li><Link href="/audit" className="hover:text-[#ffffff]">Audit Logs</Link></li>
              <li><Link href="/config" className="hover:text-[#ffffff]">System Configuration</Link></li>
            </ul>
          </div>
        </div>
        <div className="max-w-[1200px] mx-auto px-6 mt-12 pt-8 border-t border-[#1a1a1a] flex flex-col sm:flex-row justify-between gap-4 text-[12px] text-[#898989]">
          <span>AgentShield Research Platform v0.1.0 — Experimental Security Prototype</span>
          <span>All tool simulators operate strictly in isolated synthetic test sandboxes.</span>
        </div>
      </footer>
    </div>
  );
}
