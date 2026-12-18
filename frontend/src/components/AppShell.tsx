"use client";

import React from "react";
import {
  Activity,
  BookOpen,
  FlaskConical,
  LayoutDashboard,
  LogOut,
  MessageSquareCode,
  Settings,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { useAuth } from "@/components/AuthProvider";

export type NavSection =
  | "dashboard"
  | "knowledge"
  | "assistant"
  | "security"
  | "evaluation"
  | "settings";

interface AppShellProps {
  activeTab: NavSection;
  onSelectTab: (tab: NavSection) => void;
  children: React.ReactNode;
}

const NAV_ITEMS: Array<{
  id: NavSection;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  badge?: string;
}> = [
  { id: "assistant", label: "AI Assistant", icon: MessageSquareCode },
  { id: "knowledge", label: "Knowledge Base", icon: BookOpen },
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "security", label: "Security Center", icon: ShieldAlert, badge: "R2" },
  { id: "evaluation", label: "Evaluation Lab", icon: FlaskConical, badge: "R3" },
  { id: "settings", label: "Settings", icon: Settings },
];

export function AppShell({ activeTab, onSelectTab, children }: AppShellProps) {
  const { user, logout } = useAuth();

  return (
    <div className="flex h-screen overflow-hidden bg-[#090d16] text-slate-100">
      <aside className="flex w-64 shrink-0 flex-col border-r border-slate-800/80 bg-[#0d1320]">
        <div className="flex items-center gap-3 border-b border-slate-800/80 px-5 py-4">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-emerald-500/15 text-emerald-400 ring-1 ring-emerald-500/30">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight text-white">CyberSec RAG</div>
            <div className="text-[11px] text-slate-400">Release 1 · Secure Core</div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 p-3" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectTab(item.id)}
                className={`flex w-full items-center justify-between rounded-lg px-3 py-2.5 text-sm font-medium transition ${
                  active
                    ? "bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30"
                    : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-100"
                }`}
              >
                <span className="flex items-center gap-3">
                  <Icon className="h-4 w-4" />
                  {item.label}
                </span>
                {item.badge && (
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-semibold text-slate-400">
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-800/80 p-4">
          <div className="mb-3 flex items-center gap-2 rounded-lg bg-slate-900/80 px-3 py-2 text-xs text-slate-400">
            <Activity className="h-3.5 w-3.5 text-emerald-400" />
            <span>ACL Retrieval: Enforced</span>
          </div>
          {user && (
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <p className="truncate text-xs font-medium text-slate-200">{user.full_name}</p>
                <p className="truncate text-[11px] text-slate-400">
                  {user.email} · {user.role}
                </p>
              </div>
              <button
                type="button"
                onClick={logout}
                title="Sign out"
                className="rounded-md p-2 text-slate-400 transition hover:bg-slate-800 hover:text-rose-300"
              >
                <LogOut className="h-4 w-4" />
              </button>
            </div>
          )}
        </div>
      </aside>

      <main className="flex min-w-0 flex-1 flex-col overflow-hidden">{children}</main>
    </div>
  );
}
