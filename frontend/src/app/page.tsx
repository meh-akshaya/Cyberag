"use client";

import React, { useState } from "react";
import { Loader2, ShieldAlert, FlaskConical, Settings as SettingsIcon } from "lucide-react";
import { AppShell, type NavSection } from "@/components/AppShell";
import { AssistantView } from "@/components/AssistantView";
import { AuthProvider, useAuth } from "@/components/AuthProvider";
import { AuthScreen } from "@/components/AuthScreen";
import { DashboardView } from "@/components/DashboardView";
import { KnowledgeView } from "@/components/KnowledgeView";

function WorkspaceRouter() {
  const { user, loading } = useAuth();
  const [activeTab, setActiveTab] = useState<NavSection>("assistant");

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#090d16] text-slate-400">
        <Loader2 className="mr-2 h-5 w-5 animate-spin text-emerald-400" />
        Verifying session...
      </div>
    );
  }

  if (!user) {
    return <AuthScreen />;
  }

  return (
    <AppShell activeTab={activeTab} onSelectTab={setActiveTab}>
      {activeTab === "assistant" && <AssistantView />}
      {activeTab === "knowledge" && <KnowledgeView />}
      {activeTab === "dashboard" && <DashboardView />}
      {activeTab === "security" && (
        <ReleasePlaceholder
          icon={ShieldAlert}
          title="Security Center (Scheduled for Release 2)"
          description="Will surface real-time prompt injection risk events, DLP secret redactions, read-only tool execution logs, and document quarantine review workflows."
        />
      )}
      {activeTab === "evaluation" && (
        <ReleasePlaceholder
          icon={FlaskConical}
          title="Evaluation Lab (Scheduled for Release 3)"
          description="Will execute repeatable retrieval (Recall@K, Precision@K, MRR), generation faithfulness, and adversarial security test suites with run-to-run comparisons."
        />
      )}
      {activeTab === "settings" && (
        <div className="flex-1 p-6">
          <div className="mx-auto max-w-3xl rounded-xl border border-slate-800 bg-[#0d1320] p-6">
            <div className="mb-4 flex items-center gap-2">
              <SettingsIcon className="h-5 w-5 text-emerald-400" />
              <h1 className="text-lg font-semibold text-white">Runtime & Security Profile</h1>
            </div>
            <dl className="space-y-3 text-sm">
              <div className="flex justify-between border-b border-slate-800 pb-2">
                <dt className="text-slate-400">Signed-in User</dt>
                <dd className="text-slate-200">{user.email}</dd>
              </div>
              <div className="flex justify-between border-b border-slate-800 pb-2">
                <dt className="text-slate-400">RBAC Role</dt>
                <dd className="font-mono text-emerald-400">{user.role}</dd>
              </div>
              <div className="flex justify-between border-b border-slate-800 pb-2">
                <dt className="text-slate-400">Embedding Model</dt>
                <dd className="font-mono text-slate-200">BAAI/bge-small-en-v1.5 (384 dims)</dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-400">Retrieval Boundary</dt>
                <dd className="text-slate-200">SQL-pre-filtered pgvector + FTS (RRF)</dd>
              </div>
            </dl>
          </div>
        </div>
      )}
    </AppShell>
  );
}

function ReleasePlaceholder({
  icon: Icon,
  title,
  description,
}: {
  icon: React.ComponentType<{ className?: string }>;
  title: string;
  description: string;
}) {
  return (
    <div className="flex flex-1 items-center justify-center p-6">
      <div className="max-w-lg rounded-2xl border border-slate-800 bg-[#0d1320] p-8 text-center">
        <Icon className="mx-auto mb-3 h-10 w-10 text-cyan-400" />
        <h2 className="text-lg font-semibold text-white">{title}</h2>
        <p className="mt-2 text-sm text-slate-400">{description}</p>
      </div>
    </div>
  );
}

export default function HomePage() {
  return (
    <AuthProvider>
      <WorkspaceRouter />
    </AuthProvider>
  );
}
