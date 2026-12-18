"use client";

import React, { useEffect, useState } from "react";
import { BookOpen, FolderLock, MessageSquare, ShieldCheck } from "lucide-react";
import { api } from "@/lib/api";
import type { Collection, Conversation, DocumentItem } from "@/lib/types";

export function DashboardView() {
  const [docs, setDocs] = useState<DocumentItem[]>([]);
  const [cols, setCols] = useState<Collection[]>([]);
  const [convs, setConvs] = useState<Conversation[]>([]);

  useEffect(() => {
    Promise.all([api.listDocuments(), api.listCollections(), api.listConversations()])
      .then(([d, c, cv]) => {
        setDocs(d);
        setCols(c);
        setConvs(cv);
      })
      .catch(() => {
        // handled cleanly by empty state
      });
  }, []);

  const indexedCount = docs.filter((d) => d.status === "indexed").length;
  const quarantinedCount = docs.filter((d) => d.status === "quarantined").length;

  const cards = [
    {
      label: "Indexed Documents",
      value: indexedCount,
      sub: `${docs.length} total accessible`,
      icon: BookOpen,
    },
    {
      label: "Authorized Collections",
      value: cols.length,
      sub: "ACL-enforced namespaces",
      icon: FolderLock,
    },
    {
      label: "Quarantined Docs",
      value: quarantinedCount,
      sub: "Release 2 adds automated gating",
      icon: ShieldCheck,
    },
    {
      label: "Conversations",
      value: convs.length,
      sub: "User-isolated sessions",
      icon: MessageSquare,
    },
  ];

  return (
    <div className="flex-1 overflow-y-auto p-6">
      <div className="mx-auto max-w-6xl space-y-6">
        <div>
          <h1 className="text-2xl font-semibold text-white">Platform Overview</h1>
          <p className="text-sm text-slate-400">
            Live workspace metrics computed directly from PostgreSQL.
          </p>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {cards.map((card) => {
            const Icon = card.icon;
            return (
              <div
                key={card.label}
                className="rounded-xl border border-slate-800 bg-[#0d1320] p-5"
              >
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-slate-400">{card.label}</span>
                  <Icon className="h-4 w-4 text-emerald-400" />
                </div>
                <div className="mt-3 text-3xl font-semibold text-white">{card.value}</div>
                <div className="mt-1 text-xs text-slate-500">{card.sub}</div>
              </div>
            );
          })}
        </div>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="rounded-xl border border-slate-800 bg-[#0d1320] p-5">
            <h2 className="mb-3 text-sm font-semibold text-white">Recent Documents</h2>
            {docs.length === 0 ? (
              <p className="text-xs text-slate-500">No documents uploaded yet.</p>
            ) : (
              <ul className="space-y-2.5 text-xs">
                {docs.slice(0, 5).map((doc) => (
                  <li
                    key={doc.id}
                    className="flex items-center justify-between rounded-lg bg-slate-900/60 px-3 py-2"
                  >
                    <span className="truncate font-medium text-slate-200">{doc.filename}</span>
                    <span className="text-emerald-400">{doc.status}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#0d1320] p-5">
            <h2 className="mb-3 text-sm font-semibold text-white">Recent Conversations</h2>
            {convs.length === 0 ? (
              <p className="text-xs text-slate-500">No conversations started yet.</p>
            ) : (
              <ul className="space-y-2.5 text-xs">
                {convs.slice(0, 5).map((c) => (
                  <li
                    key={c.id}
                    className="flex items-center justify-between rounded-lg bg-slate-900/60 px-3 py-2"
                  >
                    <span className="truncate font-medium text-slate-200">{c.title}</span>
                    <span className="text-slate-500">
                      {new Date(c.updated_at).toLocaleDateString()}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
