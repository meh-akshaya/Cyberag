"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import {
  ChevronDown,
  ChevronRight,
  FileSearch,
  Loader2,
  MessageSquarePlus,
  Send,
  Shield,
  Trash2,
} from "lucide-react";
import { api } from "@/lib/api";
import type {
  ChatMessage,
  Collection,
  Conversation,
  RetrievedChunkView,
} from "@/lib/types";

export function AssistantView() {
  const [conversations, setConversations] = useState<Conversation[]>([]);
  const [collections, setCollections] = useState<Collection[]>([]);
  const [activeConvId, setActiveConvId] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [selectedCollectionIds, setSelectedCollectionIds] = useState<string[]>([]);
  const [input, setInput] = useState("");
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expandedEvidenceIds, setExpandedEvidenceIds] = useState<Record<string, boolean>>({});
  const [liveRetrieved, setLiveRetrieved] = useState<RetrievedChunkView[]>([]);
  const scrollRef = useRef<HTMLDivElement | null>(null);

  const loadSidebar = useCallback(async () => {
    try {
      const [convs, cols] = await Promise.all([api.listConversations(), api.listCollections()]);
      setConversations(convs);
      setCollections(cols);
      if (convs.length > 0 && !activeConvId) {
        setActiveConvId(convs[0].id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load assistant workspace.");
    }
  }, [activeConvId]);

  useEffect(() => {
    loadSidebar();
  }, [loadSidebar]);

  useEffect(() => {
    if (!activeConvId) {
      setMessages([]);
      return;
    }
    api
      .getConversation(activeConvId)
      .then((detail) => setMessages(detail.messages))
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load messages."));
  }, [activeConvId]);

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight, behavior: "smooth" });
  }, [messages, sending]);

  const handleNewConversation = async () => {
    setError(null);
    try {
      const conv = await api.createConversation("Security Analysis Session", selectedCollectionIds);
      setConversations((prev) => [conv, ...prev]);
      setActiveConvId(conv.id);
      setMessages([]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not create conversation.");
    }
  };

  const handleDeleteConversation = async (id: string) => {
    try {
      await api.deleteConversation(id);
      setConversations((prev) => prev.filter((c) => c.id !== id));
      if (activeConvId === id) {
        setActiveConvId(null);
        setMessages([]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete conversation.");
    }
  };

  const toggleCollectionScope = (colId: string) => {
    setSelectedCollectionIds((prev) =>
      prev.includes(colId) ? prev.filter((x) => x !== colId) : [...prev, colId]
    );
  };

  const handleSend = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!input.trim() || sending) return;

    setError(null);
    let targetConvId = activeConvId;
    if (!targetConvId) {
      const created = await api.createConversation(
        input.trim().slice(0, 60),
        selectedCollectionIds
      );
      setConversations((prev) => [created, ...prev]);
      setActiveConvId(created.id);
      targetConvId = created.id;
    }

    const userText = input.trim();
    setInput("");
    setSending(true);
    setLiveRetrieved([]);

    const tempUserId = `temp-user-${Date.now()}`;
    const tempAssistantId = `temp-assistant-${Date.now()}`;

    setMessages((prev) => [
      ...prev,
      {
        id: tempUserId,
        conversation_id: targetConvId,
        role: "user",
        content: userText,
        citations: [],
        retrieved_chunks: [],
        model_used: null,
        created_at: new Date().toISOString(),
      },
      {
        id: tempAssistantId,
        conversation_id: targetConvId,
        role: "assistant",
        content: "",
        citations: [],
        retrieved_chunks: [],
        model_used: null,
        created_at: new Date().toISOString(),
      },
    ]);

    try {
      await api.streamMessage(
        targetConvId,
        {
          content: userText,
          collection_ids: selectedCollectionIds.length > 0 ? selectedCollectionIds : undefined,
        },
        {
          onRetrieval: (chunks) => {
            setLiveRetrieved(chunks);
            setMessages((prev) =>
              prev.map((m) =>
                m.id === tempAssistantId ? { ...m, retrieved_chunks: chunks } : m
              )
            );
          },
          onToken: (delta) => {
            setMessages((prev) =>
              prev.map((m) =>
                m.id === tempAssistantId ? { ...m, content: m.content + delta } : m
              )
            );
          },
          onDone: (result) => {
            setMessages((prev) =>
              prev.map((m) =>
                m.id === tempAssistantId
                  ? {
                      ...m,
                      id: result.message_id,
                      content: result.content,
                      citations: result.citations,
                      retrieved_chunks: result.retrieved_chunks,
                      model_used: result.model_used,
                    }
                  : m
              )
            );
            setExpandedEvidenceIds((prev) => ({ ...prev, [result.message_id]: true }));
          },
        }
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Assistant response failed.");
      setMessages((prev) => prev.filter((m) => m.id !== tempAssistantId));
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="flex flex-1 overflow-hidden">
      {/* Conversations & Collection Scope Drawer */}
      <div className="flex w-72 shrink-0 flex-col border-r border-slate-800/80 bg-[#0b101b]">
        <div className="border-b border-slate-800/80 p-3">
          <button
            type="button"
            onClick={handleNewConversation}
            className="flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-600 px-3 py-2 text-xs font-medium text-white transition hover:bg-emerald-500"
          >
            <MessageSquarePlus className="h-4 w-4" />
            New Security Session
          </button>
        </div>

        <div className="border-b border-slate-800/80 p-3">
          <p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            Authorized Scope
          </p>
          <div className="max-h-36 space-y-1.5 overflow-y-auto">
            {collections.length === 0 ? (
              <p className="text-xs text-slate-500">No collections available</p>
            ) : (
              collections.map((col) => {
                const checked = selectedCollectionIds.includes(col.id);
                return (
                  <label
                    key={col.id}
                    className="flex cursor-pointer items-center gap-2 rounded px-2 py-1 text-xs text-slate-300 hover:bg-slate-800/60"
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleCollectionScope(col.id)}
                      className="rounded border-slate-600 bg-slate-900 text-emerald-500"
                    />
                    <span className="truncate">{col.name}</span>
                  </label>
                );
              })
            )}
          </div>
          <p className="mt-1.5 text-[10px] text-slate-500">
            Leave unchecked to query all authorized collections.
          </p>
        </div>

        <div className="flex-1 space-y-1 overflow-y-auto p-3">
          <p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            History
          </p>
          {conversations.map((conv) => (
            <div
              key={conv.id}
              className={`group flex items-center justify-between rounded-lg px-2.5 py-2 text-xs transition ${
                activeConvId === conv.id
                  ? "bg-slate-800 text-white"
                  : "text-slate-400 hover:bg-slate-900 hover:text-slate-200"
              }`}
            >
              <button
                type="button"
                onClick={() => setActiveConvId(conv.id)}
                className="min-w-0 flex-1 truncate text-left"
              >
                {conv.title}
              </button>
              <button
                type="button"
                onClick={() => handleDeleteConversation(conv.id)}
                className="hidden rounded p-1 text-slate-500 hover:text-rose-400 group-hover:block"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>
          ))}
        </div>
      </div>

      {/* Main Chat Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between border-b border-slate-800/80 bg-[#0d1320] px-6 py-3">
          <div className="flex items-center gap-2.5">
            <Shield className="h-4 w-4 text-emerald-400" />
            <span className="text-sm font-medium text-white">Cybersecurity RAG Assistant</span>
          </div>
          <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 text-[11px] text-cyan-300">
            Hybrid Vector + FTS · Untrusted Context Delimited
          </span>
        </header>

        <div ref={scrollRef} className="flex-1 space-y-5 overflow-y-auto p-6">
          {messages.length === 0 ? (
            <div className="mx-auto mt-16 max-w-xl rounded-2xl border border-slate-800 bg-[#0d1320] p-6 text-center">
              <h2 className="text-base font-semibold text-white">
                Grounded Cybersecurity Analysis
              </h2>
              <p className="mt-2 text-xs leading-relaxed text-slate-400">
                Ask about vulnerabilities, mitigations, OWASP ASVS controls, threat intelligence, or
                architecture reviews from your uploaded documents. Citations are verified against
                retrieved chunks.
              </p>
            </div>
          ) : (
            messages.map((msg) => {
              const isUser = msg.role === "user";
              const evidence =
                msg.retrieved_chunks.length > 0 ? msg.retrieved_chunks : liveRetrieved;
              const isExpanded = !!expandedEvidenceIds[msg.id];

              return (
                <div
                  key={msg.id}
                  className={`mx-auto max-w-4xl ${isUser ? "flex justify-end" : ""}`}
                >
                  <div
                    className={`rounded-2xl px-5 py-4 text-sm ${
                      isUser
                        ? "max-w-2xl bg-emerald-600/20 text-emerald-50 ring-1 ring-emerald-500/30"
                        : "border border-slate-800 bg-[#0d1320] text-slate-200"
                    }`}
                  >
                    {isUser ? (
                      <p className="whitespace-pre-wrap">{msg.content}</p>
                    ) : (
                      <>
                        {msg.content ? (
                          <div className="prose prose-invert prose-sm max-w-none prose-pre:rounded-lg prose-pre:border prose-pre:border-slate-700 prose-pre:bg-slate-950 prose-code:text-cyan-300">
                            <ReactMarkdown remarkPlugins={[remarkGfm]}>{msg.content}</ReactMarkdown>
                          </div>
                        ) : (
                          <div className="flex items-center gap-2 text-xs text-slate-400">
                            <Loader2 className="h-4 w-4 animate-spin text-emerald-400" />
                            Retrieving & synthesizing grounded response...
                          </div>
                        )}

                        {msg.citations.length > 0 && (
                          <div className="mt-4 flex flex-wrap gap-2 border-t border-slate-800 pt-3">
                            {msg.citations.map((cite) => (
                              <span
                                key={cite.ref + cite.chunk_id}
                                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-300"
                              >
                                <span className="font-semibold text-emerald-400">[{cite.ref}]</span>
                                <span>{cite.filename}</span>
                                {cite.page_number && (
                                  <span className="text-slate-500">p.{cite.page_number}</span>
                                )}
                              </span>
                            ))}
                          </div>
                        )}

                        {evidence.length > 0 && msg.content && (
                          <div className="mt-3 border-t border-slate-800/70 pt-2.5">
                            <button
                              type="button"
                              onClick={() =>
                                setExpandedEvidenceIds((prev) => ({
                                  ...prev,
                                  [msg.id]: !prev[msg.id],
                                }))
                              }
                              className="flex items-center gap-1.5 text-xs font-medium text-cyan-400 hover:text-cyan-300"
                            >
                              {isExpanded ? (
                                <ChevronDown className="h-3.5 w-3.5" />
                              ) : (
                                <ChevronRight className="h-3.5 w-3.5" />
                              )}
                              <FileSearch className="h-3.5 w-3.5" />
                              Retrieved Context & Relevance ({evidence.length} chunks)
                            </button>

                            {isExpanded && (
                              <div className="mt-2.5 space-y-2">
                                {evidence.map((chunk) => (
                                  <div
                                    key={chunk.chunk_id}
                                    className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs"
                                  >
                                    <div className="mb-1 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                                      <span className="font-medium text-slate-200">
                                        [{chunk.ref}] {chunk.filename}
                                        {chunk.page_number ? ` · Page ${chunk.page_number}` : ""}
                                        {chunk.section_heading
                                          ? ` · ${chunk.section_heading}`
                                          : ""}
                                      </span>
                                      <div className="flex items-center gap-2">
                                        <span className="rounded bg-amber-500/10 px-1.5 py-0.5 text-amber-300">
                                          {chunk.trust_level}
                                        </span>
                                        <span className="font-mono text-emerald-400">
                                          score: {chunk.relevance_score.toFixed(3)}
                                        </span>
                                      </div>
                                    </div>
                                    <p className="line-clamp-4 whitespace-pre-wrap text-slate-400">
                                      {chunk.content}
                                    </p>
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                        )}
                      </>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>

        {error && (
          <div className="mx-6 mb-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
            {error}
          </div>
        )}

        <form
          onSubmit={handleSend}
          className="border-t border-slate-800/80 bg-[#0d1320] p-4"
        >
          <div className="mx-auto flex max-w-4xl items-center gap-3">
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask a cybersecurity question grounded in your authorized knowledge base..."
              className="flex-1 rounded-xl border border-slate-700 bg-slate-900 px-4 py-3 text-sm text-white placeholder-slate-500 focus:border-emerald-500 focus:outline-none"
            />
            <button
              type="submit"
              disabled={sending || !input.trim()}
              className="inline-flex items-center gap-2 rounded-xl bg-emerald-600 px-4 py-3 text-sm font-medium text-white transition hover:bg-emerald-500 disabled:opacity-50"
            >
              {sending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />}
              Send
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
