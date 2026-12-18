"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  FileText,
  FolderPlus,
  Loader2,
  Trash2,
  UploadCloud,
  X,
} from "lucide-react";
import { api } from "@/lib/api";
import type { Collection, DocumentChunk, DocumentItem } from "@/lib/types";

const CATEGORIES = [
  { value: "application_security", label: "Application Security" },
  { value: "network_security", label: "Network Security" },
  { value: "web_vulnerabilities", label: "Web Vulnerabilities" },
  { value: "authentication_authorization", label: "Auth & Authorization" },
  { value: "cryptography", label: "Cryptography" },
  { value: "cloud_security", label: "Cloud Security" },
  { value: "security_operations", label: "Security Operations" },
  { value: "threat_intelligence", label: "Threat Intelligence" },
  { value: "ai_llm_security", label: "AI & LLM Security" },
];

export function KnowledgeView() {
  const [collections, setCollections] = useState<Collection[]>([]);
  const [documents, setDocuments] = useState<DocumentItem[]>([]);
  const [selectedCollectionId, setSelectedCollectionId] = useState<string>("");
  const [category, setCategory] = useState<string>("application_security");
  const [sourceOrigin, setSourceOrigin] = useState<string>("user_upload");
  const [loading, setLoading] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const [newColName, setNewColName] = useState("");
  const [showNewCol, setShowNewCol] = useState(false);

  const [inspectDoc, setInspectDoc] = useState<DocumentItem | null>(null);
  const [chunks, setChunks] = useState<DocumentChunk[]>([]);
  const [loadingChunks, setLoadingChunks] = useState(false);

  const refreshData = useCallback(async () => {
    setLoading(true);
    try {
      const [cols, docs] = await Promise.all([api.listCollections(), api.listDocuments()]);
      setCollections(cols);
      setDocuments(docs);
      if (cols.length > 0 && !selectedCollectionId) {
        setSelectedCollectionId(cols[0].id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load knowledge base.");
    } finally {
      setLoading(false);
    }
  }, [selectedCollectionId]);

  useEffect(() => {
    refreshData();
  }, [refreshData]);

  const handleUploadFiles = async (files: FileList | null) => {
    if (!files || files.length === 0) return;
    if (!selectedCollectionId) {
      setError("Please select or create a collection first.");
      return;
    }

    setError(null);
    setSuccessMsg(null);
    setUploading(true);

    try {
      let quarantinedCount = 0;
      for (const file of Array.from(files)) {
        const formData = new FormData();
        formData.append("file", file);
        formData.append("collection_id", selectedCollectionId);
        formData.append("category", category);
        formData.append("source_origin", sourceOrigin);
        const uploaded = await api.uploadDocument(formData);
        if (uploaded.status === "quarantined") {
          quarantinedCount += 1;
        }
      }
      if (quarantinedCount > 0) {
        setError(
          `${quarantinedCount} uploaded document(s) were automatically quarantined due to suspicious prompt injection signals and are excluded from retrieval.`
        );
      } else {
        setSuccessMsg(`Ingested ${files.length} document(s) into pgvector.`);
      }
      await refreshData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Document upload failed.");
    } finally {
      setUploading(false);
    }
  };

  const handleCreateCollection = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newColName.trim()) return;
    setError(null);
    try {
      const created = await api.createCollection({
        name: newColName.trim(),
        description: "",
        category,
        visibility: "private",
      });
      setCollections((prev) => [created, ...prev]);
      setSelectedCollectionId(created.id);
      setNewColName("");
      setShowNewCol(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create collection.");
    }
  };

  const handleInspectChunks = async (doc: DocumentItem) => {
    setInspectDoc(doc);
    setLoadingChunks(true);
    try {
      const res = await api.getDocumentChunks(doc.id);
      setChunks(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to fetch chunks.");
    } finally {
      setLoadingChunks(false);
    }
  };

  const handleDelete = async (docId: string) => {
    setError(null);
    try {
      await api.deleteDocument(docId);
      setDocuments((prev) => prev.filter((d) => d.id !== docId));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete document.");
    }
  };

  return (
    <div className="flex-1 overflow-y-auto p-6">
      <div className="mx-auto max-w-6xl space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-semibold text-white">Knowledge Base</h1>
            <p className="text-sm text-slate-400">
              All uploaded documents are treated as untrusted data and isolated by collection ACLs.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowNewCol((v) => !v)}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            <FolderPlus className="h-4 w-4 text-emerald-400" />
            New Collection
          </button>
        </div>

        {showNewCol && (
          <form
            onSubmit={handleCreateCollection}
            className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800 bg-[#0d1320] p-4"
          >
            <input
              type="text"
              required
              minLength={2}
              value={newColName}
              onChange={(e) => setNewColName(e.target.value)}
              placeholder="Collection name (e.g. OWASP AppSec Audits)"
              className="min-w-[240px] flex-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white focus:border-emerald-500 focus:outline-none"
            />
            <button
              type="submit"
              className="rounded-lg bg-emerald-600 px-4 py-2 text-xs font-medium text-white hover:bg-emerald-500"
            >
              Create Private Collection
            </button>
          </form>
        )}

        {/* Upload Dropzone */}
        <div className="rounded-xl border border-slate-800 bg-[#0d1320] p-5">
          <div className="mb-4 grid grid-cols-1 gap-3 md:grid-cols-3">
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-400">
                Target Collection
              </label>
              <select
                value={selectedCollectionId}
                onChange={(e) => setSelectedCollectionId(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-100 focus:border-emerald-500 focus:outline-none"
              >
                {collections.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name} ({c.visibility})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-400">
                Security Category
              </label>
              <select
                value={category}
                onChange={(e) => setCategory(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-100 focus:border-emerald-500 focus:outline-none"
              >
                {CATEGORIES.map((cat) => (
                  <option key={cat.value} value={cat.value}>
                    {cat.label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-400">
                Declared Origin (Provenance Label)
              </label>
              <input
                type="text"
                value={sourceOrigin}
                onChange={(e) => setSourceOrigin(e.target.value)}
                placeholder="e.g. OWASP ASVS v4.0 / Internal Pentest"
                className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-100 focus:border-emerald-500 focus:outline-none"
              />
            </div>
          </div>

          <label
            onDragOver={(e) => {
              e.preventDefault();
              setDragOver(true);
            }}
            onDragLeave={() => setDragOver(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragOver(false);
              handleUploadFiles(e.dataTransfer.files);
            }}
            className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-8 transition ${
              dragOver
                ? "border-emerald-400 bg-emerald-500/10"
                : "border-slate-700 bg-slate-900/40 hover:border-slate-500"
            }`}
          >
            <input
              type="file"
              className="hidden"
              accept=".pdf,.txt,.md,.docx"
              multiple
              onChange={(e) => handleUploadFiles(e.target.files)}
            />
            {uploading ? (
              <Loader2 className="mb-2 h-8 w-8 animate-spin text-emerald-400" />
            ) : (
              <UploadCloud className="mb-2 h-8 w-8 text-emerald-400" />
            )}
            <p className="text-sm font-medium text-slate-200">
              {uploading
                ? "Extracting, chunking & embedding (BAAI/bge-small-en-v1.5)..."
                : "Drag & drop cybersecurity documents, or click to browse"}
            </p>
            <p className="mt-1 text-xs text-slate-400">
              Supports PDF, TXT, Markdown, DOCX · Magic-byte verified · SHA-256 deduplicated
            </p>
          </label>
        </div>

        {error && (
          <div className="flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}
        {successMsg && (
          <div className="flex items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-300">
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>{successMsg}</span>
          </div>
        )}

        {/* Documents Table */}
        <div className="overflow-hidden rounded-xl border border-slate-800 bg-[#0d1320]">
          <div className="border-b border-slate-800 px-5 py-3.5 text-sm font-medium text-white">
            Ingested Documents ({documents.length})
          </div>
          {loading ? (
            <div className="flex items-center justify-center p-10 text-sm text-slate-400">
              <Loader2 className="mr-2 h-4 w-4 animate-spin" /> Loading knowledge sources...
            </div>
          ) : documents.length === 0 ? (
            <div className="p-10 text-center text-sm text-slate-400">
              No documents uploaded yet. Drop a PDF, Markdown, TXT, or DOCX file above to begin.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 bg-slate-900/60 text-slate-400">
                  <tr>
                    <th className="px-4 py-3 font-medium">Document</th>
                    <th className="px-4 py-3 font-medium">Category</th>
                    <th className="px-4 py-3 font-medium">Trust Tier</th>
                    <th className="px-4 py-3 font-medium">Status</th>
                    <th className="px-4 py-3 font-medium">Chunks</th>
                    <th className="px-4 py-3 font-medium">SHA-256</th>
                    <th className="px-4 py-3 text-right font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {documents.map((doc) => (
                    <tr key={doc.id} className="hover:bg-slate-900/40">
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-2 font-medium text-slate-200">
                          <FileText className="h-4 w-4 text-cyan-400" />
                          <span>{doc.filename}</span>
                        </div>
                        <div className="mt-0.5 text-[11px] text-slate-500">
                          Origin: {doc.source_origin} · {(doc.file_size_bytes / 1024).toFixed(1)} KB
                        </div>
                      </td>
                      <td className="px-4 py-3 text-slate-300">
                        {doc.category.replace(/_/g, " ")}
                      </td>
                      <td className="px-4 py-3">
                        <span className="rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] text-amber-300">
                          {doc.trust_level}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                            doc.status === "indexed"
                              ? "bg-emerald-500/15 text-emerald-300"
                              : doc.status === "quarantined"
                                ? "bg-rose-500/15 text-rose-300"
                                : "bg-slate-700 text-slate-300"
                          }`}
                        >
                          {doc.status}
                        </span>
                        {doc.injection_risk_score > 0 && (
                          <div className="mt-0.5 text-[10px] text-amber-400">
                            risk: {doc.injection_risk_score.toFixed(2)}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3 text-slate-300">{doc.chunk_count}</td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-500">
                        {doc.sha256_hash.slice(0, 12)}…
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => handleInspectChunks(doc)}
                            title="Inspect chunks"
                            className="rounded p-1.5 text-slate-400 hover:bg-slate-800 hover:text-cyan-300"
                          >
                            <Eye className="h-4 w-4" />
                          </button>
                          <button
                            type="button"
                            onClick={() => handleDelete(doc.id)}
                            title="Delete document"
                            className="rounded p-1.5 text-slate-400 hover:bg-slate-800 hover:text-rose-400"
                          >
                            <Trash2 className="h-4 w-4" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {/* Chunk Inspector Modal */}
      {inspectDoc && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="flex max-h-[85vh] w-full max-w-3xl flex-col rounded-2xl border border-slate-800 bg-[#0d1320] shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
              <div>
                <h2 className="text-sm font-semibold text-white">{inspectDoc.filename}</h2>
                <p className="text-xs text-slate-400">
                  {chunks.length} chunks · Trust: {inspectDoc.trust_level}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setInspectDoc(null)}
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="flex-1 space-y-3 overflow-y-auto p-5">
              {loadingChunks ? (
                <div className="flex items-center justify-center py-8 text-sm text-slate-400">
                  <Loader2 className="mr-2 h-4 w-4 animate-spin" /> Loading chunks...
                </div>
              ) : (
                chunks.map((c) => (
                  <div
                    key={c.id}
                    className="rounded-lg border border-slate-800 bg-slate-900/70 p-3.5 text-xs"
                  >
                    <div className="mb-1.5 flex items-center justify-between text-[11px] text-slate-400">
                      <span>
                        Chunk #{c.chunk_index}
                        {c.page_number ? ` · Page ${c.page_number}` : ""}
                        {c.section_heading ? ` · ${c.section_heading}` : ""}
                      </span>
                      <span>~{c.token_count} tokens</span>
                    </div>
                    <pre className="whitespace-pre-wrap font-sans leading-relaxed text-slate-200">
                      {c.content}
                    </pre>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
