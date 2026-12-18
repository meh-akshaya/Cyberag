import type {
  Collection,
  Conversation,
  ConversationDetail,
  DocumentChunk,
  DocumentItem,
  RetrievedChunkView,
  Citation,
  TokenPairResponse,
  User,
} from "./types";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000/api/v1";

const ACCESS_TOKEN_KEY = "cybersec_rag_access_token";
const REFRESH_TOKEN_KEY = "cybersec_rag_refresh_token";

export function getStoredTokens(): { accessToken: string | null; refreshToken: string | null } {
  if (typeof window === "undefined") {
    return { accessToken: null, refreshToken: null };
  }
  return {
    accessToken: sessionStorage.getItem(ACCESS_TOKEN_KEY),
    refreshToken: sessionStorage.getItem(REFRESH_TOKEN_KEY),
  };
}

export function setStoredTokens(accessToken: string, refreshToken: string): void {
  if (typeof window === "undefined") return;
  sessionStorage.setItem(ACCESS_TOKEN_KEY, accessToken);
  sessionStorage.setItem(REFRESH_TOKEN_KEY, refreshToken);
}

export function clearStoredTokens(): void {
  if (typeof window === "undefined") return;
  sessionStorage.removeItem(ACCESS_TOKEN_KEY);
  sessionStorage.removeItem(REFRESH_TOKEN_KEY);
}

class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

async function tryRefreshTokens(): Promise<string | null> {
  const { refreshToken } = getStoredTokens();
  if (!refreshToken) return null;

  const resp = await fetch(`${API_BASE}/auth/refresh`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ refresh_token: refreshToken }),
  });

  if (!resp.ok) {
    clearStoredTokens();
    return null;
  }

  const data = (await resp.json()) as TokenPairResponse;
  setStoredTokens(data.access_token, data.refresh_token);
  return data.access_token;
}

async function apiFetch<T>(
  path: string,
  options: RequestInit = {},
  retryOnAuth = true
): Promise<T> {
  const { accessToken } = getStoredTokens();
  const headers = new Headers(options.headers || {});
  if (accessToken) {
    headers.set("Authorization", `Bearer ${accessToken}`);
  }
  if (!(options.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const resp = await fetch(`${API_BASE}${path}`, { ...options, headers });
  if (resp.status === 401 && retryOnAuth) {
    const newAccess = await tryRefreshTokens();
    if (newAccess) {
      headers.set("Authorization", `Bearer ${newAccess}`);
      const retryResp = await fetch(`${API_BASE}${path}`, { ...options, headers });
      if (retryResp.ok) {
        if (retryResp.status === 204) return undefined as T;
        return (await retryResp.json()) as T;
      }
    }
  }

  if (!resp.ok) {
    let message = `Request failed (${resp.status})`;
    try {
      const errJson = await resp.json();
      message = errJson.message || errJson.detail || message;
    } catch {
      // ignore non-json errors
    }
    throw new ApiError(message, resp.status);
  }

  if (resp.status === 204) {
    return undefined as T;
  }
  return (await resp.json()) as T;
}

export const api = {
  register: (email: string, full_name: string, password: string) =>
    apiFetch<TokenPairResponse>(
      "/auth/register",
      {
        method: "POST",
        body: JSON.stringify({ email, full_name, password }),
      },
      false
    ),

  login: (email: string, password: string) =>
    apiFetch<TokenPairResponse>(
      "/auth/login",
      {
        method: "POST",
        body: JSON.stringify({ email, password }),
      },
      false
    ),

  logout: (refresh_token: string | null) =>
    apiFetch<void>("/auth/logout", {
      method: "POST",
      body: JSON.stringify({ refresh_token }),
    }),

  me: () => apiFetch<User>("/auth/me"),

  listCollections: () => apiFetch<Collection[]>("/collections"),

  createCollection: (payload: {
    name: string;
    description: string;
    category: string;
    visibility: string;
  }) =>
    apiFetch<Collection>("/collections", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  listDocuments: (params?: { collection_id?: string; category?: string; status?: string }) => {
    const qs = new URLSearchParams();
    if (params?.collection_id) qs.set("collection_id", params.collection_id);
    if (params?.category) qs.set("category", params.category);
    if (params?.status) qs.set("status", params.status);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return apiFetch<DocumentItem[]>(`/documents${suffix}`);
  },

  uploadDocument: (formData: FormData) =>
    apiFetch<DocumentItem>("/documents/upload", {
      method: "POST",
      body: formData,
    }),

  getDocumentChunks: (documentId: string) =>
    apiFetch<DocumentChunk[]>(`/documents/${documentId}/chunks`),

  deleteDocument: (documentId: string) =>
    apiFetch<void>(`/documents/${documentId}`, { method: "DELETE" }),

  listConversations: () => apiFetch<Conversation[]>("/conversations"),

  createConversation: (title: string, collection_ids: string[] = []) =>
    apiFetch<Conversation>("/conversations", {
      method: "POST",
      body: JSON.stringify({ title, collection_ids }),
    }),

  getConversation: (id: string) => apiFetch<ConversationDetail>(`/conversations/${id}`),

  deleteConversation: (id: string) =>
    apiFetch<void>(`/conversations/${id}`, { method: "DELETE" }),

  async streamMessage(
    conversationId: string,
    payload: { content: string; collection_ids?: string[]; category?: string | null },
    handlers: {
      onRetrieval: (chunks: RetrievedChunkView[]) => void;
      onToken: (delta: string) => void;
      onDone: (result: {
        message_id: string;
        content: string;
        citations: Citation[];
        retrieved_chunks: RetrievedChunkView[];
        model_used: string | null;
      }) => void;
    }
  ): Promise<void> {
    let { accessToken } = getStoredTokens();
    const execute = async (token: string | null) =>
      fetch(`${API_BASE}/conversations/${conversationId}/messages?stream=true`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify(payload),
      });

    let resp = await execute(accessToken);
    if (resp.status === 401) {
      const refreshed = await tryRefreshTokens();
      if (refreshed) {
        resp = await execute(refreshed);
      }
    }
    if (!resp.ok || !resp.body) {
      let msg = `Chat request failed (${resp.status})`;
      try {
        const err = await resp.json();
        msg = err.message || msg;
      } catch {
        // ignore
      }
      throw new ApiError(msg, resp.status);
    }

    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true }).replace(/\r\n/g, "\n");

      const blocks = buffer.split("\n\n");
      buffer = blocks.pop() || "";

      for (const block of blocks) {
        const lines = block.split("\n");
        let eventName = "";
        let dataLine = "";
        for (const line of lines) {
          if (line.startsWith("event: ")) eventName = line.slice(7).trim();
          if (line.startsWith("data: ")) dataLine = line.slice(6).trim();
        }
        if (!eventName || !dataLine) continue;
        const parsed = JSON.parse(dataLine);
        if (eventName === "retrieval") {
          handlers.onRetrieval(parsed.chunks || []);
        } else if (eventName === "token") {
          handlers.onToken(parsed.delta || "");
        } else if (eventName === "error") {
          throw new ApiError(parsed.message || "Assistant streaming failed.", 502);
        } else if (eventName === "done") {
          handlers.onDone(parsed);
        }
      }
    }
  },
};
