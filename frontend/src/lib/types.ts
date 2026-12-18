export interface User {
  id: string;
  email: string;
  full_name: string;
  role: "admin" | "analyst";
  is_active: boolean;
  created_at: string;
}

export interface TokenPairResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in_seconds: number;
  user: User;
}

export interface Collection {
  id: string;
  owner_id: string;
  name: string;
  description: string;
  category: string;
  visibility: "private" | "shared_read" | "curated_public";
  document_count: number;
  created_at: string;
}

export interface DocumentItem {
  id: string;
  collection_id: string;
  owner_id: string;
  filename: string;
  mime_type: string;
  file_size_bytes: number;
  sha256_hash: string;
  category: string;
  source_origin: string;
  trust_level: string;
  status: "pending" | "processing" | "indexed" | "quarantined" | "failed";
  injection_risk_score: number;
  page_count: number | null;
  chunk_count: number;
  error_message: string | null;
  created_at: string;
  updated_at: string;
}

export interface DocumentChunk {
  id: string;
  document_id: string;
  chunk_index: number;
  page_number: number | null;
  section_heading: string | NoneOrString;
  content: string;
  token_count: number;
  is_quarantined: boolean;
}

type NoneOrString = string | null;

export interface Citation {
  ref: string;
  chunk_id: string;
  document_id: string;
  filename: string;
  page_number: number | null;
  section_heading: string | null;
  trust_level: string;
  relevance_score: number;
  snippet: string;
}

export interface RetrievedChunkView {
  ref: string;
  chunk_id: string;
  document_id: string;
  filename: string;
  page_number: number | null;
  section_heading: string | null;
  trust_level: string;
  relevance_score: number;
  content: string;
}

export interface ChatMessage {
  id: string;
  conversation_id: string;
  role: "user" | "assistant" | "system";
  content: string;
  citations: Citation[];
  retrieved_chunks: RetrievedChunkView[];
  model_used: string | null;
  created_at: string;
}

export interface Conversation {
  id: string;
  user_id: string;
  title: string;
  collection_ids: string[];
  created_at: string;
  updated_at: string;
}

export interface ConversationDetail extends Conversation {
  messages: ChatMessage[];
}
