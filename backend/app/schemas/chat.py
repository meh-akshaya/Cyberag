"""Pydantic v2 schemas for conversations, messages, citations, and retrieved context."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ConversationCreate(BaseModel):
    title: str = Field(default="New Security Session", min_length=1, max_length=200)
    collection_ids: list[uuid.UUID] = Field(default_factory=list)


class ConversationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID
    title: str
    collection_ids: list[uuid.UUID]
    created_at: datetime
    updated_at: datetime


class CitationResponse(BaseModel):
    ref: str
    chunk_id: str
    document_id: str
    filename: str
    page_number: int | None
    section_heading: str | None
    trust_level: str
    relevance_score: float
    snippet: str


class MessageCreate(BaseModel):
    content: str = Field(min_length=1, max_length=4000)
    collection_ids: list[uuid.UUID] | None = None
    category: str | None = Field(default=None, max_length=80)


class MessageResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    conversation_id: uuid.UUID
    role: str
    content: str
    citations: list[dict[str, Any]] = Field(default_factory=list)
    retrieved_chunks: list[dict[str, Any]] = Field(default_factory=list)
    model_used: str | None = None
    created_at: datetime


class ConversationDetailResponse(ConversationResponse):
    messages: list[MessageResponse] = Field(default_factory=list)
