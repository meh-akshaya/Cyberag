"""Pydantic v2 schemas for document collections, documents, and chunks."""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

KnowledgeCategory = Literal[
    "application_security",
    "network_security",
    "web_vulnerabilities",
    "authentication_authorization",
    "cryptography",
    "cloud_security",
    "security_operations",
    "threat_intelligence",
    "ai_llm_security",
]

CollectionVisibility = Literal["private", "shared_read", "curated_public"]


class CollectionCreate(BaseModel):
    name: str = Field(min_length=2, max_length=150)
    description: str = Field(default="", max_length=1000)
    category: KnowledgeCategory = "application_security"
    visibility: CollectionVisibility = "private"


class CollectionUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    description: str | None = Field(default=None, max_length=1000)
    category: KnowledgeCategory | None = None
    visibility: CollectionVisibility | None = None


class CollectionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    owner_id: uuid.UUID
    name: str
    description: str
    category: str
    visibility: str
    document_count: int = 0
    created_at: datetime


class DocumentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    collection_id: uuid.UUID
    owner_id: uuid.UUID
    filename: str
    mime_type: str
    file_size_bytes: int
    sha256_hash: str
    category: str
    source_origin: str
    trust_level: str
    status: str
    injection_risk_score: float
    page_count: int | None
    chunk_count: int = 0
    error_message: str | None
    created_at: datetime
    updated_at: datetime


class DocumentChunkResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    document_id: uuid.UUID
    chunk_index: int
    page_number: int | None
    section_heading: str | None
    content: str
    token_count: int
    is_quarantined: bool
