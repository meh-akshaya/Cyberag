"""Knowledge base ORM models: DocumentCollection, Document, DocumentChunk, Embedding."""

import uuid
from typing import Any

from pgvector.sqlalchemy import Vector
from sqlalchemy import (
    BigInteger,
    Boolean,
    Computed,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, TSVECTOR, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class DocumentCollection(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Logical grouping of documents with explicit ownership and visibility controls."""

    __tablename__ = "document_collections"

    owner_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    category: Mapped[str] = mapped_column(
        String(80), default="application_security", nullable=False
    )
    visibility: Mapped[str] = mapped_column(
        String(30),
        default="private",
        nullable=False,
    )  # private | shared_read | curated_public

    documents: Mapped[list["Document"]] = relationship(
        back_populates="collection", cascade="all, delete-orphan"
    )

    __table_args__ = (
        UniqueConstraint("owner_id", "name", name="uq_collection_owner_name"),
        Index("ix_collections_owner_visibility", "owner_id", "visibility"),
    )


class Document(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Uploaded cybersecurity knowledge source with provenance, status, and trust tier."""

    __tablename__ = "documents"

    collection_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("document_collections.id", ondelete="CASCADE"),
        nullable=False,
    )
    owner_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    mime_type: Mapped[str] = mapped_column(String(120), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    storage_key: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    category: Mapped[str] = mapped_column(
        String(80), default="application_security", nullable=False
    )
    source_origin: Mapped[str] = mapped_column(String(255), default="user_upload", nullable=False)

    # All uploaded documents start untrusted regardless of filename or metadata claims.
    trust_level: Mapped[str] = mapped_column(
        String(40), default="untrusted_upload", nullable=False
    )  # untrusted_upload | verified_internal | curated_reference
    status: Mapped[str] = mapped_column(
        String(30), default="pending", nullable=False
    )  # pending | processing | indexed | quarantined | failed
    injection_risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    security_flags_json: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    page_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    collection: Mapped[DocumentCollection] = relationship(back_populates="documents")
    chunks: Mapped[list["DocumentChunk"]] = relationship(
        back_populates="document", cascade="all, delete-orphan"
    )

    __table_args__ = (
        # Scoped to (owner_id, collection_id) so duplicate checks never leak another user's files.
        UniqueConstraint(
            "owner_id", "collection_id", "sha256_hash", name="uq_doc_owner_col_sha256"
        ),
        Index("ix_documents_owner_status", "owner_id", "status"),
        Index("ix_documents_collection_status", "collection_id", "status"),
    )


class DocumentChunk(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Chunked text segment preserving document, collection, page, and heading provenance."""

    __tablename__ = "document_chunks"

    document_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("documents.id", ondelete="CASCADE"),
        nullable=False,
    )
    collection_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("document_collections.id", ondelete="CASCADE"),
        nullable=False,
    )
    owner_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    chunk_index: Mapped[int] = mapped_column(Integer, nullable=False)
    page_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    section_heading: Mapped[str | None] = mapped_column(Text, nullable=True)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    token_count: Mapped[int] = mapped_column(Integer, nullable=False)
    search_vector: Mapped[Any] = mapped_column(
        TSVECTOR,
        Computed("to_tsvector('english', content)", persisted=True),
        nullable=False,
    )
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    is_quarantined: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    document: Mapped[Document] = relationship(back_populates="chunks")
    embedding_record: Mapped["Embedding | None"] = relationship(
        back_populates="chunk", cascade="all, delete-orphan", uselist=False
    )

    __table_args__ = (
        UniqueConstraint("document_id", "chunk_index", name="uq_chunk_doc_index"),
        Index(
            "ix_chunks_acl_filter",
            "owner_id",
            "collection_id",
            "is_quarantined",
        ),
        Index("ix_chunks_search_vector", "search_vector", postgresql_using="gin"),
    )


class Embedding(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Dense vector embedding stored in pgvector (384 dims for BAAI/bge-small-en-v1.5)."""

    __tablename__ = "embeddings"

    chunk_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("document_chunks.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    model_name: Mapped[str] = mapped_column(String(120), nullable=False)
    dimensions: Mapped[int] = mapped_column(Integer, default=384, nullable=False)
    embedding: Mapped[list[float]] = mapped_column(Vector(384), nullable=False)

    chunk: Mapped[DocumentChunk] = relationship(back_populates="embedding_record")

    __table_args__ = (
        Index(
            "ix_embeddings_hnsw_cosine",
            "embedding",
            postgresql_using="hnsw",
            postgresql_with={"m": 16, "ef_construction": 64},
            postgresql_ops={"embedding": "vector_cosine_ops"},
        ),
    )
