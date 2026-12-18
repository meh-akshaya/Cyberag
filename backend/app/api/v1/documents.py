"""Document upload, inspection, chunk listing, and deletion endpoints."""

import uuid

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_client_ip, get_current_user, get_rate_limiter
from app.core.config import Settings, get_settings
from app.core.exceptions import AppError
from app.core.rate_limit import RateLimiter
from app.db.session import get_db_session
from app.ingestion.pipeline import DocumentIngestionPipeline
from app.models.audit import AuditLog
from app.models.auth import User
from app.rag.embeddings import EmbeddingProvider, get_embedding_provider
from app.repositories.knowledge_repo import KnowledgeRepository
from app.schemas.knowledge import DocumentChunkResponse, DocumentResponse, KnowledgeCategory

router = APIRouter(prefix="/documents", tags=["Documents"])


def _to_doc_response(doc, chunk_count: int) -> DocumentResponse:
    return DocumentResponse(
        id=doc.id,
        collection_id=doc.collection_id,
        owner_id=doc.owner_id,
        filename=doc.filename,
        mime_type=doc.mime_type,
        file_size_bytes=doc.file_size_bytes,
        sha256_hash=doc.sha256_hash,
        category=doc.category,
        source_origin=doc.source_origin,
        trust_level=doc.trust_level,
        status=doc.status,
        injection_risk_score=doc.injection_risk_score,
        page_count=doc.page_count,
        chunk_count=chunk_count,
        error_message=doc.error_message,
        created_at=doc.created_at,
        updated_at=doc.updated_at,
    )


@router.post("/upload", response_model=DocumentResponse, status_code=status.HTTP_201_CREATED)
async def upload_document(
    request: Request,
    file: UploadFile = File(...),
    collection_id: uuid.UUID = Form(...),
    category: KnowledgeCategory = Form("application_security"),
    source_origin: str = Form("user_upload"),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
    embedding_provider: EmbeddingProvider = Depends(get_embedding_provider),
    rate_limiter: RateLimiter = Depends(get_rate_limiter),
    settings: Settings = Depends(get_settings),
) -> DocumentResponse:
    await rate_limiter.check(
        f"doc:upload:{user.id}:{get_client_ip(request)}", limit=30, window_seconds=300
    )
    # Read upload incrementally up to max_upload_size_bytes + 1 to prevent OOM DoS
    max_bytes = settings.max_upload_size_bytes
    chunks: list[bytes] = []
    total_read = 0
    while True:
        piece = await file.read(65536)
        if not piece:
            break
        total_read += len(piece)
        if total_read > max_bytes:
            raise AppError(
                f"File exceeds maximum allowed size of {settings.MAX_UPLOAD_SIZE_MB} MB.",
                status_code=413,
                error_code="file_too_large",
            )
        chunks.append(piece)
    raw_bytes = b"".join(chunks)

    pipeline = DocumentIngestionPipeline(
        session=session,
        embedding_provider=embedding_provider,
        settings=settings,
    )
    doc, chunk_count = await pipeline.ingest(
        user=user,
        collection_id=collection_id,
        filename=file.filename or "document.txt",
        content_type=file.content_type,
        raw_bytes=raw_bytes,
        category=category,
        source_origin=source_origin,
    )
    return _to_doc_response(doc, chunk_count)


@router.get("", response_model=list[DocumentResponse])
async def list_documents(
    collection_id: uuid.UUID | None = Query(default=None),
    doc_status: str | None = Query(default=None, alias="status"),
    category: str | None = Query(default=None),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> list[DocumentResponse]:
    repo = KnowledgeRepository(session)
    rows = await repo.list_documents(
        user=user,
        collection_id=collection_id,
        status=doc_status,
        category=category,
    )
    return [_to_doc_response(doc, chunk_count) for doc, chunk_count in rows]


@router.get("/{document_id}", response_model=DocumentResponse)
async def get_document(
    document_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> DocumentResponse:
    repo = KnowledgeRepository(session)
    doc, chunk_count = await repo.get_readable_document(document_id, user)
    return _to_doc_response(doc, chunk_count)


@router.get("/{document_id}/chunks", response_model=list[DocumentChunkResponse])
async def get_document_chunks(
    document_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> list[DocumentChunkResponse]:
    repo = KnowledgeRepository(session)
    chunks = await repo.get_document_chunks(document_id, user)
    return [
        DocumentChunkResponse(
            id=c.id,
            document_id=c.document_id,
            chunk_index=c.chunk_index,
            page_number=c.page_number,
            section_heading=c.section_heading,
            content=c.content,
            token_count=c.token_count,
            is_quarantined=c.is_quarantined,
        )
        for c in chunks
    ]


@router.delete("/{document_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_document(
    document_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
    embedding_provider: EmbeddingProvider = Depends(get_embedding_provider),
    settings: Settings = Depends(get_settings),
) -> None:
    repo = KnowledgeRepository(session)
    doc = await repo.get_writable_document(document_id, user)
    storage_key = doc.storage_key
    await session.delete(doc)
    session.add(
        AuditLog(
            actor_user_id=user.id,
            action="document.delete",
            resource_type="document",
            resource_id=str(document_id),
            outcome="success",
            metadata_json={"filename": doc.filename},
        )
    )
    await session.commit()
    DocumentIngestionPipeline(
        session=session,
        embedding_provider=embedding_provider,
        settings=settings,
    ).delete_blob(storage_key)
