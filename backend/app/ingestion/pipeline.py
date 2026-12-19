"""End-to-end document ingestion pipeline: validate -> extract -> inspect -> chunk -> embed."""

import uuid
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.exceptions import AppError, ConflictError
from app.core.logging import get_logger
from app.ingestion.chunker import chunk_pages
from app.ingestion.extractors import extract_text_from_bytes
from app.ingestion.validator import validate_upload_bytes
from app.models.audit import AuditLog, SecurityEvent
from app.models.auth import User
from app.models.knowledge import Document
from app.rag.embeddings import EmbeddingProvider
from app.repositories.knowledge_repo import KnowledgeRepository
from app.security.dlp import redact_secrets
from app.security.injection_detector import assess_text_for_injection

logger = get_logger(__name__)


class DocumentIngestionPipeline:
    """Ingests untrusted cybersecurity files into PostgreSQL + pgvector cleanly and atomically."""

    def __init__(
        self,
        session: AsyncSession,
        embedding_provider: EmbeddingProvider,
        settings: Settings | None = None,
    ) -> None:
        self.session = session
        self.repo = KnowledgeRepository(session)
        self.embedding_provider = embedding_provider
        self.settings = settings or get_settings()

    async def ingest(
        self,
        user: User,
        collection_id: uuid.UUID,
        filename: str,
        content_type: str | None,
        raw_bytes: bytes,
        category: str,
        source_origin: str = "user_upload",
    ) -> tuple[Document, int]:
        """Validate, store, scan, chunk, embed, and persist a document."""
        collection = await self.repo.get_writable_collection(collection_id, user)
        validated = validate_upload_bytes(
            filename=filename,
            content_type=content_type,
            raw_bytes=raw_bytes,
            settings=self.settings,
        )

        duplicate = await self.repo.find_duplicate_in_scope(
            owner_id=user.id,
            collection_id=collection.id,
            sha256_hash=validated.sha256_hash,
        )
        if duplicate is not None:
            raise ConflictError(
                f"Document '{duplicate.filename}' with identical SHA-256 "
                "already exists in this collection."
            )

        storage_key = f"{user.id}/{uuid.uuid4()}{validated.extension}"
        doc = Document(
            collection_id=collection.id,
            owner_id=user.id,
            filename=validated.safe_filename,
            mime_type=validated.mime_type,
            file_size_bytes=validated.file_size_bytes,
            sha256_hash=validated.sha256_hash,
            storage_key=storage_key,
            category=category,
            source_origin=source_origin.strip()[:255] or "user_upload",
            # Uploaded files are ALWAYS marked untrusted regardless of filename or claims.
            trust_level="untrusted_upload",
            status="processing",
            injection_risk_score=0.0,
            security_flags_json={},
        )
        self.session.add(doc)
        await self.session.flush()

        blob_path = self._resolve_blob_path(storage_key)
        blob_path.parent.mkdir(parents=True, exist_ok=True)
        blob_path.write_bytes(validated.raw_bytes)

        try:
            extracted = extract_text_from_bytes(
                extension=validated.extension,
                raw_bytes=validated.raw_bytes,
                settings=self.settings,
            )
            doc.page_count = extracted.page_count

            chunks = chunk_pages(
                pages=extracted.pages,
                chunk_size_chars=self.settings.CHUNK_SIZE_CHARS,
                overlap_chars=self.settings.CHUNK_OVERLAP_CHARS,
            )
            if not chunks:
                raise AppError("No extractable text found in document.", status_code=400)

            # Inspect normalized chunks for indirect prompt injection & embedded secrets
            max_risk = 0.0
            matched_signals: set[str] = set()
            dlp_types: set[str] = set()
            sanitized_contents: list[str] = []

            for c in chunks:
                assessment = assess_text_for_injection(c.content, is_document=True)
                if assessment.risk_score > max_risk:
                    max_risk = assessment.risk_score
                matched_signals.update(assessment.matched_signals)

                dlp_res = redact_secrets(c.content)
                if dlp_res.had_redactions:
                    dlp_types.update(dlp_res.redacted_types)
                sanitized_contents.append(dlp_res.text)

            # Scan adjacent chunk boundaries to catch multi-chunk split prompt injections
            for idx in range(len(chunks) - 1):
                boundary_window = f"{chunks[idx].content}\n{chunks[idx + 1].content}"
                window_assessment = assess_text_for_injection(boundary_window, is_document=True)
                if window_assessment.risk_score > max_risk:
                    max_risk = window_assessment.risk_score
                matched_signals.update(window_assessment.matched_signals)

            should_quarantine = max_risk >= self.settings.INJECTION_QUARANTINE_THRESHOLD
            doc.injection_risk_score = max_risk
            doc.security_flags_json = {
                "matched_signals": sorted(matched_signals),
                "dlp_redacted_types": sorted(dlp_types),
                "quarantined": should_quarantine,
            }

            vectors = await self.embedding_provider.embed_documents(sanitized_contents)
            chunk_rows = [
                {
                    "chunk_index": c.chunk_index,
                    "page_number": c.page_number,
                    "section_heading": (
                        redact_secrets(c.section_heading).text if c.section_heading else None
                    ),
                    "content": clean_content,
                    "token_count": c.token_count,
                    "metadata_json": {
                        "filename": doc.filename,
                        "category": doc.category,
                        "trust_level": doc.trust_level,
                        "source_origin": doc.source_origin,
                        "page_number": c.page_number,
                        "section_heading": (
                            redact_secrets(c.section_heading).text if c.section_heading else None
                        ),
                    },
                }
                for c, clean_content in zip(chunks, sanitized_contents, strict=True)
            ]
            chunk_count = await self.repo.save_chunks_and_embeddings(
                document=doc,
                chunk_rows=chunk_rows,
                vectors=vectors,
                model_name=self.embedding_provider.model_name,
                dimensions=self.embedding_provider.dimensions,
                is_quarantined=should_quarantine,
            )
            doc.status = "quarantined" if should_quarantine else "indexed"

            if should_quarantine or matched_signals:
                self.session.add(
                    SecurityEvent(
                        user_id=user.id,
                        document_id=doc.id,
                        event_type="indirect_injection_doc",
                        severity="high" if should_quarantine else "medium",
                        risk_score=max_risk,
                        action_taken="quarantined" if should_quarantine else "allowed_flagged",
                        reason=(
                            "Document quarantined due to suspicious prompt injection signals."
                            if should_quarantine
                            else "Suspicious instruction-like phrases flagged in untrusted upload."
                        ),
                        details_json={"signals": sorted(matched_signals)},
                    )
                )

            if dlp_types:
                self.session.add(
                    SecurityEvent(
                        user_id=user.id,
                        document_id=doc.id,
                        event_type="dlp_redaction",
                        severity="medium",
                        risk_score=0.6,
                        action_taken="redacted",
                        reason="Credential or secret patterns redacted during document ingestion.",
                        details_json={"redacted_types": sorted(dlp_types)},
                    )
                )

            self.session.add(
                AuditLog(
                    actor_user_id=user.id,
                    action="document.ingest",
                    resource_type="document",
                    resource_id=str(doc.id),
                    outcome="success",
                    metadata_json={
                        "collection_id": str(collection.id),
                        "sha256": doc.sha256_hash,
                        "chunk_count": chunk_count,
                        "trust_level": doc.trust_level,
                        "status": doc.status,
                    },
                )
            )
            await self.session.commit()
            return doc, chunk_count
        except Exception as exc:
            await self.session.rollback()
            if blob_path.exists():
                blob_path.unlink(missing_ok=True)
            logger.warning("Document ingestion failed for %s: %s", validated.safe_filename, exc)
            raise

    def delete_blob(self, storage_key: str) -> None:
        blob_path = self._resolve_blob_path(storage_key)
        blob_path.unlink(missing_ok=True)

    def _resolve_blob_path(self, storage_key: str) -> Path:
        root = self.settings.UPLOAD_DIR.resolve()
        candidate = (root / storage_key).resolve()
        if not str(candidate).startswith(str(root)):
            raise AppError("Invalid storage key path.", status_code=400)
        return candidate
