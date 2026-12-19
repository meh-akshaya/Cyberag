"""ACL-enforcing data access repository for collections, documents, and chunks."""

import uuid
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AuthorizationError, ResourceNotFoundError
from app.models.auth import User
from app.models.knowledge import Document, DocumentChunk, DocumentCollection, Embedding


class KnowledgeRepository:
    """Enforces server-side ownership and collection visibility on every DB query."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    @staticmethod
    def _is_admin(user: User) -> bool:
        return user.role.name == "admin"

    def _readable_collection_filter(self, user: User):
        # Administrators do NOT automatically gain read access to other users' private collections.
        return or_(
            DocumentCollection.owner_id == user.id,
            DocumentCollection.visibility.in_(("shared_read", "curated_public")),
        )

    async def list_collections(self, user: User) -> list[tuple[DocumentCollection, int]]:
        stmt = (
            select(DocumentCollection, func.count(Document.id))
            .outerjoin(Document, Document.collection_id == DocumentCollection.id)
            .where(self._readable_collection_filter(user))
            .group_by(DocumentCollection.id)
            .order_by(DocumentCollection.created_at.desc())
        )
        result = await self.session.execute(stmt)
        return list(result.all())

    async def get_readable_collection(
        self, collection_id: uuid.UUID, user: User
    ) -> DocumentCollection:
        stmt = select(DocumentCollection).where(
            DocumentCollection.id == collection_id,
            self._readable_collection_filter(user),
        )
        col = (await self.session.execute(stmt)).scalar_one_or_none()
        if col is None:
            raise ResourceNotFoundError("Collection not found.")
        return col

    async def get_writable_collection(
        self, collection_id: uuid.UUID, user: User
    ) -> DocumentCollection:
        col = await self.get_readable_collection(collection_id, user)
        if col.owner_id != user.id and not (
            self._is_admin(user) and col.visibility == "curated_public"
        ):
            raise AuthorizationError("You do not have write permission for this collection.")
        return col

    async def filter_authorized_collection_ids(
        self, collection_ids: list[uuid.UUID], user: User
    ) -> list[uuid.UUID]:
        """Validate requested collection IDs against caller ACL; reject unauthorized IDs."""
        if not collection_ids:
            return []
        stmt = select(DocumentCollection.id).where(
            DocumentCollection.id.in_(collection_ids),
            self._readable_collection_filter(user),
        )
        allowed_ids = list((await self.session.execute(stmt)).scalars().all())
        if len(allowed_ids) != len(set(collection_ids)):
            raise ResourceNotFoundError("One or more requested collections were not found.")
        return allowed_ids

    async def create_collection(
        self,
        owner: User,
        name: str,
        description: str,
        category: str,
        visibility: str,
    ) -> DocumentCollection:
        if visibility == "curated_public" and not self._is_admin(owner):
            raise AuthorizationError("Only administrators can create curated_public collections.")
        col = DocumentCollection(
            owner_id=owner.id,
            name=name.strip(),
            description=description.strip(),
            category=category,
            visibility=visibility,
        )
        self.session.add(col)
        await self.session.flush()
        return col

    async def find_duplicate_in_scope(
        self, owner_id: uuid.UUID, collection_id: uuid.UUID, sha256_hash: str
    ) -> Document | None:
        """Duplicate check strictly scoped to (owner_id, collection_id) to avoid existence leaks."""
        stmt = select(Document).where(
            Document.owner_id == owner_id,
            Document.collection_id == collection_id,
            Document.sha256_hash == sha256_hash,
        )
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def list_documents(
        self,
        user: User,
        collection_id: uuid.UUID | None = None,
        status: str | None = None,
        category: str | None = None,
    ) -> list[tuple[Document, int]]:
        stmt = (
            select(Document, func.count(DocumentChunk.id))
            .join(DocumentCollection, Document.collection_id == DocumentCollection.id)
            .outerjoin(DocumentChunk, DocumentChunk.document_id == Document.id)
            .where(self._readable_collection_filter(user))
            .group_by(Document.id)
            .order_by(Document.created_at.desc())
        )
        if collection_id is not None:
            stmt = stmt.where(Document.collection_id == collection_id)
        if status is not None:
            stmt = stmt.where(Document.status == status)
        if category is not None:
            stmt = stmt.where(Document.category == category)
        return list((await self.session.execute(stmt)).all())

    async def get_readable_document(
        self, document_id: uuid.UUID, user: User
    ) -> tuple[Document, int]:
        stmt = (
            select(Document, func.count(DocumentChunk.id))
            .join(DocumentCollection, Document.collection_id == DocumentCollection.id)
            .outerjoin(DocumentChunk, DocumentChunk.document_id == Document.id)
            .where(
                Document.id == document_id,
                self._readable_collection_filter(user),
            )
            .group_by(Document.id)
        )
        row = (await self.session.execute(stmt)).one_or_none()
        if row is None:
            raise ResourceNotFoundError("Document not found.")
        return row[0], row[1]

    async def get_writable_document(self, document_id: uuid.UUID, user: User) -> Document:
        doc, _ = await self.get_readable_document(document_id, user)
        col = await self.get_readable_collection(doc.collection_id, user)
        if doc.owner_id != user.id and not (
            self._is_admin(user) and col.visibility == "curated_public"
        ):
            raise AuthorizationError("Only the document owner can modify or delete it.")
        return doc

    async def get_document_chunks(self, document_id: uuid.UUID, user: User) -> list[DocumentChunk]:
        doc, _ = await self.get_readable_document(document_id, user)
        # Quarantined documents' chunks are hidden from everyone except the owner
        stmt = (
            select(DocumentChunk)
            .where(DocumentChunk.document_id == doc.id)
            .order_by(DocumentChunk.chunk_index.asc())
        )
        if doc.status == "quarantined" and doc.owner_id != user.id:
            return []
        return list((await self.session.execute(stmt)).scalars().all())

    async def save_chunks_and_embeddings(
        self,
        document: Document,
        chunk_rows: list[dict[str, Any]],
        vectors: list[list[float]],
        model_name: str,
        dimensions: int,
        is_quarantined: bool = False,
    ) -> int:
        for row_data, vector in zip(chunk_rows, vectors, strict=True):
            chunk = DocumentChunk(
                document_id=document.id,
                collection_id=document.collection_id,
                owner_id=document.owner_id,
                chunk_index=row_data["chunk_index"],
                page_number=row_data["page_number"],
                section_heading=row_data["section_heading"],
                content=row_data["content"],
                token_count=row_data["token_count"],
                metadata_json=row_data["metadata_json"],
                is_quarantined=is_quarantined,
            )
            self.session.add(chunk)
            await self.session.flush()
            self.session.add(
                Embedding(
                    chunk_id=chunk.id,
                    model_name=model_name,
                    dimensions=dimensions,
                    embedding=vector,
                )
            )
        return len(chunk_rows)
