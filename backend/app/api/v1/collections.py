"""Document collection management endpoints with ownership and visibility ACLs."""

import uuid

from fastapi import APIRouter, Depends, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user
from app.core.exceptions import AuthorizationError, ConflictError
from app.db.session import get_db_session
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.knowledge import Document
from app.repositories.knowledge_repo import KnowledgeRepository
from app.schemas.knowledge import CollectionCreate, CollectionResponse, CollectionUpdate

router = APIRouter(prefix="/collections", tags=["Collections"])


@router.get("", response_model=list[CollectionResponse])
async def list_collections(
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> list[CollectionResponse]:
    repo = KnowledgeRepository(session)
    rows = await repo.list_collections(user)
    return [
        CollectionResponse(
            id=col.id,
            owner_id=col.owner_id,
            name=col.name,
            description=col.description,
            category=col.category,
            visibility=col.visibility,
            document_count=doc_count,
            created_at=col.created_at,
        )
        for col, doc_count in rows
    ]


@router.post("", response_model=CollectionResponse, status_code=status.HTTP_201_CREATED)
async def create_collection(
    payload: CollectionCreate,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> CollectionResponse:
    repo = KnowledgeRepository(session)
    try:
        col = await repo.create_collection(
            owner=user,
            name=payload.name,
            description=payload.description,
            category=payload.category,
            visibility=payload.visibility,
        )
        session.add(
            AuditLog(
                actor_user_id=user.id,
                action="collection.create",
                resource_type="collection",
                resource_id=str(col.id),
                outcome="success",
                metadata_json={"visibility": col.visibility, "category": col.category},
            )
        )
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise ConflictError("You already have a collection with this name.") from exc

    return CollectionResponse(
        id=col.id,
        owner_id=col.owner_id,
        name=col.name,
        description=col.description,
        category=col.category,
        visibility=col.visibility,
        document_count=0,
        created_at=col.created_at,
    )


@router.patch("/{collection_id}", response_model=CollectionResponse)
async def update_collection(
    collection_id: uuid.UUID,
    payload: CollectionUpdate,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> CollectionResponse:
    repo = KnowledgeRepository(session)
    col = await repo.get_writable_collection(collection_id, user)

    if payload.visibility == "curated_public" and user.role.name != "admin":
        raise AuthorizationError("Only administrators can publish curated_public collections.")

    if payload.name is not None:
        col.name = payload.name.strip()
    if payload.description is not None:
        col.description = payload.description.strip()
    if payload.category is not None:
        col.category = payload.category
    if payload.visibility is not None:
        col.visibility = payload.visibility

    session.add(
        AuditLog(
            actor_user_id=user.id,
            action="collection.update",
            resource_type="collection",
            resource_id=str(collection_id),
            outcome="success",
            metadata_json={"visibility": col.visibility, "category": col.category},
        )
    )
    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise ConflictError("You already have a collection with this name.") from exc

    doc_count = int(
        (
            await session.execute(
                select(func.count(Document.id)).where(Document.collection_id == col.id)
            )
        ).scalar()
        or 0
    )
    return CollectionResponse(
        id=col.id,
        owner_id=col.owner_id,
        name=col.name,
        description=col.description,
        category=col.category,
        visibility=col.visibility,
        document_count=doc_count,
        created_at=col.created_at,
    )


@router.delete("/{collection_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_collection(
    collection_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> None:
    repo = KnowledgeRepository(session)
    col = await repo.get_writable_collection(collection_id, user)
    await session.delete(col)
    session.add(
        AuditLog(
            actor_user_id=user.id,
            action="collection.delete",
            resource_type="collection",
            resource_id=str(collection_id),
            outcome="success",
            metadata_json={},
        )
    )
    await session.commit()
