"""Liveness and readiness probes checking PostgreSQL, pgvector, Redis, and model health."""

from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db_session, get_redis_client
from app.rag.embeddings import get_embedding_provider
from app.rag.reranker import get_reranker

router = APIRouter(prefix="/health", tags=["Health"])


@router.get("/live")
async def liveness() -> dict[str, str]:
    return {"status": "alive"}


@router.get("/ready")
async def readiness(session: AsyncSession = Depends(get_db_session)) -> JSONResponse:
    checks: dict[str, object] = {}
    healthy = True

    try:
        await session.execute(text("SELECT 1"))
        ext_res = await session.execute(
            text("SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector')")
        )
        has_vector = bool(ext_res.scalar())
        checks["postgres"] = "ok"
        checks["pgvector"] = "ok" if has_vector else "missing_extension"
        if not has_vector:
            healthy = False
    except Exception:
        checks["postgres"] = "error"
        checks["pgvector"] = "unknown"
        healthy = False

    try:
        redis = get_redis_client()
        await redis.ping()
        checks["redis"] = "ok"
    except Exception:
        checks["redis"] = "unavailable"

    reranker = get_reranker()
    if hasattr(reranker, "get_health"):
        checks["reranker"] = reranker.get_health()
    embedder = get_embedding_provider()
    if hasattr(embedder, "get_health"):
        checks["embeddings"] = embedder.get_health()

    code = status.HTTP_200_OK if healthy else status.HTTP_503_SERVICE_UNAVAILABLE
    return JSONResponse(
        status_code=code,
        content={"status": "ready" if healthy else "degraded", "checks": checks},
    )
