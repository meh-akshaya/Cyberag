"""FastAPI dependencies for authentication, RBAC, rate limiting, and DB sessions."""

import uuid
from dataclasses import dataclass
from functools import lru_cache

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.exceptions import AuthenticationError, AuthorizationError
from app.core.rate_limit import RateLimiter
from app.core.security_auth import DecodedToken, TokenRevocationStore, decode_token
from app.db.session import get_db_session, get_redis_client
from app.models.auth import User
from app.repositories.auth_repo import AuthRepository

_bearer_scheme = HTTPBearer(auto_error=False)


@lru_cache
def get_revocation_store() -> TokenRevocationStore:
    """Singleton TokenRevocationStore so in-memory fallback persists across requests."""
    try:
        redis = get_redis_client()
    except Exception:
        redis = None
    return TokenRevocationStore(redis)


@lru_cache
def get_rate_limiter() -> RateLimiter:
    """Singleton RateLimiter so in-memory fallback persists across requests."""
    try:
        redis = get_redis_client()
    except Exception:
        redis = None
    return RateLimiter(redis)


@dataclass(frozen=True)
class AuthContext:
    """Verified authenticated caller context extracted from JWT + DB."""

    user: User
    token: DecodedToken


async def get_auth_context(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    session: AsyncSession = Depends(get_db_session),
    revocation_store: TokenRevocationStore = Depends(get_revocation_store),
    settings: Settings = Depends(get_settings),
) -> AuthContext:
    """Validate Bearer JWT, check Redis JTI revocation, and load active User."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise AuthenticationError("Missing bearer authentication token.")

    decoded = decode_token(credentials.credentials, expected_type="access", settings=settings)
    if await revocation_store.is_revoked(decoded.jti):
        raise AuthenticationError("Token has been revoked.")

    try:
        user_uuid = uuid.UUID(decoded.sub)
    except ValueError as exc:
        raise AuthenticationError("Malformed subject claim.") from exc

    repo = AuthRepository(session)
    user = await repo.get_user_by_id(user_uuid)
    if user is None or not user.is_active:
        raise AuthenticationError("User account is inactive or does not exist.")

    return AuthContext(user=user, token=decoded)


async def get_current_user(auth: AuthContext = Depends(get_auth_context)) -> User:
    """Return the authenticated active User."""
    return auth.user


async def require_admin(user: User = Depends(get_current_user)) -> User:
    """Enforce admin RBAC role server-side."""
    if user.role.name != "admin":
        raise AuthorizationError("Administrator privileges required.")
    return user


def get_client_ip(request: Request) -> str:
    """Extract client IP safely; ignore X-Forwarded-For unless TRUST_PROXY_HEADERS=true."""
    settings = get_settings()
    if settings.TRUST_PROXY_HEADERS:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"
