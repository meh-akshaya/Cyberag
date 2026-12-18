"""Authentication endpoints: register, login, refresh rotation, logout, and me."""

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    AuthContext,
    get_auth_context,
    get_client_ip,
    get_rate_limiter,
    get_revocation_store,
)
from app.core.config import Settings, get_settings
from app.core.rate_limit import RateLimiter
from app.core.security_auth import TokenRevocationStore
from app.db.session import get_db_session
from app.schemas.auth import (
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
    RegisterRequest,
    TokenPairResponse,
    UserResponse,
)
from app.services.auth_service import AuthService

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/register", response_model=TokenPairResponse, status_code=status.HTTP_201_CREATED)
async def register(
    payload: RegisterRequest,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    revocation_store: TokenRevocationStore = Depends(get_revocation_store),
    rate_limiter: RateLimiter = Depends(get_rate_limiter),
    settings: Settings = Depends(get_settings),
) -> TokenPairResponse:
    client_ip = get_client_ip(request)
    await rate_limiter.check(f"auth:register:{client_ip}", limit=10, window_seconds=300)
    service = AuthService(session=session, revocation_store=revocation_store, settings=settings)
    return await service.register(
        payload,
        ip_address=client_ip,
        user_agent=request.headers.get("user-agent"),
    )


@router.post("/login", response_model=TokenPairResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    revocation_store: TokenRevocationStore = Depends(get_revocation_store),
    rate_limiter: RateLimiter = Depends(get_rate_limiter),
    settings: Settings = Depends(get_settings),
) -> TokenPairResponse:
    client_ip = get_client_ip(request)
    await rate_limiter.check(
        f"auth:login:{client_ip}:{payload.email.lower()}", limit=10, window_seconds=300
    )
    service = AuthService(session=session, revocation_store=revocation_store, settings=settings)
    return await service.login(
        payload,
        ip_address=client_ip,
        user_agent=request.headers.get("user-agent"),
    )


@router.post("/refresh", response_model=TokenPairResponse)
async def refresh_tokens(
    payload: RefreshRequest,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    revocation_store: TokenRevocationStore = Depends(get_revocation_store),
    rate_limiter: RateLimiter = Depends(get_rate_limiter),
    settings: Settings = Depends(get_settings),
) -> TokenPairResponse:
    client_ip = get_client_ip(request)
    await rate_limiter.check(f"auth:refresh:{client_ip}", limit=30, window_seconds=60)
    service = AuthService(session=session, revocation_store=revocation_store, settings=settings)
    return await service.refresh(payload.refresh_token, ip_address=client_ip)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    payload: LogoutRequest,
    auth: AuthContext = Depends(get_auth_context),
    session: AsyncSession = Depends(get_db_session),
    revocation_store: TokenRevocationStore = Depends(get_revocation_store),
    settings: Settings = Depends(get_settings),
) -> None:
    service = AuthService(session=session, revocation_store=revocation_store, settings=settings)
    await service.logout(
        access_jti=auth.token.jti,
        access_exp=auth.token.exp,
        user_id=auth.user.id,
        raw_refresh_token=payload.refresh_token,
    )


@router.get("/me", response_model=UserResponse)
async def get_me(auth: AuthContext = Depends(get_auth_context)) -> UserResponse:
    return UserResponse(
        id=auth.user.id,
        email=auth.user.email,
        full_name=auth.user.full_name,
        role=auth.user.role.name,
        is_active=auth.user.is_active,
        created_at=auth.user.created_at,
    )
