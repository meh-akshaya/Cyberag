"""Authentication business logic: registration, login, Argon2id rehash, and rotation."""

import hmac
import uuid
from datetime import UTC, datetime

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.exceptions import AuthenticationError, ConflictError
from app.core.security_auth import (
    TokenRevocationStore,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    hash_token,
    needs_password_rehash,
    verify_dummy_password,
    verify_password,
)
from app.models.audit import AuditLog, SecurityEvent
from app.models.auth import User
from app.repositories.auth_repo import AuthRepository
from app.schemas.auth import LoginRequest, RegisterRequest, TokenPairResponse, UserResponse


def _to_user_response(user: User) -> UserResponse:
    return UserResponse(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=user.role.name,
        is_active=user.is_active,
        created_at=user.created_at,
    )


class AuthService:
    """Handles user onboarding, credential verification, and secure token rotation."""

    def __init__(
        self,
        session: AsyncSession,
        revocation_store: TokenRevocationStore,
        settings: Settings | None = None,
    ) -> None:
        self.session = session
        self.repo = AuthRepository(session)
        self.revocation_store = revocation_store
        self.settings = settings or get_settings()

    async def register(
        self,
        payload: RegisterRequest,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> TokenPairResponse:
        existing = await self.repo.get_user_by_email(payload.email)
        if existing is not None:
            raise ConflictError("An account with this email already exists.")

        roles = await self.repo.ensure_default_roles()
        analyst_role = roles["analyst"]

        user = await self.repo.create_user_with_default_collection(
            email=payload.email,
            password_hash=hash_password(payload.password),
            full_name=payload.full_name,
            role_id=analyst_role.id,
        )
        # Reload role relationship cleanly
        user.role = analyst_role

        self.session.add(
            AuditLog(
                actor_user_id=user.id,
                action="user.register",
                resource_type="user",
                resource_id=str(user.id),
                ip_address=ip_address,
                user_agent=user_agent,
                outcome="success",
                metadata_json={"role": analyst_role.name},
            )
        )

        token_pair = await self._issue_token_pair(user)
        await self.session.commit()
        return token_pair

    async def login(
        self,
        payload: LoginRequest,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> TokenPairResponse:
        user = await self.repo.get_user_by_email(payload.email)
        if user is None:
            verify_dummy_password(payload.password)
            password_ok = False
        else:
            password_ok = verify_password(payload.password, user.password_hash)

        if user is None or not user.is_active or not password_ok:
            self.session.add(
                AuditLog(
                    actor_user_id=user.id if user else None,
                    action="user.login",
                    resource_type="user",
                    resource_id=str(user.id) if user else None,
                    ip_address=ip_address,
                    user_agent=user_agent,
                    outcome="denied",
                    metadata_json={"reason": "invalid_credentials"},
                )
            )
            self.session.add(
                SecurityEvent(
                    user_id=user.id if user else None,
                    event_type="auth_failure",
                    severity="low",
                    risk_score=0.3,
                    action_taken="blocked",
                    reason="Failed login attempt with invalid credentials or inactive account.",
                    details_json={"ip_address": ip_address},
                )
            )
            await self.session.commit()
            raise AuthenticationError("Invalid email or password.")

        if needs_password_rehash(user.password_hash):
            user.password_hash = hash_password(payload.password)

        user.last_login_at = datetime.now(UTC)
        self.session.add(
            AuditLog(
                actor_user_id=user.id,
                action="user.login",
                resource_type="user",
                resource_id=str(user.id),
                ip_address=ip_address,
                user_agent=user_agent,
                outcome="success",
                metadata_json={},
            )
        )
        token_pair = await self._issue_token_pair(user)
        await self.session.commit()
        return token_pair

    async def refresh(
        self,
        raw_refresh_token: str,
        ip_address: str | None = None,
    ) -> TokenPairResponse:
        """Rotate refresh token; revoke entire token family if reuse is detected."""
        decoded = decode_token(raw_refresh_token, expected_type="refresh", settings=self.settings)
        record = await self.repo.get_refresh_token_by_jti(decoded.jti)
        presented_hash = hash_token(raw_refresh_token)

        if record is None or not hmac.compare_digest(record.token_hash, presented_hash):
            raise AuthenticationError("Invalid refresh token.")

        now = datetime.now(UTC)
        if record.revoked_at is not None or record.replaced_by_jti is not None:
            # Refresh token replay/reuse detected: compromise assumed -> revoke entire family.
            await self.repo.revoke_token_family(record.family_id)
            self.session.add(
                SecurityEvent(
                    user_id=record.user_id,
                    event_type="refresh_token_reuse",
                    severity="high",
                    risk_score=0.9,
                    action_taken="blocked",
                    reason="Rotated refresh token replay detected; revoked entire token family.",
                    details_json={"family_id": record.family_id, "ip_address": ip_address},
                )
            )
            await self.session.commit()
            raise AuthenticationError("Refresh token reuse detected. Session family revoked.")

        if record.expires_at <= now:
            raise AuthenticationError("Refresh token expired.")

        user = await self.repo.get_user_by_id(uuid.UUID(decoded.sub))
        if user is None or not user.is_active:
            raise AuthenticationError("Account is inactive or unavailable.")

        # Rotate inside the same family_id
        new_refresh_raw, new_jti, family_id, new_exp = create_refresh_token(
            user_id=str(user.id),
            family_id=record.family_id,
            settings=self.settings,
        )
        record.revoked_at = now
        record.replaced_by_jti = new_jti

        await self.repo.create_refresh_token(
            user_id=user.id,
            jti=new_jti,
            family_id=family_id,
            token_hash=hash_token(new_refresh_raw),
            expires_at=new_exp,
        )

        access_token, _, _ = create_access_token(
            user_id=str(user.id),
            role=user.role.name,
            settings=self.settings,
        )
        await self.session.commit()

        return TokenPairResponse(
            access_token=access_token,
            refresh_token=new_refresh_raw,
            expires_in_seconds=self.settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            user=_to_user_response(user),
        )

    async def logout(
        self,
        access_jti: str,
        access_exp: int,
        user_id: uuid.UUID,
        raw_refresh_token: str | None = None,
    ) -> None:
        """Revoke access token JTI in Redis and optionally revoke refresh token family in DB."""
        await self.revocation_store.revoke_jti(access_jti, access_exp)
        if raw_refresh_token:
            try:
                decoded = decode_token(
                    raw_refresh_token, expected_type="refresh", settings=self.settings
                )
                if decoded.sub == str(user_id) and decoded.family_id:
                    await self.repo.revoke_token_family(decoded.family_id)
            except AuthenticationError:
                pass

        self.session.add(
            AuditLog(
                actor_user_id=user_id,
                action="user.logout",
                resource_type="user",
                resource_id=str(user_id),
                outcome="success",
                metadata_json={},
            )
        )
        await self.session.commit()

    async def _issue_token_pair(self, user: User) -> TokenPairResponse:
        access_token, _, _ = create_access_token(
            user_id=str(user.id),
            role=user.role.name,
            settings=self.settings,
        )
        refresh_token, refresh_jti, family_id, refresh_exp = create_refresh_token(
            user_id=str(user.id),
            settings=self.settings,
        )
        await self.repo.create_refresh_token(
            user_id=user.id,
            jti=refresh_jti,
            family_id=family_id,
            token_hash=hash_token(refresh_token),
            expires_at=refresh_exp,
        )
        return TokenPairResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in_seconds=self.settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            user=_to_user_response(user),
        )
