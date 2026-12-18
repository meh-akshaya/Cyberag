"""Data access layer for users, roles, and refresh token families."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import RefreshToken, Role, User
from app.models.knowledge import DocumentCollection


class AuthRepository:
    """Encapsulates parameterized ORM queries for auth and token rotation."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def ensure_default_roles(self) -> dict[str, Role]:
        """Idempotently seed standard roles and return {name: Role}."""
        roles: dict[str, Role] = {}
        for name, desc in (
            ("admin", "Platform security administrator"),
            ("analyst", "Standard cybersecurity analyst"),
        ):
            result = await self.session.execute(select(Role).where(Role.name == name))
            role = result.scalar_one_or_none()
            if role is None:
                role = Role(name=name, description=desc)
                self.session.add(role)
                await self.session.flush()
            roles[name] = role
        return roles

    async def get_role_by_name(self, name: str) -> Role | None:
        result = await self.session.execute(select(Role).where(Role.name == name))
        return result.scalar_one_or_none()

    async def get_user_by_email(self, email: str) -> User | None:
        result = await self.session.execute(select(User).where(User.email == email.lower().strip()))
        return result.scalar_one_or_none()

    async def get_user_by_id(self, user_id: uuid.UUID) -> User | None:
        result = await self.session.execute(select(User).where(User.id == user_id))
        return result.scalar_one_or_none()

    async def create_user_with_default_collection(
        self,
        email: str,
        password_hash: str,
        full_name: str,
        role_id: uuid.UUID,
    ) -> User:
        user = User(
            email=email.lower().strip(),
            password_hash=password_hash,
            full_name=full_name.strip(),
            role_id=role_id,
            is_active=True,
        )
        self.session.add(user)
        await self.session.flush()

        default_collection = DocumentCollection(
            owner_id=user.id,
            name="General Security Notes",
            description="Default private workspace collection.",
            category="application_security",
            visibility="private",
        )
        self.session.add(default_collection)
        await self.session.flush()
        return user

    async def create_refresh_token(
        self,
        user_id: uuid.UUID,
        jti: str,
        family_id: str,
        token_hash: str,
        expires_at: datetime,
    ) -> RefreshToken:
        record = RefreshToken(
            user_id=user_id,
            jti=jti,
            family_id=family_id,
            token_hash=token_hash,
            expires_at=expires_at,
        )
        self.session.add(record)
        await self.session.flush()
        return record

    async def get_refresh_token_by_jti(self, jti: str) -> RefreshToken | None:
        result = await self.session.execute(select(RefreshToken).where(RefreshToken.jti == jti))
        return result.scalar_one_or_none()

    async def revoke_token_family(self, family_id: str) -> None:
        """Revoke all tokens belonging to a rotation family (reuse detection or logout)."""
        now = datetime.now(UTC)
        await self.session.execute(
            update(RefreshToken)
            .where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )
