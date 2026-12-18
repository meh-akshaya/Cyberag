"""Authentication cryptography: Argon2id password hashing, JWT tokens, and revocation."""

import hashlib
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import jwt
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from redis.asyncio import Redis

from app.core.config import Settings, get_settings
from app.core.exceptions import AuthenticationError
from app.core.logging import get_logger

logger = get_logger(__name__)

# OWASP-aligned Argon2id parameters:
# - Type.ID resists both GPU cracking and side-channel attacks.
# - 64 MiB memory, 3 iterations, 4 lanes provide strong resistance without starving API workers.
_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against an Argon2id hash in constant time."""
    try:
        return _password_hasher.verify(password_hash, plain_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


_DUMMY_ARGON2_HASH: str | None = None


def verify_dummy_password(plain_password: str) -> None:
    """Run constant-cost Argon2id work when user lookup misses to prevent timing side-channels."""
    global _DUMMY_ARGON2_HASH
    if _DUMMY_ARGON2_HASH is None:
        _DUMMY_ARGON2_HASH = _password_hasher.hash("dummy-timing-equalizer-password")
    verify_password(plain_password, _DUMMY_ARGON2_HASH)


def needs_password_rehash(password_hash: str) -> bool:
    """Check if an existing Argon2id hash should be upgraded on successful login."""
    return _password_hasher.check_needs_rehash(password_hash)


def hash_token(raw_token: str) -> str:
    """Return hex SHA-256 digest of a refresh token before storing in PostgreSQL."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class DecodedToken:
    """Validated JWT claims extracted after signature and claim checks."""

    sub: str
    jti: str
    token_type: Literal["access", "refresh"]
    role: str | None
    family_id: str | None
    exp: int


def create_access_token(
    user_id: str,
    role: str,
    settings: Settings | None = None,
) -> tuple[str, str, datetime]:
    """Create a short-lived signed JWT access token. Returns (token, jti, expires_at)."""
    cfg = settings or get_settings()
    now = datetime.now(UTC)
    expires_at = now + timedelta(minutes=cfg.ACCESS_TOKEN_EXPIRE_MINUTES)
    jti = str(uuid.uuid4())
    payload: dict[str, Any] = {
        "sub": user_id,
        "role": role,
        "jti": jti,
        "type": "access",
        "iss": cfg.JWT_ISSUER,
        "aud": cfg.JWT_AUDIENCE,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(payload, cfg.JWT_SECRET_KEY, algorithm=cfg.JWT_ALGORITHM)
    return token, jti, expires_at


def create_refresh_token(
    user_id: str,
    family_id: str | None = None,
    settings: Settings | None = None,
) -> tuple[str, str, str, datetime]:
    """Create a signed refresh JWT bound to a rotation family.

    Returns (raw_token, jti, family_id, expires_at).
    """
    cfg = settings or get_settings()
    now = datetime.now(UTC)
    expires_at = now + timedelta(days=cfg.REFRESH_TOKEN_EXPIRE_DAYS)
    jti = str(uuid.uuid4())
    fam = family_id or str(uuid.uuid4())
    payload: dict[str, Any] = {
        "sub": user_id,
        "jti": jti,
        "family_id": fam,
        "type": "refresh",
        "iss": cfg.JWT_ISSUER,
        "aud": cfg.JWT_AUDIENCE,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(payload, cfg.JWT_SECRET_KEY, algorithm=cfg.JWT_ALGORITHM)
    return token, jti, fam, expires_at


def decode_token(
    raw_token: str,
    expected_type: Literal["access", "refresh"],
    settings: Settings | None = None,
) -> DecodedToken:
    """Decode and strictly validate a JWT token.

    Algorithm pinning ([cfg.JWT_ALGORITHM]) prevents `alg=none` and algorithm confusion attacks.
    """
    cfg = settings or get_settings()
    try:
        payload = jwt.decode(
            raw_token,
            cfg.JWT_SECRET_KEY,
            algorithms=[cfg.JWT_ALGORITHM],
            issuer=cfg.JWT_ISSUER,
            audience=cfg.JWT_AUDIENCE,
            options={"require": ["exp", "iat", "sub", "jti", "type", "iss", "aud"]},
        )
    except jwt.PyJWTError as exc:
        raise AuthenticationError("Invalid or expired token.") from exc

    token_type = payload.get("type")
    if token_type != expected_type:
        raise AuthenticationError("Invalid token type.")

    if expected_type == "refresh" and not payload.get("family_id"):
        raise AuthenticationError("Malformed refresh token.")

    return DecodedToken(
        sub=str(payload["sub"]),
        jti=str(payload["jti"]),
        token_type=token_type,
        role=payload.get("role"),
        family_id=payload.get("family_id"),
        exp=int(payload["exp"]),
    )


class TokenRevocationStore:
    """Tracks revoked access-token JTIs in Redis with in-memory fallback for local tests."""

    def __init__(self, redis_client: Redis | None = None) -> None:
        self._redis = redis_client
        self._memory_blocklist: dict[str, int] = {}

    @staticmethod
    def _key(jti: str) -> str:
        return f"revoked_jti:{jti}"

    async def revoke_jti(self, jti: str, exp_timestamp: int) -> None:
        ttl = max(1, exp_timestamp - int(time.time()))
        if self._redis is not None:
            try:
                await self._redis.setex(self._key(jti), ttl, "1")
                return
            except Exception as exc:
                logger.warning(
                    "Redis unavailable for JTI revocation; using memory fallback: %s", exc
                )
        self._memory_blocklist[jti] = exp_timestamp

    async def is_revoked(self, jti: str) -> bool:
        if self._redis is not None:
            try:
                exists = await self._redis.exists(self._key(jti))
                if exists:
                    return True
            except Exception as exc:
                logger.warning("Redis unavailable for JTI check; checking memory fallback: %s", exc)

        exp = self._memory_blocklist.get(jti)
        if exp is None:
            return False
        if exp < int(time.time()):
            self._memory_blocklist.pop(jti, None)
            return False
        return True
