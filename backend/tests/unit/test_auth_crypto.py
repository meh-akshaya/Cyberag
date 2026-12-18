"""Unit tests for Argon2id hashing, JWT strict validation, revocation, and rate limiting."""

import jwt
import pytest

from app.core.config import Settings
from app.core.exceptions import AuthenticationError, RateLimitExceededError
from app.core.rate_limit import RateLimiter
from app.core.security_auth import (
    TokenRevocationStore,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)


def _settings() -> Settings:
    return Settings(
        APP_ENV="test",
        JWT_SECRET_KEY="unit-test-secret-key-minimum-32-chars-ok",
        JWT_ISSUER="cybersec-rag",
    )


def test_argon2id_hashing_and_verification() -> None:
    pw = "Correct-Horse-Battery-99!"
    hashed = hash_password(pw)
    assert hashed.startswith("$argon2id$")
    assert verify_password(pw, hashed) is True
    assert verify_password("wrong-password", hashed) is False
    assert verify_password(pw, "corrupted-hash-format") is False


def test_jwt_rejects_alg_none_and_token_type_confusion() -> None:
    cfg = _settings()
    access, jti, _ = create_access_token("user-1", "analyst", cfg)
    decoded = decode_token(access, expected_type="access", settings=cfg)
    assert decoded.sub == "user-1"
    assert decoded.jti == jti

    # Access token must not be accepted where a refresh token is expected
    with pytest.raises(AuthenticationError):
        decode_token(access, expected_type="refresh", settings=cfg)

    # Refresh token must not be accepted as an access token
    refresh, _, fam, _ = create_refresh_token("user-1", settings=cfg)
    decoded_ref = decode_token(refresh, expected_type="refresh", settings=cfg)
    assert decoded_ref.family_id == fam
    with pytest.raises(AuthenticationError):
        decode_token(refresh, expected_type="access", settings=cfg)

    # Unsigned alg=none forgery must be rejected
    forged_none = jwt.encode(
        {
            "sub": "user-1",
            "jti": "x",
            "type": "access",
            "iss": cfg.JWT_ISSUER,
            "exp": 9999999999,
            "iat": 1,
        },
        key=None,
        algorithm="none",
    )
    with pytest.raises(AuthenticationError):
        decode_token(forged_none, expected_type="access", settings=cfg)


async def test_token_revocation_store_blocks_revoked_jti() -> None:
    store = TokenRevocationStore(redis_client=None)
    assert await store.is_revoked("jti-123") is False
    await store.revoke_jti("jti-123", exp_timestamp=9_999_999_999)
    assert await store.is_revoked("jti-123") is True


async def test_rate_limiter_enforces_window_cap() -> None:
    limiter = RateLimiter(redis_client=None)
    await limiter.check("login:ip1", limit=2, window_seconds=60)
    await limiter.check("login:ip1", limit=2, window_seconds=60)
    with pytest.raises(RateLimitExceededError):
        await limiter.check("login:ip1", limit=2, window_seconds=60)
