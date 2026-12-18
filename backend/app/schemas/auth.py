"""Pydantic v2 schemas for authentication, users, and tokens."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


class RegisterRequest(BaseModel):
    """User registration request. Role is always forced server-side to 'analyst'."""

    email: EmailStr
    full_name: str = Field(min_length=2, max_length=150)
    password: str = Field(min_length=10, max_length=128)

    @field_validator("full_name")
    @classmethod
    def validate_full_name(cls, v: str) -> str:
        stripped = v.strip()
        if len(stripped) < 2:
            raise ValueError("Full name must contain at least 2 non-whitespace characters.")
        return stripped

    @field_validator("password")
    @classmethod
    def validate_password(cls, v: str) -> str:
        if not v.strip() or len(v.strip()) < 10:
            raise ValueError("Password must contain at least 10 non-whitespace characters.")
        return v


class LoginRequest(BaseModel):
    """Email + password login request."""

    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class RefreshRequest(BaseModel):
    """Refresh token rotation request."""

    refresh_token: str = Field(min_length=20, max_length=2048)


class LogoutRequest(BaseModel):
    """Optional refresh token to revoke entire session family alongside access token."""

    refresh_token: str | None = Field(default=None, max_length=2048)


class UserResponse(BaseModel):
    """Public-safe user profile representation (never includes password_hash)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: EmailStr
    full_name: str
    role: str
    is_active: bool
    created_at: datetime


class TokenPairResponse(BaseModel):
    """Issued access and refresh JWT pair."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in_seconds: int
    user: UserResponse
