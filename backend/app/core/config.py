"""Environment-driven application configuration with strict security defaults."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_WEAK_SECRET_MARKERS = (
    "replace-with",
    "changeme",
    "secret",
    "default",
    "example",
)


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Application
    APP_NAME: str = "CyberSec RAG"
    APP_ENV: Literal["development", "test", "production"] = "development"
    DEBUG: bool = False
    API_V1_PREFIX: str = "/api/v1"
    TRUST_PROXY_HEADERS: bool = False

    # Authentication & JWT
    JWT_SECRET_KEY: str = Field(
        default="dev-only-insecure-secret-change-in-production-32chars",
        min_length=32,
    )
    JWT_ALGORITHM: Literal["HS256"] = "HS256"
    JWT_ISSUER: str = "cybersec-rag"
    JWT_AUDIENCE: str = "cybersec-rag-api"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(default=15, ge=1, le=120)
    REFRESH_TOKEN_EXPIRE_DAYS: int = Field(default=7, ge=1, le=90)

    # Database & Redis
    DATABASE_URL: str = "postgresql+asyncpg://cybersec:cybersec_dev_pw@localhost:5432/cybersec_rag"
    DB_POOL_SIZE: int = Field(default=10, ge=1, le=50)
    DB_MAX_OVERFLOW: int = Field(default=20, ge=0, le=100)
    REDIS_URL: str = "redis://localhost:6379/0"

    # Embeddings & Reranking
    EMBEDDING_MODEL: str = "BAAI/bge-small-en-v1.5"
    EMBEDDING_DIMENSIONS: int = 384
    RERANKER_ENABLED: bool = True
    RERANKER_MODEL: str = "cross-encoder/ms-marco-MiniLM-L-6-v2"

    # Chunking & Retrieval
    CHUNK_SIZE_CHARS: int = Field(default=1200, ge=200, le=4000)
    CHUNK_OVERLAP_CHARS: int = Field(default=200, ge=0, le=1000)
    RETRIEVAL_TOP_K_VECTOR: int = Field(default=20, ge=1, le=100)
    RETRIEVAL_TOP_K_FTS: int = Field(default=20, ge=1, le=100)
    RETRIEVAL_TOP_N_FINAL: int = Field(default=6, ge=1, le=20)
    MIN_RELEVANCE_SCORE: float = Field(default=0.15, ge=0.0, le=1.0)
    MAX_CONTEXT_TOKENS: int = Field(default=3500, ge=500, le=16000)

    # AI Security Thresholds
    INJECTION_QUARANTINE_THRESHOLD: float = Field(default=0.75, ge=0.1, le=1.0)
    INJECTION_QUERY_BLOCK_THRESHOLD: float = Field(default=0.85, ge=0.1, le=1.0)

    # LLM Provider Configuration
    LLM_PROVIDER: Literal["gemini", "openai_compatible"] = "gemini"
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-3.5-flash-lite"

    OPENAI_API_KEY: str = ""
    OPENAI_BASE_URL: str = "https://api.openai.com/v1"
    OPENAI_MODEL: str = "gpt-4o-mini"

    # Document Storage & Limits
    UPLOAD_DIR: Path = Path("./data/uploads")
    MAX_UPLOAD_SIZE_MB: int = Field(default=25, ge=1, le=100)
    MAX_PDF_PAGES: int = Field(default=250, ge=1, le=2000)
    MAX_EXTRACTED_TEXT_CHARS: int = Field(default=2_000_000, ge=10_000, le=20_000_000)

    # CORS
    CORS_ORIGINS: list[str] = ["http://localhost:3000"]

    @field_validator("JWT_SECRET_KEY")
    @classmethod
    def validate_jwt_secret(cls, v: str, info) -> str:
        """Reject placeholder JWT secrets in production."""
        app_env = info.data.get("APP_ENV", "development")
        lowered = v.lower()
        if app_env == "production" and any(m in lowered for m in _WEAK_SECRET_MARKERS):
            raise ValueError("JWT_SECRET_KEY must not use a placeholder value in production.")
        return v

    @field_validator("CHUNK_OVERLAP_CHARS")
    @classmethod
    def validate_overlap(cls, v: int, info) -> int:
        chunk_size = info.data.get("CHUNK_SIZE_CHARS", 1200)
        if v >= chunk_size:
            raise ValueError("CHUNK_OVERLAP_CHARS must be strictly smaller than CHUNK_SIZE_CHARS.")
        return v

    @property
    def max_upload_size_bytes(self) -> int:
        return self.MAX_UPLOAD_SIZE_MB * 1024 * 1024


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
