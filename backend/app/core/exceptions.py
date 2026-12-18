"""Domain exceptions mapped safely to HTTP responses without leaking internals."""


class AppError(Exception):
    """Base application error with safe user-facing message."""

    def __init__(
        self,
        message: str,
        status_code: int = 400,
        error_code: str = "bad_request",
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.error_code = error_code


class AuthenticationError(AppError):
    """Raised when credentials or tokens fail validation."""

    def __init__(self, message: str = "Authentication failed.") -> None:
        super().__init__(message=message, status_code=401, error_code="authentication_error")


class AuthorizationError(AppError):
    """Raised when a user lacks permission or ownership for a resource."""

    def __init__(self, message: str = "You do not have access to this resource.") -> None:
        super().__init__(message=message, status_code=403, error_code="forbidden")


class ResourceNotFoundError(AppError):
    """Raised when a resource does not exist or is hidden from caller (prevents IDOR leaks)."""

    def __init__(self, message: str = "Resource not found.") -> None:
        super().__init__(message=message, status_code=404, error_code="not_found")


class ConflictError(AppError):
    """Raised on duplicate resources (e.g. duplicate email or SHA-256 within collection)."""

    def __init__(self, message: str = "Resource conflict.") -> None:
        super().__init__(message=message, status_code=409, error_code="conflict")


class RateLimitExceededError(AppError):
    """Raised when a client exceeds endpoint rate limits."""

    def __init__(self, retry_after_seconds: int = 60) -> None:
        super().__init__(
            message="Rate limit exceeded. Please retry later.",
            status_code=429,
            error_code="rate_limit_exceeded",
        )
        self.retry_after_seconds = retry_after_seconds


class LLMProviderUnavailableError(AppError):
    """Raised when the configured LLM provider lacks credentials or fails upstream."""

    def __init__(self, message: str = "LLM provider is unavailable.") -> None:
        super().__init__(message=message, status_code=503, error_code="llm_unavailable")
