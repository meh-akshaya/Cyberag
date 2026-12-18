"""Structured JSON logging with request correlation IDs and DLP secret scrubbing."""

import contextvars
import json
import logging
import re
from datetime import UTC, datetime
from typing import Any

from app.security.dlp import redact_secrets

request_id_ctx: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default="-")

_SENSITIVE_KEY_PATTERN = re.compile(
    r"(password|secret|token|api[_-]?key|authorization|credential)", re.IGNORECASE
)


def scrub_log_value(key: str, value: Any) -> Any:
    """Redact sensitive keys and secret patterns before emitting structured logs."""
    if _SENSITIVE_KEY_PATTERN.search(key):
        return "[REDACTED]"
    if isinstance(value, str):
        return redact_secrets(value).text
    if isinstance(value, dict):
        return {k: scrub_log_value(str(k), v) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub_log_value(key, item) for item in value]
    return value


class JsonLogFormatter(logging.Formatter):
    """Formats log records as single-line JSON with secret redaction across message & exceptions."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "request_id": request_id_ctx.get("-"),
            "message": redact_secrets(record.getMessage()).text,
        }
        extra_fields = getattr(record, "extra_fields", None)
        if isinstance(extra_fields, dict):
            for k, v in extra_fields.items():
                payload[k] = scrub_log_value(str(k), v)

        if record.exc_info:
            payload["exception"] = redact_secrets(self.formatException(record.exc_info)).text

        return json.dumps(payload, default=str)


def configure_logging(debug: bool = False) -> None:
    """Configure root and uvicorn loggers to emit structured JSON."""
    level = logging.DEBUG if debug else logging.INFO
    handler = logging.StreamHandler()
    handler.setFormatter(JsonLogFormatter())

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.setLevel(level)

    for noisy in ("uvicorn.access", "httpx", "sentence_transformers"):
        logging.getLogger(noisy).setLevel(logging.WARNING if not debug else logging.INFO)


def get_logger(name: str) -> logging.Logger:
    """Get a module logger."""
    return logging.getLogger(name)
