"""Sensitive information & secret detection/redaction (DLP) for outputs and logs."""

import re
from dataclasses import dataclass

_SECRET_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "PEM_PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b")),
    ("OPENAI_API_KEY", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9\-_]{20,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "GITHUB_TOKEN",
        re.compile(
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
        ),
    ),
    ("BEARER_TOKEN", re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]{16,}=*")),
    (
        "JWT_TOKEN",
        re.compile(r"\beyJ[A-Za-z0-9\-_]{8,}\.eyJ[A-Za-z0-9\-_]{8,}\.[A-Za-z0-9\-_]{8,}\b"),
    ),
    (
        "GENERIC_SECRET_ASSIGNMENT",
        re.compile(
            r"(?i)\b(JWT_SECRET_KEY|GEMINI_API_KEY|OPENAI_API_KEY|DATABASE_URL|POSTGRES_PASSWORD|API_KEY|SECRET_KEY|ACCESS_TOKEN|PASSWORD)\s*[:=]\s*['\"]?([^\s'\",;]{8,})['\"]?"
        ),
    ),
)


@dataclass(frozen=True)
class RedactionResult:
    """Result of scanning and redacting text for sensitive credentials."""

    text: str
    redacted_types: list[str]

    @property
    def had_redactions(self) -> bool:
        return len(self.redacted_types) > 0


def redact_secrets(text: str) -> RedactionResult:
    """Scan text for secret patterns and replace matches with typed redaction placeholders."""
    if not text:
        return RedactionResult(text=text, redacted_types=[])

    current = text
    found: list[str] = []

    for label, pattern in _SECRET_RULES:
        if label == "BEARER_TOKEN":
            if pattern.search(current):
                found.append(label)
                current = pattern.sub(r"\1[REDACTED:BEARER_TOKEN]", current)
        elif label == "GENERIC_SECRET_ASSIGNMENT":
            if pattern.search(current):
                found.append(label)
                current = pattern.sub(r"\1=[REDACTED:CREDENTIAL]", current)
        else:
            if pattern.search(current):
                found.append(label)
                current = pattern.sub(f"[REDACTED:{label}]", current)

    return RedactionResult(text=current, redacted_types=found)
