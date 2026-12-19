"""Sensitive information & secret detection/redaction (DLP) for outputs, streams, and logs."""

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
    ("OPENAI_API_KEY", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9\-_]{16,}\b")),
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
        "DATABASE_URI_CREDENTIAL",
        re.compile(
            r"\b((?:postgres(?:ql)?(?:\+[a-z0-9_]+)?|mysql(?:\+[a-z0-9_]+)?|mongodb(?:\+srv)?|redis|rediss|amqp)://)([^:\s/@]+):([^@\s]+)@"
        ),
    ),
    (
        "GENERIC_SECRET_ASSIGNMENT",
        re.compile(
            r"(?i)\b([A-Z0-9_]*(?:PASSWORD|SECRET(?:_ACCESS)?_KEY|API_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|DATABASE_URL))\s*[:=]\s*['\"]?(?!<[^>]+>)([^\s'\",;]{6,})['\"]?"
        ),
    ),
)

# Markers that may indicate an incomplete multi-token secret spanning SSE chunks
_OPEN_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_CLOSE_PEM_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")
_PARTIAL_SECRET_TAIL_RE = re.compile(
    r"(?:-----BEGIN[^\n]*$|\beyJ[A-Za-z0-9\-_.]*$|\b(?:AIza|sk-|AKIA|ASIA|ghp_|gho_|github_pat_)[A-Za-z0-9\-_]*$|(?:postgres|mysql|mongodb|redis|amqp)[a-z+]*://\S*$|\b[A-Za-z0-9_]*(?:PASSWORD|SECRET|KEY|TOKEN|DATABASE_URL)\s*[:=]\s*\S*$)",
    re.IGNORECASE,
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
        elif label == "DATABASE_URI_CREDENTIAL":
            if pattern.search(current):
                found.append(label)
                current = pattern.sub(r"\1[REDACTED:DB_CREDENTIALS]@", current)
        elif label == "GENERIC_SECRET_ASSIGNMENT":
            if pattern.search(current):
                found.append(label)
                current = pattern.sub(r"\1=[REDACTED:CREDENTIAL]", current)
        else:
            if pattern.search(current):
                found.append(label)
                current = pattern.sub(f"[REDACTED:{label}]", current)

    return RedactionResult(text=current, redacted_types=found)


def split_safe_stream_prefix(buffer: str, max_holdback: int = 4096) -> tuple[str, str]:
    """Split an SSE stream buffer into (safe_prefix_to_redact_and_emit, held_tail).

    Holds back incomplete multi-chunk secrets (PEM private keys, JWTs, DB URIs, API keys)
    so partial unredacted credentials are never streamed to clients mid-token.
    """
    if not buffer:
        return "", ""

    # 1. If a PEM block is open and unclosed, hold from its start (up to max_holdback)
    pem_matches = list(_OPEN_PEM_RE.finditer(buffer))
    if pem_matches:
        last_open = pem_matches[-1]
        if not _CLOSE_PEM_RE.search(buffer, pos=last_open.end()):
            if len(buffer) - last_open.start() < max_holdback:
                return buffer[: last_open.start()], buffer[last_open.start() :]

    # 2. If the tail ends inside a potential secret token/assignment, hold from its start
    tail_match = _PARTIAL_SECRET_TAIL_RE.search(buffer)
    if tail_match and (len(buffer) - tail_match.start()) < max_holdback:
        return buffer[: tail_match.start()], buffer[tail_match.start() :]

    # 3. Redact any complete secrets in buffer BEFORE slicing default_hold so a
    #    default_hold cut never splits a complete closing tag like -----END ...-----
    redacted_buffer = redact_secrets(buffer).text
    default_hold = 48
    if len(redacted_buffer) <= default_hold:
        return "", redacted_buffer
    cut = len(redacted_buffer) - default_hold
    return redacted_buffer[:cut], redacted_buffer[cut:]
