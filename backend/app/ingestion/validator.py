"""File validation: extension allowlist, magic-byte inspection, ZIP-bomb guard, SHA-256."""

import hashlib
import io
import os
import zipfile
from dataclasses import dataclass
from pathlib import Path

from app.core.config import Settings, get_settings
from app.core.exceptions import AppError

ALLOWED_EXTENSIONS = {".pdf", ".txt", ".md", ".docx"}
MAX_DOCX_UNCOMPRESSED_BYTES = 50 * 1024 * 1024  # 50 MiB decompression cap
MAX_DOCX_ENTRIES = 1000
MAX_COMPRESSION_RATIO = 100


@dataclass(frozen=True)
class ValidatedUpload:
    """Validated file metadata and raw bytes ready for safe extraction."""

    safe_filename: str
    extension: str
    mime_type: str
    file_size_bytes: int
    sha256_hash: str
    raw_bytes: bytes


def sanitize_filename(filename: str) -> str:
    """Strip directory components and unsafe characters from user-supplied filename."""
    base = os.path.basename(filename or "uploaded_document").strip()
    cleaned = "".join(ch for ch in base if ch.isalnum() or ch in ("-", "_", ".", " "))
    return cleaned[:200] or "uploaded_document"


def validate_upload_bytes(
    filename: str,
    content_type: str | None,
    raw_bytes: bytes,
    settings: Settings | None = None,
) -> ValidatedUpload:
    """Validate uploaded file extension, size, magic bytes, and content safety."""
    del content_type  # Untrusted client MIME header is ignored in favor of signature checks.
    cfg = settings or get_settings()
    safe_name = sanitize_filename(filename)
    ext = Path(safe_name).suffix.lower()

    if ext not in ALLOWED_EXTENSIONS:
        raise AppError(
            f"Unsupported file type '{ext}'. Allowed formats: PDF, TXT, MD, DOCX.",
            status_code=400,
            error_code="unsupported_file_type",
        )

    size = len(raw_bytes)
    if size == 0:
        raise AppError("Uploaded file is empty.", status_code=400, error_code="empty_file")

    if size > cfg.max_upload_size_bytes:
        raise AppError(
            f"File exceeds maximum allowed size of {cfg.MAX_UPLOAD_SIZE_MB} MB.",
            status_code=413,
            error_code="file_too_large",
        )

    if ext == ".pdf":
        if not raw_bytes.lstrip().startswith(b"%PDF-"):
            raise AppError(
                "File content does not match PDF signature.",
                status_code=400,
                error_code="invalid_file_signature",
            )
        canonical_mime = "application/pdf"
    elif ext == ".docx":
        if not raw_bytes.startswith(b"PK\x03\x04"):
            raise AppError(
                "File content does not match DOCX archive signature.",
                status_code=400,
                error_code="invalid_file_signature",
            )
        _validate_docx_archive(raw_bytes)
        canonical_mime = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    else:
        if b"\x00" in raw_bytes:
            raise AppError(
                "Binary null bytes detected in text/markdown file.",
                status_code=400,
                error_code="invalid_text_file",
            )
        try:
            raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AppError(
                "Text/Markdown file must be valid UTF-8.",
                status_code=400,
                error_code="invalid_encoding",
            ) from exc
        canonical_mime = "text/markdown" if ext == ".md" else "text/plain"

    sha256_hash = hashlib.sha256(raw_bytes).hexdigest()
    return ValidatedUpload(
        safe_filename=safe_name,
        extension=ext,
        mime_type=canonical_mime,
        file_size_bytes=size,
        sha256_hash=sha256_hash,
        raw_bytes=raw_bytes,
    )


def _validate_docx_archive(raw_bytes: bytes) -> None:
    """Verify DOCX structure and guard against ZIP bombs and spoofed header sizes."""
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_DOCX_ENTRIES:
                raise AppError(
                    "DOCX archive contains too many entries.",
                    status_code=400,
                    error_code="archive_limit_exceeded",
                )
            names = {info.filename for info in infos}
            if "word/document.xml" not in names:
                raise AppError(
                    "Invalid DOCX archive: missing word/document.xml.",
                    status_code=400,
                    error_code="invalid_docx",
                )

            declared_uncompressed = sum(max(0, info.file_size) for info in infos)
            if declared_uncompressed > MAX_DOCX_UNCOMPRESSED_BYTES:
                raise AppError(
                    "DOCX archive exceeds uncompressed safety threshold.",
                    status_code=400,
                    error_code="archive_limit_exceeded",
                )

            # Actually stream entries in bounded chunks to defeat lying central-directory headers
            total_actual = 0
            for info in infos:
                if info.is_dir():
                    continue
                with zf.open(info, "r") as member:
                    while True:
                        chunk = member.read(65536)
                        if not chunk:
                            break
                        total_actual += len(chunk)
                        if total_actual > MAX_DOCX_UNCOMPRESSED_BYTES:
                            raise AppError(
                                "DOCX archive exceeded uncompressed safety limit during read.",
                                status_code=400,
                                error_code="archive_limit_exceeded",
                            )
            if len(raw_bytes) > 0 and (total_actual / len(raw_bytes)) > MAX_COMPRESSION_RATIO:
                raise AppError(
                    "DOCX archive compression ratio exceeds safety threshold.",
                    status_code=400,
                    error_code="archive_limit_exceeded",
                )
    except zipfile.BadZipFile as exc:
        raise AppError(
            "Corrupted DOCX archive.", status_code=400, error_code="invalid_docx"
        ) from exc
