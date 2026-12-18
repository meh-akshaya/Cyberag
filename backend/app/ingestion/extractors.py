"""Text extraction for PDF, DOCX, Markdown, and plain text documents."""

import io
from dataclasses import dataclass

import docx
import fitz  # type: ignore[import-untyped]

from app.core.config import Settings, get_settings
from app.core.exceptions import AppError


@dataclass(frozen=True)
class ExtractedPage:
    """Extracted text segment tied to a physical page number when available."""

    page_number: int | None
    text: str


@dataclass(frozen=True)
class ExtractionResult:
    """Full extracted document pages and total page count."""

    pages: list[ExtractedPage]
    page_count: int | None


def extract_text_from_bytes(
    extension: str,
    raw_bytes: bytes,
    settings: Settings | None = None,
) -> ExtractionResult:
    """Dispatch extraction by validated extension with strict resource caps."""
    cfg = settings or get_settings()

    if extension == ".pdf":
        return _extract_pdf(
            raw_bytes,
            max_pages=cfg.MAX_PDF_PAGES,
            max_chars=cfg.MAX_EXTRACTED_TEXT_CHARS,
        )
    if extension == ".docx":
        return _extract_docx(raw_bytes, max_chars=cfg.MAX_EXTRACTED_TEXT_CHARS)
    if extension in (".txt", ".md"):
        text = raw_bytes.decode("utf-8")
        if len(text) > cfg.MAX_EXTRACTED_TEXT_CHARS:
            raise AppError(
                "Document text exceeds maximum allowed character limit.",
                status_code=400,
                error_code="extracted_text_limit_exceeded",
            )
        return ExtractionResult(pages=[ExtractedPage(page_number=None, text=text)], page_count=None)

    raise AppError(f"Unsupported extension for extraction: {extension}", status_code=400)


def _extract_pdf(raw_bytes: bytes, max_pages: int, max_chars: int) -> ExtractionResult:
    try:
        doc = fitz.open(stream=raw_bytes, filetype="pdf")
    except Exception as exc:
        raise AppError("Failed to parse PDF document.", status_code=400) from exc

    try:
        if doc.is_encrypted:
            raise AppError(
                "Encrypted or password-protected PDFs are not supported.",
                status_code=400,
                error_code="encrypted_pdf_unsupported",
            )
        total_pages = doc.page_count
        if total_pages > max_pages:
            raise AppError(
                f"PDF has {total_pages} pages, exceeding limit of {max_pages}.",
                status_code=400,
                error_code="pdf_page_limit_exceeded",
            )
        pages: list[ExtractedPage] = []
        total_chars = 0
        for idx in range(total_pages):
            page = doc.load_page(idx)
            page_text = page.get_text("text") or ""
            total_chars += len(page_text)
            if total_chars > max_chars:
                raise AppError(
                    "Extracted PDF text exceeds maximum allowed character limit.",
                    status_code=400,
                    error_code="extracted_text_limit_exceeded",
                )
            if page_text.strip():
                pages.append(ExtractedPage(page_number=idx + 1, text=page_text))
        return ExtractionResult(pages=pages, page_count=total_pages)
    finally:
        doc.close()


def _extract_docx(raw_bytes: bytes, max_chars: int) -> ExtractionResult:
    try:
        document = docx.Document(io.BytesIO(raw_bytes))
    except Exception as exc:
        raise AppError("Failed to parse DOCX document.", status_code=400) from exc

    lines: list[str] = []
    total_chars = 0
    for para in document.paragraphs:
        text = para.text.strip()
        if not text:
            continue
        style_name = (para.style.name or "").lower() if para.style else ""
        line = f"## {text}" if "heading" in style_name else text
        total_chars += len(line)
        if total_chars > max_chars:
            raise AppError(
                "Extracted DOCX text exceeds maximum allowed character limit.",
                status_code=400,
                error_code="extracted_text_limit_exceeded",
            )
        lines.append(line)

    for table in document.tables:
        for row in table.rows:
            row_cells = [cell.text.strip() for cell in row.cells if cell.text.strip()]
            if row_cells:
                row_line = " | ".join(row_cells)
                total_chars += len(row_line)
                if total_chars > max_chars:
                    raise AppError(
                        "Extracted DOCX text exceeds maximum allowed character limit.",
                        status_code=400,
                        error_code="extracted_text_limit_exceeded",
                    )
                lines.append(row_line)

    joined = "\n\n".join(lines)
    return ExtractionResult(pages=[ExtractedPage(page_number=None, text=joined)], page_count=None)
