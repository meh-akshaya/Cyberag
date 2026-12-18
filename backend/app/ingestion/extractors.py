"""Text extraction for PDF, DOCX, Markdown, and plain text documents."""

import io
from dataclasses import dataclass

import docx
import fitz  # PyMuPDF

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
    """Dispatch extraction by validated extension."""
    cfg = settings or get_settings()

    if extension == ".pdf":
        return _extract_pdf(raw_bytes, max_pages=cfg.MAX_PDF_PAGES)
    if extension == ".docx":
        return _extract_docx(raw_bytes)
    if extension in (".txt", ".md"):
        text = raw_bytes.decode("utf-8")
        return ExtractionResult(pages=[ExtractedPage(page_number=None, text=text)], page_count=None)

    raise AppError(f"Unsupported extension for extraction: {extension}", status_code=400)


def _extract_pdf(raw_bytes: bytes, max_pages: int) -> ExtractionResult:
    try:
        doc = fitz.open(stream=raw_bytes, filetype="pdf")
    except Exception as exc:
        raise AppError("Failed to parse PDF document.", status_code=400) from exc

    try:
        total_pages = doc.page_count
        if total_pages > max_pages:
            raise AppError(
                f"PDF has {total_pages} pages, exceeding limit of {max_pages}.",
                status_code=400,
                error_code="pdf_page_limit_exceeded",
            )
        pages: list[ExtractedPage] = []
        for idx in range(total_pages):
            page = doc.load_page(idx)
            page_text = page.get_text("text") or ""
            if page_text.strip():
                pages.append(ExtractedPage(page_number=idx + 1, text=page_text))
        return ExtractionResult(pages=pages, page_count=total_pages)
    finally:
        doc.close()


def _extract_docx(raw_bytes: bytes) -> ExtractionResult:
    try:
        document = docx.Document(io.BytesIO(raw_bytes))
    except Exception as exc:
        raise AppError("Failed to parse DOCX document.", status_code=400) from exc

    lines: list[str] = []
    for para in document.paragraphs:
        text = para.text.strip()
        if not text:
            continue
        style_name = (para.style.name or "").lower() if para.style else ""
        if "heading" in style_name:
            lines.append(f"## {text}")
        else:
            lines.append(text)

    for table in document.tables:
        for row in table.rows:
            row_cells = [cell.text.strip() for cell in row.cells if cell.text.strip()]
            if row_cells:
                lines.append(" | ".join(row_cells))

    joined = "\n\n".join(lines)
    return ExtractionResult(pages=[ExtractedPage(page_number=None, text=joined)], page_count=None)
