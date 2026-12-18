"""Heading-aware, page-preserving text chunker for cybersecurity documents."""

import re
from dataclasses import dataclass

from app.ingestion.extractors import ExtractedPage
from app.ingestion.normalizer import normalize_extracted_text

_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+)$")
_NUMBERED_SECTION_RE = re.compile(r"^(\d+(?:\.\d+)*)\s+([A-Z][^\n]{2,90})$")


@dataclass(frozen=True)
class ChunkCandidate:
    """Normalized chunk ready for embedding and DB persistence."""

    chunk_index: int
    page_number: int | None
    section_heading: str | None
    content: str
    token_count: int


def estimate_tokens(text: str) -> int:
    """Lightweight deterministic token estimator (~4 chars/token)."""
    return max(1, (len(text) + 3) // 4)


def _detect_heading(line: str) -> str | None:
    stripped = line.strip()
    m = _HEADING_RE.match(stripped)
    if m:
        return m.group(2).strip()[:200]
    m2 = _NUMBERED_SECTION_RE.match(stripped)
    if m2 and len(stripped) < 100 and not stripped.endswith("."):
        return stripped[:200]
    return None


def _emit_buffer_chunks(
    buffer: list[str],
    page_number: int | None,
    heading: str | None,
    next_index: int,
    chunk_size_chars: int,
    overlap_chars: int,
    out_chunks: list[ChunkCandidate],
) -> tuple[int, list[str], int]:
    """Emit ChunkCandidate objects from buffer and return (next_index, overlap_buf, overlap_len)."""
    if not buffer:
        return next_index, [], 0

    combined = "\n\n".join(buffer).strip()
    if not combined:
        return next_index, [], 0

    if len(combined) <= chunk_size_chars:
        out_chunks.append(
            ChunkCandidate(
                chunk_index=next_index,
                page_number=page_number,
                section_heading=heading,
                content=combined,
                token_count=estimate_tokens(combined),
            )
        )
        next_index += 1
    else:
        for piece in _split_oversized(combined, chunk_size_chars, overlap_chars):
            out_chunks.append(
                ChunkCandidate(
                    chunk_index=next_index,
                    page_number=page_number,
                    section_heading=heading,
                    content=piece,
                    token_count=estimate_tokens(piece),
                )
            )
            next_index += 1

    if overlap_chars > 0 and len(combined) > overlap_chars:
        tail = combined[-overlap_chars:].lstrip()
        if tail:
            return next_index, [tail], len(tail)
    return next_index, [], 0


def chunk_pages(
    pages: list[ExtractedPage],
    chunk_size_chars: int = 1200,
    overlap_chars: int = 200,
) -> list[ChunkCandidate]:
    """Split normalized pages into heading-aware chunks with configurable overlap.

    Preserves physical page_number and the most recently observed section_heading.
    """
    chunks: list[ChunkCandidate] = []
    current_heading: str | None = None
    chunk_index = 0

    for page in pages:
        clean_text = normalize_extracted_text(page.text)
        if not clean_text:
            continue

        paragraphs = [p.strip() for p in clean_text.split("\n\n") if p.strip()]
        buffer: list[str] = []
        buffer_len = 0
        buffer_heading = current_heading

        for para in paragraphs:
            first_line = para.splitlines()[0]
            detected = _detect_heading(first_line)
            if detected:
                if buffer and buffer_len >= chunk_size_chars // 3:
                    chunk_index, _, _ = _emit_buffer_chunks(
                        buffer=buffer,
                        page_number=page.page_number,
                        heading=buffer_heading,
                        next_index=chunk_index,
                        chunk_size_chars=chunk_size_chars,
                        overlap_chars=overlap_chars,
                        out_chunks=chunks,
                    )
                    buffer = []
                    buffer_len = 0
                current_heading = detected
                if not buffer:
                    buffer_heading = current_heading

            added_len = len(para) + (2 if buffer else 0)
            if buffer and (buffer_len + added_len) > chunk_size_chars:
                chunk_index, buffer, buffer_len = _emit_buffer_chunks(
                    buffer=buffer,
                    page_number=page.page_number,
                    heading=buffer_heading,
                    next_index=chunk_index,
                    chunk_size_chars=chunk_size_chars,
                    overlap_chars=overlap_chars,
                    out_chunks=chunks,
                )
                buffer_heading = current_heading

            buffer.append(para)
            buffer_len += len(para) + 2

        chunk_index, _, _ = _emit_buffer_chunks(
            buffer=buffer,
            page_number=page.page_number,
            heading=buffer_heading,
            next_index=chunk_index,
            chunk_size_chars=chunk_size_chars,
            overlap_chars=overlap_chars,
            out_chunks=chunks,
        )

    return chunks


def _split_oversized(text: str, chunk_size: int, overlap: int) -> list[str]:
    """Sliding window splitter respecting word boundaries for oversized paragraphs."""
    parts: list[str] = []
    start = 0
    step = max(1, chunk_size - overlap)
    text_len = len(text)
    while start < text_len:
        end = min(text_len, start + chunk_size)
        if end < text_len:
            space_idx = text.rfind(" ", start + step // 2, end)
            if space_idx > start:
                end = space_idx
        segment = text[start:end].strip()
        if segment:
            parts.append(segment)
        if end >= text_len:
            break
        start = max(start + 1, end - overlap)
    return parts
