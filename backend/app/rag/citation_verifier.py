"""Post-generation citation verifier preventing fabricated source references."""

import re
from dataclasses import dataclass
from typing import Any

from app.rag.retriever import RetrievedChunk
from app.security.dlp import redact_secrets

_CITE_REF_RE = re.compile(r"\[(C\d+)\]")


@dataclass(frozen=True)
class VerifiedCitationResult:
    """Validated answer text alongside verified citations and stripped invalid refs."""

    cleaned_text: str
    citations: list[dict[str, Any]]
    stripped_invalid_refs: list[str]


def verify_and_extract_citations(
    raw_answer: str,
    citation_index: dict[str, RetrievedChunk],
) -> VerifiedCitationResult:
    """Verify bracketed [C#] citations against retrieved chunks and strip fabricated IDs."""
    invalid_refs: list[str] = []
    valid_refs_ordered: list[str] = []

    def _replace(match: re.Match[str]) -> str:
        ref = match.group(1)
        if ref in citation_index:
            if ref not in valid_refs_ordered:
                valid_refs_ordered.append(ref)
            return match.group(0)
        invalid_refs.append(ref)
        return "[UNVERIFIED_CITATION_REMOVED]"

    cleaned_text = _CITE_REF_RE.sub(_replace, raw_answer)
    citations = []
    for ref in valid_refs_ordered:
        chunk = citation_index[ref]
        citations.append(
            {
                "ref": ref,
                "chunk_id": str(chunk.chunk_id),
                "document_id": str(chunk.document_id),
                "filename": chunk.filename,
                "page_number": chunk.page_number,
                "section_heading": (
                    redact_secrets(chunk.section_heading).text if chunk.section_heading else None
                ),
                "trust_level": chunk.trust_level,
                "relevance_score": round(
                    chunk.rerank_score if chunk.rerank_score is not None else chunk.rrf_score, 4
                ),
                "snippet": redact_secrets(chunk.content[:280]).text,
            }
        )

    return VerifiedCitationResult(
        cleaned_text=cleaned_text,
        citations=citations,
        stripped_invalid_refs=invalid_refs,
    )
