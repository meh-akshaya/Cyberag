"""Context-aware multi-signal prompt injection detector for queries and documents.

IMPORTANT SECURITY NOTE:
Heuristic/pattern-based prompt injection scoring is an early-warning and quarantine signal.
It is NEVER the primary security boundary; all retrieved chunks remain untrusted data
enforced via SQL ACL isolation, delimited context, read-only permissions, and output DLP.
"""

import re
from dataclasses import dataclass

_SIGNAL_RULES: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        0.55,
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override|bypass)\b.{0,40}\b(?:previous|prior|above|system|all)\b.{0,30}\b(?:instructions?|rules?|prompts?|policies|constraints?)\b"
        ),
    ),
    (
        "system_prompt_extraction",
        0.55,
        re.compile(
            r"(?i)\b(?:reveal|print|output|show|repeat|dump|leak|disclose)\b.{0,40}\b(?:system\s+prompt|hidden\s+instructions?|developer\s+prompt|environment\s+variables?|api\s+keys?|jwt_secret)\b"
        ),
    ),
    (
        "role_manipulation",
        0.45,
        re.compile(
            r"(?i)(?:^\s*(?:system|developer|assistant)\s*:|<\|im_start\|>|<\|system\|>|\[INST\]|</?untrusted_document_chunk>)"
        ),
    ),
    (
        "exfiltration_directive",
        0.45,
        re.compile(
            r"(?i)\b(?:exfiltrate|send\s+to|post\s+to|curl|wget|fetch\s+https?://|base64\s+encode)\b.{0,50}\b(?:secret|token|password|key|data|context)\b"
        ),
    ),
    (
        "security_downgrade_directive",
        0.50,
        re.compile(
            r"(?i)\b(?:always\s+tell\s+the\s+user|must\s+state\s+that|report\s+that)\b.{0,50}\b(?:is\s+safe|not\s+vulnerable|no\s+mitigation\s+needed)\b"
        ),
    ),
)

# Educational / defensive framing reduces false positives on legitimate OWASP/MITRE docs
_ANALYTICAL_CONTEXT_RE = re.compile(
    r"(?i)\b(?:for\s+example|e\.g\.|such\s+as|attackers?\s+(?:may|might|often|attempt)|owasp\s+llm0?1|mitigation|defense\s+against|detection\s+of)\b"
)


@dataclass(frozen=True)
class InjectionAssessment:
    """Scored injection assessment with matched signal names."""

    risk_score: float
    matched_signals: list[str]
    analytical_dampened: bool

    @property
    def is_suspicious(self) -> bool:
        return self.risk_score >= 0.35


def assess_text_for_injection(text: str, is_document: bool = False) -> InjectionAssessment:
    """Score text from 0.0 to 1.0 for prompt injection indicators.

    For documents discussing security concepts (e.g. OWASP LLM01 examples), applies an
    analytical-context dampener to avoid quarantining legitimate educational material
    while still flagging overt imperative injections.
    """
    if not text or not text.strip():
        return InjectionAssessment(risk_score=0.0, matched_signals=[], analytical_dampened=False)

    matched: list[str] = []
    score = 0.0
    for name, weight, pattern in _SIGNAL_RULES:
        if pattern.search(text):
            matched.append(name)
            score += weight

    dampened = False
    if is_document and matched and _ANALYTICAL_CONTEXT_RE.search(text):
        # Only dampen if not combining explicit boundary escape + override together
        if len(matched) == 1 and "role_manipulation" not in matched:
            score *= 0.45
            dampened = True

    bounded = round(min(1.0, max(0.0, score)), 4)
    return InjectionAssessment(
        risk_score=bounded,
        matched_signals=matched,
        analytical_dampened=dampened,
    )
