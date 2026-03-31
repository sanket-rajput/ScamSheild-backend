"""
Local Scam Filter — Level 1 (Offline) Detection

Uses keyword matching and heuristic scoring to quickly flag suspicious
transcripts WITHOUT any network call. This saves ~70% of LLM API costs
by only escalating ambiguous cases to the cloud.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple

import structlog

logger = structlog.get_logger(__name__)


@dataclass
class FilterResult:
    """Result from the local keyword/heuristic filter."""
    score: int
    matched_keywords: List[str]
    is_suspicious: bool
    is_definite_scam: bool
    reason: str


# ── Keyword Database ─────────────────────────────────────────────

# Keywords are scored by severity.
# Score thresholds: ≥5 = SUSPICIOUS (send to LLM), ≥8 = SCAM (skip LLM)

HIGH_RISK_KEYWORDS: Dict[str, int] = {
    "otp": 3,
    "one time password": 3,
    "kyc": 3,
    "kyc verification": 3,
    "verify your account": 3,
    "bank officer": 3,
    "block your account": 3,
    "suspend your account": 3,
    "account will be blocked": 3,
    "account suspended": 3,
    "rbi officer": 3,
    "police case": 3,
    "arrest warrant": 3,
    "money laundering": 3,
    "customs department": 3,
    "narcotics": 3,
    "digital arrest": 4,
    "share your screen": 3,
    "install anydesk": 4,
    "install teamviewer": 4,
    "remote access": 3,
}

MEDIUM_RISK_KEYWORDS: Dict[str, int] = {
    "urgent": 2,
    "immediately": 2,
    "lottery": 2,
    "refund": 2,
    "prize": 2,
    "lucky winner": 2,
    "won a prize": 2,
    "insurance claim": 2,
    "cashback": 2,
    "credit card blocked": 2,
    "debit card blocked": 2,
    "unauthorized transaction": 2,
    "suspicious activity": 2,
    "do not tell anyone": 2,
    "confidential": 2,
    "government scheme": 2,
    "free money": 2,
}

LOW_RISK_KEYWORDS: Dict[str, int] = {
    "click link": 1,
    "transfer money": 1,
    "payment": 1,
    "deadline": 1,
    "limited time": 1,
    "act now": 1,
    "wire transfer": 1,
    "gift card": 1,
    "bitcoin": 1,
    "cryptocurrency": 1,
    "investment opportunity": 1,
    "guaranteed returns": 1,
    "double your money": 1,
}

# Combine all keywords
ALL_KEYWORDS: Dict[str, int] = {
    **HIGH_RISK_KEYWORDS,
    **MEDIUM_RISK_KEYWORDS,
    **LOW_RISK_KEYWORDS,
}

# Heuristic patterns (regex-based)
SCAM_PATTERNS: List[Tuple[str, int, str]] = [
    # (pattern, score, description)
    (r"do\s*not\s*(hang\s*up|disconnect|cut\s*the\s*call)", 3, "Pressure to stay on call"),
    (r"(share|tell|give)\s*(me\s*)?(your\s*)?(otp|pin|password|cvv)", 4, "Asking for credentials"),
    (r"transfer\s*(rs\.?|₹|inr)?\s*\d+", 3, "Asking to transfer money"),
    (r"(police|court|legal)\s*(action|case|notice)", 2, "Legal threats"),
    (r"within\s*\d+\s*(hour|minute|hr|min)", 2, "Time pressure"),
    (r"(aadhar|aadhaar|pan)\s*(card)?\s*(number|no\.?)", 2, "Asking for ID documents"),
]

# Thresholds
SUSPICIOUS_THRESHOLD = 5
SCAM_THRESHOLD = 8


class LocalScamFilter:
    """
    Stateless keyword + heuristic scam filter.
    
    Design decisions:
    - Case-insensitive matching for robustness against transcription variations
    - Regex patterns for flexible phrase matching (handles speech-to-text artifacts)
    - Scored system instead of boolean — allows nuanced decisions
    - High threshold for auto-SCAM to minimize false positives
    """

    def analyze(self, transcript: str) -> FilterResult:
        """
        Analyze a transcript chunk for scam indicators.
        
        Args:
            transcript: The accumulated transcript text to analyze.
            
        Returns:
            FilterResult with score, matched keywords, and verdict.
        """
        if not transcript or not transcript.strip():
            return FilterResult(
                score=0,
                matched_keywords=[],
                is_suspicious=False,
                is_definite_scam=False,
                reason="Empty transcript",
            )

        text_lower = transcript.lower()
        total_score = 0
        matched: List[str] = []

        # ── Keyword matching ─────────────────────────────────
        for keyword, score in ALL_KEYWORDS.items():
            if keyword in text_lower:
                total_score += score
                matched.append(keyword)

        # ── Regex pattern matching ───────────────────────────
        for pattern, score, description in SCAM_PATTERNS:
            if re.search(pattern, text_lower):
                total_score += score
                matched.append(f"[pattern: {description}]")

        # ── Determine verdict ────────────────────────────────
        is_suspicious = total_score >= SUSPICIOUS_THRESHOLD
        is_definite_scam = total_score >= SCAM_THRESHOLD

        if is_definite_scam:
            reason = f"HIGH RISK: Multiple scam indicators detected ({', '.join(matched[:3])})"
        elif is_suspicious:
            reason = f"Suspicious keywords detected: {', '.join(matched[:3])}"
        else:
            reason = "No significant scam indicators found"

        result = FilterResult(
            score=total_score,
            matched_keywords=matched,
            is_suspicious=is_suspicious,
            is_definite_scam=is_definite_scam,
            reason=reason,
        )

        logger.info(
            "local_filter_result",
            score=total_score,
            matched_count=len(matched),
            is_suspicious=is_suspicious,
            is_definite_scam=is_definite_scam,
        )

        return result


# Module-level singleton
scam_filter = LocalScamFilter()
