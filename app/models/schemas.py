"""
Pydantic models for API request/response validation.
Strict typing ensures malformed data is rejected at the boundary.
"""

from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


# ── Enums ────────────────────────────────────────────────────────

class ScamVerdict(str, Enum):
    """Possible scam detection outcomes."""
    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    SCAM = "SCAM"


class FilterLevel(str, Enum):
    """Which detection layer produced the result."""
    LOCAL = "LOCAL"
    LLM = "LLM"
    FALLBACK = "FALLBACK"


# ── Request Models ───────────────────────────────────────────────

class AnalyzeRequest(BaseModel):
    """REST endpoint request body."""
    session_id: str = Field(
        ...,
        min_length=1,
        max_length=128,
        description="Unique session identifier for the call"
    )
    transcript_chunk: str = Field(
        ...,
        min_length=1,
        max_length=2000,
        description="New chunk of transcribed text to analyze"
    )
    phone_number: Optional[str] = Field(
        None,
        max_length=20,
        description="Caller phone number (optional, for context)"
    )


class WebSocketMessage(BaseModel):
    """WebSocket incoming message format."""
    type: str = Field(..., description="Message type: 'chunk' | 'end_session'")
    session_id: str = Field(..., min_length=1, max_length=128)
    transcript_chunk: Optional[str] = Field(None, max_length=2000)
    phone_number: Optional[str] = Field(None, max_length=20)


# ── Response Models ──────────────────────────────────────────────

class AnalyzeResponse(BaseModel):
    """Structured response from scam analysis."""
    session_id: str
    is_scam: bool
    verdict: ScamVerdict
    reason: str
    confidence: float = Field(
        ge=0.0,
        le=1.0,
        description="Confidence score between 0 and 1"
    )
    filter_level: FilterLevel
    accumulated_transcript_length: int

    class Config:
        json_schema_extra = {
            "example": {
                "session_id": "call_abc123",
                "is_scam": True,
                "verdict": "SCAM",
                "reason": "Caller pressuring for OTP and bank details",
                "confidence": 0.92,
                "filter_level": "LLM",
                "accumulated_transcript_length": 256,
            }
        }


class HealthResponse(BaseModel):
    """Health check response."""
    status: str = "ok"
    version: str = "1.0.0"
    active_sessions: int = 0
