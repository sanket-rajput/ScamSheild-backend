"""
REST API Router — /analyze endpoint

Handles synchronous (request-response) scam analysis.
Used as fallback when WebSocket is unavailable.
"""

from __future__ import annotations

import structlog
from fastapi import APIRouter, HTTPException, Request

from app.models.schemas import AnalyzeRequest, AnalyzeResponse
from app.services.analyzer import analyze_chunk

logger = structlog.get_logger(__name__)

router = APIRouter(tags=["analysis"])


@router.post(
    "/analyze",
    response_model=AnalyzeResponse,
    summary="Analyze transcript chunk for scam content",
    description=(
        "Accepts a transcript chunk, accumulates it in the session context, "
        "and returns a scam analysis result. Uses local filter first, "
        "escalates to LLM only if suspicious."
    ),
)
async def analyze_transcript(
    body: AnalyzeRequest,
) -> AnalyzeResponse:
    """
    POST /analyze
    
    Accepts a transcript chunk and returns scam analysis.
    Rate limiting is applied at the application level via SlowAPI middleware.
    """
    try:
        result = await analyze_chunk(
            session_id=body.session_id,
            transcript_chunk=body.transcript_chunk,
            phone_number=body.phone_number,
        )
        return result
    except Exception as e:
        logger.error("analyze_endpoint_error", error=str(e))
        raise HTTPException(
            status_code=500,
            detail="Internal analysis error. Please try again.",
        )
