"""
Analysis Orchestrator — Coordinates the full scam detection pipeline.

Flow:
1. Accumulate transcript chunk into session
2. Run local keyword filter (Level 1)
3. If suspicious → escalate to LLM (Level 2)
4. If definite scam from keywords → skip LLM, return immediately
5. If clean → return SAFE without LLM call
"""

from __future__ import annotations

from typing import Optional

import structlog

from app.models.schemas import AnalyzeResponse, FilterLevel, ScamVerdict
from app.services.llm_service import llm_service
from app.services.scam_filter import scam_filter
from app.services.session_manager import session_manager

logger = structlog.get_logger(__name__)


async def analyze_chunk(
    session_id: str,
    transcript_chunk: str,
    phone_number: Optional[str] = None,
) -> AnalyzeResponse:
    """
    Full analysis pipeline for a single transcript chunk.
    
    This is the main orchestrator that coordinates:
    - Session management (accumulate context)
    - Local filter (fast, offline)
    - LLM analysis (accurate, cloud)
    
    Returns a structured AnalyzeResponse.
    """
    # ── Step 1: Accumulate transcript ────────────────────────
    session = await session_manager.get_or_create(session_id, phone_number)
    accumulated = await session_manager.append_chunk(session_id, transcript_chunk)

    logger.info(
        "analyzing_chunk",
        session_id=session_id,
        chunk_length=len(transcript_chunk),
        total_length=len(accumulated),
        chunk_number=session.chunk_count,
    )

    # ── Step 2: Local keyword filter (Level 1) ───────────────
    filter_result = scam_filter.analyze(accumulated)

    # ── Step 3a: Definite scam from keywords → skip LLM ─────
    if filter_result.is_definite_scam:
        logger.warning(
            "definite_scam_local",
            session_id=session_id,
            score=filter_result.score,
        )
        await session_manager.update_verdict(session_id, "SCAM", filter_result.reason)
        return AnalyzeResponse(
            session_id=session_id,
            is_scam=True,
            verdict=ScamVerdict.SCAM,
            reason=filter_result.reason,
            confidence=0.95,
            filter_level=FilterLevel.LOCAL,
            accumulated_transcript_length=len(accumulated),
        )

    # ── Step 3b: Not suspicious → return SAFE ────────────────
    if not filter_result.is_suspicious:
        await session_manager.update_verdict(session_id, "SAFE", filter_result.reason)
        return AnalyzeResponse(
            session_id=session_id,
            is_scam=False,
            verdict=ScamVerdict.SAFE,
            reason=filter_result.reason,
            confidence=0.7,
            filter_level=FilterLevel.LOCAL,
            accumulated_transcript_length=len(accumulated),
        )

    # ── Step 4: Suspicious → escalate to LLM (Level 2) ──────
    logger.info(
        "escalating_to_llm",
        session_id=session_id,
        local_score=filter_result.score,
    )

    try:
        is_scam, reason, confidence = await llm_service.analyze_transcript(accumulated)
        verdict = ScamVerdict.SCAM if is_scam else ScamVerdict.SAFE
        filter_level = FilterLevel.LLM

        # If local says suspicious but LLM says safe, mark as SUSPICIOUS (not fully safe)
        if not is_scam and filter_result.is_suspicious:
            verdict = ScamVerdict.SUSPICIOUS
            confidence = max(confidence, 0.6)

    except Exception as e:
        logger.error("llm_analysis_failed", error=str(e))
        # Fallback: use local filter result
        verdict = ScamVerdict.SUSPICIOUS
        reason = filter_result.reason
        confidence = 0.5
        is_scam = False
        filter_level = FilterLevel.FALLBACK

    await session_manager.update_verdict(session_id, verdict.value, reason)

    return AnalyzeResponse(
        session_id=session_id,
        is_scam=is_scam,
        verdict=verdict,
        reason=reason,
        confidence=confidence,
        filter_level=filter_level,
        accumulated_transcript_length=len(accumulated),
    )
