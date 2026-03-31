"""
LLM Service — Level 2 (Cloud) Scam Detection

Implements a multi-provider LLM router with:
- Groq as primary (fastest inference, ~200ms)
- OpenRouter as fallback (5-key rotation for rate limit resilience)
- Retry logic with exponential backoff
- Strict prompt engineering for deterministic output
- Safe response parsing with fallback handling
"""

from __future__ import annotations

import asyncio
import re
import time
from typing import Optional, Tuple

import httpx
import structlog
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

from app.config import get_settings

logger = structlog.get_logger(__name__)

# ── Scam Detection Prompt ────────────────────────────────────────

SCAM_DETECTION_PROMPT = """You are a scam detection system. Your ONLY job is to analyze phone conversations and detect scams.

Analyze the following phone conversation transcript and determine if it is a scam call.

Look for these scam indicators:
- Requests for OTP, PIN, password, CVV, or bank details
- Urgency or pressure tactics ("act now", "your account will be blocked")
- Impersonation of officials (bank officer, police, government)
- Requests for remote access (AnyDesk, TeamViewer)
- Requests to transfer money or buy gift cards
- Threats of legal action or arrest
- Too-good-to-be-true offers (lottery, prizes, guaranteed returns)
- KYC/verification scams
- Digital arrest scams

Respond ONLY in this EXACT format (no other text):

SCAM: YES or NO
REASON: <one short line explaining why>

Conversation:
{transcript}"""


class LLMService:
    """
    Multi-provider LLM router for scam detection.
    
    Architecture decisions:
    - Groq first: Fastest LLM inference (Groq's LPU gives ~200ms latency)
    - OpenRouter fallback: Multiple keys to handle rate limits
    - Key rotation: Round-robin across OpenRouter keys
    - Strict timeout: Fail fast, don't block the user
    - Deterministic prompt: Forces YES/NO + REASON format
    """

    def __init__(self) -> None:
        self._settings = get_settings()
        self._or_key_index = 0  # Round-robin index for OpenRouter keys
        self._client: Optional[httpx.AsyncClient] = None

    async def _get_client(self) -> httpx.AsyncClient:
        """Lazy-init async HTTP client (connection pooling)."""
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(
                    connect=3.0,
                    read=10.0,
                    write=3.0,
                    pool=5.0,
                ),
                limits=httpx.Limits(
                    max_connections=20,
                    max_keepalive_connections=10,
                ),
            )
        return self._client

    async def analyze_transcript(
        self, transcript: str
    ) -> Tuple[bool, str, float]:
        """
        Analyze a transcript for scam content using LLM.
        
        Returns:
            Tuple of (is_scam: bool, reason: str, confidence: float)
        """
        prompt = SCAM_DETECTION_PROMPT.format(transcript=transcript)

        # Try Groq first
        try:
            response_text = await self._call_groq(prompt)
            is_scam, reason = self._parse_response(response_text)
            confidence = 0.9 if is_scam else 0.85
            logger.info("llm_analysis_complete", provider="groq", is_scam=is_scam)
            return is_scam, reason, confidence
        except Exception as e:
            logger.warning("groq_failed", error=str(e))

        # Try OpenRouter fallback
        try:
            response_text = await self._call_openrouter(prompt)
            is_scam, reason = self._parse_response(response_text)
            confidence = 0.85 if is_scam else 0.80
            logger.info("llm_analysis_complete", provider="openrouter", is_scam=is_scam)
            return is_scam, reason, confidence
        except Exception as e:
            logger.error("openrouter_failed", error=str(e))

        # All LLMs failed — return safe default with low confidence
        logger.error("all_llm_providers_failed")
        return False, "Analysis unavailable — defaulting to safe", 0.3

    @retry(
        stop=stop_after_attempt(2),
        wait=wait_exponential(multiplier=0.5, min=0.5, max=2),
        retry=retry_if_exception_type((httpx.TimeoutException, httpx.HTTPStatusError)),
    )
    async def _call_groq(self, prompt: str) -> str:
        """Call Groq API with retry logic."""
        if not self._settings.groq_api_key:
            raise ValueError("Groq API key not configured")

        client = await self._get_client()
        start = time.monotonic()

        response = await client.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {self._settings.groq_api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": self._settings.groq_model,
                "messages": [
                    {"role": "system", "content": "You are a scam detection system. Respond ONLY in the exact format specified."},
                    {"role": "user", "content": prompt},
                ],
                "temperature": 0.1,  # Low temperature for deterministic output
                "max_tokens": 100,   # Short response expected
                "top_p": 0.9,
            },
            timeout=self._settings.groq_timeout,
        )
        response.raise_for_status()

        elapsed = time.monotonic() - start
        logger.info("groq_call_completed", elapsed_ms=round(elapsed * 1000))

        data = response.json()
        return data["choices"][0]["message"]["content"].strip()

    async def _call_openrouter(self, prompt: str) -> str:
        """Call OpenRouter API with key rotation."""
        keys = self._settings.openrouter_api_keys
        if not keys:
            raise ValueError("No OpenRouter API keys configured")

        # Try each key in rotation
        last_error: Optional[Exception] = None
        for attempt in range(len(keys)):
            key_index = (self._or_key_index + attempt) % len(keys)
            api_key = keys[key_index]

            try:
                result = await self._call_openrouter_with_key(prompt, api_key)
                # Update rotation index for next call
                self._or_key_index = (key_index + 1) % len(keys)
                return result
            except Exception as e:
                last_error = e
                logger.warning(
                    "openrouter_key_failed",
                    key_index=key_index,
                    error=str(e),
                )
                continue

        raise last_error or RuntimeError("All OpenRouter keys exhausted")

    async def _call_openrouter_with_key(self, prompt: str, api_key: str) -> str:
        """Call OpenRouter with a specific API key."""
        client = await self._get_client()
        start = time.monotonic()

        response = await client.post(
            "https://openrouter.ai/api/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
                "HTTP-Referer": "https://scamshield.app",
                "X-Title": "ScamShield",
            },
            json={
                "model": self._settings.openrouter_model,
                "messages": [
                    {"role": "system", "content": "You are a scam detection system. Respond ONLY in the exact format specified."},
                    {"role": "user", "content": prompt},
                ],
                "temperature": 0.1,
                "max_tokens": 100,
                "top_p": 0.9,
            },
            timeout=self._settings.openrouter_timeout,
        )
        response.raise_for_status()

        elapsed = time.monotonic() - start
        logger.info("openrouter_call_completed", elapsed_ms=round(elapsed * 1000))

        data = response.json()
        return data["choices"][0]["message"]["content"].strip()

    @staticmethod
    def _parse_response(response_text: str) -> Tuple[bool, str]:
        """
        Parse LLM response into structured (is_scam, reason).
        
        Handles:
        - Standard format: "SCAM: YES\nREASON: ..."
        - Variations in whitespace and casing
        - Malformed outputs (defaults to safe)
        """
        if not response_text:
            return False, "Empty LLM response"

        text = response_text.strip()

        # Try parsing standard format
        scam_match = re.search(
            r"SCAM\s*:\s*(YES|NO)",
            text,
            re.IGNORECASE,
        )
        reason_match = re.search(
            r"REASON\s*:\s*(.+?)(?:\n|$)",
            text,
            re.IGNORECASE,
        )

        if scam_match:
            is_scam = scam_match.group(1).upper() == "YES"
            reason = reason_match.group(1).strip() if reason_match else "No reason provided"
            return is_scam, reason

        # Fallback: look for YES/NO anywhere in the text
        if "YES" in text.upper():
            logger.warning("llm_response_malformed_fallback", raw=text[:200])
            return True, text[:100]
        
        logger.warning("llm_response_unparseable", raw=text[:200])
        return False, "Could not determine — defaulting to safe"

    async def close(self) -> None:
        """Cleanup HTTP client."""
        if self._client and not self._client.is_closed:
            await self._client.aclose()


# Module-level singleton
llm_service = LLMService()
