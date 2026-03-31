"""
ScamShield Backend Configuration
Centralized settings using pydantic-settings for type-safe env var loading.
"""

from __future__ import annotations

from functools import lru_cache
from typing import List, Optional

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── Server ───────────────────────────────────────────────
    host: str = "0.0.0.0"
    port: int = 8000
    debug: bool = False

    # ── Groq (Primary LLM) ──────────────────────────────────
    groq_api_key: str = ""
    groq_model: str = "llama-3.3-70b-versatile"
    groq_timeout: int = 5

    # ── OpenRouter (Fallback LLM) ────────────────────────────
    openrouter_api_key_1: str = ""
    openrouter_api_key_2: str = ""
    openrouter_api_key_3: str = ""
    openrouter_api_key_4: str = ""
    openrouter_api_key_5: str = ""
    openrouter_model: str = "meta-llama/llama-3.3-70b-instruct"
    openrouter_timeout: int = 8

    # ── Rate Limiting ────────────────────────────────────────
    rate_limit: str = "60/minute"

    # ── Session ──────────────────────────────────────────────
    session_ttl_seconds: int = 600
    max_transcript_length: int = 5000

    # ── Security ─────────────────────────────────────────────
    allowed_origins: str = "*"

    @property
    def openrouter_api_keys(self) -> List[str]:
        """Return all non-empty OpenRouter API keys for rotation."""
        keys = [
            self.openrouter_api_key_1,
            self.openrouter_api_key_2,
            self.openrouter_api_key_3,
            self.openrouter_api_key_4,
            self.openrouter_api_key_5,
        ]
        return [k for k in keys if k]

    @property
    def cors_origins(self) -> List[str]:
        """Parse allowed origins into a list."""
        if self.allowed_origins == "*":
            return ["*"]
        return [o.strip() for o in self.allowed_origins.split(",")]


@lru_cache
def get_settings() -> Settings:
    """Cached settings singleton."""
    return Settings()
