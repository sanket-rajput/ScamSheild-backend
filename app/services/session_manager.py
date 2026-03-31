"""
Session Manager — In-Memory Call Session State

Manages per-call sessions with:
- Accumulated transcript context
- TTL-based auto-expiry (prevents memory leaks)
- Thread-safe operations via asyncio locks
- Bounded transcript length (prevents abuse)
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Dict, Optional

import structlog

from app.config import get_settings

logger = structlog.get_logger(__name__)


@dataclass
class CallSession:
    """Represents a single call analysis session."""
    session_id: str
    transcript: str = ""
    phone_number: Optional[str] = None
    created_at: float = field(default_factory=time.time)
    last_updated: float = field(default_factory=time.time)
    chunk_count: int = 0
    last_verdict: str = "SAFE"
    last_reason: str = ""

    @property
    def is_expired(self) -> bool:
        """Check if session has exceeded TTL."""
        ttl = get_settings().session_ttl_seconds
        return (time.time() - self.last_updated) > ttl

    def append_chunk(self, chunk: str) -> str:
        """
        Append a new transcript chunk, enforcing max length.
        
        Returns the accumulated transcript.
        """
        max_len = get_settings().max_transcript_length
        self.transcript += " " + chunk.strip()
        
        # Trim from the beginning if too long (keep recent context)
        if len(self.transcript) > max_len:
            self.transcript = self.transcript[-max_len:]
        
        self.last_updated = time.time()
        self.chunk_count += 1
        return self.transcript


class SessionManager:
    """
    Manages active call sessions in memory.
    
    Design decisions:
    - In-memory only: No persistent storage for privacy
    - TTL-based expiry: Prevents memory leaks from abandoned sessions
    - Background cleanup task: Periodic sweep of expired sessions
    - Lock per operation: Thread-safe without global lock contention
    """

    def __init__(self) -> None:
        self._sessions: Dict[str, CallSession] = {}
        self._lock = asyncio.Lock()
        self._cleanup_task: Optional[asyncio.Task] = None

    async def start(self) -> None:
        """Start background cleanup task."""
        self._cleanup_task = asyncio.create_task(self._cleanup_loop())
        logger.info("session_manager_started")

    async def stop(self) -> None:
        """Stop background cleanup and clear all sessions."""
        if self._cleanup_task:
            self._cleanup_task.cancel()
            try:
                await self._cleanup_task
            except asyncio.CancelledError:
                pass
        self._sessions.clear()
        logger.info("session_manager_stopped")

    async def get_or_create(
        self, session_id: str, phone_number: Optional[str] = None
    ) -> CallSession:
        """Get existing session or create a new one."""
        async with self._lock:
            if session_id not in self._sessions:
                self._sessions[session_id] = CallSession(
                    session_id=session_id,
                    phone_number=phone_number,
                )
                logger.info("session_created", session_id=session_id)
            return self._sessions[session_id]

    async def append_chunk(self, session_id: str, chunk: str) -> str:
        """Append a transcript chunk to a session. Returns accumulated transcript."""
        async with self._lock:
            session = self._sessions.get(session_id)
            if not session:
                session = CallSession(session_id=session_id)
                self._sessions[session_id] = session
            return session.append_chunk(chunk)

    async def update_verdict(
        self, session_id: str, verdict: str, reason: str
    ) -> None:
        """Update the last known verdict for a session."""
        async with self._lock:
            session = self._sessions.get(session_id)
            if session:
                session.last_verdict = verdict
                session.last_reason = reason

    async def end_session(self, session_id: str) -> None:
        """End and remove a session (data is deleted permanently)."""
        async with self._lock:
            if session_id in self._sessions:
                del self._sessions[session_id]
                logger.info("session_ended", session_id=session_id)

    @property
    def active_count(self) -> int:
        """Number of active sessions."""
        return len(self._sessions)

    async def _cleanup_loop(self) -> None:
        """Background task to clean up expired sessions every 60 seconds."""
        while True:
            try:
                await asyncio.sleep(60)
                await self._cleanup_expired()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error("cleanup_error", error=str(e))

    async def _cleanup_expired(self) -> None:
        """Remove all expired sessions."""
        async with self._lock:
            expired = [
                sid for sid, session in self._sessions.items()
                if session.is_expired
            ]
            for sid in expired:
                del self._sessions[sid]
            if expired:
                logger.info("sessions_expired", count=len(expired))


# Module-level singleton
session_manager = SessionManager()
