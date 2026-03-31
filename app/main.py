"""
ScamShield — FastAPI Application Entry Point

Configures the application with:
- CORS middleware
- Rate limiting
- Structured logging
- Lifespan management (startup/shutdown)
- Health check endpoint
"""

from __future__ import annotations

from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from app.config import get_settings
from app.models.schemas import HealthResponse
from app.routers import analyze, stream
from app.services.llm_service import llm_service
from app.services.session_manager import session_manager

# ── Structured Logging Setup ────────────────────────────────────

structlog.configure(
    processors=[
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.StackInfoRenderer(),
        structlog.dev.set_exc_info,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.dev.ConsoleRenderer(),
    ],
    wrapper_class=structlog.make_filtering_bound_logger(0),
    context_class=dict,
    logger_factory=structlog.PrintLoggerFactory(),
    cache_logger_on_first_use=True,
)

logger = structlog.get_logger(__name__)

# ── Rate Limiter ─────────────────────────────────────────────────

limiter = Limiter(key_func=get_remote_address)


# ── Lifespan (startup/shutdown) ──────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage application lifecycle."""
    settings = get_settings()
    logger.info(
        "starting_scamshield_backend",
        host=settings.host,
        port=settings.port,
        debug=settings.debug,
        groq_configured=bool(settings.groq_api_key),
        openrouter_keys=len(settings.openrouter_api_keys),
    )
    await session_manager.start()
    yield
    logger.info("shutting_down_scamshield_backend")
    await session_manager.stop()
    await llm_service.close()


# ── Application Factory ─────────────────────────────────────────

def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    settings = get_settings()

    app = FastAPI(
        title="ScamShield API",
        description=(
            "Real-Time AI Scam Call Detection Backend. "
            "Accepts transcript chunks and returns scam analysis results "
            "using a hybrid local filter + cloud LLM pipeline."
        ),
        version="1.0.0",
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
    )

    # ── Middleware ────────────────────────────────────────────
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # ── Rate Limiting ────────────────────────────────────────
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

    # ── Routers ──────────────────────────────────────────────
    app.include_router(analyze.router, prefix="/api/v1")
    app.include_router(stream.router, prefix="/api/v1")

    # ── Health Check ─────────────────────────────────────────
    @app.get("/health", response_model=HealthResponse, tags=["system"])
    async def health_check() -> HealthResponse:
        return HealthResponse(
            status="ok",
            version="1.0.0",
            active_sessions=session_manager.active_count,
        )

    # ── Global Error Handler ─────────────────────────────────
    @app.exception_handler(Exception)
    async def global_exception_handler(request: Request, exc: Exception):
        logger.error("unhandled_exception", error=str(exc), path=request.url.path)
        return JSONResponse(
            status_code=500,
            content={"detail": "An unexpected error occurred."},
        )

    return app


# Create application instance
app = create_app()
