"""
ScamShield Backend — Server Entry Point

Run with: python -m app.server
Or:       uvicorn app.main:app --reload
"""

import uvicorn

from app.config import get_settings


def main() -> None:
    """Start the Uvicorn ASGI server."""
    settings = get_settings()
    uvicorn.run(
        "app.main:app",
        host=settings.host,
        port=settings.port,
        reload=settings.debug,
        log_level="info",
        ws_max_size=1024 * 1024,  # 1MB max WebSocket message
        timeout_keep_alive=30,
    )


if __name__ == "__main__":
    main()
