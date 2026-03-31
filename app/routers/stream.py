"""
WebSocket Router — /stream endpoint

Handles real-time bidirectional scam analysis via WebSocket.
Preferred over REST for lower latency and persistent connection.

Protocol:
- Client sends: {"type": "chunk", "session_id": "...", "transcript_chunk": "..."}
- Server responds: AnalyzeResponse JSON
- Client sends: {"type": "end_session", "session_id": "..."} to close
"""

from __future__ import annotations

import json

import structlog
from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.models.schemas import AnalyzeResponse, WebSocketMessage
from app.services.analyzer import analyze_chunk
from app.services.session_manager import session_manager

logger = structlog.get_logger(__name__)

router = APIRouter(tags=["streaming"])


@router.websocket("/stream")
async def websocket_stream(websocket: WebSocket) -> None:
    """
    WebSocket endpoint for real-time scam analysis.
    
    Flow:
    1. Client connects
    2. Client sends transcript chunks as JSON messages
    3. Server analyzes each chunk and sends back results
    4. Client sends end_session to close gracefully
    """
    await websocket.accept()
    client_host = websocket.client.host if websocket.client else "unknown"
    logger.info("websocket_connected", client=client_host)

    try:
        while True:
            # Receive message
            raw_data = await websocket.receive_text()

            try:
                data = json.loads(raw_data)
                message = WebSocketMessage(**data)
            except (json.JSONDecodeError, Exception) as e:
                await websocket.send_json({
                    "error": f"Invalid message format: {str(e)}",
                    "expected_format": {
                        "type": "chunk",
                        "session_id": "string",
                        "transcript_chunk": "string",
                    },
                })
                continue

            # Handle end session
            if message.type == "end_session":
                await session_manager.end_session(message.session_id)
                await websocket.send_json({
                    "type": "session_ended",
                    "session_id": message.session_id,
                })
                logger.info("session_ended_ws", session_id=message.session_id)
                continue

            # Handle transcript chunk
            if message.type == "chunk":
                if not message.transcript_chunk:
                    await websocket.send_json({
                        "error": "transcript_chunk is required for type 'chunk'",
                    })
                    continue

                result: AnalyzeResponse = await analyze_chunk(
                    session_id=message.session_id,
                    transcript_chunk=message.transcript_chunk,
                    phone_number=message.phone_number,
                )

                await websocket.send_json(result.model_dump())
                continue

            # Unknown message type
            await websocket.send_json({
                "error": f"Unknown message type: {message.type}",
                "supported_types": ["chunk", "end_session"],
            })

    except WebSocketDisconnect:
        logger.info("websocket_disconnected", client=client_host)
    except Exception as e:
        logger.error("websocket_error", error=str(e), client=client_host)
        try:
            await websocket.close(code=1011, reason="Internal server error")
        except Exception:
            pass
