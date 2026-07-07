"""WebSocket connection manager for real-time attack broadcast."""

import json
import logging
from typing import Set, Dict, Any
from fastapi import WebSocket

logger = logging.getLogger("api.websocket")


class ConnectionManager:
    def __init__(self):
        self.active_connections: Set[WebSocket] = set()

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.add(websocket)
        logger.info(f"WebSocket connected. Total: {len(self.active_connections)}")

    def disconnect(self, websocket: WebSocket):
        self.active_connections.discard(websocket)
        logger.info(f"WebSocket disconnected. Total: {len(self.active_connections)}")

    async def broadcast(self, event_type: str, data: Dict[str, Any]):
        message = json.dumps(
            {
                "type": event_type,
                "data": data,
                "timestamp": data.get("timestamp", ""),
            },
            default=str,
        )

        dead_connections = set()
        for connection in self.active_connections:
            try:
                await connection.send_text(message)
            except Exception as e:
                logger.error(f"WebSocket send error: {e}")
                dead_connections.add(connection)

        for conn in dead_connections:
            self.active_connections.discard(conn)

    async def broadcast_attack(self, event: Dict[str, Any]):
        await self.broadcast("attack", event)

    async def broadcast_campaign(self, campaign: Dict[str, Any]):
        await self.broadcast("campaign_update", campaign)

    async def broadcast_canary(self, canary_event: Dict[str, Any]):
        await self.broadcast("canary_triggered", canary_event)

    @property
    def connection_count(self) -> int:
        return len(self.active_connections)


manager = ConnectionManager()
