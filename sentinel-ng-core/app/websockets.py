import logging
from typing import Dict, List
from fastapi import WebSocket

logger = logging.getLogger("sentinel.websockets")

class ConnectionManager:
    def __init__(self):
        # Maps account_id to active WebSocket instances
        self.active_connections: Dict[str, List[WebSocket]] = {}

    async def connect(self, account_id: str, websocket: WebSocket):
        await websocket.accept()
        if account_id not in self.active_connections:
            self.active_connections[account_id] = []
        self.active_connections[account_id].append(websocket)
        logger.info(f"WebSocket connected for Account: {account_id}. Total active: {len(self.active_connections[account_id])}")

    def disconnect(self, account_id: str, websocket: WebSocket):
        if account_id in self.active_connections:
            try:
                self.active_connections[account_id].remove(websocket)
                if len(self.active_connections[account_id]) == 0:
                    del self.active_connections[account_id]
                logger.info(f"WebSocket disconnected for Account: {account_id}")
            except ValueError:
                pass

    async def send_personal_message(self, message: str, websocket: WebSocket):
        await websocket.send_text(message)

    async def broadcast_to_account(self, account_id: str, payload: dict):
        """
        Pushes a real-time JSON alert to all active mobile/web sessions for a specific user.
        """
        if account_id in self.active_connections:
            for connection in self.active_connections[account_id]:
                try:
                    await connection.send_json(payload)
                    logger.debug(f"Pushed real-time alert to {account_id}")
                except Exception as e:
                    logger.error(f"Failed to push WS message to {account_id}: {e}")

notifier = ConnectionManager()
