import asyncio
import logging
from typing import Dict, List, Optional

from fastapi import WebSocket

logger = logging.getLogger("sentinel.websockets")

# Channel used by the analyst console live feed.
DASHBOARD_CHANNEL = "__dashboard__"


class ConnectionManager:
    """Fan-out of JSON events to WebSocket subscribers, keyed by channel/account.

    Each socket remembers the bank (tenant) of the credential that opened it. An event goes to platform
    sockets and to sockets of the bank named in its ``tenant_id``; an event naming no bank goes to platform
    sockets only. One bank's analysts therefore never see another bank's payments, whatever channel or
    account they subscribe to."""

    def __init__(self):
        self.active_connections: Dict[str, List[WebSocket]] = {}
        self._tenant: Dict[int, Optional[str]] = {}

    async def connect(self, account_id: str, websocket: WebSocket, tenant: Optional[str] = None,
                      subprotocol: Optional[str] = None):
        await websocket.accept(subprotocol=subprotocol)
        self._tenant[id(websocket)] = tenant
        self.active_connections.setdefault(account_id, []).append(websocket)
        logger.info("WebSocket connected: %s (%d active)", account_id, len(self.active_connections[account_id]))

    def disconnect(self, account_id: str, websocket: WebSocket):
        connections = self.active_connections.get(account_id)
        if not connections:
            return
        if websocket in connections:
            connections.remove(websocket)
            self._tenant.pop(id(websocket), None)
        if not connections:
            self.active_connections.pop(account_id, None)

    def connection_count(self) -> int:
        return sum(len(c) for c in self.active_connections.values())

    async def send_personal_message(self, message: str, websocket: WebSocket):
        await websocket.send_text(message)

    async def broadcast_to_account(self, account_id: str, payload: dict):
        """Push a JSON event to every live session on a channel; prune dead sockets."""
        tenant = payload.get("tenant_id")
        connections = [ws for ws in self.active_connections.get(account_id, [])
                       if self._tenant.get(id(ws)) is None or self._tenant.get(id(ws)) == tenant]
        if not connections:
            return

        async def _send(ws: WebSocket):
            try:
                await asyncio.wait_for(ws.send_json(payload), timeout=2)
                return None
            except Exception as exc:
                logger.debug("Dropping WebSocket on %s: %s", account_id, exc)
                return ws

        dead = [ws for ws in await asyncio.gather(*(_send(ws) for ws in connections)) if ws is not None]
        for ws in dead:
            self.disconnect(account_id, ws)


notifier = ConnectionManager()
