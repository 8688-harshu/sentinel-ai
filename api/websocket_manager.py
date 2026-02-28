"""
WebSocket Manager
=================
Manages all connected browser clients and broadcasts real-time events.

Message envelope:
{
  "type":           str,          # alert | agent_thought | playbook_progress |
                                  # health_update | honeytoken | system
  "timestamp":      ISO-8601 str,
  "correlation_id": str | null,
  "data":           dict
}
"""

import asyncio
import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Set

from fastapi import WebSocket, WebSocketDisconnect
from starlette.websockets import WebSocketState

logger = logging.getLogger("WebSocketManager")


class WebSocketManager:
    """
    Thread-safe WebSocket connection pool with graceful disconnect handling.
    """

    def __init__(self):
        self._connections: Set[WebSocket] = set()
        self._agent_connections: Dict[str, WebSocket] = {} # system_id -> ws
        self._lock = asyncio.Lock()
        # rolling buffer of last 50 messages (for new clients to catch-up)
        self._history: list = []
        self._history_max = 50

    # ── Connection lifecycle ──────────────────────────────────────────────────

    async def connect(self, ws: WebSocket):
        await ws.accept()
        async with self._lock:
            self._connections.add(ws)
        # Send recent history so the client has context immediately
        for msg in self._history[-20:]:
            try:
                await ws.send_text(msg)
            except Exception:
                break
        logger.info(f"WS client connected ({len(self._connections)} total)")

    async def disconnect(self, ws: WebSocket):
        async with self._lock:
            self._connections.discard(ws)
            # Remove from agents if present
            to_remove = [sid for sid, conn in self._agent_connections.items() if conn == ws]
            for sid in to_remove:
                del self._agent_connections[sid]
        logger.info(f"WS client disconnected ({len(self._connections)} remaining)")

    async def connect_agent(self, ws: WebSocket, system_id: str):
        """Register a remote agent for command orchestration."""
        await ws.accept()
        async with self._lock:
            self._connections.add(ws)
            self._agent_connections[system_id] = ws
        logger.info(f"Remote Agent connected: {system_id}")
        await self.send_system(f"Remote Sensor Online: {system_id}", level="SUCCESS")

    # ── Broadcast ─────────────────────────────────────────────────────────────

    async def broadcast(self, payload: dict,
                        correlation_id: Optional[str] = None):
        """
        Send a message to ALL connected clients.
        Stale connections are silently dropped.
        """
        envelope = {
            "type":           payload.get("type", "system"),
            "timestamp":      datetime.now(timezone.utc).isoformat(),
            "correlation_id": correlation_id or str(uuid.uuid4())[:8],
            "data":           payload.get("data", payload),
        }
        text = json.dumps(envelope, default=str)

        # Store in rolling buffer
        self._history.append(text)
        if len(self._history) > self._history_max:
            self._history.pop(0)

        if not self._connections:
            return

        dead: Set[WebSocket] = set()
        async with self._lock:
            targets = set(self._connections)

        for ws in targets:
            try:
                if ws.client_state == WebSocketState.CONNECTED:
                    await ws.send_text(text)
            except (WebSocketDisconnect, RuntimeError):
                dead.add(ws)
            except Exception as e:
                logger.debug(f"WS send error: {e}")
                dead.add(ws)

        if dead:
            async with self._lock:
                self._connections -= dead
            logger.debug(f"Pruned {len(dead)} dead WS connections")

    # ── Typed helpers called from EventBus subscribers ────────────────────────

    async def send_alert(self, alert: dict):
        await self.broadcast({
            "type": "alert",
            "data": alert,
        }, correlation_id=alert.get("id"))

    async def send_agent_thought(self, agent_name: str, thought: dict):
        await self.broadcast({
            "type": "agent_thought",
            "data": {"agent": agent_name, **thought},
        })

    async def send_playbook_progress(self, execution_id: str, step: str,
                                      status: str, detail: str = ""):
        await self.broadcast({
            "type": "playbook_progress",
            "data": {
                "execution_id": execution_id,
                "step":         step,
                "status":       status,
                "detail":       detail,
            },
        }, correlation_id=execution_id)

    async def send_honeytoken(self, event: dict):
        await self.broadcast({
            "type": "honeytoken",
            "data": event,
        })

    async def send_system(self, message: str, level: str = "INFO"):
        await self.broadcast({
            "type": "system",
            "data": {"message": message, "level": level},
        })

    # ── Orchestration ─────────────────────────────────────────────────────────

    async def send_command(self, system_id: str, action: str, params: dict):
        """Send a specialized response command to a remote sensor."""
        if system_id not in self._agent_connections:
            logger.warning(f"Target system {system_id} offline. Buffering command…")
            return False

        payload = {
            "type": "command",
            "action": action,
            "params": params,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        try:
            ws = self._agent_connections[system_id]
            await ws.send_text(json.dumps(payload))
            logger.info(f"Command '{action}' sent to system: {system_id}")
            return True
        except Exception as e:
            logger.error(f"Failed to send command to {system_id}: {e}")
            return False

    # ── Keep-alive listener ───────────────────────────────────────────────────

    async def listen(self, ws: WebSocket):
        """
        Receive loop for a single client.
        Clients can send {action: "ping"} for heartbeat.
        Call this from the /ws route handler.
        """
        try:
            while True:
                raw = await ws.receive_text()
                try:
                    msg = json.loads(raw)
                    if msg.get("action") == "ping":
                        await ws.send_text(json.dumps({
                            "type": "pong",
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                        }))
                except Exception:
                    pass
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            await self.disconnect(ws)

    # ── Stats ─────────────────────────────────────────────────────────────────

    @property
    def connection_count(self) -> int:
        return len(self._connections)


# Module-level singleton
ws_manager = WebSocketManager()
