"""Django Channels WebSocket consumer for live PacketScope streaming.

Single-process architecture:
- Connects to the shared InMemoryChannelLayer group ("capture_live").
- Exactly one consumer acquires drainer ownership at a time and periodically
  drains CaptureEngine's bounded queue in batches (every 100 ms / up to 100 pkts),
  broadcasting batches to all open browser tabs.
"""

from __future__ import annotations

import asyncio
import uuid

from channels.db import database_sync_to_async
from channels.generic.websocket import AsyncJsonWebsocketConsumer
from django.conf import settings

from analyzer.capture import LIVE_GROUP_NAME, capture_engine


class CaptureConsumer(AsyncJsonWebsocketConsumer):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._consumer_id = uuid.uuid4().hex
        self._drain_task: asyncio.Task | None = None

    async def connect(self):
        await self.channel_layer.group_add(LIVE_GROUP_NAME, self.channel_name)
        await self.accept()

        # Immediately send the current capture state
        await self.send_json(capture_engine.get_state())

        # Start batch-drain loop (only one consumer owns draining at a time)
        self._drain_task = asyncio.create_task(self._drain_loop())

    async def disconnect(self, close_code):
        if self._drain_task and not self._drain_task.done():
            self._drain_task.cancel()
            try:
                await self._drain_task
            except asyncio.CancelledError:
                pass
        capture_engine.release_drainer(self._consumer_id)
        await self.channel_layer.group_discard(LIVE_GROUP_NAME, self.channel_name)

    async def receive_json(self, content, **kwargs):
        msg_type = content.get("type")
        if msg_type == "ping":
            await self.send_json({"type": "pong"})
        elif msg_type == "subscribe":
            await self.send_json(
                {
                    "type": "subscribed",
                    "session_id": content.get("session_id"),
                }
            )
        elif msg_type == "get_state":
            await self.send_json(capture_engine.get_state())

    async def broadcast_event(self, event):
        """Relay group_send payloads directly to the WebSocket client."""
        await self.send_json(event["payload"])

    @database_sync_to_async
    def _drain_once(self):
        return capture_engine.drain_batch()

    async def _drain_loop(self):
        interval_sec = settings.PACKETSCOPE["CAPTURE_BATCH_INTERVAL_MS"] / 1000.0
        try:
            while True:
                if capture_engine.try_acquire_drainer(self._consumer_id):
                    batch = await self._drain_once()
                    if batch:
                        await self.channel_layer.group_send(
                            LIVE_GROUP_NAME,
                            {"type": "broadcast_event", "payload": batch},
                        )
                await asyncio.sleep(interval_sec)
        except asyncio.CancelledError:
            raise
        except Exception:
            # Never silently kill the event loop on transient DB errors
            pass
