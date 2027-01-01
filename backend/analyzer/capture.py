"""Single-process live capture engine for PacketScope.

Architecture:
1. A background daemon thread runs Scapy sniff(store=False) and pushes raw
   (timestamp, packet) tuples into a bounded queue.Queue(maxsize=5000).
   If traffic bursts faster than we drain, dropped_count increments instead
   of exhausting RAM.
2. The Django Channels WebSocket consumer periodically calls drain_batch()
   (up to 100 packets or every 100 ms), which dissects & masks each packet,
   persists summaries to SQLite in bulk, writes masked raw frames to disk,
   and broadcasts lightweight batches to all connected clients.
"""

from __future__ import annotations

import queue
import threading
import time
import uuid
from collections import deque
from typing import Any

from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer
from django.conf import settings
from django.db import transaction
from django.utils import timezone
from scapy.layers.l2 import Ether
from scapy.sendrecv import sniff
from scapy.utils import PcapWriter

from analyzer.interfaces import (
    CaptureDriverError,
    is_npcap_installed,
    list_network_interfaces,
    translate_capture_exception,
)
from analyzer.detector import TrafficDetector
from analyzer.models import AlertEvent, CaptureSession, PacketRecord
from analyzer.parser import parse_packet
from analyzer.serializers import AlertEventSerializer

LIVE_GROUP_NAME = "capture_live"


class CaptureEngine:
    """Thread-safe singleton managing the active live packet capture session."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._queue: queue.Queue[tuple[float, Any]] = queue.Queue(
            maxsize=settings.PACKETSCOPE["CAPTURE_QUEUE_MAXSIZE"]
        )
        self._stop_event = threading.Event()
        self._pause_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._writer: PcapWriter | None = None
        self._drainer_id: str | None = None

        self._session_id: str | None = None
        self._interface_name: str | None = None
        self._status: str = CaptureSession.STATUS_IDLE
        self._packet_count: int = 0
        self._total_bytes: int = 0
        self._dropped_count: int = 0
        self._error: dict[str, str] | None = None

        # Recent 1-second traffic buckets (reused by Phase 5 live dashboard)
        self._sec_buckets: dict[int, dict[str, Any]] = {}
        self._recent_timestamps: deque[int] = deque(maxlen=120)
        self._detector: TrafficDetector | None = None

    def get_state(self) -> dict[str, Any]:
        """Return a JSON-serializable snapshot of the live capture engine."""
        with self._lock:
            return {
                "type": "session_state",
                "session_id": self._session_id,
                "status": self._status,
                "interface_name": self._interface_name,
                "packet_count": self._packet_count,
                "total_bytes": self._total_bytes,
                "dropped_count": self._dropped_count,
                "queue_depth": self._queue.qsize(),
                "error": self._error,
            }

    def try_acquire_drainer(self, consumer_id: str) -> bool:
        """Ensure only one WebSocket consumer drains the shared queue at a time."""
        with self._lock:
            if self._drainer_id is None or self._drainer_id == consumer_id:
                self._drainer_id = consumer_id
                return True
            return False

    def release_drainer(self, consumer_id: str) -> None:
        with self._lock:
            if self._drainer_id == consumer_id:
                self._drainer_id = None

    def _emit_group_event(self, payload: dict[str, Any]) -> None:
        """Send an event to the in-memory channel group (safe from any thread)."""
        channel_layer = get_channel_layer()
        if channel_layer is None:
            return
        try:
            async_to_sync(channel_layer.group_send)(
                LIVE_GROUP_NAME,
                {"type": "broadcast_event", "payload": payload},
            )
        except Exception:
            # Never crash the capture thread if no loop/client is available
            pass

    def _clear_queue(self) -> None:
        while True:
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break

    def start(self, interface_name: str, session_name: str | None = None) -> dict[str, Any]:
        """Start capturing live traffic on the chosen interface."""
        if not is_npcap_installed():
            raise CaptureDriverError(
                code="npcap_missing",
                message="Npcap is not installed on this Windows machine.",
                hint="Install Npcap from npcap.com (enable WinPcap API-compatible Mode) to capture live traffic.",
                status=503,
            )

        with self._lock:
            if self._status in (CaptureSession.STATUS_RUNNING, CaptureSession.STATUS_PAUSED):
                raise CaptureDriverError(
                    code="capture_active",
                    message="A live capture is already active. Stop it before starting a new one.",
                    status=409,
                )

        # Confirm the requested interface is actually present
        available = list_network_interfaces()
        matched = next(
            (i for i in available if i["name"] == interface_name or i["friendly_name"] == interface_name),
            None,
        )
        if not matched:
            raise CaptureDriverError(
                code="interface_not_found",
                message=f"Network interface '{interface_name}' was not found.",
                hint="Refresh the interface list and select an active adapter.",
                status=404,
            )

        display_iface = matched["friendly_name"]
        stored_filename = f"{uuid.uuid4().hex}.pcap"
        stored_path = settings.PCAP_STORE_DIR / stored_filename

        session = CaptureSession.objects.create(
            name=(session_name or f"Live: {display_iface}")[:160],
            source_type=CaptureSession.SOURCE_LIVE,
            interface_name=matched["name"],
            stored_pcap_path=stored_filename,
            status=CaptureSession.STATUS_RUNNING,
            started_at=timezone.now(),
        )

        with self._lock:
            self._clear_queue()
            self._stop_event.clear()
            self._pause_event.clear()
            self._session_id = str(session.id)
            self._interface_name = matched["name"]
            self._status = CaptureSession.STATUS_RUNNING
            self._packet_count = 0
            self._total_bytes = 0
            self._dropped_count = 0
            self._error = None
            self._sec_buckets.clear()
            self._recent_timestamps.clear()
            self._detector = TrafficDetector()
            self._writer = PcapWriter(str(stored_path), append=False, sync=False)

            self._thread = threading.Thread(
                target=self._capture_loop,
                args=(matched["name"], str(session.id)),
                name="packetscope-capture",
                daemon=True,
            )
            self._thread.start()

        state = self.get_state()
        self._emit_group_event(state)
        return state

    def _on_packet(self, pkt: Any) -> None:
        """Minimal capture callback: keep fast so OS buffers never overflow."""
        if self._stop_event.is_set() or self._pause_event.is_set():
            return
        ts = float(getattr(pkt, "time", time.time()))
        try:
            self._queue.put_nowait((ts, pkt))
        except queue.Full:
            with self._lock:
                self._dropped_count += 1

    def _capture_loop(self, iface_name: str, session_id: str) -> None:
        """Background daemon thread running Scapy sniff() in short timeouts."""
        try:
            while not self._stop_event.is_set():
                sniff(
                    iface=iface_name,
                    store=False,
                    prn=self._on_packet,
                    timeout=0.5,
                    stop_filter=lambda _: self._stop_event.is_set(),
                )
        except Exception as exc:
            err = translate_capture_exception(exc)
            with self._lock:
                self._status = CaptureSession.STATUS_ERROR
                self._error = err.to_dict()
            CaptureSession.objects.filter(pk=session_id).update(
                status=CaptureSession.STATUS_ERROR,
                error_code=err.code,
                error_message=err.message,
                ended_at=timezone.now(),
            )
            self._emit_group_event({"type": "error", **err.to_dict()})
            self._emit_group_event(self.get_state())

    def pause(self) -> dict[str, Any]:
        with self._lock:
            if self._status != CaptureSession.STATUS_RUNNING:
                raise CaptureDriverError(
                    code="not_running",
                    message="No running capture to pause.",
                    status=409,
                )
            self._pause_event.set()
            self._status = CaptureSession.STATUS_PAUSED
            sid = self._session_id
        if sid:
            CaptureSession.objects.filter(pk=sid).update(status=CaptureSession.STATUS_PAUSED)
        state = self.get_state()
        self._emit_group_event(state)
        return state

    def resume(self) -> dict[str, Any]:
        with self._lock:
            if self._status != CaptureSession.STATUS_PAUSED:
                raise CaptureDriverError(
                    code="not_paused",
                    message="Capture is not currently paused.",
                    status=409,
                )
            self._pause_event.clear()
            self._status = CaptureSession.STATUS_RUNNING
            sid = self._session_id
        if sid:
            CaptureSession.objects.filter(pk=sid).update(status=CaptureSession.STATUS_RUNNING)
        state = self.get_state()
        self._emit_group_event(state)
        return state

    def stop(self) -> dict[str, Any]:
        with self._lock:
            thread = self._thread
            sid = self._session_id
            if self._status in (CaptureSession.STATUS_IDLE, CaptureSession.STATUS_STOPPED):
                return self.get_state()
            self._stop_event.set()
            self._pause_event.clear()

        if thread and thread.is_alive():
            thread.join(timeout=2.5)

        # Drain any packets still waiting in the bounded queue before finalizing
        self.flush_remaining()

        with self._lock:
            if self._writer is not None:
                try:
                    self._writer.close()
                except Exception:
                    pass
                self._writer = None
            if self._status != CaptureSession.STATUS_ERROR:
                self._status = CaptureSession.STATUS_STOPPED
            final_count = self._packet_count
            final_bytes = self._total_bytes
            final_dropped = self._dropped_count
            final_status = self._status
            self._thread = None

        if sid:
            CaptureSession.objects.filter(pk=sid).update(
                status=final_status,
                packet_count=final_count,
                total_bytes=final_bytes,
                dropped_count=final_dropped,
                ended_at=timezone.now(),
            )

        state = self.get_state()
        self._emit_group_event(state)
        return state

    def clear(self, session_id: str | None = None) -> dict[str, Any]:
        """Clear packets, alerts, and counters for the active (or specified) session."""
        target_id = session_id
        with self._lock:
            if not target_id:
                target_id = self._session_id
            is_active = target_id is not None and target_id == self._session_id
            if is_active:
                self._clear_queue()
                self._packet_count = 0
                self._total_bytes = 0
                self._dropped_count = 0
                self._sec_buckets.clear()
                self._recent_timestamps.clear()
                self._detector = TrafficDetector()

        if target_id:
            PacketRecord.objects.filter(session_id=target_id).delete()
            AlertEvent.objects.filter(session_id=target_id).delete()
            CaptureSession.objects.filter(pk=target_id).update(
                packet_count=0,
                total_bytes=0,
                dropped_count=0,
            )

        state = self.get_state()
        state["cleared_session_id"] = target_id
        self._emit_group_event(state)
        return state

    def drain_batch(self, max_items: int | None = None) -> dict[str, Any] | None:
        """Drain up to max_items raw packets, dissect/mask/persist, and return WS batch."""
        batch_limit = max_items or settings.PACKETSCOPE["CAPTURE_BATCH_SIZE"]
        raw_items: list[tuple[float, Any]] = []

        for _ in range(batch_limit):
            try:
                raw_items.append(self._queue.get_nowait())
            except queue.Empty:
                break

        if not raw_items:
            return None

        with self._lock:
            sid = self._session_id
            start_number = self._packet_count
            writer = self._writer

        if not sid:
            return None

        summaries: list[dict[str, Any]] = []
        records: list[PacketRecord] = []
        added_bytes = 0
        seq_num = start_number

        for ts, pkt in raw_items:
            seq_num += 1
            try:
                parsed = parse_packet(pkt, number=seq_num, timestamp=ts)
            except Exception:
                continue

            added_bytes += parsed["length"]

            if writer is not None:
                try:
                    masked_pkt = Ether(parsed["masked_raw_bytes"])
                    masked_pkt.time = parsed["timestamp"]
                    writer.write(masked_pkt)
                except Exception:
                    pass

            records.append(
                PacketRecord(
                    session_id=sid,
                    number=parsed["number"],
                    timestamp=parsed["timestamp"],
                    src_ip=parsed["src_ip"],
                    dst_ip=parsed["dst_ip"],
                    src_port=parsed["src_port"],
                    dst_port=parsed["dst_port"],
                    protocol=parsed["protocol"],
                    length=parsed["length"],
                    info=parsed["info"],
                    has_masked_data=parsed["has_masked_data"],
                    layers_json=parsed["layers"],
                    raw_hex=parsed["raw_hex"],
                )
            )
            summaries.append(
                {
                    "number": parsed["number"],
                    "timestamp": parsed["timestamp"],
                    "src_ip": parsed["src_ip"],
                    "dst_ip": parsed["dst_ip"],
                    "src_port": parsed["src_port"],
                    "dst_port": parsed["dst_port"],
                    "protocol": parsed["protocol"],
                    "length": parsed["length"],
                    "info": parsed["info"],
                    "has_masked_data": parsed["has_masked_data"],
                }
            )

        if not records:
            return None

        with transaction.atomic():
            PacketRecord.objects.bulk_create(records, batch_size=200)

        # Inline live detection across this batch
        with self._lock:
            detector = self._detector
        if detector is not None:
            for item in summaries:
                alerts = detector.process_packet(
                    session_id=sid,
                    number=item["number"],
                    timestamp=item["timestamp"],
                    src_ip=item["src_ip"],
                    dst_ip=item["dst_ip"],
                    dst_port=item["dst_port"],
                    protocol=item["protocol"],
                    info=item["info"],
                )
                for alert_data in alerts:
                    ev = AlertEvent.objects.create(**alert_data)
                    self._emit_group_event(
                        {
                            "type": "alert_triggered",
                            "session_id": sid,
                            "alert": AlertEventSerializer(ev).data,
                        }
                    )

        with self._lock:
            self._packet_count = seq_num
            self._total_bytes += added_bytes
            total_count = self._packet_count
            total_bytes = self._total_bytes
            dropped = self._dropped_count

        CaptureSession.objects.filter(pk=sid).update(
            packet_count=total_count,
            total_bytes=total_bytes,
            dropped_count=dropped,
        )

        return {
            "type": "packet_batch",
            "session_id": sid,
            "packets": summaries,
            "packet_count": total_count,
            "total_bytes": total_bytes,
            "dropped_count": dropped,
        }

    def flush_remaining(self) -> None:
        """Drain everything currently left in the bounded queue."""
        while True:
            batch = self.drain_batch(max_items=250)
            if not batch:
                break
            self._emit_group_event(batch)


# Single-process shared engine instance
capture_engine = CaptureEngine()
