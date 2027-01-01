"""Safe PCAP/PCAPNG upload validation and ingestion."""

from __future__ import annotations

import os
import re
import uuid
from pathlib import Path

from django.conf import settings
from django.db import transaction
from django.utils import timezone
from scapy.layers.l2 import Ether
from scapy.utils import PcapReader, PcapWriter

from analyzer.detector import analyze_session
from analyzer.models import CaptureSession, PacketRecord
from analyzer.parser import parse_packet

# Valid file signatures (magic bytes) for PCAP and PCAPNG formats
VALID_MAGIC_PREFIXES = (
    b"\xd4\xc3\xb2\xa1",  # PCAP microsecond, little-endian
    b"\xa1\xb2\xc3\xd4",  # PCAP microsecond, big-endian
    b"\x4d\x3c\xb2\xa1",  # PCAP nanosecond, little-endian
    b"\xa1\xb2\x3c\x4d",  # PCAP nanosecond, big-endian
    b"\x0a\x0d\x0d\x0a",  # PCAPNG Section Header Block
)

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._ -]+")


class PcapIoError(Exception):
    """Structured error mapped cleanly to JSON API error responses."""

    def __init__(self, code: str, message: str, hint: str = "", status: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint
        self.status = status


def sanitize_display_filename(filename: str) -> str:
    """Strip directory components and unsafe characters for display only."""
    base = os.path.basename(filename or "capture.pcap")
    cleaned = _SAFE_NAME_RE.sub("_", base).strip()
    return cleaned[:160] or "capture.pcap"


def validate_pcap_file(filename: str, size_bytes: int, header_bytes: bytes) -> None:
    """Validate uploaded capture by extension, size, and magic-byte header."""
    allowed_exts = settings.PACKETSCOPE["ALLOWED_UPLOAD_EXTENSIONS"]
    max_size = settings.PACKETSCOPE["MAX_UPLOAD_SIZE_BYTES"]

    ext = Path(filename or "").suffix.lower()
    if ext not in allowed_exts:
        raise PcapIoError(
            code="invalid_file_type",
            message=f"Unsupported file type '{ext or 'unknown'}'. Only .pcap and .pcapng files are allowed.",
            hint="Export your capture from Wireshark or tcpdump as .pcap or .pcapng and retry.",
            status=400,
        )

    if size_bytes <= 0:
        raise PcapIoError(
            code="empty_file",
            message="The uploaded file is empty.",
            hint="Choose a valid capture file containing at least one packet.",
            status=400,
        )

    if size_bytes > max_size:
        max_mb = max_size // (1024 * 1024)
        raise PcapIoError(
            code="file_too_large",
            message=f"File exceeds the {max_mb} MB upload limit.",
            hint="Trim the capture to a smaller time window or packet count before uploading.",
            status=413,
        )

    if len(header_bytes) < 4 or not header_bytes[:4].startswith(VALID_MAGIC_PREFIXES):
        raise PcapIoError(
            code="invalid_file_magic",
            message="File contents do not match a valid PCAP or PCAPNG header.",
            hint="Renaming a text or CSV file to .pcap will not work — upload a genuine packet capture.",
            status=400,
        )


def ingest_pcap_path(
    source_path: Path,
    display_name: str,
    session_name: str | None = None,
) -> CaptureSession:
    """Parse a validated PCAP/PCAPNG file into SQLite and save a masked .pcap copy."""
    max_packets = settings.PACKETSCOPE["MAX_UPLOAD_PACKETS"]
    safe_display = sanitize_display_filename(display_name)
    stored_filename = f"{uuid.uuid4().hex}.pcap"
    stored_path = settings.PCAP_STORE_DIR / stored_filename

    session = CaptureSession.objects.create(
        name=(session_name or safe_display)[:160],
        source_type=CaptureSession.SOURCE_UPLOAD,
        source_filename=safe_display,
        stored_pcap_path=stored_filename,
        status=CaptureSession.STATUS_RUNNING,
        started_at=timezone.now(),
    )

    batch: list[PacketRecord] = []
    packet_count = 0
    total_bytes = 0
    writer = PcapWriter(str(stored_path), append=False, sync=False)

    try:
        with PcapReader(str(source_path)) as reader:
            for pkt in reader:
                if packet_count >= max_packets:
                    break
                packet_count += 1
                parsed = parse_packet(pkt, number=packet_count)
                total_bytes += parsed["length"]

                # Persist masked frame bytes into our local PCAP store
                try:
                    masked_pkt = Ether(parsed["masked_raw_bytes"])
                    masked_pkt.time = parsed["timestamp"]
                    writer.write(masked_pkt)
                except Exception:
                    pass

                batch.append(
                    PacketRecord(
                        session=session,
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

                if len(batch) >= 500:
                    with transaction.atomic():
                        PacketRecord.objects.bulk_create(batch, batch_size=500)
                    batch.clear()

        if batch:
            with transaction.atomic():
                PacketRecord.objects.bulk_create(batch, batch_size=500)
            batch.clear()

        session.packet_count = packet_count
        session.total_bytes = total_bytes
        session.status = CaptureSession.STATUS_COMPLETED
        session.ended_at = timezone.now()
        session.save(
            update_fields=["packet_count", "total_bytes", "status", "ended_at"]
        )
        # Run port-scan and traffic-spike detection on the newly ingested session
        try:
            analyze_session(str(session.id), replace_existing=True)
        except Exception:
            pass
        return session

    except Exception as exc:
        # Clean up partial file and record failure cleanly
        try:
            writer.close()
        except Exception:
            pass
        if stored_path.exists():
            stored_path.unlink(missing_ok=True)
        session.status = CaptureSession.STATUS_ERROR
        session.error_code = "parse_error"
        session.error_message = str(exc)
        session.ended_at = timezone.now()
        session.save(update_fields=["status", "error_code", "error_message", "ended_at"])
        raise PcapIoError(
            code="parse_error",
            message="Failed to parse the capture file.",
            hint="The file may be truncated or corrupted. Try re-exporting it from Wireshark.",
            status=400,
        ) from exc
    finally:
        try:
            writer.close()
        except Exception:
            pass


def ingest_uploaded_file(uploaded_file, session_name: str | None = None) -> CaptureSession:
    """Save an uploaded Django UploadedFile to a safe UUID path, validate, and ingest."""
    header = uploaded_file.read(8)
    uploaded_file.seek(0)
    validate_pcap_file(uploaded_file.name, uploaded_file.size, header)

    ext = Path(uploaded_file.name).suffix.lower()
    temp_path = settings.UPLOAD_DIR / f"{uuid.uuid4().hex}{ext}"

    try:
        with temp_path.open("wb") as out:
            for chunk in uploaded_file.chunks():
                out.write(chunk)
        return ingest_pcap_path(temp_path, uploaded_file.name, session_name=session_name)
    finally:
        # Raw upload is always discarded after ingestion (masked copy remains in PCAP_STORE_DIR)
        temp_path.unlink(missing_ok=True)
