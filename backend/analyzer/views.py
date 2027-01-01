"""REST API views for PacketScope (Phase 2: health, PCAP upload, sessions, packets)."""

from __future__ import annotations

import csv
import io
import math
import os
import platform
from collections import defaultdict
from datetime import datetime, timezone as dt_timezone
from pathlib import Path

from django.conf import settings
from django.db.models import Count, Max, Min, Q, Sum
from django.http import FileResponse, StreamingHttpResponse
from django.shortcuts import get_object_or_404
from rest_framework import status
from rest_framework.decorators import api_view, parser_classes
from rest_framework.parsers import MultiPartParser
from rest_framework.response import Response

from analyzer.capture import capture_engine
from analyzer.detector import analyze_session
from analyzer.interfaces import CaptureDriverError, list_network_interfaces
from analyzer.models import AlertEvent, AlertRuleConfig, CaptureSession, PacketRecord
from analyzer.pcap_io import (
    PcapIoError,
    ingest_pcap_path,
    ingest_uploaded_file,
    sanitize_display_filename,
)
from analyzer.serializers import (
    AlertEventSerializer,
    AlertRuleConfigSerializer,
    CaptureSessionSerializer,
    PacketDetailSerializer,
    PacketSummarySerializer,
)


def error_response(code: str, message: str, hint: str = "", http_status: int = 400) -> Response:
    """Consistent error JSON shape expected by the frontend apiFetch helper."""
    return Response(
        {
            "error": {
                "code": code,
                "message": message,
                "hint": hint,
            }
        },
        status=http_status,
    )


def _detect_npcap() -> dict:
    """Quick, non-invasive check for Npcap on Windows (or libpcap readiness on Linux)."""
    system = platform.system()
    if system == "Windows":
        npcap_dir = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "Npcap"
        installed = npcap_dir.exists()
        return {
            "platform": "windows",
            "driver": "npcap",
            "installed": installed,
            "path": str(npcap_dir) if installed else None,
        }
    return {
        "platform": system.lower(),
        "driver": "libpcap",
        "installed": True,
        "path": None,
    }


def apply_packet_filters(qs, params):
    """Apply protocol, IP, port, and free-text search filters to a PacketRecord queryset."""
    protocol = (params.get("protocol") or "").strip().upper()
    if protocol and protocol != "ALL":
        qs = qs.filter(protocol=protocol)

    ip_val = (params.get("ip") or "").strip()
    if ip_val:
        qs = qs.filter(Q(src_ip__icontains=ip_val) | Q(dst_ip__icontains=ip_val))

    src_ip = (params.get("src_ip") or "").strip()
    if src_ip:
        qs = qs.filter(src_ip__icontains=src_ip)

    dst_ip = (params.get("dst_ip") or "").strip()
    if dst_ip:
        qs = qs.filter(dst_ip__icontains=dst_ip)

    port_raw = (params.get("port") or "").strip()
    if port_raw.isdigit():
        port_num = int(port_raw)
        qs = qs.filter(Q(src_port=port_num) | Q(dst_port=port_num))

    search = (params.get("search") or "").strip()
    if search:
        search_q = (
            Q(info__icontains=search)
            | Q(src_ip__icontains=search)
            | Q(dst_ip__icontains=search)
            | Q(protocol__icontains=search)
        )
        if search.isdigit():
            s_num = int(search)
            search_q |= Q(src_port=s_num) | Q(dst_port=s_num) | Q(number=s_num)
        qs = qs.filter(search_q)

    return qs


@api_view(["GET"])
def health_check(request):
    """Return server status, single-process mode, and capture driver info."""
    scapy_available = False
    try:
        import scapy  # noqa: F401

        scapy_available = True
    except ImportError:
        pass

    return Response(
        {
            "status": "ok",
            "service": "PacketScope API",
            "phase": 6,
            "single_process_mode": settings.PACKETSCOPE["SINGLE_PROCESS_MODE"],
            "channel_layer": "in_memory",
            "database": "sqlite_wal",
            "bound_host": "127.0.0.1",
            "scapy_available": scapy_available,
            "capture_driver": _detect_npcap(),
            "limits": {
                "max_upload_size_bytes": settings.PACKETSCOPE["MAX_UPLOAD_SIZE_BYTES"],
                "max_upload_packets": settings.PACKETSCOPE["MAX_UPLOAD_PACKETS"],
                "queue_maxsize": settings.PACKETSCOPE["CAPTURE_QUEUE_MAXSIZE"],
            },
        }
    )


@api_view(["GET"])
def list_sessions(request):
    sessions = CaptureSession.objects.all()
    return Response(CaptureSessionSerializer(sessions, many=True).data)


@api_view(["GET", "DELETE"])
def session_detail(request, session_id):
    session = get_object_or_404(CaptureSession, pk=session_id)
    if request.method == "DELETE":
        if session.stored_pcap_path:
            pcap_file = settings.PCAP_STORE_DIR / os.path.basename(session.stored_pcap_path)
            try:
                pcap_file.unlink(missing_ok=True)
            except OSError:
                pass
        session.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)
    return Response(CaptureSessionSerializer(session).data)


@api_view(["POST"])
@parser_classes([MultiPartParser])
def upload_pcap(request):
    """Validate and ingest an uploaded .pcap or .pcapng file."""
    uploaded = request.FILES.get("file")
    if not uploaded:
        return error_response(
            code="missing_file",
            message="No file was included in the upload request.",
            hint="Select a .pcap or .pcapng file and try again.",
            http_status=400,
        )

    session_name = (request.data.get("name") or "").strip() or None
    try:
        session = ingest_uploaded_file(uploaded, session_name=session_name)
    except PcapIoError as exc:
        return error_response(exc.code, exc.message, exc.hint, exc.status)

    return Response(
        CaptureSessionSerializer(session).data,
        status=status.HTTP_201_CREATED,
    )


@api_view(["GET"])
def list_samples(request):
    """List bundled synthetic sample PCAP files inside backend/samples/."""
    samples_dir: Path = settings.SAMPLES_DIR
    descriptions = {
        "normal_web_dns.pcap": "ARP, ICMP, DNS, TLS, and HTTP traffic with dummy credentials to verify masking.",
        "port_scan_demo.pcap": "Simulated port scan: one source probing 25 distinct ports within 4 seconds.",
        "traffic_spike_demo.pcap": "Quiet baseline followed by a sudden traffic burst to demonstrate spike detection.",
    }
    items = []
    if samples_dir.exists():
        for p in sorted(samples_dir.glob("*.pcap")):
            items.append(
                {
                    "filename": p.name,
                    "size_bytes": p.stat().st_size,
                    "description": descriptions.get(p.name, "Synthetic demo capture."),
                }
            )
    return Response(items)


@api_view(["POST"])
def load_sample(request, filename: str):
    """Load one allowlisted sample PCAP directly from backend/samples/."""
    safe_name = os.path.basename(filename)
    if safe_name != filename or not safe_name.endswith(".pcap"):
        return error_response(
            code="invalid_sample",
            message="Invalid sample filename.",
            http_status=400,
        )
    sample_path = (settings.SAMPLES_DIR / safe_name).resolve()
    if sample_path.parent != settings.SAMPLES_DIR.resolve() or not sample_path.exists():
        return error_response(
            code="not_found",
            message=f"Sample '{safe_name}' was not found.",
            hint="Run backend/scripts/generate_samples.py to generate sample PCAP files.",
            http_status=404,
        )
    try:
        session = ingest_pcap_path(sample_path, safe_name, session_name=f"Sample: {safe_name}")
    except PcapIoError as exc:
        return error_response(exc.code, exc.message, exc.hint, exc.status)

    return Response(CaptureSessionSerializer(session).data, status=status.HTTP_201_CREATED)


@api_view(["GET"])
def list_packets(request, session_id):
    """Return lightweight paginated/filtered packets (layers/hex deferred)."""
    session = get_object_or_404(CaptureSession, pk=session_id)

    qs = PacketRecord.objects.filter(session=session).defer("layers_json", "raw_hex")
    qs = apply_packet_filters(qs, request.query_params)

    try:
        offset = max(0, int(request.query_params.get("offset", 0)))
    except ValueError:
        offset = 0
    try:
        limit = int(request.query_params.get("limit", 1000))
    except ValueError:
        limit = 1000
    limit = max(1, min(limit, 5000))

    total = qs.count()
    items = qs.order_by("number")[offset : offset + limit]

    return Response(
        {
            "session_id": str(session.id),
            "total": total,
            "offset": offset,
            "limit": limit,
            "packets": PacketSummarySerializer(items, many=True).data,
        }
    )


@api_view(["GET"])
def packet_detail(request, session_id, number: int):
    """Return full packet dissection: layer tree, offsets, and masked hex."""
    session = get_object_or_404(CaptureSession, pk=session_id)
    pkt = get_object_or_404(PacketRecord, session=session, number=number)
    return Response(PacketDetailSerializer(pkt).data)


@api_view(["GET"])
def session_metrics(request, session_id):
    """Aggregate dashboard metrics for a session (respects packet filter params)."""
    session = get_object_or_404(CaptureSession, pk=session_id)
    qs = apply_packet_filters(PacketRecord.objects.filter(session=session), request.query_params)

    agg = qs.aggregate(
        total_packets=Count("id"),
        total_bytes=Sum("length"),
        min_ts=Min("timestamp"),
        max_ts=Max("timestamp"),
        unique_src=Count("src_ip", distinct=True),
        unique_dst=Count("dst_ip", distinct=True),
    )

    total_packets = agg["total_packets"] or 0
    total_bytes = agg["total_bytes"] or 0
    masked_packets = qs.filter(has_masked_data=True).count() if total_packets else 0

    min_ts = agg["min_ts"]
    max_ts = agg["max_ts"]
    if min_ts is not None and max_ts is not None:
        span = max(0.0, float(max_ts) - float(min_ts))
        duration = max(1.0, span)
    else:
        span = 0.0
        duration = 0.0

    protocol_rows = (
        qs.values("protocol")
        .annotate(count=Count("id"), bytes=Sum("length"))
        .order_by("-count")
    )
    top_src_rows = (
        qs.exclude(src_ip="")
        .values("src_ip")
        .annotate(count=Count("id"), bytes=Sum("length"))
        .order_by("-count")[:8]
    )
    top_dst_rows = (
        qs.exclude(dst_ip="")
        .values("dst_ip")
        .annotate(count=Count("id"), bytes=Sum("length"))
        .order_by("-count")[:8]
    )

    # Time-series buckets for PPS and bandwidth charts (auto-coarsen long captures)
    timeline = []
    bucket_sec = 1
    if total_packets > 0 and min_ts is not None and max_ts is not None:
        bucket_sec = max(1, int(math.ceil(max(span, 1.0) / 120.0)))
        buckets: dict[int, list[int]] = defaultdict(lambda: [0, 0])
        for ts, length in qs.values_list("timestamp", "length").iterator(chunk_size=2000):
            b_idx = int((float(ts) - float(min_ts)) // bucket_sec)
            buckets[b_idx][0] += 1
            buckets[b_idx][1] += int(length or 0)

        max_idx = max(buckets.keys()) if buckets else 0
        # Fill gaps with zeros so charts show quiet periods honestly
        for b_idx in range(min(max_idx + 1, 180)):
            pkt_c, byte_c = buckets.get(b_idx, [0, 0])
            bucket_ts = float(min_ts) + b_idx * bucket_sec
            label = datetime.fromtimestamp(bucket_ts, tz=dt_timezone.utc).strftime("%H:%M:%S")
            timeline.append(
                {
                    "ts": round(bucket_ts, 3),
                    "label": label,
                    "packets": pkt_c,
                    "bytes": byte_c,
                    "pps": round(pkt_c / bucket_sec, 2),
                    "bps": round(byte_c / bucket_sec, 2),
                }
            )

    return Response(
        {
            "session_id": str(session.id),
            "bucket_seconds": bucket_sec,
            "summary": {
                "total_packets": total_packets,
                "total_bytes": total_bytes,
                "unique_src_ips": agg["unique_src"] or 0,
                "unique_dst_ips": agg["unique_dst"] or 0,
                "duration_seconds": round(span, 2),
                "avg_pps": round(total_packets / duration, 2) if duration > 0 else 0.0,
                "avg_bps": round(total_bytes / duration, 2) if duration > 0 else 0.0,
                "masked_packets": masked_packets,
            },
            "protocol_distribution": [
                {
                    "protocol": r["protocol"],
                    "count": r["count"],
                    "bytes": r["bytes"] or 0,
                }
                for r in protocol_rows
            ],
            "top_src_ips": [
                {"ip": r["src_ip"], "count": r["count"], "bytes": r["bytes"] or 0}
                for r in top_src_rows
            ],
            "top_dst_ips": [
                {"ip": r["dst_ip"], "count": r["count"], "bytes": r["bytes"] or 0}
                for r in top_dst_rows
            ],
            "timeline": timeline,
        }
    )


@api_view(["GET"])
def get_interfaces(request):
    """List local network interfaces available for live packet capture."""
    try:
        items = list_network_interfaces()
    except CaptureDriverError as exc:
        return error_response(exc.code, exc.message, exc.hint, exc.status)
    return Response(items)


@api_view(["GET"])
def capture_status(request):
    """Return the current state of the single-process CaptureEngine."""
    return Response(capture_engine.get_state())


@api_view(["POST"])
def capture_start(request):
    interface_name = (request.data.get("interface") or "").strip()
    if not interface_name:
        return error_response(
            code="missing_interface",
            message="Please select a network interface before starting capture.",
            hint="Choose Wi-Fi, Ethernet, or Loopback from the dropdown list.",
            http_status=400,
        )
    session_name = (request.data.get("name") or "").strip() or None
    try:
        state = capture_engine.start(interface_name, session_name=session_name)
    except CaptureDriverError as exc:
        return error_response(exc.code, exc.message, exc.hint, exc.status)
    return Response(state, status=status.HTTP_201_CREATED)


@api_view(["POST"])
def capture_pause(request):
    try:
        state = capture_engine.pause()
    except CaptureDriverError as exc:
        return error_response(exc.code, exc.message, exc.hint, exc.status)
    return Response(state)


@api_view(["POST"])
def capture_resume(request):
    try:
        state = capture_engine.resume()
    except CaptureDriverError as exc:
        return error_response(exc.code, exc.message, exc.hint, exc.status)
    return Response(state)


@api_view(["POST"])
def capture_stop(request):
    state = capture_engine.stop()
    return Response(state)


@api_view(["POST"])
def capture_clear(request):
    session_id = (request.data.get("session_id") or "").strip() or None
    state = capture_engine.clear(session_id=session_id)
    return Response(state)


def _csv_safe(value) -> str:
    """Neutralize spreadsheet formula injection (=, +, -, @, tab, CR)."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


@api_view(["GET"])
def list_session_alerts(request, session_id):
    session = get_object_or_404(CaptureSession, pk=session_id)
    qs = AlertEvent.objects.filter(session=session)

    rule_key = (request.query_params.get("rule_key") or "").strip()
    if rule_key:
        qs = qs.filter(rule_key=rule_key)

    severity = (request.query_params.get("severity") or "").strip()
    if severity:
        qs = qs.filter(severity=severity)

    ack_param = (request.query_params.get("acknowledged") or "").strip().lower()
    if ack_param in ("true", "1"):
        qs = qs.filter(acknowledged=True)
    elif ack_param in ("false", "0"):
        qs = qs.filter(acknowledged=False)

    return Response(AlertEventSerializer(qs, many=True).data)


@api_view(["POST"])
def analyze_session_view(request, session_id):
    """Re-run detection rules across a session using the latest saved thresholds."""
    session = get_object_or_404(CaptureSession, pk=session_id)
    created = analyze_session(str(session.id), replace_existing=True)
    return Response(
        {
            "session_id": str(session.id),
            "alerts_count": len(created),
            "alerts": AlertEventSerializer(created, many=True).data,
        }
    )


@api_view(["PATCH"])
def update_alert(request, alert_id):
    alert = get_object_or_404(AlertEvent, pk=alert_id)
    if "acknowledged" in request.data:
        alert.acknowledged = bool(request.data["acknowledged"])
        alert.save(update_fields=["acknowledged"])
    return Response(AlertEventSerializer(alert).data)


@api_view(["GET"])
def list_alert_rules(request):
    rules = AlertRuleConfig.objects.all()
    return Response(AlertRuleConfigSerializer(rules, many=True).data)


@api_view(["PATCH"])
def update_alert_rule(request, rule_key: str):
    rule = get_object_or_404(AlertRuleConfig, rule_key=rule_key)
    serializer = AlertRuleConfigSerializer(rule, data=request.data, partial=True)
    if not serializer.is_valid():
        return error_response(
            code="validation_error",
            message="Invalid alert rule configuration.",
            hint=str(serializer.errors),
            http_status=400,
        )
    # Basic sanity bounds so bad thresholds don't break detection
    validated = serializer.validated_data
    if "threshold" in validated and float(validated["threshold"]) < 1:
        return error_response("validation_error", "Threshold must be at least 1.", http_status=400)
    if "window_seconds" in validated and int(validated["window_seconds"]) < 1:
        return error_response("validation_error", "Window must be at least 1 second.", http_status=400)
    if "min_baseline_pps" in validated and float(validated["min_baseline_pps"]) < 0:
        return error_response("validation_error", "Minimum baseline PPS cannot be negative.", http_status=400)

    serializer.save()
    return Response(serializer.data)


@api_view(["GET"])
def export_pcap(request, session_id):
    """Download the stored (credential-masked) .pcap file for a session."""
    session = get_object_or_404(CaptureSession, pk=session_id)
    if not session.stored_pcap_path:
        return error_response(
            code="no_pcap_file",
            message="No PCAP file is stored for this session.",
            http_status=404,
        )
    safe_stored = os.path.basename(session.stored_pcap_path)
    full_path = (settings.PCAP_STORE_DIR / safe_stored).resolve()
    if full_path.parent != settings.PCAP_STORE_DIR.resolve() or not full_path.exists():
        return error_response(
            code="file_missing",
            message="Stored PCAP file could not be found on disk.",
            http_status=404,
        )
    download_name = sanitize_display_filename(session.source_filename or session.name)
    if not download_name.lower().endswith(".pcap"):
        download_name = f"{download_name}.pcap"

    response = FileResponse(
        open(full_path, "rb"),
        as_attachment=True,
        filename=download_name,
        content_type="application/vnd.tcpdump.pcap",
    )
    response["X-PacketScope-Masked"] = "true"
    return response


@api_view(["GET"])
def export_csv(request, session_id):
    """Stream filtered packet summaries as a formula-injection-safe CSV."""
    session = get_object_or_404(CaptureSession, pk=session_id)
    qs = apply_packet_filters(
        PacketRecord.objects.filter(session=session).defer("layers_json", "raw_hex"),
        request.query_params,
    ).order_by("number")

    download_name = sanitize_display_filename(session.source_filename or session.name)
    if download_name.lower().endswith((".pcap", ".pcapng")):
        download_name = download_name.rsplit(".", 1)[0]
    download_name = f"{download_name}.csv"

    def _row_stream():
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "number",
                "timestamp_iso",
                "src_ip",
                "dst_ip",
                "protocol",
                "src_port",
                "dst_port",
                "length",
                "has_masked_data",
                "info",
            ]
        )
        yield buf.getvalue()
        buf.seek(0)
        buf.truncate(0)

        for p in qs.iterator(chunk_size=1000):
            ts_iso = datetime.fromtimestamp(float(p.timestamp), tz=dt_timezone.utc).isoformat()
            writer.writerow(
                [
                    p.number,
                    ts_iso,
                    _csv_safe(p.src_ip),
                    _csv_safe(p.dst_ip),
                    _csv_safe(p.protocol),
                    p.src_port if p.src_port is not None else "",
                    p.dst_port if p.dst_port is not None else "",
                    p.length,
                    "true" if p.has_masked_data else "false",
                    _csv_safe(p.info),
                ]
            )
            yield buf.getvalue()
            buf.seek(0)
            buf.truncate(0)

    response = StreamingHttpResponse(_row_stream(), content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="{download_name}"'
    response["X-PacketScope-Masked"] = "true"
    return response
