"""Packet dissection module turning Scapy packets into structured JSON.

Extracts:
- Lightweight summary fields for the virtualized packet table
- Expandable protocol layer tree (Ethernet, ARP, IP/IPv6, TCP/UDP/ICMP, DNS, HTTP, TLS)
- Exact byte offsets (offset, length) per layer for synchronized hex/ASCII highlighting
- Masked raw frame bytes (equal-length '*' replacement)
"""

from __future__ import annotations

import time
from typing import Any

from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import (
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    IPv6,
)
from scapy.layers.l2 import ARP, Dot1Q, Ether
from scapy.packet import Packet, Raw

from analyzer.masking import mask_sensitive_bytes, mask_sensitive_text

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"PATCH ", b"HEAD ", b"OPTIONS ")

TCP_FLAG_LABELS = {
    "F": "FIN",
    "S": "SYN",
    "R": "RST",
    "P": "PSH",
    "A": "ACK",
    "U": "URG",
    "E": "ECE",
    "C": "CWR",
}

ICMP_TYPES = {
    0: "Echo Reply",
    3: "Destination Unreachable",
    5: "Redirect",
    8: "Echo Request",
    11: "Time Exceeded",
}

DNS_RCODES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


def _safe_decode(data: bytes, limit: int = 2048) -> str:
    return data[:limit].decode("utf-8", errors="replace")


def _format_tcp_flags(flag_str: str) -> str:
    names = [TCP_FLAG_LABELS.get(ch, ch) for ch in flag_str]
    return ", ".join(names) if names else "NONE"


def _is_http_payload(payload: bytes) -> bool:
    if not payload:
        return False
    return payload.startswith(HTTP_METHODS) or payload.startswith(b"HTTP/1.")


def _is_tls_record(payload: bytes, sport: int | None, dport: int | None) -> bool:
    """Detect TLS record headers (content types 20-23, TLS 1.0-1.3 version bytes)."""
    if len(payload) < 5:
        return False
    content_type = payload[0]
    major, minor = payload[1], payload[2]
    is_tls_header = content_type in (20, 21, 22, 23) and major == 3 and minor in (0, 1, 2, 3, 4)
    if is_tls_header:
        return True
    return sport == 443 or dport == 443


def _tls_summary(payload: bytes) -> str:
    content_map = {
        20: "Change Cipher Spec",
        21: "Alert",
        22: "Handshake",
        23: "Application Data",
    }
    if len(payload) >= 6:
        ct = content_map.get(payload[0], "TLS Record")
        version_map = {0: "SSLv3", 1: "TLSv1.0", 2: "TLSv1.1", 3: "TLSv1.2", 4: "TLSv1.3"}
        ver = version_map.get(payload[2], "TLS")
        if payload[0] == 22:
            hs_type = {1: "Client Hello", 2: "Server Hello", 11: "Certificate"}.get(
                payload[5], "Handshake"
            )
            return f"{ver} {hs_type}"
        return f"{ver} {ct}"
    return "TLS Encrypted Traffic"


def _parse_http(payload_masked: bytes) -> tuple[str, list[dict[str, Any]]]:
    """Parse HTTP start line, headers, and short masked body preview."""
    raw_text = _safe_decode(payload_masked, limit=4096)
    head, _, body = raw_text.partition("\r\n\r\n")
    if "\r\n\r\n" not in raw_text:
        head, _, body = raw_text.partition("\n\n")

    lines = head.splitlines()
    start_line = mask_sensitive_text(lines[0].strip()) if lines else "HTTP"
    fields: list[dict[str, Any]] = [{"name": "Start Line", "value": start_line}]

    for line in lines[1:40]:
        if ":" in line:
            k, v = line.split(":", 1)
            fields.append({"name": k.strip(), "value": mask_sensitive_text(f"{k.strip()}: {v.strip()}").split(":", 1)[1].strip()})

    if body:
        preview = mask_sensitive_text(body.strip()[:300])
        fields.append({"name": "Body Preview", "value": preview})

    return start_line, fields


def _parse_dns(dns_layer: DNS) -> tuple[str, list[dict[str, Any]]]:
    """Parse DNS header, questions, and answers."""
    is_response = bool(dns_layer.qr)
    rcode_name = DNS_RCODES.get(int(dns_layer.rcode or 0), str(dns_layer.rcode))
    fields: list[dict[str, Any]] = [
        {"name": "Transaction ID", "value": hex(int(dns_layer.id or 0))},
        {"name": "Type", "value": "Response" if is_response else "Query"},
        {"name": "Response Code", "value": rcode_name},
        {"name": "Questions", "value": str(int(dns_layer.qdcount or 0))},
        {"name": "Answers", "value": str(int(dns_layer.ancount or 0))},
    ]

    qnames: list[str] = []
    if dns_layer.qd:
        qd = dns_layer.qd
        # Scapy chains DNS records via .payload
        count = 0
        while qd and count < 10:
            name = getattr(qd, "qname", None)
            if name:
                decoded = name.decode("utf-8", errors="replace").rstrip(".")
                qnames.append(decoded)
                fields.append({"name": f"Query {count + 1}", "value": decoded})
            qd = qd.payload if hasattr(qd, "payload") and qd.payload else None
            count += 1

    answers: list[str] = []
    if dns_layer.an:
        an = dns_layer.an
        count = 0
        while an and count < 10:
            rdata = getattr(an, "rdata", None)
            rrname = getattr(an, "rrname", None)
            if rdata is not None:
                rr_str = rrname.decode("utf-8", errors="replace").rstrip(".") if isinstance(rrname, bytes) else str(rrname or "")
                rd_str = rdata.decode("utf-8", errors="replace") if isinstance(rdata, bytes) else str(rdata)
                answers.append(rd_str)
                fields.append({"name": f"Answer {count + 1}", "value": f"{rr_str} -> {rd_str}"})
            an = an.payload if hasattr(an, "payload") and an.payload else None
            count += 1

    primary_q = qnames[0] if qnames else "DNS"
    if is_response:
        ans_text = ", ".join(answers[:2]) if answers else rcode_name
        summary = f"DNS Response {primary_q} -> {ans_text}"
    else:
        summary = f"DNS Query {primary_q}"

    return summary, fields


def parse_packet(pkt: Packet, number: int, timestamp: float | None = None) -> dict[str, Any]:
    """Dissect a Scapy packet into PacketScope's normalized dictionary.

    Masking is applied to raw frame bytes FIRST so that both the layer tree
    and hex/ASCII dump share the exact same redacted bytes and byte offsets.
    """
    ts = float(timestamp if timestamp is not None else getattr(pkt, "time", time.time()))
    original_raw = bytes(pkt)
    masked_raw, masked_fields = mask_sensitive_bytes(original_raw)
    has_masked_data = len(masked_fields) > 0

    layers: list[dict[str, Any]] = []
    offset = 0

    src_ip = ""
    dst_ip = ""
    src_port: int | None = None
    dst_port: int | None = None
    protocol = "OTHER"
    info = pkt.summary()

    # 1. Ethernet / Link layer
    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        eth_len = 14
        eth_fields = [
            {"name": "Destination MAC", "value": eth.dst},
            {"name": "Source MAC", "value": eth.src},
            {"name": "EtherType", "value": hex(int(eth.type or 0))},
        ]
        if pkt.haslayer(Dot1Q):
            eth_len += 4
            eth_fields.append({"name": "VLAN ID", "value": str(pkt[Dot1Q].vlan)})
        layers.append(
            {
                "name": "Ethernet II",
                "offset": offset,
                "length": eth_len,
                "fields": eth_fields,
            }
        )
        offset += eth_len
        src_ip = eth.src
        dst_ip = eth.dst

    # 2. ARP
    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        op_label = {1: "who-has (Request)", 2: "is-at (Reply)"}.get(int(arp.op or 0), str(arp.op))
        src_ip = arp.psrc
        dst_ip = arp.pdst
        protocol = "ARP"
        if int(arp.op or 0) == 1:
            info = f"Who has {arp.pdst}? Tell {arp.psrc}"
        elif int(arp.op or 0) == 2:
            info = f"{arp.psrc} is at {arp.hwsrc}"
        else:
            info = f"ARP {op_label}"
        arp_len = min(28, max(0, len(masked_raw) - offset))
        layers.append(
            {
                "name": "ARP",
                "offset": offset,
                "length": arp_len,
                "fields": [
                    {"name": "Operation", "value": op_label},
                    {"name": "Sender MAC", "value": arp.hwsrc},
                    {"name": "Sender IP", "value": arp.psrc},
                    {"name": "Target MAC", "value": arp.hwdst},
                    {"name": "Target IP", "value": arp.pdst},
                ],
            }
        )
        offset += arp_len

    # 3. Network layer: IPv4 or IPv6
    elif pkt.haslayer(IP):
        ip = pkt[IP]
        src_ip = ip.src
        dst_ip = ip.dst
        ihl_bytes = int(ip.ihl or 5) * 4
        layers.append(
            {
                "name": "Internet Protocol v4 (IPv4)",
                "offset": offset,
                "length": ihl_bytes,
                "fields": [
                    {"name": "Version", "value": str(ip.version)},
                    {"name": "Header Length", "value": f"{ihl_bytes} bytes"},
                    {"name": "Total Length", "value": f"{ip.len} bytes"},
                    {"name": "TTL", "value": str(ip.ttl)},
                    {"name": "Protocol", "value": str(ip.proto)},
                    {"name": "Source IP", "value": ip.src},
                    {"name": "Destination IP", "value": ip.dst},
                ],
            }
        )
        offset += ihl_bytes
    elif pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        src_ip = ip6.src
        dst_ip = ip6.dst
        layers.append(
            {
                "name": "Internet Protocol v6 (IPv6)",
                "offset": offset,
                "length": 40,
                "fields": [
                    {"name": "Version", "value": "6"},
                    {"name": "Payload Length", "value": f"{ip6.plen} bytes"},
                    {"name": "Hop Limit", "value": str(ip6.hlim)},
                    {"name": "Next Header", "value": str(ip6.nh)},
                    {"name": "Source IP", "value": ip6.src},
                    {"name": "Destination IP", "value": ip6.dst},
                ],
            }
        )
        offset += 40

    # 4. Transport layer: TCP / UDP / ICMP / ICMPv6
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
        protocol = "TCP"
        tcp_hdr_len = int(tcp.dataofs or 5) * 4
        flag_str = str(tcp.flags)
        flag_desc = _format_tcp_flags(flag_str)
        layers.append(
            {
                "name": "Transmission Control Protocol (TCP)",
                "offset": offset,
                "length": tcp_hdr_len,
                "fields": [
                    {"name": "Source Port", "value": str(src_port)},
                    {"name": "Destination Port", "value": str(dst_port)},
                    {"name": "Sequence Number", "value": str(tcp.seq)},
                    {"name": "Acknowledgment", "value": str(tcp.ack)},
                    {"name": "Flags", "value": f"[{flag_desc}] ({flag_str})"},
                    {"name": "Window Size", "value": str(tcp.window)},
                    {"name": "Header Length", "value": f"{tcp_hdr_len} bytes"},
                ],
            }
        )
        offset += tcp_hdr_len
        payload_len = max(0, len(masked_raw) - offset)
        # Slice masked payload from masked_raw so offsets & redactions match
        payload_masked = masked_raw[offset:] if payload_len > 0 else b""
        info = f"{src_port} -> {dst_port} [{flag_desc}] Seq={tcp.seq} Ack={tcp.ack} Len={payload_len}"

        # Application layer over TCP
        if pkt.haslayer(DNS):
            protocol = "DNS"
            dns_summary, dns_fields = _parse_dns(pkt[DNS])
            info = dns_summary
            layers.append(
                {
                    "name": "Domain Name System (DNS)",
                    "offset": offset,
                    "length": payload_len,
                    "fields": dns_fields,
                }
            )
        elif _is_http_payload(payload_masked):
            protocol = "HTTP"
            http_summary, http_fields = _parse_http(payload_masked)
            info = http_summary
            layers.append(
                {
                    "name": "Hypertext Transfer Protocol (HTTP)",
                    "offset": offset,
                    "length": payload_len,
                    "masked": has_masked_data,
                    "fields": http_fields,
                }
            )
        elif payload_len > 0 and _is_tls_record(payload_masked, src_port, dst_port):
            protocol = "TLS"
            tls_info = _tls_summary(payload_masked)
            info = tls_info
            layers.append(
                {
                    "name": "Transport Layer Security (TLS)",
                    "offset": offset,
                    "length": payload_len,
                    "fields": [
                        {"name": "Record Summary", "value": tls_info},
                        {"name": "Encrypted Bytes", "value": f"{payload_len} bytes"},
                    ],
                }
            )
        elif payload_len > 0:
            preview = mask_sensitive_text(_safe_decode(payload_masked, limit=180))
            layers.append(
                {
                    "name": "Payload Data",
                    "offset": offset,
                    "length": payload_len,
                    "masked": has_masked_data,
                    "fields": [
                        {"name": "Size", "value": f"{payload_len} bytes"},
                        {"name": "Preview", "value": preview},
                    ],
                }
            )

    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        src_port = int(udp.sport)
        dst_port = int(udp.dport)
        protocol = "UDP"
        udp_hdr_len = 8
        layers.append(
            {
                "name": "User Datagram Protocol (UDP)",
                "offset": offset,
                "length": udp_hdr_len,
                "fields": [
                    {"name": "Source Port", "value": str(src_port)},
                    {"name": "Destination Port", "value": str(dst_port)},
                    {"name": "Length", "value": f"{udp.len} bytes"},
                ],
            }
        )
        offset += udp_hdr_len
        payload_len = max(0, len(masked_raw) - offset)
        info = f"{src_port} -> {dst_port} Len={payload_len}"

        if pkt.haslayer(DNS):
            protocol = "DNS"
            dns_summary, dns_fields = _parse_dns(pkt[DNS])
            info = dns_summary
            layers.append(
                {
                    "name": "Domain Name System (DNS)",
                    "offset": offset,
                    "length": payload_len,
                    "fields": dns_fields,
                }
            )
        elif payload_len > 0:
            payload_masked = masked_raw[offset:]
            layers.append(
                {
                    "name": "Payload Data",
                    "offset": offset,
                    "length": payload_len,
                    "masked": has_masked_data,
                    "fields": [
                        {"name": "Size", "value": f"{payload_len} bytes"},
                        {
                            "name": "Preview",
                            "value": mask_sensitive_text(_safe_decode(payload_masked, limit=180)),
                        },
                    ],
                }
            )

    elif pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        protocol = "ICMP"
        t_name = ICMP_TYPES.get(int(icmp.type), f"Type {icmp.type}")
        info = f"ICMP {t_name} (code={icmp.code})"
        icmp_len = max(0, len(masked_raw) - offset)
        layers.append(
            {
                "name": "ICMP",
                "offset": offset,
                "length": min(8, icmp_len),
                "fields": [
                    {"name": "Type", "value": f"{icmp.type} ({t_name})"},
                    {"name": "Code", "value": str(icmp.code)},
                    {"name": "Identifier", "value": str(getattr(icmp, "id", ""))},
                    {"name": "Sequence", "value": str(getattr(icmp, "seq", ""))},
                ],
            }
        )
    elif pkt.haslayer(ICMPv6EchoRequest) or pkt.haslayer(ICMPv6EchoReply) or pkt.haslayer(ICMPv6ND_NS) or pkt.haslayer(ICMPv6ND_NA):
        protocol = "ICMPv6"
        info = pkt.summary()
        layers.append(
            {
                "name": "ICMPv6",
                "offset": offset,
                "length": max(0, len(masked_raw) - offset),
                "fields": [{"name": "Summary", "value": info}],
            }
        )
    elif pkt.haslayer(Raw) and protocol == "OTHER":
        payload_len = max(0, len(masked_raw) - offset)
        if payload_len > 0:
            layers.append(
                {
                    "name": "Raw Data",
                    "offset": offset,
                    "length": payload_len,
                    "fields": [{"name": "Size", "value": f"{payload_len} bytes"}],
                }
            )

    if has_masked_data:
        masked_note = f" [masked: {', '.join(masked_fields)}]"
        info = mask_sensitive_text(info)
        if len(info) + len(masked_note) <= 255:
            info += masked_note

    return {
        "number": number,
        "timestamp": ts,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "length": len(original_raw),
        "info": mask_sensitive_text(info)[:255],
        "has_masked_data": has_masked_data,
        "masked_fields": masked_fields,
        "layers": layers,
        "raw_hex": masked_raw.hex(),
        "masked_raw_bytes": masked_raw,
    }
