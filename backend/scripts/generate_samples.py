"""Generate synthetic sample PCAP files for PacketScope demos and testing.

All IP addresses use RFC 5737 documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24) and all credentials are fake placeholders
so the files are safe to share and commit to Git.
"""

from __future__ import annotations

import time
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"
SAMPLES_DIR.mkdir(parents=True, exist_ok=True)


def _ts(base: float, offset: float) -> float:
    return round(base + offset, 6)


def build_normal_web_dns(base_ts: float) -> list:
    pkts = []
    client_mac = "02:00:00:00:00:10"
    server_mac = "02:00:00:00:00:20"
    gw_mac = "02:00:00:00:00:01"
    client_ip = "192.0.2.10"
    dns_ip = "198.51.100.53"
    web_ip = "203.0.113.80"

    # ARP request / reply
    p = Ether(src=client_mac, dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=1, hwsrc=client_mac, psrc=client_ip, hwdst="00:00:00:00:00:00", pdst="192.0.2.1"
    )
    p.time = _ts(base_ts, 0.05)
    pkts.append(p)

    p = Ether(src=gw_mac, dst=client_mac) / ARP(
        op=2, hwsrc=gw_mac, psrc="192.0.2.1", hwdst=client_mac, pdst=client_ip
    )
    p.time = _ts(base_ts, 0.08)
    pkts.append(p)

    # ICMP ping pair
    for i in range(3):
        req = Ether(src=client_mac, dst=gw_mac) / IP(src=client_ip, dst="192.0.2.1") / ICMP(type=8, id=100, seq=i + 1)
        req.time = _ts(base_ts, 0.2 + i * 0.4)
        pkts.append(req)
        rep = Ether(src=gw_mac, dst=client_mac) / IP(src="192.0.2.1", dst=client_ip) / ICMP(type=0, id=100, seq=i + 1)
        rep.time = _ts(base_ts, 0.22 + i * 0.4)
        pkts.append(rep)

    # DNS query & response
    for idx, domain in enumerate(["api.example.test", "docs.packetscope.test", "cdn.example.test"]):
        dq = (
            Ether(src=client_mac, dst=gw_mac)
            / IP(src=client_ip, dst=dns_ip)
            / UDP(sport=51000 + idx, dport=53)
            / DNS(id=0x1200 + idx, rd=1, qd=DNSQR(qname=domain))
        )
        dq.time = _ts(base_ts, 1.5 + idx * 0.3)
        pkts.append(dq)

        dr = (
            Ether(src=gw_mac, dst=client_mac)
            / IP(src=dns_ip, dst=client_ip)
            / UDP(sport=53, dport=51000 + idx)
            / DNS(
                id=0x1200 + idx,
                qr=1,
                aa=1,
                rd=1,
                ra=1,
                qd=DNSQR(qname=domain),
                an=DNSRR(rrname=domain, ttl=120, rdata=web_ip),
            )
        )
        dr.time = _ts(base_ts, 1.54 + idx * 0.3)
        pkts.append(dr)

    # TCP 3-way handshake on HTTP port 80
    syn = Ether(src=client_mac, dst=server_mac) / IP(src=client_ip, dst=web_ip) / TCP(sport=52340, dport=80, flags="S", seq=1000)
    syn.time = _ts(base_ts, 2.5)
    pkts.append(syn)

    syn_ack = Ether(src=server_mac, dst=client_mac) / IP(src=web_ip, dst=client_ip) / TCP(sport=80, dport=52340, flags="SA", seq=5000, ack=1001)
    syn_ack.time = _ts(base_ts, 2.52)
    pkts.append(syn_ack)

    ack = Ether(src=client_mac, dst=server_mac) / IP(src=client_ip, dst=web_ip) / TCP(sport=52340, dport=80, flags="A", seq=1001, ack=5001)
    ack.time = _ts(base_ts, 2.53)
    pkts.append(ack)

    # HTTP GET with fake Authorization header & Cookie (to visibly demonstrate masking!)
    http_get = (
        b"GET /dashboard HTTP/1.1\r\n"
        b"Host: api.example.test\r\n"
        b"Authorization: Bearer fake-demo-token-987654\r\n"
        b"Cookie: sessionid=dummy-secret-cookie-42\r\n"
        b"User-Agent: PacketScope-Demo/1.0\r\n\r\n"
    )
    p_get = Ether(src=client_mac, dst=server_mac) / IP(src=client_ip, dst=web_ip) / TCP(sport=52340, dport=80, flags="PA", seq=1001, ack=5001) / Raw(load=http_get)
    p_get.time = _ts(base_ts, 2.6)
    pkts.append(p_get)

    http_200 = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Set-Cookie: theme=dark; sid=fake-sid-abc\r\n"
        b"Content-Length: 17\r\n\r\n"
        b'{"status":"live"}'
    )
    p_200 = Ether(src=server_mac, dst=client_mac) / IP(src=web_ip, dst=client_ip) / TCP(sport=80, dport=52340, flags="PA", seq=5001, ack=1001 + len(http_get)) / Raw(load=http_200)
    p_200.time = _ts(base_ts, 2.68)
    pkts.append(p_200)

    # HTTP POST form login with fake password (masked in both tree & hex dump)
    form_body = b"username=intern&password=DemoPassword99!&token=abc123xyz"
    http_post = (
        b"POST /login HTTP/1.1\r\n"
        b"Host: api.example.test\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        b"Content-Length: " + str(len(form_body)).encode() + b"\r\n\r\n" + form_body
    )
    p_post = Ether(src=client_mac, dst=server_mac) / IP(src=client_ip, dst=web_ip) / TCP(sport=52340, dport=80, flags="PA", seq=1001 + len(http_get), ack=5001 + len(http_200)) / Raw(load=http_post)
    p_post.time = _ts(base_ts, 3.1)
    pkts.append(p_post)

    # Simulated TLSv1.3 Client Hello header on port 443
    tls_ch = b"\x16\x03\x03\x00\x20\x01\x00\x00\x1c" + b"\xaa" * 28
    p_tls = Ether(src=client_mac, dst=server_mac) / IP(src=client_ip, dst=web_ip) / TCP(sport=52400, dport=443, flags="PA", seq=200, ack=300) / Raw(load=tls_ch)
    p_tls.time = _ts(base_ts, 3.8)
    pkts.append(p_tls)

    # More background web & UDP packets across a few seconds so dashboard charts look rich
    for i in range(18):
        sport = 53000 + i
        if i % 3 == 0:
            pkt = Ether(src=client_mac, dst=gw_mac) / IP(src=client_ip, dst="203.0.113.5") / UDP(sport=sport, dport=123) / Raw(load=b"ntp-probe")
        else:
            pkt = Ether(src=client_mac, dst=server_mac) / IP(src=client_ip, dst=web_ip) / TCP(sport=sport, dport=443, flags="A", seq=100 + i * 10, ack=200) / Raw(load=b"\x17\x03\x03\x00\x10" + b"\x00" * 16)
        pkt.time = _ts(base_ts, 4.0 + i * 0.35)
        pkts.append(pkt)

    return pkts


def build_port_scan_demo(base_ts: float) -> list:
    pkts = []
    scanner_ip = "198.51.100.42"
    target_ip = "192.0.2.10"
    src_mac = "02:00:00:00:00:42"
    dst_mac = "02:00:00:00:00:10"

    # A couple benign DNS packets first
    for idx in range(4):
        dq = Ether(src=dst_mac, dst=src_mac) / IP(src=target_ip, dst="198.51.100.53") / UDP(sport=54000 + idx, dport=53) / DNS(id=0x200 + idx, rd=1, qd=DNSQR(qname=f"svc{idx}.internal.test"))
        dq.time = _ts(base_ts, 0.2 * idx)
        pkts.append(dq)

    # Rapid SYN scan across 25 distinct destination ports in ~3.5 seconds
    scan_ports = [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
        993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443,
    ]
    for i, dport in enumerate(scan_ports):
        syn = (
            Ether(src=src_mac, dst=dst_mac)
            / IP(src=scanner_ip, dst=target_ip)
            / TCP(sport=45000 + i, dport=dport, flags="S", seq=10000 + i)
        )
        syn.time = _ts(base_ts, 1.0 + i * 0.14)
        pkts.append(syn)

        # Target responds RST-ACK on most closed ports, SYN-ACK on 80 & 443
        resp_flags = "SA" if dport in (80, 443) else "RA"
        resp = (
            Ether(src=dst_mac, dst=src_mac)
            / IP(src=target_ip, dst=scanner_ip)
            / TCP(sport=dport, dport=45000 + i, flags=resp_flags, seq=20000 + i, ack=10001 + i)
        )
        resp.time = _ts(base_ts, 1.02 + i * 0.14)
        pkts.append(resp)

    return pkts


def build_traffic_spike_demo(base_ts: float) -> list:
    pkts = []
    client_mac = "02:00:00:00:00:10"
    server_mac = "02:00:00:00:00:99"
    src_ip = "192.0.2.15"
    dst_ip = "203.0.113.99"

    # Quiet baseline: ~5 packets/second for 8 seconds
    for sec in range(8):
        for i in range(5):
            pkt = (
                Ether(src=client_mac, dst=server_mac)
                / IP(src=src_ip, dst=dst_ip)
                / UDP(sport=50000 + i, dport=9000)
                / Raw(load=b"heartbeat-baseline-payload")
            )
            pkt.time = _ts(base_ts, sec + i * 0.18)
            pkts.append(pkt)

    # Sudden spike: 220 packets within 1 second (t=8..9s)
    for i in range(220):
        pkt = (
            Ether(src=client_mac, dst=server_mac)
            / IP(src="198.51.100.77", dst=dst_ip)
            / UDP(sport=60000 + (i % 50), dport=9999)
            / Raw(load=b"B" * 300)
        )
        pkt.time = _ts(base_ts, 8.0 + (i / 220.0) * 0.95)
        pkts.append(pkt)

    # Cooldown: 4 seconds back to quiet baseline
    for sec in range(9, 13):
        for i in range(5):
            pkt = (
                Ether(src=client_mac, dst=server_mac)
                / IP(src=src_ip, dst=dst_ip)
                / UDP(sport=50000 + i, dport=9000)
                / Raw(load=b"heartbeat-baseline-payload")
            )
            pkt.time = _ts(base_ts, sec + i * 0.18)
            pkts.append(pkt)

    return pkts


def main() -> None:
    now = time.time() - 30.0
    files = {
        "normal_web_dns.pcap": build_normal_web_dns(now),
        "port_scan_demo.pcap": build_port_scan_demo(now),
        "traffic_spike_demo.pcap": build_traffic_spike_demo(now),
    }
    for name, pkts in files.items():
        out = SAMPLES_DIR / name
        wrpcap(str(out), pkts)
        print(f"Generated {out} ({len(pkts)} packets, {out.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
