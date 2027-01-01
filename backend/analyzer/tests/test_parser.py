"""Unit tests for Scapy packet dissection and byte-offset alignment."""

from django.test import SimpleTestCase
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from analyzer.parser import parse_packet


class ParserTests(SimpleTestCase):
    def test_http_packet_masks_secrets_and_aligns_offsets(self):
        http = (
            b"GET /api HTTP/1.1\r\n"
            b"Host: api.example.test\r\n"
            b"Authorization: Bearer top-secret-token\r\n\r\n"
        )
        pkt = Ether() / IP(src="192.0.2.10", dst="203.0.113.80") / TCP(sport=50001, dport=80, flags="PA") / Raw(load=http)
        parsed = parse_packet(pkt, number=1, timestamp=1700000000.5)

        self.assertEqual(parsed["protocol"], "HTTP")
        self.assertEqual(parsed["src_ip"], "192.0.2.10")
        self.assertEqual(parsed["dst_port"], 80)
        self.assertTrue(parsed["has_masked_data"])
        self.assertNotIn("top-secret-token", parsed["info"])
        self.assertNotIn(b"top-secret-token", parsed["masked_raw_bytes"])

        # Layer byte ranges must partition the full wire frame exactly
        total_len = sum(layer["length"] for layer in parsed["layers"])
        self.assertEqual(total_len, len(bytes.fromhex(parsed["raw_hex"])))

    def test_dns_query_and_response(self):
        q = Ether() / IP(src="192.0.2.1", dst="198.51.100.53") / UDP(sport=51111, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.test"))
        pq = parse_packet(q, number=2)
        self.assertEqual(pq["protocol"], "DNS")
        self.assertIn("DNS Query example.test", pq["info"])

        r = (
            Ether()
            / IP(src="198.51.100.53", dst="192.0.2.1")
            / UDP(sport=53, dport=51111)
            / DNS(qr=1, qd=DNSQR(qname="example.test"), an=DNSRR(rrname="example.test", rdata="203.0.113.10"))
        )
        pr = parse_packet(r, number=3)
        self.assertEqual(pr["protocol"], "DNS")
        self.assertIn("203.0.113.10", pr["info"])

    def test_arp_and_icmp_and_tls_and_ipv6(self):
        arp = Ether() / ARP(op=1, psrc="192.0.2.5", pdst="192.0.2.1")
        self.assertEqual(parse_packet(arp, 1)["protocol"], "ARP")

        icmp = Ether() / IP(src="192.0.2.5", dst="192.0.2.1") / ICMP(type=8, id=1, seq=1)
        pa = parse_packet(icmp, 2)
        self.assertEqual(pa["protocol"], "ICMP")
        self.assertIn("Echo Request", pa["info"])

        tls = Ether() / IP(src="192.0.2.5", dst="203.0.113.80") / TCP(sport=52000, dport=443, flags="PA") / Raw(load=b"\x16\x03\x03\x00\x10\x01" + b"\x00" * 16)
        pt = parse_packet(tls, 3)
        self.assertEqual(pt["protocol"], "TLS")
        self.assertIn("Client Hello", pt["info"])

        ip6 = Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(sport=50000, dport=8080, flags="S")
        p6 = parse_packet(ip6, 4)
        self.assertEqual(p6["src_ip"], "2001:db8::1")
        self.assertEqual(p6["protocol"], "TCP")
