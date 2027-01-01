"""Unit tests for PCAP/PCAPNG upload validation and filename sanitization."""

from django.test import SimpleTestCase
from analyzer.pcap_io import PcapIoError, sanitize_display_filename, validate_pcap_file


class PcapIoValidationTests(SimpleTestCase):
    def test_rejects_bad_extension(self):
        with self.assertRaises(PcapIoError) as ctx:
            validate_pcap_file("notes.txt", 100, b"\xd4\xc3\xb2\xa1\x02\x00")
        self.assertEqual(ctx.exception.code, "invalid_file_type")

    def test_rejects_empty_file(self):
        with self.assertRaises(PcapIoError) as ctx:
            validate_pcap_file("empty.pcap", 0, b"")
        self.assertEqual(ctx.exception.code, "empty_file")

    def test_rejects_oversized_file(self):
        with self.assertRaises(PcapIoError) as ctx:
            validate_pcap_file("huge.pcap", 60 * 1024 * 1024, b"\xd4\xc3\xb2\xa1\x02\x00")
        self.assertEqual(ctx.exception.code, "file_too_large")

    def test_rejects_spoofed_magic_bytes(self):
        with self.assertRaises(PcapIoError) as ctx:
            validate_pcap_file("fake.pcap", 128, b"hello world")
        self.assertEqual(ctx.exception.code, "invalid_file_magic")

    def test_accepts_pcap_and_pcapng_magic_headers(self):
        validate_pcap_file("ok.pcap", 24, b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00")
        validate_pcap_file("ok.pcapng", 28, b"\x0a\x0d\x0d\x0a\x1c\x00\x00\x00")

    def test_sanitizes_path_traversal_characters(self):
        self.assertEqual(sanitize_display_filename("../../evil;name.pcap"), "evil_name.pcap")
