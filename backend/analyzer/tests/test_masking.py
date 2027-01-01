"""Unit tests for equal-length credential and header masking."""

from django.test import SimpleTestCase
from analyzer.masking import mask_sensitive_bytes, mask_sensitive_text


class MaskingTests(SimpleTestCase):
    def test_masks_bearer_and_cookie_preserving_length(self):
        raw = (
            b"GET /me HTTP/1.1\r\n"
            b"Host: example.test\r\n"
            b"Authorization: Bearer super-secret-jwt-token\r\n"
            b"Cookie: session=abc123def456\r\n"
            b"X-API-Key: key-998877\r\n\r\n"
        )
        masked, fields = mask_sensitive_bytes(raw)
        self.assertEqual(len(masked), len(raw))
        self.assertNotIn(b"super-secret-jwt-token", masked)
        self.assertNotIn(b"abc123def456", masked)
        self.assertNotIn(b"key-998877", masked)
        # Non-secret headers and scheme labels remain intact
        self.assertIn(b"Host: example.test", masked)
        self.assertIn(b"Authorization: Bearer ", masked)
        self.assertIn("Authorization", fields)
        self.assertIn("Cookie", fields)
        self.assertIn("X-API-Key", fields)

    def test_masks_form_credentials_and_ftp_pass(self):
        raw = b"username=alice&password=MySecret!123&token=tok_xyz\r\n"
        masked, fields = mask_sensitive_bytes(raw)
        self.assertEqual(len(masked), len(raw))
        self.assertIn(b"username=alice", masked)
        self.assertNotIn(b"MySecret!123", masked)
        self.assertNotIn(b"tok_xyz", masked)
        self.assertIn("password", fields)
        self.assertIn("token", fields)

        ftp = b"USER bob\r\nPASS hunter2\r\n"
        ftp_masked, ftp_fields = mask_sensitive_bytes(ftp)
        self.assertEqual(len(ftp_masked), len(ftp))
        self.assertIn(b"USER bob", ftp_masked)
        self.assertNotIn(b"hunter2", ftp_masked)
        self.assertIn("FTP PASS", ftp_fields)

    def test_text_masking_leaves_clean_text_untouched(self):
        clean = "GET /status HTTP/1.1"
        self.assertEqual(mask_sensitive_text(clean), clean)
        dirty = "Authorization: Basic dXNlcjpwYXNz"
        self.assertNotIn("dXNlcjpwYXNz", mask_sensitive_text(dirty))
