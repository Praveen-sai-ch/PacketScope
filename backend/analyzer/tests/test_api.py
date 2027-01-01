"""Integration tests for PacketScope REST API endpoints."""

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase

from analyzer.models import AlertRuleConfig
from analyzer.views import _csv_safe


class ApiIntegrationTests(TestCase):
    def setUp(self):
        self.client = Client(HTTP_HOST="127.0.0.1:8000")

    def test_health_endpoint(self):
        resp = self.client.get("/api/v1/health/")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["status"], "ok")
        self.assertTrue(data["single_process_mode"])
        self.assertEqual(data["bound_host"], "127.0.0.1")

    def test_upload_validation_error_shape(self):
        bad_file = SimpleUploadedFile("spoof.pcap", b"plain text", content_type="application/octet-stream")
        resp = self.client.post("/api/v1/pcaps/upload/", {"file": bad_file})
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()["error"]["code"], "invalid_file_magic")

    def test_sample_load_filter_metrics_alerts_and_exports(self):
        # Load port scan sample
        res = self.client.post("/api/v1/samples/port_scan_demo.pcap/load/")
        self.assertEqual(res.status_code, 201)
        sid = res.json()["id"]

        # Packets list & protocol filter
        pkts_res = self.client.get(f"/api/v1/sessions/{sid}/packets/?protocol=TCP")
        self.assertEqual(pkts_res.status_code, 200)
        self.assertGreater(pkts_res.json()["total"], 0)

        # Packet detail
        first_num = pkts_res.json()["packets"][0]["number"]
        det_res = self.client.get(f"/api/v1/sessions/{sid}/packets/{first_num}/")
        self.assertEqual(det_res.status_code, 200)
        self.assertIn("layers", det_res.json())
        self.assertIn("raw_hex", det_res.json())

        # Metrics
        m_res = self.client.get(f"/api/v1/sessions/{sid}/metrics/")
        self.assertEqual(m_res.status_code, 200)
        self.assertIn("protocol_distribution", m_res.json())
        self.assertIn("timeline", m_res.json())

        # Alerts (only 1 true port scan, no false positive on replies)
        alerts_res = self.client.get(f"/api/v1/sessions/{sid}/alerts/")
        self.assertEqual(alerts_res.status_code, 200)
        alerts = alerts_res.json()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["source_ip"], "198.51.100.42")

        # CSV export & formula injection helper
        csv_res = self.client.get(f"/api/v1/sessions/{sid}/export/csv/")
        self.assertEqual(csv_res.status_code, 200)
        self.assertEqual(csv_res["X-PacketScope-Masked"], "true")
        self.assertEqual(_csv_safe("=cmd|' /C calc'!A0"), "'=cmd|' /C calc'!A0")

        # PCAP export
        pcap_res = self.client.get(f"/api/v1/sessions/{sid}/export/pcap/")
        self.assertEqual(pcap_res.status_code, 200)
        self.assertEqual(pcap_res["X-PacketScope-Masked"], "true")
        pcap_bytes = b"".join(pcap_res.streaming_content)
        pcap_res.close()
        self.assertGreater(len(pcap_bytes), 24)

        # Delete session
        del_res = self.client.delete(f"/api/v1/sessions/{sid}/")
        self.assertEqual(del_res.status_code, 204)

    def test_alert_rule_validation(self):
        self.assertTrue(AlertRuleConfig.objects.filter(rule_key="port_scan").exists())
        bad = self.client.patch(
            "/api/v1/alert-rules/port_scan/",
            data={"threshold": 0},
            content_type="application/json",
        )
        self.assertEqual(bad.status_code, 400)
