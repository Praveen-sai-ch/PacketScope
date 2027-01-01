"""Unit tests for port-scan and traffic-spike detection rules."""

from django.test import SimpleTestCase
from analyzer.detector import TrafficDetector
from analyzer.models import AlertRuleConfig


class DetectorTests(SimpleTestCase):
    def _rules(self, ps_threshold=5, ps_window=10, sp_mult=3.0, sp_floor=20.0, sp_window=5):
        return {
            AlertRuleConfig.RULE_PORT_SCAN: AlertRuleConfig(
                rule_key=AlertRuleConfig.RULE_PORT_SCAN,
                name="Possible Port Scan",
                enabled=True,
                threshold=ps_threshold,
                window_seconds=ps_window,
                min_baseline_pps=0,
            ),
            AlertRuleConfig.RULE_TRAFFIC_SPIKE: AlertRuleConfig(
                rule_key=AlertRuleConfig.RULE_TRAFFIC_SPIKE,
                name="Traffic Spike",
                enabled=True,
                threshold=sp_mult,
                window_seconds=sp_window,
                min_baseline_pps=sp_floor,
            ),
        }

    def test_port_scan_triggers_and_ignores_tcp_replies(self):
        detector = TrafficDetector(rules=self._rules(ps_threshold=5, ps_window=10))
        alerts = []
        base = 1000.0
        for idx, port in enumerate([21, 22, 23, 80, 443, 8080]):
            # Outbound SYN probe from scanner
            alerts.extend(
                detector.process_packet(
                    session_id="sess-1",
                    number=idx * 2 + 1,
                    timestamp=base + idx * 0.2,
                    src_ip="198.51.100.42",
                    dst_ip="192.0.2.10",
                    dst_port=port,
                    protocol="TCP",
                    info=f"45000 -> {port} [SYN]",
                )
            )
            # Reply RST-ACK from target must NOT trigger a false-positive scan alert
            alerts.extend(
                detector.process_packet(
                    session_id="sess-1",
                    number=idx * 2 + 2,
                    timestamp=base + idx * 0.2 + 0.01,
                    src_ip="192.0.2.10",
                    dst_ip="198.51.100.42",
                    dst_port=45000 + idx,
                    protocol="TCP",
                    info=f"{port} -> {45000 + idx} [RST, ACK]",
                )
            )

        ps_alerts = [a for a in alerts if a["rule_key"] == "port_scan"]
        self.assertEqual(len(ps_alerts), 1)
        self.assertEqual(ps_alerts[0]["source_ip"], "198.51.100.42")
        self.assertIn("distinct destination ports", ps_alerts[0]["explanation"])

    def test_traffic_spike_triggers_only_above_baseline_and_floor(self):
        detector = TrafficDetector(rules=self._rules(sp_mult=3.0, sp_floor=20.0, sp_window=5))
        alerts = []

        # 5 seconds of quiet baseline (4 pkt/s)
        num = 0
        for sec in range(5):
            for i in range(4):
                num += 1
                alerts.extend(
                    detector.process_packet(
                        session_id="sess-2",
                        number=num,
                        timestamp=2000.0 + sec + i * 0.1,
                        src_ip="192.0.2.1",
                        dst_ip="203.0.113.1",
                        dst_port=9000,
                        protocol="UDP",
                    )
                )
        self.assertEqual(alerts, [])

        # Spike second: 50 packets in t=2005
        for i in range(50):
            num += 1
            alerts.extend(
                detector.process_packet(
                    session_id="sess-2",
                    number=num,
                    timestamp=2005.0 + i * 0.01,
                    src_ip="198.51.100.77",
                    dst_ip="203.0.113.1",
                    dst_port=9999,
                    protocol="UDP",
                )
            )
        alerts.extend(detector.flush("sess-2"))

        spike_alerts = [a for a in alerts if a["rule_key"] == "traffic_spike"]
        self.assertEqual(len(spike_alerts), 1)
        self.assertEqual(spike_alerts[0]["source_ip"], "198.51.100.77")
        self.assertGreaterEqual(spike_alerts[0]["observed_value"], 50.0)
