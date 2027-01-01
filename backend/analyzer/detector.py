"""Anomaly detection engine for PacketScope.

Detects two educational, explainable patterns:
1. Possible Port Scan: one source IP contacts >= threshold distinct
   destination ports on the same target IP within window_seconds.
2. Traffic Spike: packets/sec in a 1-second bucket exceeds both
   min_baseline_pps AND (baseline_pps * threshold).

Designed to run both inline during live capture batches and offline across
uploaded PCAP sessions whenever a capture is ingested or re-analyzed.
"""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Any

from analyzer.models import AlertEvent, AlertRuleConfig, PacketRecord


def _load_rules() -> dict[str, AlertRuleConfig]:
    return {cfg.rule_key: cfg for cfg in AlertRuleConfig.objects.all()}


class TrafficDetector:
    """Stateful sliding-window detector used by live capture and offline scans."""

    def __init__(self, rules: dict[str, AlertRuleConfig] | None = None) -> None:
        self.rules = rules if rules is not None else _load_rules()
        # (src_ip, dst_ip) -> deque of (timestamp, dst_port)
        self._port_history: dict[tuple[str, str], deque[tuple[float, int]]] = defaultdict(deque)
        self._port_alert_cooldown: dict[tuple[str, str], float] = {}

        # Per-second counts for spike detection: sec_epoch -> count
        self._sec_counts: dict[int, int] = defaultdict(int)
        self._sec_src_counts: dict[int, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self._last_spike_sec: int | None = None
        self._last_evaluated_sec: int | None = None

    def reload_rules(self) -> None:
        self.rules = _load_rules()

    def process_packet(
        self,
        *,
        session_id: str,
        number: int,
        timestamp: float,
        src_ip: str,
        dst_ip: str,
        dst_port: int | None,
        protocol: str,
        info: str = "",
    ) -> list[dict[str, Any]]:
        """Inspect one packet summary and return newly triggered alert dicts."""
        triggered: list[dict[str, Any]] = []
        ts = float(timestamp)

        # 1. Possible Port Scan
        # Skip TCP reply packets (e.g. RST-ACK / SYN-ACK) so the target host replying
        # back to a scanner's ephemeral source ports does not trigger a false positive.
        is_tcp_reply = (
            protocol == "TCP"
            and ("[SYN, ACK]" in info or "[RST, ACK]" in info or "[RST]" in info)
        )
        ps_rule = self.rules.get(AlertRuleConfig.RULE_PORT_SCAN)
        if (
            ps_rule
            and ps_rule.enabled
            and not is_tcp_reply
            and src_ip
            and dst_ip
            and dst_port is not None
            and protocol in ("TCP", "UDP", "HTTP", "TLS", "DNS")
        ):
            alert = self._check_port_scan(ps_rule, session_id, number, ts, src_ip, dst_ip, dst_port)
            if alert:
                triggered.append(alert)

        # 2. Traffic Spike (evaluate completed 1-second buckets)
        sp_rule = self.rules.get(AlertRuleConfig.RULE_TRAFFIC_SPIKE)
        if sp_rule and sp_rule.enabled:
            sec = int(ts)
            self._sec_counts[sec] += 1
            if src_ip:
                self._sec_src_counts[sec][src_ip] += 1

            # When time advances to a new second, check the previous second
            if self._last_evaluated_sec is None:
                self._last_evaluated_sec = sec
            elif sec > self._last_evaluated_sec:
                for completed_sec in range(self._last_evaluated_sec, sec):
                    if completed_sec in self._sec_counts:
                        spike_alert = self._check_traffic_spike(sp_rule, session_id, completed_sec)
                        if spike_alert:
                            triggered.append(spike_alert)
                self._last_evaluated_sec = sec
                # Keep memory bounded: discard buckets older than 60 seconds
                cutoff = sec - 60
                for old_sec in [k for k in self._sec_counts if k < cutoff]:
                    self._sec_counts.pop(old_sec, None)
                    self._sec_src_counts.pop(old_sec, None)

        return triggered

    def flush(self, session_id: str) -> list[dict[str, Any]]:
        """Evaluate the final pending 1-second bucket at the end of a PCAP scan."""
        sp_rule = self.rules.get(AlertRuleConfig.RULE_TRAFFIC_SPIKE)
        if not sp_rule or not sp_rule.enabled or self._last_evaluated_sec is None:
            return []
        sec = self._last_evaluated_sec
        self._last_evaluated_sec = sec + 1
        alert = self._check_traffic_spike(sp_rule, session_id, sec)
        return [alert] if alert else []

    def _check_port_scan(
        self,
        rule: AlertRuleConfig,
        session_id: str,
        number: int,
        ts: float,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
    ) -> dict[str, Any] | None:
        key = (src_ip, dst_ip)
        window = max(1, int(rule.window_seconds))
        threshold = max(2, int(rule.threshold))

        dq = self._port_history[key]
        dq.append((ts, int(dst_port)))
        cutoff = ts - window
        while dq and dq[0][0] < cutoff:
            dq.popleft()

        distinct_ports = sorted({p for _, p in dq})
        if len(distinct_ports) < threshold:
            return None

        last_alert_ts = self._port_alert_cooldown.get(key)
        if last_alert_ts is not None and (ts - last_alert_ts) < window:
            return None

        self._port_alert_cooldown[key] = ts
        severity = (
            AlertEvent.SEVERITY_HIGH
            if len(distinct_ports) >= threshold * 2
            else AlertEvent.SEVERITY_MEDIUM
        )
        sample_ports = ", ".join(str(p) for p in distinct_ports[:12])
        more = f" (+{len(distinct_ports) - 12} more)" if len(distinct_ports) > 12 else ""

        explanation = (
            f"Host {src_ip} contacted {len(distinct_ports)} distinct destination ports on "
            f"{dst_ip} within {window}s (threshold: {threshold}). Ports seen: {sample_ports}{more}. "
            "Why this matters: rapid probing across many ports often indicates a port scan "
            "checking which services are open. Benign causes include authorized network "
            "discovery, health monitors, or multi-port applications."
        )

        return {
            "session_id": session_id,
            "rule_key": AlertRuleConfig.RULE_PORT_SCAN,
            "severity": severity,
            "title": f"Possible port scan: {src_ip} → {dst_ip} ({len(distinct_ports)} ports)",
            "explanation": explanation,
            "source_ip": src_ip,
            "target_ip": dst_ip,
            "observed_value": float(len(distinct_ports)),
            "threshold_value": float(threshold),
            "evidence_json": {
                "distinct_ports": distinct_ports[:50],
                "port_count": len(distinct_ports),
                "window_seconds": window,
                "sample_packet_number": number,
            },
        }

    def _check_traffic_spike(
        self,
        rule: AlertRuleConfig,
        session_id: str,
        sec: int,
    ) -> dict[str, Any] | None:
        observed_pps = float(self._sec_counts.get(sec, 0))
        if observed_pps <= 0:
            return None

        cooldown = max(1, int(rule.window_seconds))
        if self._last_spike_sec is not None and (sec - self._last_spike_sec) < cooldown:
            return None

        # Baseline is average PPS across up to 15 prior seconds inside history
        prior_vals = [
            float(self._sec_counts.get(prev_s, 0))
            for prev_s in range(sec - 15, sec)
            if prev_s in self._sec_counts
        ]
        baseline_pps = (sum(prior_vals) / len(prior_vals)) if prior_vals else 0.0
        effective_baseline = max(baseline_pps, 1.0)
        multiplier = float(rule.threshold)
        min_floor = float(rule.min_baseline_pps)
        required_pps = max(min_floor, effective_baseline * multiplier)

        if observed_pps < required_pps:
            return None

        self._last_spike_sec = sec
        ratio = observed_pps / effective_baseline

        src_map = self._sec_src_counts.get(sec, {})
        top_src = max(src_map, key=src_map.get) if src_map else ""
        top_src_count = src_map.get(top_src, 0) if top_src else 0

        severity = (
            AlertEvent.SEVERITY_HIGH
            if observed_pps >= required_pps * 2 or ratio >= 10.0
            else AlertEvent.SEVERITY_MEDIUM
        )

        explanation = (
            f"Traffic jumped to {int(observed_pps)} packets/sec "
            f"({ratio:.1f}× the recent baseline of {baseline_pps:.1f} pkt/s; "
            f"alert threshold: {multiplier:.1f}× baseline and ≥ {int(min_floor)} pkt/s). "
            + (f"Top sender during the burst: {top_src} ({top_src_count} packets). " if top_src else "")
            + "Benign causes include large downloads, backups, or software updates; "
            "abnormal causes include misconfigured loops, scans, or flooding."
        )

        return {
            "session_id": session_id,
            "rule_key": AlertRuleConfig.RULE_TRAFFIC_SPIKE,
            "severity": severity,
            "title": f"Traffic spike: {int(observed_pps)} pkt/s ({ratio:.1f}× baseline)",
            "explanation": explanation,
            "source_ip": top_src,
            "target_ip": "",
            "observed_value": observed_pps,
            "threshold_value": round(required_pps, 2),
            "evidence_json": {
                "bucket_epoch": sec,
                "observed_pps": observed_pps,
                "baseline_pps": round(baseline_pps, 2),
                "ratio": round(ratio, 2),
                "top_source_ip": top_src,
                "top_source_packets": top_src_count,
                "window_seconds": cooldown,
            },
        }


def analyze_session(session_id: str, replace_existing: bool = True) -> list[AlertEvent]:
    """Run port-scan and traffic-spike detection across a persisted session."""
    if replace_existing:
        AlertEvent.objects.filter(session_id=session_id).delete()

    detector = TrafficDetector()
    alert_dicts: list[dict[str, Any]] = []

    qs = (
        PacketRecord.objects.filter(session_id=session_id)
        .order_by("number")
        .values_list("number", "timestamp", "src_ip", "dst_ip", "dst_port", "protocol", "info")
        .iterator(chunk_size=1000)
    )
    for num, ts, src_ip, dst_ip, dst_port, protocol, info in qs:
        alert_dicts.extend(
            detector.process_packet(
                session_id=session_id,
                number=num,
                timestamp=ts,
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dst_port,
                protocol=protocol,
                info=info,
            )
        )

    alert_dicts.extend(detector.flush(session_id))
    created = [AlertEvent.objects.create(**item) for item in alert_dicts]
    return created
