"""Database models for PacketScope.

Tables:
- CaptureSession: metadata for a live capture or uploaded PCAP file.
- PacketRecord: parsed, masked summary + deferred layer tree and raw hex.
- AlertRuleConfig: adjustable thresholds for port-scan and traffic-spike rules.
- AlertEvent: triggered alerts with plain-language explanations and evidence.
"""

import uuid
from django.db import models


class CaptureSession(models.Model):
    SOURCE_LIVE = "live"
    SOURCE_UPLOAD = "upload"
    SOURCE_CHOICES = [
        (SOURCE_LIVE, "Live Capture"),
        (SOURCE_UPLOAD, "PCAP Upload"),
    ]

    STATUS_IDLE = "idle"
    STATUS_RUNNING = "running"
    STATUS_PAUSED = "paused"
    STATUS_STOPPED = "stopped"
    STATUS_COMPLETED = "completed"
    STATUS_ERROR = "error"
    STATUS_CHOICES = [
        (STATUS_IDLE, "Idle"),
        (STATUS_RUNNING, "Running"),
        (STATUS_PAUSED, "Paused"),
        (STATUS_STOPPED, "Stopped"),
        (STATUS_COMPLETED, "Completed"),
        (STATUS_ERROR, "Error"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=160)
    source_type = models.CharField(max_length=16, choices=SOURCE_CHOICES, default=SOURCE_UPLOAD)
    interface_name = models.CharField(max_length=255, null=True, blank=True)
    source_filename = models.CharField(max_length=255, null=True, blank=True)
    stored_pcap_path = models.CharField(max_length=255, null=True, blank=True)
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_IDLE)
    error_code = models.CharField(max_length=64, null=True, blank=True)
    error_message = models.TextField(blank=True, default="")
    packet_count = models.PositiveIntegerField(default=0)
    total_bytes = models.BigIntegerField(default=0)
    dropped_count = models.PositiveIntegerField(default=0)
    started_at = models.DateTimeField(null=True, blank=True)
    ended_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "capture_sessions"
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.name} ({self.source_type}, {self.packet_count} pkts)"


class PacketRecord(models.Model):
    session = models.ForeignKey(
        CaptureSession,
        on_delete=models.CASCADE,
        related_name="packets",
    )
    number = models.PositiveIntegerField()
    timestamp = models.FloatField()
    src_ip = models.CharField(max_length=64, blank=True, default="")
    dst_ip = models.CharField(max_length=64, blank=True, default="")
    src_port = models.PositiveIntegerField(null=True, blank=True)
    dst_port = models.PositiveIntegerField(null=True, blank=True)
    protocol = models.CharField(max_length=16, default="OTHER")
    length = models.PositiveIntegerField(default=0)
    info = models.CharField(max_length=255, blank=True, default="")
    has_masked_data = models.BooleanField(default=False)
    # Deferred in list queries so fetching 10,000+ rows stays lightweight
    layers_json = models.JSONField(default=list)
    raw_hex = models.TextField(blank=True, default="")

    class Meta:
        db_table = "packet_records"
        ordering = ["number"]
        constraints = [
            models.UniqueConstraint(
                fields=["session", "number"],
                name="uniq_packet_number_per_session",
            )
        ]
        indexes = [
            models.Index(fields=["session", "number"], name="idx_pkt_sess_num"),
            models.Index(fields=["session", "protocol"], name="idx_pkt_sess_proto"),
            models.Index(fields=["session", "src_ip"], name="idx_pkt_sess_srcip"),
            models.Index(fields=["session", "dst_ip"], name="idx_pkt_sess_dstip"),
            models.Index(fields=["session", "dst_port"], name="idx_pkt_sess_dstport"),
            models.Index(fields=["session", "timestamp"], name="idx_pkt_sess_ts"),
        ]

    def __str__(self) -> str:
        return f"#{self.number} {self.protocol} {self.src_ip} -> {self.dst_ip}"


class AlertRuleConfig(models.Model):
    RULE_PORT_SCAN = "port_scan"
    RULE_TRAFFIC_SPIKE = "traffic_spike"

    rule_key = models.CharField(max_length=32, unique=True)
    name = models.CharField(max_length=120)
    enabled = models.BooleanField(default=True)
    threshold = models.FloatField()
    window_seconds = models.PositiveIntegerField(default=10)
    min_baseline_pps = models.FloatField(default=20.0)
    description = models.TextField(blank=True, default="")
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "alert_rule_configs"
        ordering = ["rule_key"]

    def __str__(self) -> str:
        return f"{self.rule_key} (threshold={self.threshold}, window={self.window_seconds}s)"


class AlertEvent(models.Model):
    SEVERITY_LOW = "low"
    SEVERITY_MEDIUM = "medium"
    SEVERITY_HIGH = "high"
    SEVERITY_CHOICES = [
        (SEVERITY_LOW, "Low"),
        (SEVERITY_MEDIUM, "Medium"),
        (SEVERITY_HIGH, "High"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    session = models.ForeignKey(
        CaptureSession,
        on_delete=models.CASCADE,
        related_name="alerts",
    )
    rule_key = models.CharField(max_length=32, db_index=True)
    severity = models.CharField(max_length=16, choices=SEVERITY_CHOICES, default=SEVERITY_MEDIUM)
    title = models.CharField(max_length=160)
    explanation = models.TextField()
    source_ip = models.CharField(max_length=64, blank=True, default="")
    target_ip = models.CharField(max_length=64, blank=True, default="")
    observed_value = models.FloatField(default=0.0)
    threshold_value = models.FloatField(default=0.0)
    evidence_json = models.JSONField(default=dict)
    acknowledged = models.BooleanField(default=False)
    triggered_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        db_table = "alert_events"
        ordering = ["-triggered_at"]

    def __str__(self) -> str:
        return f"[{self.severity}] {self.title}"
