"""DRF serializers for PacketScope REST endpoints."""

from rest_framework import serializers
from analyzer.models import AlertEvent, AlertRuleConfig, CaptureSession, PacketRecord


class CaptureSessionSerializer(serializers.ModelSerializer):
    class Meta:
        model = CaptureSession
        fields = [
            "id",
            "name",
            "source_type",
            "interface_name",
            "source_filename",
            "status",
            "error_code",
            "error_message",
            "packet_count",
            "total_bytes",
            "dropped_count",
            "started_at",
            "ended_at",
            "created_at",
        ]


class PacketSummarySerializer(serializers.ModelSerializer):
    class Meta:
        model = PacketRecord
        fields = [
            "number",
            "timestamp",
            "src_ip",
            "dst_ip",
            "src_port",
            "dst_port",
            "protocol",
            "length",
            "info",
            "has_masked_data",
        ]


class PacketDetailSerializer(serializers.ModelSerializer):
    layers = serializers.JSONField(source="layers_json")

    class Meta:
        model = PacketRecord
        fields = [
            "number",
            "timestamp",
            "src_ip",
            "dst_ip",
            "src_port",
            "dst_port",
            "protocol",
            "length",
            "info",
            "has_masked_data",
            "layers",
            "raw_hex",
        ]


class AlertRuleConfigSerializer(serializers.ModelSerializer):
    class Meta:
        model = AlertRuleConfig
        fields = [
            "rule_key",
            "name",
            "enabled",
            "threshold",
            "window_seconds",
            "min_baseline_pps",
            "description",
            "updated_at",
        ]
        read_only_fields = ["rule_key", "name", "description", "updated_at"]


class AlertEventSerializer(serializers.ModelSerializer):
    evidence = serializers.JSONField(source="evidence_json", read_only=True)

    class Meta:
        model = AlertEvent
        fields = [
            "id",
            "session",
            "rule_key",
            "severity",
            "title",
            "explanation",
            "source_ip",
            "target_ip",
            "observed_value",
            "threshold_value",
            "evidence",
            "acknowledged",
            "triggered_at",
        ]
