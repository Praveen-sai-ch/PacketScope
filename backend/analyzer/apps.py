"""App configuration for PacketScope analyzer.

Configures SQLite Write-Ahead Logging (WAL) on every new database connection so
batched packet writes do not block dashboard/table reads, and ensures default
alert rule rows exist after migrations.
"""

from django.apps import AppConfig
from django.db.backends.signals import connection_created
from django.db.models.signals import post_migrate


def _configure_sqlite(sender, connection, **kwargs):
    """Tune SQLite for concurrent reads + batched writes."""
    if connection.vendor != "sqlite":
        return
    db_name = str(connection.settings_dict.get("NAME", ""))
    with connection.cursor() as cursor:
        if db_name and db_name != ":memory:" and "mode=memory" not in db_name:
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA synchronous=NORMAL;")
            cursor.execute("PRAGMA busy_timeout=5000;")
        cursor.execute("PRAGMA foreign_keys=ON;")


def _seed_alert_rules(sender, **kwargs):
    """Create default detection rules once migrations have run."""
    from analyzer.models import AlertRuleConfig

    defaults = [
        {
            "rule_key": AlertRuleConfig.RULE_PORT_SCAN,
            "name": "Possible Port Scan",
            "enabled": True,
            "threshold": 10.0,  # distinct destination ports
            "window_seconds": 10,
            "min_baseline_pps": 0.0,
            "description": (
                "Triggers when one source IP contacts at least N distinct destination "
                "ports on the same target host within the configured time window."
            ),
        },
        {
            "rule_key": AlertRuleConfig.RULE_TRAFFIC_SPIKE,
            "name": "Traffic Spike",
            "enabled": True,
            "threshold": 3.0,  # multiplier over rolling baseline
            "window_seconds": 5,
            "min_baseline_pps": 20.0,
            "description": (
                "Triggers when packets per second exceed N times the rolling baseline "
                "and also exceed the minimum baseline floor to avoid idle-time noise."
            ),
        },
    ]
    for cfg in defaults:
        AlertRuleConfig.objects.get_or_create(
            rule_key=cfg["rule_key"],
            defaults=cfg,
        )


class AnalyzerConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "analyzer"

    def ready(self):
        connection_created.connect(_configure_sqlite)
        post_migrate.connect(_seed_alert_rules, sender=self)
