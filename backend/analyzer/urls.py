"""URL routes for the analyzer REST API."""
from django.urls import path
from analyzer import views

urlpatterns = [
    path("health/", views.health_check, name="health-check"),
    path("interfaces/", views.get_interfaces, name="list-interfaces"),
    path("capture/status/", views.capture_status, name="capture-status"),
    path("capture/start/", views.capture_start, name="capture-start"),
    path("capture/pause/", views.capture_pause, name="capture-pause"),
    path("capture/resume/", views.capture_resume, name="capture-resume"),
    path("capture/stop/", views.capture_stop, name="capture-stop"),
    path("capture/clear/", views.capture_clear, name="capture-clear"),
    path("sessions/", views.list_sessions, name="list-sessions"),
    path("sessions/<uuid:session_id>/", views.session_detail, name="session-detail"),
    path("sessions/<uuid:session_id>/packets/", views.list_packets, name="list-packets"),
    path(
        "sessions/<uuid:session_id>/packets/<int:number>/",
        views.packet_detail,
        name="packet-detail",
    ),
    path("sessions/<uuid:session_id>/metrics/", views.session_metrics, name="session-metrics"),
    path("sessions/<uuid:session_id>/alerts/", views.list_session_alerts, name="session-alerts"),
    path("sessions/<uuid:session_id>/analyze/", views.analyze_session_view, name="analyze-session"),
    path("sessions/<uuid:session_id>/export/pcap/", views.export_pcap, name="export-pcap"),
    path("sessions/<uuid:session_id>/export/csv/", views.export_csv, name="export-csv"),
    path("alerts/<uuid:alert_id>/", views.update_alert, name="update-alert"),
    path("alert-rules/", views.list_alert_rules, name="list-alert-rules"),
    path("alert-rules/<str:rule_key>/", views.update_alert_rule, name="update-alert-rule"),
    path("pcaps/upload/", views.upload_pcap, name="upload-pcap"),
    path("samples/", views.list_samples, name="list-samples"),
    path("samples/<str:filename>/load/", views.load_sample, name="load-sample"),
]
