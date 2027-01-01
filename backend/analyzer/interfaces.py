"""Network interface discovery and capture error translation.

Translates platform-specific Scapy/Npcap/libpcap errors into structured
error codes ("npcap_missing", "permission_denied", "interface_not_found")
so the UI can display clear, actionable recovery instructions.
"""

from __future__ import annotations

import os
import platform
from pathlib import Path
from typing import Any


class CaptureDriverError(Exception):
    """Structured capture error mapped cleanly to REST & WebSocket payloads."""

    def __init__(self, code: str, message: str, hint: str = "", status: int = 500):
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint
        self.status = status

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message, "hint": self.hint}


def is_npcap_installed() -> bool:
    """Return True if Npcap is present on Windows (always True on non-Windows)."""
    if platform.system() != "Windows":
        return True
    npcap_dir = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "Npcap"
    return npcap_dir.exists()


def translate_capture_exception(exc: Exception) -> CaptureDriverError:
    """Map raw Scapy / OS exceptions to friendly CaptureDriverError instances."""
    raw = str(exc)
    low = raw.lower()

    if isinstance(exc, PermissionError) or any(
        token in low
        for token in (
            "permission denied",
            "operation not permitted",
            "access is denied",
            "eperm",
            "eacces",
            "administrator",
            "cap_net_raw",
        )
    ):
        return CaptureDriverError(
            code="permission_denied",
            message="Insufficient privileges to capture packets on this network interface.",
            hint=(
                "On Windows, run the backend terminal as Administrator. "
                "On Linux, grant cap_net_raw,cap_net_admin to your Python binary or run with sudo."
            ),
            status=403,
        )

    if any(
        token in low
        for token in ("npcap", "winpcap", "wpcap", "pcap is not available", "no libpcap")
    ):
        return CaptureDriverError(
            code="npcap_missing",
            message="Npcap/libpcap packet capture driver is not installed or unavailable.",
            hint=(
                "Install Npcap from npcap.com on Windows (enable WinPcap API-compatible Mode). "
                "On Linux, install libpcap-dev."
            ),
            status=503,
        )

    return CaptureDriverError(
        code="capture_error",
        message=raw or "Unexpected error while accessing the network interface.",
        hint="Verify the interface is connected and try selecting another adapter.",
        status=500,
    )


def list_network_interfaces() -> list[dict[str, Any]]:
    """Return available network interfaces with friendly names and metadata."""
    if platform.system() == "Windows" and not is_npcap_installed():
        raise CaptureDriverError(
            code="npcap_missing",
            message="Npcap is not installed on this Windows machine.",
            hint="Install Npcap from npcap.com (with WinPcap API-compatible Mode) to enable live capture.",
            status=503,
        )

    try:
        from scapy.interfaces import get_working_ifaces

        raw_ifaces = get_working_ifaces()
    except Exception as exc:
        raise translate_capture_exception(exc) from exc

    results: list[dict[str, Any]] = []
    seen: set[str] = set()

    for iface in raw_ifaces:
        # Scapy uses network_name (GUID path on Windows) as the capture handle
        name = str(getattr(iface, "network_name", None) or getattr(iface, "name", "") or "")
        if not name or name in seen:
            continue
        seen.add(name)

        friendly = str(getattr(iface, "name", None) or name)
        description = str(getattr(iface, "description", None) or friendly)
        ip_addr = str(getattr(iface, "ip", None) or "")
        mac_addr = str(getattr(iface, "mac", None) or "")
        is_loopback = (
            "loopback" in friendly.lower()
            or "loopback" in description.lower()
            or ip_addr == "127.0.0.1"
            or name.lower() == "lo"
        )

        # Skip obviously unusable Windows WAN miniports with neither IP nor MAC
        if not ip_addr and not mac_addr and "miniport" in description.lower():
            continue

        results.append(
            {
                "name": name,
                "friendly_name": friendly,
                "description": description,
                "ip": ip_addr,
                "mac": mac_addr,
                "is_loopback": is_loopback,
            }
        )

    # Sort interfaces with active IPs first, loopback last
    results.sort(key=lambda item: (item["is_loopback"], not bool(item["ip"]), item["friendly_name"].lower()))
    return results
