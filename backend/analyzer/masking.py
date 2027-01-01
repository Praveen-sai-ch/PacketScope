"""Credential and authorization-header masking for PacketScope.

Design principle (equal-length masking):
Sensitive byte spans are overwritten with ASCII '*' of the *exact same length*.
Why?
1. Layer byte offsets and wire frame lengths never shift, so the expandable
   layer tree and hex/ASCII dump stay perfectly aligned.
2. Masking happens *before* saving to SQLite, streaming via WebSocket, or
   exporting to CSV/PCAP — secrets never leak downstream.
"""

from __future__ import annotations

import re

# HTTP headers whose values may contain tokens, passwords, or session IDs.
# Matches: "Authorization: Bearer <secret>" -> preserves "Bearer ", masks <secret>.
_AUTH_HEADER_RE = re.compile(
    rb"(?im)^(authorization|proxy-authorization):[ \t]*(?:(basic|bearer|digest|token)[ \t]+)?([^\r\n]+)"
)

# Cookie / API key style headers: mask the entire header value.
_SECRET_HEADER_RE = re.compile(
    rb"(?im)^(cookie|set-cookie|x-api-key|x-auth-token|x-access-token):[ \t]*([^\r\n]+)"
)

# Key=value credentials inside HTTP query strings or form-urlencoded bodies.
_KV_SECRET_RE = re.compile(
    rb"(?i)\b(password|passwd|pwd|secret|token|access_token|api_key|apikey|client_secret)=([^&\s\r\n;]+)"
)

# FTP plaintext PASS command.
_FTP_PASS_RE = re.compile(rb"(?im)^PASS[ \t]+([^\r\n]+)")

# Matching text-level patterns (defense-in-depth for decoded strings).
_TEXT_AUTH_RE = re.compile(
    r"(?im)^(authorization|proxy-authorization):[ \t]*(?:(basic|bearer|digest|token)[ \t]+)?([^\r\n]+)"
)
_TEXT_SECRET_HEADER_RE = re.compile(
    r"(?im)^(cookie|set-cookie|x-api-key|x-auth-token|x-access-token):[ \t]*([^\r\n]+)"
)
_TEXT_KV_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|access_token|api_key|apikey|client_secret)=([^&\s\r\n;]+)"
)


def _overwrite_span(buf: bytearray, start: int, end: int) -> None:
    """Replace bytes[start:end] with '*' preserving length."""
    for idx in range(start, end):
        buf[idx] = ord("*")


def mask_sensitive_bytes(data: bytes) -> tuple[bytes, list[str]]:
    """Mask secrets in raw packet bytes using equal-length '*' replacement.

    Returns (masked_bytes, list_of_masked_field_labels).
    """
    if not data:
        return data, []

    buf = bytearray(data)
    masked_fields: list[str] = []

    for match in _AUTH_HEADER_RE.finditer(data):
        header_name = match.group(1).decode("ascii", errors="ignore")
        start, end = match.span(3)
        if end > start:
            _overwrite_span(buf, start, end)
            masked_fields.append(header_name)

    for match in _SECRET_HEADER_RE.finditer(data):
        header_name = match.group(1).decode("ascii", errors="ignore")
        start, end = match.span(2)
        if end > start:
            _overwrite_span(buf, start, end)
            masked_fields.append(header_name)

    for match in _KV_SECRET_RE.finditer(data):
        key_name = match.group(1).decode("ascii", errors="ignore")
        start, end = match.span(2)
        if end > start:
            _overwrite_span(buf, start, end)
            masked_fields.append(key_name)

    for match in _FTP_PASS_RE.finditer(data):
        start, end = match.span(1)
        if end > start:
            _overwrite_span(buf, start, end)
            masked_fields.append("FTP PASS")

    # Preserve order while deduplicating labels
    unique_fields = list(dict.fromkeys(masked_fields))
    return bytes(buf), unique_fields


def mask_sensitive_text(text: str) -> str:
    """Defense-in-depth string masking for headers, info lines, and body previews."""
    if not text:
        return text

    def _auth_sub(m: re.Match) -> str:
        name = m.group(1)
        scheme = m.group(2)
        val = m.group(3)
        prefix = f"{name}: {scheme} " if scheme else f"{name}: "
        return prefix + ("*" * len(val))

    def _hdr_sub(m: re.Match) -> str:
        return f"{m.group(1)}: {'*' * len(m.group(2))}"

    def _kv_sub(m: re.Match) -> str:
        return f"{m.group(1)}={'*' * len(m.group(2))}"

    out = _TEXT_AUTH_RE.sub(_auth_sub, text)
    out = _TEXT_SECRET_HEADER_RE.sub(_hdr_sub, out)
    out = _TEXT_KV_RE.sub(_kv_sub, out)
    return out
