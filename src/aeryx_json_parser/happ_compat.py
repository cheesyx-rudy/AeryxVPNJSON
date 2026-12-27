from __future__ import annotations

import base64
import binascii
import re
from datetime import datetime, timezone, timezone
from typing import Any
from urllib.parse import urlsplit, urlunsplit


_META_LINE = re.compile(r"^#([a-z0-9][a-z0-9-]*)\s*:\s*(.*)$", re.IGNORECASE)
_META_KEY = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$", re.IGNORECASE)
_BASE64_BODY = re.compile(r"^[A-Za-z0-9_+/=-]{24,}$")

# Only recognized Happ metadata response headers are imported. Other HTTP headers
# (Date, Server, Content-Type, cookies, etc.) are not subscription directives.
KNOWN_META_HEADERS = frozenset({
    "announce",
    "announce-url",
    "profile-description",
    "profile-icon",
    "profile-title",
    "profile-update-interval",
    "profile-web-page-url",
    "routing",
    "sub-info-color",
    "subscription-userinfo",
    "support-url",
})

_SAFE_META_FIELDS = (
    "profile-title",
    "profile-update-interval",
    "profile-web-page-url",
    "support-url",
    "announce",
    "announce-url",
    "sub-info-color",
)


def _decode_meta_value(value: str) -> str:
    value = str(value or "").strip()
    if not value.lower().startswith("base64:"):
        return value
    encoded = "".join(value[7:].split())
    try:
        raw = base64.b64decode(
            encoded + "=" * (-len(encoded) % 4),
            altchars=b"-_",
            validate=True,
        )
        return raw.decode("utf-8-sig")
    except (ValueError, UnicodeDecodeError, binascii.Error):
        # A malformed optional metadata value must not make a valid subscription fail.
        return value


def _header_metadata(headers: Any) -> dict[str, str]:
    result: dict[str, str] = {}
    if not hasattr(headers, "items"):
        return result
    for raw_name, raw_value in headers.items():
        name = str(raw_name).strip().lower()
        if name in KNOWN_META_HEADERS:
            result[name] = _decode_meta_value(str(raw_value))
    # Encrypt-Tag is deliberately retained as a signal, not treated as plaintext.
    for raw_name, raw_value in headers.items():
        if str(raw_name).strip().lower() == "encrypt-tag":
            result["encrypt-tag"] = str(raw_value).strip()
            break
    return result


def _strip_body_directives(body: str) -> tuple[str, dict[str, str]]:
    clean_lines: list[str] = []
    metadata: dict[str, str] = {}
    for raw_line in str(body or "").lstrip("\ufeff").splitlines():
        line = raw_line.strip()
        if not line:
            clean_lines.append("")
            continue
        if line.lower().startswith("happ://routing/"):
            metadata["routing"] = line
            continue
        match = _META_LINE.match(line)
        if match:
            key = match.group(1).lower()
            if _META_KEY.fullmatch(key):
                metadata[key] = _decode_meta_value(match.group(2))
            continue
        # Happ ignores comment-like lines which are not valid metadata directives.
        if line.startswith("#"):
            continue
        clean_lines.append(raw_line)
    return "\n".join(clean_lines).strip(), metadata


def parse_happ_response(
    body: str,
    headers: Any = None,
    *,
    max_decoded_bytes: int = 20 * 1024 * 1024,
) -> tuple[str, dict[str, str]]:
    """Remove Happ response directives and return the payload plus metadata.

    Body directives override matching response-header values. A response carrying
    Encrypt-Tag is left untouched: this parser does not guess encryption keys or
    silently reinterpret ciphertext as a Base64 subscription.
    """
    metadata = _header_metadata(headers)
    if "encrypt-tag" in metadata:
        return str(body or ""), metadata

    payload, body_metadata = _strip_body_directives(str(body or ""))
    metadata.update(body_metadata)

    compact = "".join(payload.split())
    if compact and _BASE64_BODY.fullmatch(compact):
        try:
            raw = base64.b64decode(
                compact + "=" * (-len(compact) % 4),
                altchars=b"-_",
                validate=True,
            )
            if 0 < len(raw) <= max_decoded_bytes:
                decoded = raw.decode("utf-8-sig")
                looks_like_payload = (
                    "://" in decoded
                    or decoded.lstrip().startswith(("{", "["))
                )
                if looks_like_payload:
                    decoded_payload, decoded_metadata = _strip_body_directives(decoded)
                    if decoded_payload:
                        payload = decoded_payload
                    metadata.update(decoded_metadata)
        except (ValueError, UnicodeDecodeError, binascii.Error):
            pass

    return payload, metadata


def _safe_url(value: str) -> str:
    value = str(value or "").strip()
    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() in {"http", "https"} and parsed.hostname:
            # Subscription reports must not leak opaque query tokens or fragments.
            host = parsed.hostname or ""
            try:
                port = parsed.port
            except ValueError:
                return ""
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            netloc = f"{host}:{port}" if port else host
            # Keep only the origin: URL paths and user-info may themselves be tokens.
            return urlunsplit((parsed.scheme, netloc, "", "", ""))[:240]
    except ValueError:
        pass
    return ""


def parse_subscription_userinfo(value: str) -> dict[str, int]:
    result: dict[str, int] = {}
    for part in str(value or "").split(";"):
        key, separator, raw_value = part.strip().partition("=")
        if not separator or key.strip().lower() not in {"upload", "download", "total", "expire"}:
            continue
        try:
            number = int(raw_value.strip())
        except (TypeError, ValueError):
            continue
        if number >= 0:
            result[key.strip().lower()] = number
    return result


def summarize_happ_metadata(metadata: dict[str, str] | None) -> dict[str, Any]:
    """Return a report-safe subset; routing payloads and unknown directives stay private."""
    metadata = metadata or {}
    summary: dict[str, Any] = {}
    for key in _SAFE_META_FIELDS:
        value = str(metadata.get(key, "")).strip()
        if not value:
            continue
        if key in {"profile-web-page-url", "support-url", "announce-url"}:
            value = _safe_url(value)
        else:
            value = value[:240]
        summary[key] = value

    userinfo = parse_subscription_userinfo(metadata.get("subscription-userinfo", ""))
    if userinfo:
        summary["subscription-userinfo"] = userinfo
    if metadata.get("routing"):
        summary["routing-profile-provided"] = True
    if metadata.get("encrypt-tag"):
        summary["encrypted-body"] = True
    return summary


def build_happ_user_agent(profile: dict[str, Any] | None = None, *, now: datetime | None = None) -> str:
    """Build the currently documented community-observed Happ Android UA shape."""
    profile = profile or {}
    override = str(profile.get("user_agent") or "").strip()
    if override:
        return override

    version = str(profile.get("app_version") or "4.13.0").strip()
    platform = str(profile.get("platform") or profile.get("device_os") or "Android").strip()
    suffix = str(profile.get("user_agent_suffix") or "").strip()
    if not suffix:
        day = (now or datetime.now(timezone.utc)).day
        digit = "6" if day % 2 == 0 else "5"
        suffix = f"17957588301671773{digit}47"
    return f"Happ/{version}/{platform}/{suffix}"
