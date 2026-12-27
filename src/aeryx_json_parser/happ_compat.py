from __future__ import annotations

import base64
import binascii
import getpass
import hashlib
import json
import os
import platform
import re
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit


_META_LINE = re.compile(r"^#([a-z0-9][a-z0-9-]*)\s*:\s*(.*)$", re.IGNORECASE)
_META_KEY = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$", re.IGNORECASE)
_BASE64_BODY = re.compile(r"^[A-Za-z0-9_+/=-]{24,}$")
_ANDROID_HWID = re.compile(r"^[0-9a-f]{16}$")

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


def _helper_path() -> Path | None:
    configured = os.environ.get("AERYX_HAPP_ENVELOPE", "").strip()
    if configured:
        path = Path(configured).expanduser()
        return path if path.is_file() else None
    root = Path(__file__).resolve().parents[2]
    candidates = (
        root / "tools" / "happ_envelope" / "target" / "release" / "aeryx-happ-envelope",
        root / "tools" / "happ_envelope" / "target" / "debug" / "aeryx-happ-envelope",
        root / "tools" / "happ_envelope" / "target" / "release" / "aeryx-happ-envelope.exe",
    )
    return next((path for path in candidates if path.is_file()), None)


def _run_helper(command: str, payload: dict[str, Any]) -> dict[str, Any] | None:
    path = _helper_path()
    if path is None:
        return None
    try:
        proc = subprocess.run(
            [str(path)],
            input=json.dumps({"command": command, **payload}, ensure_ascii=False),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
            check=False,
        )
        result = json.loads(proc.stdout) if proc.stdout.strip() else None
        return result if isinstance(result, dict) else None
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None


def is_valid_android_hwid(value: str | None) -> bool:
    """Happ Android SSAID is a 16-character lowercase hexadecimal value."""
    return bool(_ANDROID_HWID.fullmatch(str(value or "").strip().lower()))


_HAPP_HWID = re.compile(r"^[A-Za-z0-9=-]{10,64}$")


def is_valid_happ_hwid(value: str | None) -> bool:
    """Accept the HWID formats supported by the supplied cross-platform parser."""
    return bool(_HAPP_HWID.fullmatch(str(value or "").strip()))


def build_default_happ_hwid() -> str:
    """Build the same UUID-shaped default identity as the supplied parser.

    GitHub-hosted runners are ephemeral, so use the repository name as the stable
    worker identity in Actions. On a local machine, retain the original
    hostname/username-derived behavior.
    """
    try:
        repository = os.environ.get("GITHUB_REPOSITORY", "").strip()
        seed_identity = repository or f"{platform.node()}-{getpass.getuser()}"
        digest = hashlib.sha256(
            f"{seed_identity}-vpn-parser".encode("utf-8")
        ).hexdigest().upper()
        return (
            f"{digest[0:8]}-{digest[8:12]}-4{digest[13:16]}-"
            f"8{digest[17:20]}-{digest[20:32]}"
        )
    except Exception:
        return str(uuid.uuid4()).upper()


def build_happ_user_agent(
    profile: dict[str, Any] | None = None,
    *,
    now: datetime | None = None,
) -> str:
    """Build the Happ User-Agent formats used by the supplied parser."""
    del now  # Kept for backward compatibility with earlier callers.
    profile = profile or {}
    override = str(profile.get("user_agent") or "").strip()
    if override:
        return override

    platform_name = str(
        profile.get("platform") or profile.get("device_os") or "iOS"
    ).strip().lower()
    version = str(profile.get("app_version") or "4.4.1").strip()
    os_version = str(profile.get("os_version") or "18.3").strip()
    model = str(profile.get("device_model") or "iPhone 16 Pro Max").strip()
    cfnetwork = str(profile.get("cfnetwork_version") or "3860.300.31").strip()
    darwin = str(profile.get("darwin_version") or "24.3.0").strip()

    if platform_name in {"ios", "tvos"}:
        return f"Happ/{version}/ios CFNetwork/{cfnetwork} Darwin/{darwin}"
    if platform_name == "macos":
        mac_version = str(profile.get("app_version") or "4.7.2").strip()
        return f"Happ/{mac_version}/macos CFNetwork/{cfnetwork} Darwin/{darwin}"
    if platform_name in {"android", "androidtv"}:
        return (
            f"Happ/{version}/android Dalvik/2.1.0 "
            f"(Linux; U; Android {os_version}; {model})"
        )
    if platform_name == "windows":
        return f"Happ/{profile.get('app_version') or '4.7.2'}/windows"
    if platform_name == "linux":
        return f"Happ/{profile.get('app_version') or '4.7.2'}/linux"
    return f"Happ/{version}"


def build_happ_request_headers(
    profile: dict[str, Any] | None = None,
    *,
    hwid: str | None = None,
) -> dict[str, str]:
    """Use happ-sub's exact request profile where available; never synthesize HWID."""
    profile = profile or {}
    actual_hwid = str(hwid or "").strip().lower()
    if not is_valid_android_hwid(actual_hwid):
        actual_hwid = ""

    request = {
        "platform": str(profile.get("platform") or profile.get("device_os") or "Android"),
        "os_version": str(profile.get("os_version") or "16"),
        "model": str(profile.get("device_model") or ""),
        "locale": str(profile.get("locale") or "ru"),
        "hwid": actual_hwid or None,
        "user_agent_override": str(profile.get("user_agent") or "").strip() or None,
    }
    result = _run_helper("request-profile", request)
    headers: dict[str, str] = {}
    if result and result.get("ok") is True and isinstance(result.get("headers"), list):
        for pair in result["headers"]:
            if isinstance(pair, list) and len(pair) == 2:
                headers[str(pair[0])] = str(pair[1])
    else:
        platform = request["platform"]
        ua = request["user_agent_override"] or build_happ_user_agent(profile)
        headers = {
            "Connection": "close",
            "User-agent": ua,
            "X-Device-Locale": request["locale"].split("-", 1)[0].split("_", 1)[0].lower(),
            "X-Device-OS": platform,
            "X-Ver-OS": request["os_version"],
            "X-Device-model": request["model"],
        }
        if actual_hwid:
            headers["X-HWID"] = actual_hwid
    headers["Accept-Encoding"] = "gzip"
    return headers


def resolve_happ_url(value: str) -> str:
    """Unwrap Happ add/crypt deep links; routing and connection actions are never executed."""
    value = str(value or "").strip()
    if not value.lower().startswith("happ://"):
        return value

    result = _run_helper("resolve-url", {"url": value})
    if result is not None:
        if result.get("ok") is True and isinstance(result.get("url"), str):
            return result["url"]
        raise ValueError(str(result.get("error_code") or "happ_url_unwrap_failed"))

    lower = value.lower()
    if lower.startswith("happ://add/"):
        nested = value[len("happ://add/"):].strip()
        if nested.lower().startswith(("http://", "https://")):
            return nested
    if lower.startswith("happ://crypt"):
        raise ValueError("happ_url_decryption_helper_unavailable")
    raise ValueError("unsupported_happ_deeplink")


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
        return value


def _header_metadata(headers: Any) -> dict[str, str]:
    result: dict[str, str] = {}
    if not hasattr(headers, "items"):
        return result
    for raw_name, raw_value in headers.items():
        name = str(raw_name).strip().lower()
        if name in KNOWN_META_HEADERS:
            result[name] = _decode_meta_value(str(raw_value))
    for raw_name, raw_value in headers.items():
        if str(raw_name).strip().lower() == "encrypt-tag" and str(raw_value).strip():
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
            metadata["routing-profile-provided"] = "true"
            continue
        match = _META_LINE.match(line)
        if match:
            key = match.group(1).lower()
            if _META_KEY.fullmatch(key):
                metadata[key] = _decode_meta_value(match.group(2))
            continue
        if line.startswith("#"):
            continue
        clean_lines.append(raw_line)
    return "\n".join(clean_lines).strip(), metadata


def parse_happ_response(
    body: str | bytes,
    headers: Any = None,
    *,
    url: str = "",
    max_decoded_bytes: int = 20 * 1024 * 1024,
) -> tuple[str, dict[str, str]]:
    """Parse/decrypt the Happ envelope with happ-sub; retain a conservative fallback."""
    raw = body if isinstance(body, bytes) else str(body or "").encode("utf-8")
    raw_text = raw.decode("utf-8-sig", errors="replace")
    metadata = _header_metadata(headers)

    result = _run_helper(
        "parse-response",
        {
            "url": url or "https://local.invalid/",
            "headers": {
                str(k): str(v) for k, v in headers.items()
            } if hasattr(headers, "items") else {},
            "body_b64": base64.b64encode(raw).decode("ascii"),
        },
    )
    if result is not None:
        if result.get("ok") is True:
            safe_meta = result.get("metadata")
            if isinstance(safe_meta, dict):
                allowed = set(_SAFE_META_FIELDS) | {
                    "subscription-userinfo",
                    "routing-profile-provided",
                }
                for key, value in safe_meta.items():
                    if str(key) in allowed:
                        metadata[str(key)] = (
                            value if isinstance(value, str)
                            else json.dumps(value, ensure_ascii=False, separators=(",", ":"))
                        )
            if result.get("routing_profile_provided"):
                metadata["routing-profile-provided"] = "true"
            if result.get("body_decrypted"):
                metadata["body-decrypted"] = "true"
            if metadata.get("encrypt-tag"):
                metadata["encrypted-body"] = "true"
            return str(result.get("content") or ""), metadata

        metadata["happ-envelope-error"] = str(
            result.get("error_code") or "invalid_happ_envelope"
        )
        if metadata.get("encrypt-tag"):
            metadata["encrypted-body"] = "true"
        return raw_text, metadata

    # Fallback for local development without the compiled Rust helper.
    if "encrypt-tag" in metadata:
        metadata["encrypted-body"] = "true"
        return raw_text, metadata
    payload, body_metadata = _strip_body_directives(raw_text)
    metadata.update(body_metadata)
    compact = "".join(payload.split())
    if compact and _BASE64_BODY.fullmatch(compact):
        try:
            decoded = base64.b64decode(
                compact + "=" * (-len(compact) % 4),
                altchars=b"-_",
                validate=True,
            )
            if 0 < len(decoded) <= max_decoded_bytes:
                decoded_text = decoded.decode("utf-8-sig")
                if "://" in decoded_text or decoded_text.lstrip().startswith(("{", "[")):
                    payload, decoded_meta = _strip_body_directives(decoded_text)
                    metadata.update(decoded_meta)
        except (ValueError, UnicodeDecodeError, binascii.Error):
            pass
    return payload, metadata


def _safe_url(value: str) -> str:
    value = str(value or "").strip()
    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return ""
        host = parsed.hostname
        try:
            port = parsed.port
        except ValueError:
            return ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        netloc = f"{host}:{port}" if port else host
        return urlunsplit((parsed.scheme, netloc, "", "", ""))[:240]
    except ValueError:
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
        if value:
            summary[key] = value

    userinfo = parse_subscription_userinfo(metadata.get("subscription-userinfo", ""))
    if userinfo:
        summary["subscription-userinfo"] = userinfo
    if metadata.get("routing") or metadata.get("routing-profile-provided"):
        summary["routing-profile-provided"] = True
    if metadata.get("encrypt-tag") or metadata.get("encrypted-body"):
        summary["encrypted-body"] = True
    if metadata.get("body-decrypted"):
        summary["body-decrypted"] = True
    if metadata.get("happ-envelope-error"):
        summary["envelope-error"] = str(metadata["happ-envelope-error"])[:80]
    return summary
