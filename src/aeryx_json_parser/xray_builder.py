"""Happ-compatible Xray JSON-array subscription builder.

Each JSON array item is one importable Happ entry. Country entries contain all
supported Xray-compatible nodes in that country and use Xray's burstObservatory +
leastPing balancer. A global auto entry includes every supported node.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit, unquote

from .share_uri import build_singbox_outbound
from .adapters import LEGACY_XHTTP_EXTRA_KEYS

ROOT = Path(__file__).resolve().parents[2]
PROFILE_TEMPLATE_PATH = ROOT / "config" / "xray-profile-template.json"
DEFAULT_SOCKOPT = {
    "domainStrategy": "UseIPv4",
    "tcpKeepAliveIdle": 60,
    "tcpKeepAliveInterval": 15,
    "tcpNoDelay": True,
}


def _first(query: dict[str, list[str]], key: str, default: str = "") -> str:
    values = query.get(key, [])
    return str(values[0]) if values else default


def _vmess_data(uri: str) -> dict[str, Any]:
    """Decode the JSON payload of a vmess:// share link."""
    if urlsplit(uri).scheme.lower() != "vmess":
        return {}
    from .models import _decode_base64
    parsed = urlsplit(uri)
    payload = _decode_base64(unquote((parsed.netloc + parsed.path).strip()))
    data = json.loads(payload.decode("utf-8-sig"))
    return data if isinstance(data, dict) else {}


def _vmess_network(uri: str, fallback: str) -> str:
    """The normalizer preserves VMess transport when it supports it; inspect net for unsupported variants."""
    data = _vmess_data(uri)
    return str(data.get("net") or fallback or "tcp").lower()


def _tls_parts(normalized: dict[str, Any], host: str) -> tuple[str, dict[str, Any]]:
    tls = normalized.get("tls") or {}
    reality = tls.get("reality") or {}
    if reality.get("enabled"):
        settings: dict[str, Any] = {
            "serverName": tls.get("server_name") or host,
            "fingerprint": (tls.get("utls") or {}).get("fingerprint") or "chrome",
            "publicKey": reality.get("public_key") or "",
            "shortId": reality.get("short_id") or "",
        }
        return "reality", settings
    if tls.get("enabled"):
        settings = {"serverName": tls.get("server_name") or host}
        # Xray-core 26.2.6+ removed allowInsecure from its TLS config. Do not
        # serialize this legacy flag. Connections use normal certificate
        # verification unless an explicit certificate pin/name override is supplied.
        fingerprint = (tls.get("utls") or {}).get("fingerprint")
        if fingerprint:
            settings["fingerprint"] = fingerprint
        alpn = tls.get("alpn")
        if isinstance(alpn, list) and alpn:
            settings["alpn"] = alpn
        return "tls", settings
    return "none", {}


def _stream_settings(
    normalized: dict[str, Any],
    uri: str,
    protocol: str,
    diagnostics: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    host = str(normalized.get("server") or "")
    query = parse_qs(urlsplit(uri).query, keep_blank_values=True)
    if protocol == "hysteria":
        tls_kind, tls_settings = _tls_parts(normalized, host)
        if tls_kind == "reality":
            raise ValueError("xray_hysteria2_reality_not_supported")
        # Hysteria2 uses QUIC/TLS, not VLESS's ordinary TCP transport.
        stream: dict[str, Any] = {
            "network": "hysteria",
            "security": "tls",
            "method": "hysteria",
            "tlsSettings": tls_settings or {"serverName": host},
            "hysteriaSettings": {"version": 2, "auth": str(normalized.get("password") or "")},
        }
        udp_masks: list[dict[str, Any]] = []
        obfs = normalized.get("obfs") or {}
        if obfs:
            if str(obfs.get("type", "")).lower() != "salamander" or not obfs.get("password"):
                raise ValueError("xray_unsupported_hysteria2_obfs")
            udp_masks.append({
                "type": "salamander",
                "settings": {"password": str(obfs["password"])},
            })

        hop_ports = _first(query, "mport", _first(query, "ports", ""))
        if hop_ports:
            hop_interval = _first(query, "mportHopInt", _first(query, "hop-interval", "30"))
            interval_parts = hop_interval.split("-")
            try:
                if not interval_parts or any(int(part) < 5 for part in interval_parts):
                    raise ValueError
            except ValueError as exc:
                raise ValueError(
                    "xray_hysteria2_hop_interval_must_be_at_least_5_seconds"
                ) from exc
            udp_masks.append({
                "type": "udphop",
                "settings": {
                    "mode": "intervalremote",
                    "interval": hop_interval,
                    "remotePorts": hop_ports,
                },
            })

        if udp_masks:
            stream["finalmask"] = {"udp": udp_masks}
        return stream

    net = str((normalized.get("transport") or {}).get("type") or "tcp").lower()
    raw_net = _first(query, "type", "tcp").lower()
    if protocol == "vmess":
        net = _vmess_network(uri, net)
        raw_net = net
    if raw_net in {"httpupgrade", "http-upgrade"}:
        net = "httpupgrade"
    elif raw_net in {"xhttp", "splithttp"}:
        net = "xhttp"
    elif net == "http" and raw_net != "xhttp":
        raise ValueError("xray_unsupported_http_transport")
    if net not in {"", "tcp", "ws", "grpc", "httpupgrade", "xhttp"}:
        raise ValueError(f"xray_unsupported_transport:{net}")

    security, security_settings = _tls_parts(normalized, host)
    if security == "tls":
        # Current Xray uses certificate pinning / verification-name settings rather
        # than the removed allowInsecure flag. Preserve explicit modern values if
        # a source provides them; never translate allowInsecure=1 into an unsafe
        # or semantically incorrect substitute.
        pinned = _first(query, "pinnedPeerCertSha256", _first(query, "pinned_peer_cert_sha256", ""))
        verify_name = _first(query, "verifyPeerCertByName", _first(query, "verify_peer_cert_by_name", ""))
        if pinned:
            security_settings["pinnedPeerCertSha256"] = pinned
        if verify_name:
            security_settings["verifyPeerCertByName"] = verify_name
    stream: dict[str, Any] = {"network": net or "tcp", "security": security}
    if security == "tls":
        stream["tlsSettings"] = security_settings
    elif security == "reality":
        stream["realitySettings"] = security_settings
        spider_x = _first(query, "spx", "")
        if spider_x:
            stream["realitySettings"]["spiderX"] = spider_x

    transport = normalized.get("transport") or {}
    if net == "ws":
        ws: dict[str, Any] = {"path": str(transport.get("path") or "/")}
        headers = transport.get("headers") or {}
        host_header = headers.get("Host") or headers.get("host") or _first(query, "host", "")
        if host_header:
            # Xray 26.12.22+ moved the WebSocket Host value out of headers.
            ws["host"] = str(host_header)
        stream["wsSettings"] = ws
    elif net == "grpc":
        grpc: dict[str, Any] = {"serviceName": str(transport.get("service_name") or _first(query, "serviceName", _first(query, "path", "")))}
        authority = _first(query, "authority", "")
        if authority:
            grpc["authority"] = authority
        elif (transport.get("headers") or {}).get("Host"):
            grpc["authority"] = str(transport["headers"]["Host"])
        mode = _first(query, "mode", "")
        if mode:
            grpc["multiMode"] = mode.lower() in {"multi", "multi-mode", "true", "1"}
        stream["grpcSettings"] = grpc
    elif net == "httpupgrade":
        httpupgrade: dict[str, Any] = {"path": str(transport.get("path") or _first(query, "path", "/"))}
        host_header = transport.get("host") or _first(query, "host", "")
        if host_header:
            httpupgrade["host"] = str(host_header)
        stream["httpupgradeSettings"] = httpupgrade
    elif net == "xhttp":
        vmess_fields = _vmess_data(uri) if protocol == "vmess" else {}
        xhttp: dict[str, Any] = {
            "path": str(transport.get("path") or vmess_fields.get("path") or _first(query, "path", "/")),
        }
        mode = _first(query, "mode", str(vmess_fields.get("mode") or ""))
        if mode:
            xhttp["mode"] = mode
        host_header = transport.get("host") or vmess_fields.get("host") or _first(query, "host", "")
        if host_header:
            xhttp["host"] = str(host_header)
        # parse_qs has already percent-decoded query values. Unquoting again can
        # corrupt JSON values that intentionally contain percent-escaped text.
        merged_extra: dict[str, Any] = {}
        if protocol == "vmess":
            raw_vmess_extra = vmess_fields.get("extra")
            if isinstance(raw_vmess_extra, dict):
                merged_extra.update(raw_vmess_extra)
            elif isinstance(raw_vmess_extra, str) and raw_vmess_extra:
                try:
                    parsed_vmess_extra = json.loads(raw_vmess_extra)
                except Exception:
                    parsed_vmess_extra = None
                if isinstance(parsed_vmess_extra, dict):
                    merged_extra.update(parsed_vmess_extra)
        extra = _first(query, "extra", "")
        if extra:
            parsed_extra = None
            saw_valid_json = False
            # parse_qs decodes query parameters once. Some providers apply
            # several additional URL-encoding layers to the JSON payload.
            # Decode incrementally, stopping as soon as a JSON object is found.
            # This leaves valid JSON (including literal percent sequences)
            # untouched and bounds work for malformed input.
            candidate = extra
            for _ in range(6):
                try:
                    parsed_candidate = json.loads(candidate)
                    saw_valid_json = True
                except (TypeError, ValueError):
                    parsed_candidate = None
                if isinstance(parsed_candidate, str):
                    try:
                        nested_candidate = json.loads(parsed_candidate)
                        saw_valid_json = True
                    except (TypeError, ValueError):
                        pass
                    else:
                        parsed_candidate = nested_candidate
                if isinstance(parsed_candidate, dict):
                    parsed_extra = parsed_candidate
                    break
                decoded = unquote(candidate)
                if decoded == candidate:
                    break
                candidate = decoded
            if parsed_extra is None:
                # Xray's extra field is an optional JSON object. A provider may
                # accidentally emit a scalar (for example extra=1) or malformed
                # text. Keep the underlying proxy and its required XHTTP settings,
                # but omit only this unusable extension and report the omission.
                if diagnostics is not None:
                    diagnostics.append({
                        "field": "xhttp.extra",
                        "reason": "valid_json_not_object" if saw_valid_json else "invalid_json",
                    })
            else:
                merged_extra.update(parsed_extra)
        # Older panels put the same tuning knobs directly in the share link
        # (?xPaddingBytes=..., ?noSSEHeader=1, ?xmux=...). Xray only accepts them
        # inside `extra`, so fold them in without overwriting explicit extra JSON.
        for key in LEGACY_XHTTP_EXTRA_KEYS:
            if key in merged_extra:
                continue
            value = _first(query, key, "")
            if not value:
                continue
            try:
                merged_extra[key] = json.loads(value)
            except Exception:
                merged_extra[key] = value
        if merged_extra:
            xhttp["extra"] = merged_extra
        stream["xhttpSettings"] = xhttp
    # A VLESS/VMess/Trojan transport without TLS/REALITY must not carry empty fake fields.
    if stream.get("security") == "none":
        stream.pop("security")
    return stream



def uri_to_xray_outbound(
    uri: str,
    diagnostics: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Convert a supported URI to an Xray outbound, rejecting non-equivalent mappings."""
    parsed = urlsplit(uri)
    scheme = parsed.scheme.lower()
    normalized = build_singbox_outbound(uri)
    host = str(normalized.get("server") or "")
    port = int(normalized.get("server_port") or 0)
    if not host or not (1 <= port <= 65535):
        raise ValueError("xray_missing_host_or_port")

    if scheme == "vless":
        user: dict[str, Any] = {"id": str(normalized.get("uuid") or ""), "encryption": "none", "level": 8}
        if not user["id"]:
            raise ValueError("xray_vless_uuid_missing")
        if normalized.get("flow"):
            user["flow"] = str(normalized["flow"])
        stream = _stream_settings(normalized, uri, "vless", diagnostics)
        payload: dict[str, Any] = {
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "address": host,
                "port": port,
                **user,
            },
            "streamSettings": stream,
        }
        return payload

    if scheme == "vmess":
        alter_id = int(normalized.get("alter_id") or 0)
        if alter_id != 0:
            raise ValueError("xray_vmess_nonzero_alter_id_not_supported_by_current_core")
        user = {
            "id": str(normalized.get("uuid") or ""),
            "security": str(normalized.get("security") or "auto"),
            "level": 8,
        }
        if not user["id"]:
            raise ValueError("xray_vmess_uuid_missing")
        stream = _stream_settings(normalized, uri, "vmess", diagnostics)
        return {
            "tag": "proxy",
            "protocol": "vmess",
            "settings": {
                "address": host,
                "port": port,
                "id": user["id"],
                "security": user["security"],
                "level": user["level"],
            },
            "streamSettings": stream,
        }

    if scheme == "trojan":
        password = str(normalized.get("password") or "")
        if not password:
            raise ValueError("xray_trojan_password_missing")
        stream = _stream_settings(normalized, uri, "trojan", diagnostics)
        return {
            "tag": "proxy", "protocol": "trojan",
            "settings": {
                "address": host,
                "port": port,
                "password": password,
                "level": 8,
            },
            "streamSettings": stream,
        }

    if scheme == "ss":
        return {
            "tag": "proxy", "protocol": "shadowsocks",
            "settings": {
                "address": host,
                "port": port,
                "method": str(normalized.get("method") or ""),
                "password": str(normalized.get("password") or ""),
                "level": 8,
            },
        }

    if scheme in {"socks", "socks5", "http", "https"}:
        protocol = "socks" if scheme in {"socks", "socks5"} else "http"
        settings: dict[str, Any] = {"address": host, "port": port, "level": 8}
        if normalized.get("username") is not None:
            settings["user"] = str(normalized.get("username") or "")
            settings["pass"] = str(normalized.get("password") or "")
        result = {"tag": "proxy", "protocol": protocol, "settings": settings}
        if scheme == "https":
            _, tls_settings = _tls_parts(normalized, host)
            result["streamSettings"] = {"security": "tls", "tlsSettings": tls_settings}
        return result

    if scheme in {"hysteria2", "hy2"}:
        return {
            "tag": "proxy", "protocol": "hysteria",
            "settings": {"version": 2, "address": host, "port": port},
            "streamSettings": _stream_settings(normalized, uri, "hysteria"),
        }

    # Xray-core does not implement these URI protocols as native outbounds.
    # It is safer to report explicit omission than to publish a different protocol.
    if scheme == "hysteria":
        raise ValueError("xray_protocol_unsupported:hysteria_v1")
    if scheme == "tuic":
        raise ValueError("xray_protocol_unsupported:tuic")
    if scheme == "anytls":
        raise ValueError("xray_protocol_unsupported:anytls")
    if scheme == "ssr":
        raise ValueError("xray_protocol_unsupported:ssr")
    raise ValueError(f"xray_protocol_unsupported:{scheme or 'unknown'}")


def _load_profile_template() -> dict[str, Any]:
    """Load the shared profile shell copied from the supplied working Happ example."""
    try:
        template = json.loads(PROFILE_TEMPLATE_PATH.read_text(encoding="utf-8-sig"))
    except FileNotFoundError as exc:
        raise ValueError(f"Happ/Xray profile template is missing: {PROFILE_TEMPLATE_PATH}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"Happ/Xray profile template is invalid JSON: {PROFILE_TEMPLATE_PATH}") from exc
    if not isinstance(template, dict):
        raise ValueError("Happ/Xray profile template must be a JSON object")
    if not isinstance(template.get("outbounds"), list):
        raise ValueError("Happ/Xray profile template must contain an outbounds array")
    return template


def outbound_dependency_tags(outbound: dict[str, Any]) -> list[str]:
    """Return outbound tags referenced by an outbound's proxy/dialer settings."""
    references: set[str] = set()

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                normalized = str(key).lower()
                if normalized == "dialerproxy" and isinstance(child, str) and child:
                    references.add(child)
                elif normalized == "proxysettings" and isinstance(child, dict):
                    tag = child.get("tag")
                    if isinstance(tag, str) and tag:
                        references.add(tag)
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(outbound)
    own_tag = str(outbound.get("tag") or "")
    references.discard(own_tag)
    return sorted(references)


def _rewrite_outbound_dependency_tags(
    outbound: dict[str, Any],
    aliases: dict[str, str],
) -> None:
    """Rewrite references when a dependency needs a unique tag in a merged profile."""
    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, child in list(value.items()):
                normalized = str(key).lower()
                if normalized == "dialerproxy" and isinstance(child, str):
                    value[key] = aliases.get(child, child)
                elif normalized == "proxysettings" and isinstance(child, dict):
                    tag = child.get("tag")
                    if isinstance(tag, str):
                        child["tag"] = aliases.get(tag, tag)
                walk(value[key])
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(outbound)


def _outbound_signature(outbound: dict[str, Any]) -> str:
    value = copy.deepcopy(outbound)
    value.pop("tag", None)
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _unique_outbounds(
    records: list[dict[str, Any]],
    template_outbounds: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Assign proxy-N tags and carry along every referenced source dependency."""
    template_outbounds = template_outbounds or []
    reserved_by_tag = {
        str(item.get("tag")): _outbound_signature(item)
        for item in template_outbounds
        if isinstance(item, dict) and item.get("tag")
    }
    used_tags = set(reserved_by_tag)
    used_tags.update(f"proxy-{index}" for index in range(1, len(records) + 1))

    signature_to_tag = {
        signature: tag for tag, signature in reserved_by_tag.items()
    }
    dependency_outbounds: dict[str, dict[str, Any]] = {}
    proxy_outbounds: list[dict[str, Any]] = []

    for index, record in enumerate(records, start=1):
        item = copy.deepcopy(record["xray"])
        local_aliases: dict[str, str] = {}

        dependencies = record.get("dependent_outbounds") or []
        if not isinstance(dependencies, list):
            raise ValueError("source dependent_outbounds must be an array")

        for dependency in dependencies:
            if not isinstance(dependency, dict) or not dependency.get("protocol"):
                raise ValueError("source dependency outbound must be a protocol object")
            original_tag = str(dependency.get("tag") or "").strip()
            if not original_tag:
                raise ValueError("source dependency outbound has no tag")

            signature = _outbound_signature(dependency)
            alias = signature_to_tag.get(signature)
            if alias is None:
                alias = original_tag
                suffix = 2
                while alias in used_tags:
                    alias = f"{original_tag}-{suffix}"
                    suffix += 1
                signature_to_tag[signature] = alias
                used_tags.add(alias)
                dependency_copy = copy.deepcopy(dependency)
                dependency_copy["tag"] = alias
                dependency_outbounds[alias] = dependency_copy

            local_aliases[original_tag] = alias

        _rewrite_outbound_dependency_tags(item, local_aliases)
        item["tag"] = f"proxy-{index}" + (" • LTE" if record.get("is_lte") else "")
        if not record.get("preserve_source_fields"):
            if isinstance(item.get("settings"), dict):
                item["settings"].setdefault("level", 8)
            stream = item.get("streamSettings")
            if isinstance(stream, dict):
                sockopt = dict(DEFAULT_SOCKOPT)
                sockopt.update(stream.get("sockopt") or {})
                stream["sockopt"] = sockopt
        proxy_outbounds.append(item)

    return proxy_outbounds + list(dependency_outbounds.values())


def validate_xray_profile_outbound_dependencies(profile: dict[str, Any]) -> None:
    """Refuse to publish a profile whose proxy references a missing outbound tag."""
    outbounds = profile.get("outbounds")
    if not isinstance(outbounds, list):
        raise ValueError("Xray profile outbounds must be an array")

    tags = [
        str(item.get("tag"))
        for item in outbounds
        if isinstance(item, dict) and item.get("tag")
    ]
    duplicates = sorted({tag for tag in tags if tags.count(tag) > 1})
    if duplicates:
        raise ValueError(
            "Xray profile contains duplicate outbound tags: " + ", ".join(duplicates)
        )
    available = set(tags)
    for outbound in outbounds:
        if not isinstance(outbound, dict):
            continue
        missing = [
            tag for tag in outbound_dependency_tags(outbound)
            if tag not in available
        ]
        if missing:
            name = str(outbound.get("tag") or outbound.get("protocol") or "outbound")
            raise ValueError(
                f"Xray outbound {name!r} references missing dependency tag(s): "
                + ", ".join(missing)
            )


def build_xray_json_profile(
    remarks: str,
    records: list[dict[str, Any]],
    burst_observatory: dict[str, Any] | None = None,
    socks_port: int = 10808,
) -> dict[str, Any]:
    """Build one Happ Xray profile using the supplied shared JSON template."""
    if not records:
        raise ValueError("cannot build a country profile without proxy nodes")

    profile = copy.deepcopy(_load_profile_template())
    profile["remarks"] = remarks
    template_outbounds = copy.deepcopy(profile["outbounds"])
    profile["outbounds"] = _unique_outbounds(records, template_outbounds) + template_outbounds

    inbounds = profile.get("inbounds") or []
    socks = next((item for item in inbounds if item.get("tag") == "socks"), None)
    if socks is None:
        raise ValueError("profile template must contain a SOCKS inbound tagged 'socks'")
    socks["port"] = int(socks_port)

    # Keep the template's selectors/routing in sync with its proxy-N tag convention.
    profile["burstObservatory"]["subjectSelector"] = ["proxy"]
    balancers = profile["routing"].get("balancers") or []
    if len(balancers) != 1:
        raise ValueError("profile template must contain exactly one balancer")
    balancer = balancers[0]
    balancer["tag"] = "balancer"
    balancer["selector"] = ["proxy"]
    balancer.pop("fallbackTag", None)

    if burst_observatory:
        config = burst_observatory
        ping = profile["burstObservatory"]["pingConfig"]
        mapping = {
            "connectivity": "connectivity",
            "destination": "destination",
            "http_method": "httpMethod",
            "interval": "interval",
            "sampling": "sampling",
            "timeout": "timeout",
        }
        for source_key, target_key in mapping.items():
            if source_key in config and config[source_key] not in (None, ""):
                ping[target_key] = config[source_key]

    return profile
