from __future__ import annotations

import json
import urllib.parse
from typing import Any

from .models import _decode_base64, parse_endpoint


def _first(query: dict[str, list[str]], key: str, default: str = "") -> str:
    values = query.get(key, [])
    return str(values[0]) if values else default


def _first_nonempty(query: dict[str, list[str]], *keys: str) -> str:
    """Find a non-empty query value, tolerating parameter aliases and casing."""
    for key in keys:
        expected = key.casefold()
        for candidate, values in query.items():
            if candidate.casefold() != expected:
                continue
            for value in values:
                text = str(value)
                if text.strip():
                    return text
    return ""


def _vmess(uri: str) -> dict[str, Any]:
    parsed = urllib.parse.urlsplit(uri)
    raw = _decode_base64(urllib.parse.unquote(parsed.netloc + parsed.path)).decode("utf-8-sig")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("VMess payload is not a JSON object")
    return value


def _shadowsocks(uri: str) -> tuple[str, str, str, int]:
    parsed = urllib.parse.urlsplit(uri)
    netloc = parsed.netloc
    if "@" in netloc:
        auth, host_port = netloc.rsplit("@", 1)
        if ":" not in auth:
            auth = _decode_base64(auth).decode("utf-8")
    else:
        payload = _decode_base64(netloc + parsed.path).decode("utf-8")
        auth, host_port = payload.rsplit("@", 1)
    method, password = auth.split(":", 1)
    endpoint = urllib.parse.urlsplit("//" + host_port)
    return method, password, endpoint.hostname or "", endpoint.port or 0


def build_singbox_outbound(uri: str) -> dict[str, Any]:
    """Convert a supported share URI into a sing-box-shaped intermediate outbound.

    This is a pure format adapter. It performs no DNS, TCP, proxy, or tunnel checks.
    """
    parsed = urllib.parse.urlsplit(uri)
    scheme = parsed.scheme.lower()
    query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    host, port, _ = parse_endpoint(uri)
    name = urllib.parse.unquote(parsed.fragment) or scheme

    if scheme == "vmess":
        value = _vmess(uri)
        host = str(value.get("add") or value.get("address") or host)
        port = int(value.get("port") or port)
        outbound: dict[str, Any] = {
            "type": "vmess",
            "tag": name,
            "server": host,
            "server_port": port,
            "uuid": str(value.get("id") or value.get("uuid") or ""),
            "alter_id": int(value.get("aid") or 0),
            "security": str(value.get("scy") or "auto"),
        }
        network = str(value.get("net") or "tcp").lower()
        if str(value.get("tls") or "").lower() in {"tls", "true", "1"}:
            outbound["tls"] = {
                "enabled": True,
                "server_name": str(value.get("sni") or host),
            }
            if value.get("fp"):
                outbound["tls"]["utls"] = {"enabled": True, "fingerprint": value["fp"]}
        if network == "ws":
            outbound["transport"] = {
                "type": "ws",
                "path": str(value.get("path") or "/"),
                "headers": {"Host": str(value.get("host") or host)},
            }
        elif network == "grpc":
            outbound["transport"] = {"type": "grpc", "service_name": str(value.get("path") or "")}
        elif network in {"httpupgrade", "http-upgrade"}:
            outbound["transport"] = {
                "type": "httpupgrade",
                "path": str(value.get("path") or "/"),
                "host": str(value.get("host") or host),
            }
        elif network in {"xhttp", "splithttp"}:
            outbound["transport"] = {
                "type": "http",
                "path": str(value.get("path") or "/"),
                "host": str(value.get("host") or host),
            }
        if not outbound["uuid"]:
            raise ValueError("VMess UUID missing")
        return outbound

    if scheme == "ssr":
        payload = _decode_base64(urllib.parse.unquote(parsed.netloc + parsed.path).strip("/")).decode("utf-8-sig")
        main, _, _ = payload.partition("/?")
        parts = main.split(":", 5)
        if len(parts) != 6:
            raise ValueError("SSR payload must contain server, port, protocol, cipher, obfs and password")
        host, port_text, protocol, method, obfs, password_token = parts
        try:
            port = int(port_text)
        except ValueError as exc:
            raise ValueError("SSR port is invalid") from exc
        password = _decode_base64(password_token).decode("utf-8")
        if not host or not (1 <= port <= 65535) or not protocol or not method or not obfs:
            raise ValueError("SSR payload is missing required fields")
        params = urllib.parse.parse_qs(payload.partition("/?")[2], keep_blank_values=True)
        outbound = {
            "type": "ssr",
            "tag": name,
            "server": host.strip("[]"),
            "server_port": port,
            "protocol": protocol,
            "method": method,
            "obfs": obfs,
            "password": password,
        }
        for query_key, field in (("obfsparam", "obfs_param"), ("protoparam", "protocol_param")):
            encoded = _first(params, query_key)
            if encoded:
                outbound[field] = _decode_base64(encoded).decode("utf-8")
        encoded_name = _first(params, "remarks")
        if encoded_name:
            outbound["tag"] = _decode_base64(encoded_name).decode("utf-8")
        return outbound

    if scheme == "ss":
        method, password, host, port = _shadowsocks(uri)
        if not method or not password:
            raise ValueError("Shadowsocks method/password missing")
        outbound = {
            "type": "shadowsocks",
            "tag": name,
            "server": host,
            "server_port": port,
            "method": method,
            "password": password,
        }
        plugin = _first(query, "plugin")
        if plugin:
            outbound["plugin"] = plugin
        return outbound

    security = _first(query, "security").lower()
    tls_enabled = security in {"tls", "reality"} or scheme in {
        "trojan", "hysteria", "hysteria2", "hy2", "tuic", "anytls", "https"
    }
    tls: dict[str, Any] = {
        "enabled": tls_enabled,
        "server_name": _first(query, "sni", host),
    }
    fingerprint = _first(query, "fp")
    if fingerprint:
        tls["utls"] = {"enabled": True, "fingerprint": fingerprint}
    alpn = _first(query, "alpn")
    if alpn:
        tls["alpn"] = [part for part in alpn.split(",") if part]
    if security == "reality":
        # Some providers use uppercase or descriptive aliases instead of pbk.
        # Ignore empty duplicate parameters if a later non-empty key is present.
        public_key = _first_nonempty(query, "pbk", "publicKey", "public_key", "public-key")
        if not public_key:
            raise ValueError("REALITY public key (pbk) missing")
        tls["reality"] = {
            "enabled": True,
            "public_key": public_key,
            "short_id": _first(query, "sid"),
        }

    if scheme == "vless":
        uuid = urllib.parse.unquote(parsed.username or "")
        if not uuid:
            raise ValueError("VLESS UUID missing")
        outbound = {"type": "vless", "tag": name, "server": host, "server_port": port, "uuid": uuid, "tls": tls}
        flow = _first(query, "flow")
        if flow:
            outbound["flow"] = flow
    elif scheme == "trojan":
        password = urllib.parse.unquote(parsed.username or "")
        if not password:
            raise ValueError("Trojan password missing")
        outbound = {"type": "trojan", "tag": name, "server": host, "server_port": port, "password": password, "tls": tls}
    elif scheme in {"socks", "socks5"}:
        outbound = {"type": "socks", "tag": name, "server": host, "server_port": port}
        if parsed.username is not None:
            outbound["username"] = urllib.parse.unquote(parsed.username)
            outbound["password"] = urllib.parse.unquote(parsed.password or "")
    elif scheme in {"http", "https"}:
        outbound = {"type": "http", "tag": name, "server": host, "server_port": port}
        if parsed.username is not None:
            outbound["username"] = urllib.parse.unquote(parsed.username)
            outbound["password"] = urllib.parse.unquote(parsed.password or "")
        if scheme == "https":
            outbound["tls"] = tls
    elif scheme in {"hysteria2", "hy2", "hysteria"}:
        password = urllib.parse.unquote(parsed.username or "")
        if scheme == "hysteria" and not password:
            raise ValueError("Hysteria v1 authentication is missing")
        if scheme in {"hysteria2", "hy2"}:
            outbound = {
                "type": "hysteria2",
                "tag": name,
                "server": host,
                "server_port": port,
                "password": password,
                "tls": tls,
            }
            ports = _first(query, "mport", _first(query, "ports"))
            hop_interval = _first(query, "mportHopInt", _first(query, "hop-interval"))
            if ports:
                outbound["ports"] = ports
                outbound["hop_interval"] = hop_interval or "30"
            for query_key, field in (("up", "up_mbps"), ("down", "down_mbps")):
                value = _first(query, query_key)
                if value:
                    try:
                        outbound[field] = float(value.split()[0])
                    except (TypeError, ValueError) as exc:
                        raise ValueError(f"Invalid Hysteria2 {query_key} bandwidth") from exc
        else:
            outbound = {
                "type": "hysteria",
                "tag": name,
                "server": host,
                "server_port": port,
                "auth_str": password,
                "tls": tls,
            }
        obfs = _first(query, "obfs")
        obfs_password = _first(query, "obfs-password")
        if obfs:
            if not obfs_password:
                raise ValueError("Hysteria obfuscation password is missing")
            outbound["obfs"] = {"type": obfs, "password": obfs_password}
    elif scheme == "tuic":
        uuid = urllib.parse.unquote(parsed.username or "")
        password = urllib.parse.unquote(parsed.password or "")
        if not uuid or not password:
            raise ValueError("TUIC UUID/password missing")
        outbound = {"type": "tuic", "tag": name, "server": host, "server_port": port, "uuid": uuid, "password": password, "tls": tls}
        congestion = _first(query, "congestion_control", _first(query, "congestion-controller"))
        relay_mode = _first(query, "udp_relay_mode", _first(query, "udp-relay-mode"))
        if congestion:
            outbound["congestion_control"] = congestion
        if relay_mode:
            outbound["udp_relay_mode"] = relay_mode
    elif scheme == "anytls":
        password = urllib.parse.unquote(parsed.username or "")
        if not password:
            raise ValueError("AnyTLS password missing")
        outbound = {"type": "anytls", "tag": name, "server": host, "server_port": port, "password": password, "tls": tls}
    else:
        raise ValueError(f"sing-box adapter does not support {scheme}")

    network = _first(query, "type", "tcp").lower()
    if scheme in {"vless", "trojan"}:
        if network == "ws":
            headers = {}
            value = _first(query, "host")
            if value:
                headers["Host"] = value
            outbound["transport"] = {"type": "ws", "path": _first(query, "path", "/"), "headers": headers}
        elif network == "grpc":
            outbound["transport"] = {"type": "grpc", "service_name": _first(query, "serviceName", _first(query, "path"))}
            authority = _first(query, "authority", _first(query, "host"))
            if authority:
                outbound["transport"]["headers"] = {"Host": authority}
        elif network in {"httpupgrade", "http-upgrade"}:
            outbound["transport"] = {"type": "httpupgrade", "path": _first(query, "path", "/"), "host": _first(query, "host", host)}
        elif network in {"xhttp", "splithttp"}:
            outbound["transport"] = {
                "type": "http",
                "path": _first(query, "path", "/"),
                "host": _first(query, "host", host),
                "mode": _first(query, "mode"),
                "extra": _first(query, "extra"),
            }
        elif network not in {"tcp", "raw", ""}:
            raise ValueError(f"unsupported transport for Mihomo conversion: {network}")
        # Xray's legacy "raw" transport is equivalent to TCP. Mihomo defaults
        # to TCP, so the proxy mapping does not need a network override.
    return outbound


def singbox_outbound_to_mihomo(outbound: dict[str, Any]) -> dict[str, Any]:
    """Convert a sing-box-shaped intermediate outbound into a Mihomo proxy mapping."""
    kind = str(outbound.get("type") or "").lower()
    aliases = {"shadowsocks": "ss", "socks": "socks5"}
    proxy: dict[str, Any] = {
        "name": str(outbound.get("tag") or kind or "AeryxVPN node"),
        "type": aliases.get(kind, kind),
        "server": outbound.get("server"),
        "port": outbound.get("server_port"),
    }
    tls = outbound.get("tls") or {}
    if isinstance(tls, dict) and tls.get("enabled"):
        proxy["tls"] = True
        if tls.get("server_name"):
            proxy["servername"] = tls["server_name"]
        if tls.get("insecure"):
            proxy["skip-cert-verify"] = True
        if tls.get("alpn"):
            proxy["alpn"] = tls["alpn"]
        utls = tls.get("utls") or {}
        if isinstance(utls, dict) and utls.get("fingerprint"):
            proxy["client-fingerprint"] = utls["fingerprint"]
        reality = tls.get("reality") or {}
        if isinstance(reality, dict) and reality.get("enabled"):
            proxy["reality-opts"] = {
                "public-key": reality.get("public_key", ""),
                "short-id": reality.get("short_id", ""),
            }

    for source_key, target_key in (
        ("uuid", "uuid"), ("password", "password"), ("method", "cipher"),
        ("username", "username"), ("flow", "flow"), ("alter_id", "alterId"),
        ("security", "cipher"), ("auth_str", "auth"),
        ("congestion_control", "congestion-controller"),
        ("udp_relay_mode", "udp-relay-mode"),
        ("protocol", "protocol"),
        ("obfs", "obfs"),
        ("protocol_param", "protocol-param"),
        ("obfs_param", "obfs-param"),
        ("ports", "ports"),
        ("hop_interval", "hop-interval"),
    ):
        if outbound.get(source_key) not in (None, ""):
            proxy[target_key] = outbound[source_key]

    obfs = outbound.get("obfs")
    if isinstance(obfs, dict):
        if obfs.get("type"):
            proxy["obfs"] = obfs["type"]
        if obfs.get("password"):
            proxy["obfs-password"] = obfs["password"]

    transport = outbound.get("transport") or {}
    if isinstance(transport, dict):
        network = str(transport.get("type") or "").lower()
        if network == "ws":
            headers = transport.get("headers") or {}
            proxy["network"] = "ws"
            proxy["ws-opts"] = {"path": transport.get("path") or "/", "headers": headers}
        elif network == "grpc":
            proxy["network"] = "grpc"
            proxy["grpc-opts"] = {"grpc-service-name": transport.get("service_name") or ""}
        elif network == "httpupgrade":
            proxy["network"] = "httpupgrade"
            proxy["http-upgrade-opts"] = {
                "path": transport.get("path") or "/",
                "host": transport.get("host") or outbound.get("server"),
            }
        elif network == "http":
            proxy["network"] = "xhttp"
            opts = {"path": transport.get("path") or "/", "host": transport.get("host") or outbound.get("server")}
            if transport.get("mode"):
                opts["mode"] = transport["mode"]
            extra = transport.get("extra")
            if extra:
                try:
                    decoded = json.loads(extra) if isinstance(extra, str) else extra
                    if isinstance(decoded, dict):
                        opts["extra"] = decoded
                except (TypeError, ValueError):
                    pass
            proxy["xhttp-opts"] = opts

    if kind == "vmess":
        if outbound.get("security"):
            proxy["cipher"] = outbound["security"]
    if kind == "hysteria2" and outbound.get("up_mbps") is not None:
        proxy["up"] = f"{outbound['up_mbps']} Mbps"
    if kind == "hysteria2" and outbound.get("down_mbps") is not None:
        proxy["down"] = f"{outbound['down_mbps']} Mbps"
    return proxy
