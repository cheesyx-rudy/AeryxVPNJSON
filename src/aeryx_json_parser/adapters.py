from __future__ import annotations
import base64, copy, json, urllib.parse, ipaddress
from typing import Any


def _b64(value: str) -> str:
    return base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")


def _q(value: Any) -> str:
    return urllib.parse.quote(str(value), safe="")


def _query(values: dict[str, Any]) -> str:
    pairs=[]
    for k,v in values.items():
        if v is None or v == "" or v is False: continue
        if isinstance(v, (list, tuple)): v=",".join(map(str,v))
        if isinstance(v, bool): v="true" if v else "false"
        pairs.append((k, str(v)))
    return urllib.parse.urlencode(pairs, doseq=True, quote_via=urllib.parse.quote)


def _hostport(server: str, port: Any) -> str:
    host = str(server or "").strip()
    try: ipaddress.IPv6Address(host.strip("[]")); host=f"[{host.strip('[]')}]"
    except ValueError: pass
    return f"{host}:{int(port)}"


# Xray names these inside `xhttpSettings.extra`; older Xray releases kept them as
# direct siblings of path/host/mode. Both spellings must survive a structured
# config -> share link -> Xray outbound round trip.
LEGACY_XHTTP_EXTRA_KEYS = (
    "xPaddingBytes",
    "noSSEHeader",
    "scMaxEachPostBytes",
    "scMinPostsIntervalMs",
    "scMaxBufferedPosts",
    "scStreamUpServerSecs",
    "xmux",
)

# Mihomo spells the same XHTTP knobs in kebab-case inside `xhttp-opts`.
_MIHOMO_XHTTP_EXTRA_MAP = {
    "x-padding-bytes": "xPaddingBytes",
    "reuse-settings": "xmux",
    "no-sse-header": "noSSEHeader",
}


def _reality_params(*values: Any) -> tuple[str, str]:
    """Return (publicKey, shortId) only when a source really describes REALITY.

    An empty `reality-opts: {}` (common in Clash/sing-box exports of plain TLS)
    must never be read as REALITY: REALITY without a public key is unusable and
    would silently turn a working TLS node into a broken one.
    """
    for value in values:
        if not isinstance(value, dict) or not value:
            continue
        pbk = (
            value.get("public-key")
            or value.get("public_key")
            or value.get("publicKey")
            or value.get("pbk")
        )
        if not pbk:
            continue
        sid = (
            value.get("short-id")
            or value.get("short_id")
            or value.get("shortId")
            or value.get("sid")
            or ""
        )
        return str(pbk), str(sid)
    return "", ""


def _xhttp_extra(opts: dict[str, Any]) -> dict[str, Any]:
    """Collect XHTTP tuning parameters from an Xray-style settings mapping."""
    merged: dict[str, Any] = {}
    extra = opts.get("extra")
    if isinstance(extra, dict):
        merged.update(extra)
    for key in LEGACY_XHTTP_EXTRA_KEYS:
        if key in opts and key not in merged:
            merged[key] = opts[key]
    return merged


def _tls_params(proxy: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    tls=proxy.get("tls", {})
    if tls is True: tls={"enabled": True}
    if not isinstance(tls, dict): tls={}
    params={}
    sni=tls.get("servername") or tls.get("server_name") or proxy.get("servername") or proxy.get("sni")
    if sni: params["sni"]=sni
    fp=(tls.get("utls") or {}).get("fingerprint") if isinstance(tls.get("utls"),dict) else tls.get("fingerprint")
    fp=fp or proxy.get("client-fingerprint") or proxy.get("fingerprint")
    if fp: params["fp"]=fp
    alpn=tls.get("alpn") or proxy.get("alpn")
    if alpn: params["alpn"]=alpn
    insecure=tls.get("skip-cert-verify", tls.get("insecure", proxy.get("skip-cert-verify", False)))
    if insecure: params["allowInsecure"]="1"
    reality=proxy.get("reality-opts") or proxy.get("reality") or proxy.get("reality_opts") or tls.get("reality-opts") or tls.get("reality") or {}
    if isinstance(reality,dict):
        pbk,sid=_reality_params(reality)
        if pbk:
            params["pbk"]=pbk
            if sid: params["sid"]=sid
    return params


def clash_proxy_to_uri(proxy: dict[str, Any]) -> str | None:
    """Convert common Mihomo/Clash proxy mappings to URI share links."""
    if not isinstance(proxy, dict): return None
    kind=str(proxy.get("type", "")).lower()
    server=proxy.get("server") or proxy.get("address") or ""
    port=proxy.get("port") or proxy.get("server_port") or 0
    name=str(proxy.get("name") or proxy.get("tag") or f"{kind}-{server}:{port}")
    if kind in {"direct", "reject", "reject-drop", "dns", "selector", "select", "url-test", "fallback", "load-balance", "relay", "pass", "compatible", "wireguard"}:
        return None
    if not server or not str(port).isdigit() or not 1 <= int(port) <= 65535: return None
    hp=_hostport(str(server),int(port)); query={}; scheme=kind
    if kind in {"ss", "shadowsocks"}:
        method=str(proxy.get("cipher") or proxy.get("method") or "")
        password=str(proxy.get("password") or "")
        if not method or not password: return None
        token=base64.urlsafe_b64encode(f"{method}:{password}".encode()).decode().rstrip("=")
        plugin=proxy.get("plugin") or ""
        opts=proxy.get("plugin-opts") or proxy.get("plugin_opts") or {}
        if isinstance(opts,dict) and opts:
            parts=[]
            for key,value in opts.items():
                if value is True: parts.append(str(key))
                elif value is not False and value is not None and value != "": parts.append(f"{key}={value}")
            if parts: plugin=str(plugin)+(";" if plugin else "")+";".join(parts)
        q="?"+_query({"plugin":plugin}) if plugin else ""
        return f"ss://{token}@{hp}{q}#{_q(name)}"
    if kind == "vmess":
        tls=proxy.get("tls",False)
        network=str(proxy.get("network") or "tcp").lower()
        ws=proxy.get("ws-opts") or proxy.get("ws_opts") or {}
        grpc=proxy.get("grpc-opts") or proxy.get("grpc_opts") or {}
        obfs=ws.get("headers",{}) if isinstance(ws,dict) else {}
        host=obfs.get("Host") or obfs.get("host") or ""
        v={"v":"2","ps":name,"add":str(server),"port":str(port),"id":str(proxy.get("uuid") or ""),
           "aid":str(proxy.get("alterId") or proxy.get("alter-id") or 0),"scy":str(proxy.get("cipher") or "auto"),
           "net":network,"type":"none","host":str(host),"path":str(ws.get("path") or grpc.get("grpc-service-name") or "/"),
           "tls":"tls" if tls else "","sni":str((proxy.get("servername") or (tls.get("servername") if isinstance(tls,dict) else "") or "")),
           "alpn":",".join(tls.get("alpn",[])) if isinstance(tls,dict) and isinstance(tls.get("alpn"),list) else "",
           "fp":str(proxy.get("client-fingerprint") or "")}
        if not v["id"]: return None
        return "vmess://"+base64.b64encode(json.dumps(v,separators=(",",":"),ensure_ascii=False).encode()).decode().rstrip("=")
    if kind == "vless":
        uid=str(proxy.get("uuid") or "")
        if not uid: return None
        tls=proxy.get("tls",False)
        reality_raw=(proxy.get("reality-opts") or proxy.get("reality") or proxy.get("reality_opts")
                     or (tls.get("reality-opts") if isinstance(tls,dict) else None)
                     or (tls.get("reality") if isinstance(tls,dict) else None) or {})
        reality_pbk,reality_sid=_reality_params(reality_raw)
        if isinstance(tls,dict):
            if tls.get("enabled",True): query.update(_tls_params({**proxy,"tls":tls}))
        elif tls: query.update(_tls_params(proxy))
        # Only emit REALITY when a public key exists. Plain TLS exports often carry
        # an empty `reality-opts: {}`; treating that as REALITY breaks the node.
        if reality_pbk:
            query["security"]="reality"
            query["pbk"]=reality_pbk
            if reality_sid: query["sid"]=reality_sid
        elif tls and not isinstance(tls,dict):
            query["security"]="tls"
        elif isinstance(tls,dict) and tls.get("enabled",True):
            query["security"]="tls"
        else:
            query["security"]="none"
        query["encryption"]="none"
        flow=proxy.get("flow")
        if flow: query["flow"]=flow
        network=str(proxy.get("network") or (proxy.get("network-type") or "tcp")).lower()
        query["type"]="xhttp" if network in {"xhttp","splithttp"} else network
        if network in {"ws","httpupgrade","xhttp","splithttp"}:
            opts=(proxy.get("ws-opts") or proxy.get("ws_opts") or {}) if network=="ws" else (
                proxy.get("httpupgrade-opts") or proxy.get("http-upgrade-opts") or {}
                if network=="httpupgrade" else proxy.get("xhttp-opts") or proxy.get("xhttp_opts") or {}
            )
            if opts.get("path"): query["path"]=opts["path"]
            headers=opts.get("headers",{}) or {}
            if headers.get("Host") or headers.get("host"): query["host"]=headers.get("Host") or headers.get("host")
            if not (headers.get("Host") or headers.get("host")) and opts.get("host"): query["host"]=opts["host"]
            if network in {"xhttp","splithttp"}:
                mode=opts.get("mode")
                if mode: query["mode"]=mode
                extra=_xhttp_extra(opts)
                for mihomo_key, xray_key in _MIHOMO_XHTTP_EXTRA_MAP.items():
                    if mihomo_key in opts and xray_key not in extra:
                        extra[xray_key]=opts[mihomo_key]
                if extra: query["extra"]=json.dumps(extra,separators=(",",":"),ensure_ascii=False)
        if network=="grpc":
            opts=proxy.get("grpc-opts",{}) or {}
            query["serviceName"]=opts.get("grpc-service-name") or opts.get("serviceName") or ""
            query["mode"]=opts.get("mode") or ""
        return f"vless://{_q(uid)}@{hp}?{_query(query)}#{_q(name)}"
    if kind == "trojan":
        password=str(proxy.get("password") or "")
        if not password: return None
        tls=proxy.get("tls",True)
        query.update(_tls_params({**proxy,"tls":tls}))
        query["security"]="tls" if tls else "none"
        query["type"]=str(proxy.get("network") or "tcp")
        network=proxy.get("network")
        if network=="ws":
            opts=proxy.get("ws-opts",{}) or {}; query["path"]=opts.get("path","")
            headers=opts.get("headers",{}) or {}; query["host"]=headers.get("Host") or headers.get("host") or ""
        elif network=="grpc":
            opts=proxy.get("grpc-opts",{}) or {}; query["serviceName"]=opts.get("grpc-service-name") or ""
        return f"trojan://{_q(password)}@{hp}?{_query(query)}#{_q(name)}"
    if kind in {"hysteria2","hy2","hysteria"}:
        password=str(proxy.get("password") or proxy.get("auth") or proxy.get("auth-str") or "")
        if not password: return None
        query.update(_tls_params(proxy))
        obfs=proxy.get("obfs") or proxy.get("obfs-password")
        if isinstance(obfs,dict):
            if obfs.get("type"): query["obfs"]=obfs["type"]
            if obfs.get("password"): query["obfs-password"]=obfs["password"]
        elif obfs: query["obfs-password"]=obfs
        scheme="hysteria2" if kind in {"hysteria2","hy2"} else "hysteria"
        return f"{scheme}://{_q(password)}@{hp}?{_query(query)}#{_q(name)}"
    if kind == "tuic":
        uid=str(proxy.get("uuid") or proxy.get("token") or ""); password=str(proxy.get("password") or "")
        if not uid or not password: return None
        query.update(_tls_params(proxy))
        for key in ("congestion-controller","congestion_control","udp-relay-mode","udp_relay_mode","zero-rtt-handshake","heartbeat-interval"):
            if key in proxy: query[key.replace("-","_")]=proxy[key]
        return f"tuic://{_q(uid)}:{_q(password)}@{hp}?{_query(query)}#{_q(name)}"
    if kind == "anytls":
        password=str(proxy.get("password") or "")
        if not password: return None
        query.update(_tls_params(proxy))
        return f"anytls://{_q(password)}@{hp}?{_query(query)}#{_q(name)}"
    if kind in {"socks5","socks"}:
        username=str(proxy.get("username") or ""); password=str(proxy.get("password") or "")
        auth=f"{_q(username)}:{_q(password)}@" if username else ""
        return f"socks5://{auth}{hp}#{_q(name)}"
    if kind == "http":
        username=str(proxy.get("username") or ""); password=str(proxy.get("password") or "")
        auth=f"{_q(username)}:{_q(password)}@" if username else ""
        scheme="https" if proxy.get("tls") else "http"
        return f"{scheme}://{auth}{hp}#{_q(name)}"
    return None


def _singbox_outbound_to_uri(out: dict[str, Any]) -> str | None:
    if not isinstance(out,dict): return None
    typ=str(out.get("type") or "").lower()
    if typ not in {"vless","vmess","trojan","shadowsocks","ss","hysteria","hysteria2","tuic","anytls","socks","http"}: return None
    tls=out.get("tls") or {}
    if not isinstance(tls,dict): tls={"enabled":bool(tls)}
    reality=tls.get("reality") or {}
    utls=tls.get("utls") or {}
    transport=out.get("transport") or {}
    proxy={"type":typ,"server":out.get("server"),"port":out.get("server_port"),"name":out.get("tag") or typ,
           "tls":{"enabled":tls.get("enabled",typ in {"trojan","hysteria","hysteria2","tuic","anytls"}),
                  "servername":tls.get("server_name") or tls.get("serverName"),"insecure":tls.get("insecure",False),
                  "alpn":tls.get("alpn"),"utls":utls,"reality-opts":{"public-key":reality.get("public_key"),"short-id":reality.get("short_id")}},
           "client-fingerprint":utls.get("fingerprint"),"network":transport.get("type") or "tcp",
           "ws-opts":{"path":transport.get("path"),"headers":transport.get("headers") or {}},
           "grpc-opts":{"grpc-service-name":transport.get("service_name")},
           "uuid":out.get("uuid"),"password":out.get("password"),"cipher":out.get("method"),
           "alterId":out.get("alter_id",0),"flow":out.get("flow"),"username":out.get("username"),
           "congestion-controller":out.get("congestion_control"),"udp-relay-mode":out.get("udp_relay_mode"),
           "obfs":out.get("obfs"),"auth":out.get("auth"),"token":out.get("token"),
           "plugin":out.get("plugin"),"plugin_opts":out.get("plugin_opts")}
    if typ=="shadowsocks": proxy["type"]="ss"
    if typ=="hysteria2": proxy["type"]="hysteria2"
    if typ=="hysteria": proxy["type"]="hysteria"
    return clash_proxy_to_uri(proxy)


def _migrate_xray_stream_settings(outbound: dict[str, Any]) -> None:
    """Apply non-lossy transport migrations required by current Xray-core."""
    stream = outbound.get("streamSettings")
    if not isinstance(stream, dict):
        return
    network = str(stream.get("network") or "").lower()
    if network in {"ws", "websocket"}:
        ws = stream.get("wsSettings")
        if isinstance(ws, dict):
            headers = ws.get("headers")
            if isinstance(headers, dict):
                host_key = next((key for key in headers if str(key).lower() == "host"), None)
                if host_key is not None:
                    if not ws.get("host"):
                        ws["host"] = headers[host_key]
                    headers.pop(host_key, None)
                    if not headers:
                        ws.pop("headers", None)


def expand_xray_outbound_to_flat(outbound: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert legacy nested Xray outbounds to flat settings required by Xray 26.12.22+.

    A legacy outbound with multiple endpoints/users becomes multiple independent
    flat outbounds. Every endpoint/user combination is kept; unsupported or
    incomplete structures raise instead of silently losing configurations.
    """
    if not isinstance(outbound, dict):
        raise ValueError("Xray outbound must be an object")
    protocol = str(outbound.get("protocol") or "").lower()
    settings = outbound.get("settings")
    if not isinstance(settings, dict):
        raise ValueError(f"Xray {protocol or 'unknown'} outbound has no settings object")

    if protocol == "hysteria":
        flat = copy.deepcopy(outbound)
        flat_settings = flat["settings"]
        if int(flat_settings.get("version") or 0) != 2:
            raise ValueError("Only Xray Hysteria version 2 is supported")
        if not flat_settings.get("address") or not flat_settings.get("port"):
            raise ValueError("Xray Hysteria settings require address and port")
        stream = flat.get("streamSettings") or {}
        if not isinstance(stream, dict):
            raise ValueError("Xray Hysteria streamSettings must be an object")
        hysteria = stream.get("hysteriaSettings") or {}
        if not isinstance(hysteria, dict):
            raise ValueError("Xray Hysteria settings must be an object")
        if str(stream.get("security") or "").lower() != "tls":
            raise ValueError("Xray Hysteria 2 requires TLS")
        if int(hysteria.get("version") or flat_settings.get("version") or 0) != 2:
            raise ValueError("Xray Hysteria stream settings must use version 2")
        return [flat]

    if protocol in {"vless", "vmess"}:
        legacy_servers = settings.get("vnext")
        if legacy_servers is None:
            flat = copy.deepcopy(outbound)
            flat_settings = flat["settings"]
            if not all(flat_settings.get(key) not in (None, "") for key in ("address", "port", "id")):
                raise ValueError(f"Xray {protocol} flat settings require address, port and id")
            if "vnext" in flat_settings:
                raise ValueError(f"Xray {protocol} legacy vnext remains after migration")
            if protocol == "vmess":
                alter_id = int(flat_settings.get("alterId") or 0)
                if alter_id != 0:
                    raise ValueError("Xray VMess non-zero alterId is not supported by the current flat schema")
                flat_settings.pop("alterId", None)
            _migrate_xray_stream_settings(flat)
            return [flat]
        if not isinstance(legacy_servers, list) or not legacy_servers:
            raise ValueError(f"Xray {protocol} legacy vnext must be a non-empty array")
        base = {key: copy.deepcopy(value) for key, value in settings.items() if key != "vnext"}
        expanded: list[dict[str, Any]] = []
        for server_index, server in enumerate(legacy_servers, start=1):
            if not isinstance(server, dict):
                raise ValueError(f"Xray {protocol} vnext entry {server_index} is not an object")
            users = server.get("users")
            if not isinstance(users, list) or not users:
                raise ValueError(f"Xray {protocol} vnext entry {server_index} has no users")
            for user_index, user in enumerate(users, start=1):
                if not isinstance(user, dict):
                    raise ValueError(
                        f"Xray {protocol} vnext entry {server_index} user {user_index} is not an object"
                    )
                flat = copy.deepcopy(outbound)
                new_settings = copy.deepcopy(base)
                new_settings.update({key: copy.deepcopy(value) for key, value in server.items() if key != "users"})
                user_fields = copy.deepcopy(user)
                if protocol == "vmess":
                    alter_id = int(user_fields.get("alterId") or 0)
                    if alter_id != 0:
                        raise ValueError("Xray VMess non-zero alterId is not supported by the current flat schema")
                    user_fields.pop("alterId", None)
                new_settings.update(user_fields)
                if not new_settings.get("address") or not new_settings.get("port") or not new_settings.get("id"):
                    raise ValueError(
                        f"Xray {protocol} vnext entry {server_index} user {user_index} "
                        "is missing address, port or id"
                    )
                flat["settings"] = new_settings
                _migrate_xray_stream_settings(flat)
                expanded.append(flat)
        return expanded

    if protocol in {"trojan", "shadowsocks", "socks", "http"}:
        legacy_servers = settings.get("servers")
        if legacy_servers is None:
            flat = copy.deepcopy(outbound)
            flat_settings = flat["settings"]
            if not all(flat_settings.get(key) not in (None, "") for key in ("address", "port")):
                raise ValueError(f"Xray {protocol} flat settings require address and port")
            if protocol == "trojan" and not flat_settings.get("password"):
                raise ValueError("Xray Trojan flat settings require password")
            if protocol == "shadowsocks" and not all(flat_settings.get(key) for key in ("method", "password")):
                raise ValueError("Xray Shadowsocks flat settings require method and password")
            _migrate_xray_stream_settings(flat)
            return [flat]
        if not isinstance(legacy_servers, list) or not legacy_servers:
            raise ValueError(f"Xray {protocol} legacy servers must be a non-empty array")
        base = {key: copy.deepcopy(value) for key, value in settings.items() if key != "servers"}
        expanded: list[dict[str, Any]] = []
        for server_index, server in enumerate(legacy_servers, start=1):
            if not isinstance(server, dict):
                raise ValueError(f"Xray {protocol} server entry {server_index} is not an object")
            users = server.get("users")
            endpoint_users = users if isinstance(users, list) and users else [None]
            for user_index, user in enumerate(endpoint_users, start=1):
                if user is not None and not isinstance(user, dict):
                    raise ValueError(
                        f"Xray {protocol} server entry {server_index} user {user_index} is not an object"
                    )
                flat = copy.deepcopy(outbound)
                new_settings = copy.deepcopy(base)
                new_settings.update({key: copy.deepcopy(value) for key, value in server.items() if key != "users"})
                if user is not None:
                    new_settings.update(copy.deepcopy(user))
                if not new_settings.get("address") or not new_settings.get("port"):
                    raise ValueError(
                        f"Xray {protocol} server entry {server_index} user {user_index} "
                        "is missing address or port"
                    )
                if protocol == "trojan" and not new_settings.get("password"):
                    raise ValueError("Xray Trojan server has no password")
                if protocol == "shadowsocks" and not all(new_settings.get(key) for key in ("method", "password")):
                    raise ValueError("Xray Shadowsocks server has no method/password")
                flat["settings"] = new_settings
                _migrate_xray_stream_settings(flat)
                expanded.append(flat)
        return expanded

    raise ValueError(f"Unsupported Xray outbound protocol: {protocol or 'unknown'}")


def _xray_outbound_to_uri(out: dict[str, Any]) -> str | None:
    """Convert one flat or legacy Xray outbound into a share URI for indexing/conversion."""
    if not isinstance(out, dict):
        return None
    protocol = str(out.get("protocol") or "").lower()
    if protocol not in {"vless", "vmess", "trojan", "shadowsocks", "socks", "http", "hysteria"}:
        return None
    try:
        flat_items = expand_xray_outbound_to_flat(out)
    except Exception:
        return None
    if len(flat_items) != 1:
        return None
    flat = flat_items[0]
    settings = flat.get("settings") or {}
    stream = flat.get("streamSettings") or {}
    if not isinstance(settings, dict) or not isinstance(stream, dict):
        return None

    name = str(flat.get("tag") or protocol)
    host = str(settings.get("address") or "")
    try:
        port = int(settings.get("port") or 0)
    except (TypeError, ValueError):
        return None
    if not host or not (1 <= port <= 65535):
        return None

    if protocol == "hysteria":
        hysteria = stream.get("hysteriaSettings") or {}
        if int(settings.get("version") or 0) != 2 or int(hysteria.get("version") or 0) != 2:
            return None
        if str(stream.get("security") or "").lower() != "tls":
            return None
        auth = str(hysteria.get("auth") or "")
        query_parts = []
        tls_settings = stream.get("tlsSettings") or {}
        server_name = str(tls_settings.get("serverName") or host)
        query_parts.append(f"sni={urllib.parse.quote(server_name, safe='')}")
        finalmask = stream.get("finalmask") or {}
        udp_masks = finalmask.get("udp") or []
        salamander_masks = [
            mask for mask in udp_masks
            if str(mask.get("type") or "").lower() == "salamander"
        ]
        hop_masks = [
            mask for mask in udp_masks
            if str(mask.get("type") or "").lower() == "udphop"
        ]
        if len(salamander_masks) > 1 or len(hop_masks) > 1:
            return None
        known_mask_count = len(salamander_masks) + len(hop_masks)
        if known_mask_count != len(udp_masks):
            return None
        if salamander_masks:
            mask_settings = salamander_masks[0].get("settings") or {}
            mask_password = str(mask_settings.get("password") or "")
            if not mask_password:
                return None
            query_parts.extend([
                "obfs=salamander",
                f"obfs-password={urllib.parse.quote(mask_password, safe='')}",
            ])
        if hop_masks:
            hop_settings = hop_masks[0].get("settings") or {}
            mode = str(hop_settings.get("mode") or "")
            remote_ports = str(hop_settings.get("remotePorts") or "")
            if "intervalremote" not in {part.strip() for part in mode.split(",")} or not remote_ports:
                return None
            query_parts.append(f"mport={urllib.parse.quote(remote_ports, safe=',-')}")
            if hop_settings.get("interval") not in (None, ""):
                query_parts.append(
                    f"mportHopInt={urllib.parse.quote(str(hop_settings['interval']), safe='-')}"
                )
        quic_params = finalmask.get("quicParams") or {}
        legacy_hop = quic_params.get("udpHop") or {}
        if legacy_hop and not hop_masks:
            ports = str(legacy_hop.get("ports") or "")
            if ports:
                query_parts.append(f"mport={urllib.parse.quote(ports, safe=',-')}")
            if legacy_hop.get("interval") not in (None, ""):
                query_parts.append(
                    f"mportHopInt={urllib.parse.quote(str(legacy_hop['interval']), safe='-')}"
                )
        if quic_params.get("brutalUp") not in (None, "", 0):
            query_parts.append(f"up={urllib.parse.quote(str(quic_params['brutalUp']), safe=' ')}")
        if quic_params.get("brutalDown") not in (None, "", 0):
            query_parts.append(f"down={urllib.parse.quote(str(quic_params['brutalDown']), safe=' ')}")
        return (
            f"hysteria2://{urllib.parse.quote(auth, safe='')}@{_hostport(host, port)}?"
            + "&".join(query_parts)
            + f"#{urllib.parse.quote(name, safe='')}"
        )

    tls_settings = stream.get("tlsSettings") or {}
    reality = stream.get("realitySettings") or {}
    security = str(stream.get("security") or "none").lower()
    network = str(stream.get("network") or "tcp").lower()
    query: dict[str, Any] = {"type": network}
    if security in {"tls", "reality"}:
        query["security"] = security
        if security == "tls":
            if tls_settings.get("serverName"):
                query["sni"] = tls_settings["serverName"]
            if tls_settings.get("fingerprint"):
                query["fp"] = tls_settings["fingerprint"]
            if tls_settings.get("alpn"):
                query["alpn"] = tls_settings["alpn"]
            if tls_settings.get("allowInsecure"):
                query["allowInsecure"] = "1"
        else:
            if reality.get("serverName"):
                query["sni"] = reality["serverName"]
            if reality.get("fingerprint"):
                query["fp"] = reality["fingerprint"]
            if reality.get("publicKey"):
                query["pbk"] = reality["publicKey"]
            if reality.get("shortId"):
                query["sid"] = reality["shortId"]
            if reality.get("spiderX"):
                query["spx"] = reality["spiderX"]
    else:
        query["security"] = "none"

    if network == "ws":
        ws = stream.get("wsSettings") or {}
        headers = ws.get("headers") or {}
        query["path"] = ws.get("path") or "/"
        if ws.get("host"):
            query["host"] = ws["host"]
        elif headers.get("Host") or headers.get("host"):
            query["host"] = headers.get("Host") or headers.get("host")
    elif network == "grpc":
        grpc = stream.get("grpcSettings") or {}
        query["serviceName"] = grpc.get("serviceName") or ""
        if grpc.get("authority"):
            query["authority"] = grpc["authority"]
    elif network == "http":
        opts = stream.get("httpSettings") or {}
        query["path"] = opts.get("path") or "/"
        hosts = opts.get("host") or []
        if hosts:
            query["host"] = hosts[0] if isinstance(hosts, list) else hosts
    elif network in {"httpupgrade", "xhttp"}:
        opts = stream.get("httpupgradeSettings" if network == "httpupgrade" else "xhttpSettings") or {}
        query["path"] = opts.get("path") or "/"
        if opts.get("host"):
            query["host"] = opts["host"]
        if network == "xhttp" and opts.get("mode"):
            query["mode"] = opts["mode"]
        if network == "xhttp":
            extra = dict(opts.get("extra") or {}) if isinstance(opts.get("extra"), dict) else {}
            for key in LEGACY_XHTTP_EXTRA_KEYS:
                if key in opts and key not in extra:
                    extra[key] = opts[key]
            if extra:
                query["extra"] = json.dumps(extra, separators=(",", ":"), ensure_ascii=False)
    elif network not in {"tcp", "raw", "kcp"}:
        return None

    hp = _hostport(host, port)
    if protocol == "vless":
        uid = str(settings.get("id") or "")
        if not uid:
            return None
        if settings.get("flow"):
            query["flow"] = settings["flow"]
        query["encryption"] = str(settings.get("encryption") or "none")
        return f"vless://{_q(uid)}@{hp}?{_query(query)}#{_q(name)}"

    if protocol == "vmess":
        vmess_host = ""
        vmess_path = "/"
        vmess_mode = ""
        vmess_extra: dict[str, Any] = {}
        if network == "ws":
            ws = stream.get("wsSettings") or {}
            vmess_host = str(ws.get("host") or (ws.get("headers") or {}).get("Host") or "")
            vmess_path = str(ws.get("path") or "/")
        elif network == "grpc":
            vmess_path = str((stream.get("grpcSettings") or {}).get("serviceName") or "")
        elif network in {"httpupgrade", "xhttp"}:
            opts = stream.get("httpupgradeSettings" if network == "httpupgrade" else "xhttpSettings") or {}
            vmess_host = str(opts.get("host") or "")
            vmess_path = str(opts.get("path") or "/")
            if network == "xhttp":
                vmess_mode = str(opts.get("mode") or "")
                if isinstance(opts.get("extra"), dict):
                    vmess_extra = dict(opts["extra"])
        payload = {
            "v": "2", "ps": name, "add": host, "port": str(port),
            "id": str(settings.get("id") or ""),
            "aid": "0",
            "scy": str(settings.get("security") or "auto"),
            "net": network, "type": "none", "host": vmess_host,
            "path": vmess_path,
            "tls": "tls" if security == "tls" else "",
            "sni": str(query.get("sni") or ""),
            "fp": str(query.get("fp") or ""),
        }
        if vmess_mode:
            payload["mode"] = vmess_mode
        if vmess_extra:
            payload["extra"] = json.dumps(vmess_extra, separators=(",", ":"), ensure_ascii=False)
        if not payload["id"]:
            return None
        return "vmess://" + base64.b64encode(json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode()).decode().rstrip("=")

    if protocol == "trojan":
        password = str(settings.get("password") or "")
        if not password:
            return None
        query["security"] = security if security in {"tls", "reality"} else "tls"
        return f"trojan://{_q(password)}@{hp}?{_query(query)}#{_q(name)}"

    if protocol == "shadowsocks":
        method, password = str(settings.get("method") or ""), str(settings.get("password") or "")
        if not method or not password:
            return None
        token = base64.urlsafe_b64encode(f"{method}:{password}".encode()).decode().rstrip("=")
        return f"ss://{token}@{hp}#{_q(name)}"

    if protocol in {"socks", "http"}:
        username = str(settings.get("user") or "")
        password = str(settings.get("pass") or "")
        auth = f"{_q(username)}:{_q(password)}@" if username else ""
        scheme = "socks5" if protocol == "socks" else "https" if security == "tls" else "http"
        return f"{scheme}://{auth}{hp}#{_q(name)}"
    return None


def _xray_outbound_to_uris(out: dict[str, Any]) -> list[str]:
    """Expand every endpoint/user combination for the secondary Mihomo format."""
    uris: list[str] = []
    for flat in expand_xray_outbound_to_flat(out):
        uri = _xray_outbound_to_uri(flat)
        if not uri:
            raise ValueError(
                f"Xray {str(out.get('protocol') or 'unknown')} outbound cannot be represented for Mihomo"
            )
        uris.append(uri)
    return uris




def _sip008_to_uri(item: dict[str, Any]) -> str | None:
    server=str(item.get("server") or item.get("address") or "")
    port=item.get("server_port") or item.get("server-port") or item.get("port")
    method=str(item.get("method") or item.get("cipher") or "")
    password=str(item.get("password") or "")
    name=str(item.get("remarks") or item.get("name") or item.get("tag") or f"ss-{server}:{port}")
    if not server or not method or not password: return None
    try: p=int(port)
    except (TypeError,ValueError): return None
    if not 1<=p<=65535: return None
    return clash_proxy_to_uri({"type":"ss","server":server,"port":p,"cipher":method,"password":password,
                               "name":name,"plugin":item.get("plugin"),"plugin-opts":item.get("plugin_opts") or item.get("plugin-opts")})



_XRAY_NON_PROXY_PROTOCOLS = {
    "freedom", "blackhole", "dns", "loopback", "api", "observatory",
    "balancer", "selector", "direct", "mixed", "fragment", "leastload",
    "leastping",
}


def extract_xray_outbounds(text: str) -> list[dict[str, Any]]:
    """Extract and migrate Xray JSON outbounds to the current flat schema."""
    try:
        root = json.loads(text)
    except (TypeError, ValueError):
        try:
            import yaml
            root = yaml.safe_load(text)
        except Exception:
            return []

    supported = {"vless", "vmess", "trojan", "shadowsocks", "socks", "http", "hysteria"}
    outbounds: list[dict[str, Any]] = []

    def add_outbound(
        value: Any,
        source_profile_remarks: str = "",
        preserve_source_profile: bool = False,
    ) -> None:
        if not isinstance(value, dict):
            raise ValueError("Xray outbound entry is not an object")
        protocol = str(value.get("protocol") or "").lower()
        if not protocol or protocol in _XRAY_NON_PROXY_PROTOCOLS:
            return
        settings = value.get("settings")
        # A SOCKS outbound without a remote server is not an exportable proxy node.
        # Some panel-generated Happ documents carry local SOCKS listener settings
        # (auth/udp) inside their outer profile; preserve them verbatim in the raw
        # Xray profile, but do not attempt to turn them into a remote share URI.
        if protocol == "socks" and isinstance(settings, dict):
            has_remote_server = bool(
                settings.get("servers")
                or (settings.get("address") and settings.get("port"))
            )
            if not has_remote_server:
                return
        if protocol not in supported:
            if preserve_source_profile:
                # The outer source profile is preserved verbatim by the caller.
                return
            raise ValueError(f"Unsupported Xray outbound protocol: {protocol}")
        try:
            flat_outbounds = expand_xray_outbound_to_flat(value)
        except (TypeError, ValueError, KeyError):
            if preserve_source_profile:
                return
            raise
        for flat in flat_outbounds:
            try:
                share_uri = _xray_outbound_to_uri(flat)
            except Exception:
                if preserve_source_profile:
                    continue
                raise
            if not share_uri:
                if preserve_source_profile:
                    continue
                raise ValueError(
                    f"Xray {protocol} outbound cannot be represented for indexing/conversion"
                )
            if source_profile_remarks:
                flat["_aeryx_source_profile_remarks"] = source_profile_remarks
            if preserve_source_profile:
                flat["_aeryx_preserve_source_profile"] = True
            outbounds.append(flat)

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            if isinstance(value.get("protocol"), str) and "settings" in value:
                add_outbound(value)
                return
            items = value.get("outbounds")
            if isinstance(items, list):
                source_profile_remarks = str(
                    value.get("remarks") or value.get("name") or ""
                ).strip()
                preserve_source_profile = (
                    isinstance(value.get("inbounds"), list)
                    and isinstance(value.get("routing"), dict)
                )
                for item in items:
                    add_outbound(
                        item,
                        source_profile_remarks,
                        preserve_source_profile=preserve_source_profile,
                    )
            # Xray profile sections other than the explicit outbounds array
            # are not candidate proxy nodes. Inbounds also carry a "protocol"
            # and "settings" pair (e.g. VLESS/SOCKS listeners), which otherwise
            # look like proxy outbounds to the generic recursive walker.
            ignored_sections = {
                "outbounds", "inbounds", "routing", "settings",
                "streamsettings", "tlssettings", "realitysettings",
                "hysteriaSettings".lower(), "dns", "policy", "log", "api",
                "stats", "observatory", "burstobservatory",
            }
            for key, nested in value.items():
                if str(key).lower() in ignored_sections:
                    continue
                if isinstance(nested, (dict, list)):
                    walk(nested)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(root)
    return outbounds



def extract_xray_profiles(text: str) -> list[dict[str, Any]]:
    """Return complete source Xray profiles without rewriting their outer settings."""
    try:
        root = json.loads(text)
    except (TypeError, ValueError):
        try:
            import yaml
            root = yaml.safe_load(text)
        except Exception:
            return []

    profiles: list[dict[str, Any]] = []

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            if (
                isinstance(value.get("outbounds"), list)
                and isinstance(value.get("inbounds"), list)
                and isinstance(value.get("routing"), dict)
            ):
                profiles.append(copy.deepcopy(value))
                return
            for nested in value.values():
                if isinstance(nested, (dict, list)):
                    walk(nested)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(root)
    return profiles



def extract_structured_nodes(text: str) -> tuple[list[str], list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse non-Xray structured formats and return original Xray outbounds separately."""
    try:
        import yaml
        obj = yaml.safe_load(text)
    except Exception:
        obj = None
    links: list[str] = []
    discovered: list[dict[str, Any]] = []
    xray_outbounds = extract_xray_outbounds(text)

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            if isinstance(value.get("proxies"), list):
                for item in value["proxies"]:
                    uri = clash_proxy_to_uri(item)
                    if uri:
                        links.append(uri)
            providers = value.get("proxy-providers") or value.get("proxy_providers")
            if isinstance(providers, dict):
                for name, spec in providers.items():
                    if isinstance(spec, dict) and str(spec.get("type", "http")).lower() == "http" and spec.get("url"):
                        discovered.append({
                            "url": str(spec["url"]),
                            "name": f"provider:{name}",
                            "headers": spec.get("header") or spec.get("headers") or {},
                        })
            outs = value.get("outbounds")
            if isinstance(outs, list):
                for outbound in outs:
                    if not isinstance(outbound, dict):
                        continue
                    # Xray outbounds are preserved separately by extract_xray_outbounds.
                    # Only sing-box outbounds are normalized into URI records here.
                    if "protocol" in outbound:
                        continue
                    uri = _singbox_outbound_to_uri(outbound)
                    if uri:
                        links.append(uri)
            # Bare sing-box outbound object.
            if (
                isinstance(value.get("type"), str)
                and (value.get("server") or value.get("address"))
                and (value.get("server_port") or value.get("port"))
            ):
                uri = _singbox_outbound_to_uri(value)
                if uri:
                    links.append(uri)
            sip_uri = None if ("type" in value or "protocol" in value or "outbounds" in value) else _sip008_to_uri(value)
            if sip_uri:
                links.append(sip_uri)
            # Never recursively inspect Xray profile internals as Clash,
            # sing-box or SIP008 input. Those sections may contain listener
            # settings and DNS URLs, not proxy definitions.
            ignored_sections = {
                "outbounds", "proxies", "inbounds", "routing", "settings",
                "streamsettings", "tlssettings", "realitysettings", "dns",
                "policy", "log", "api", "stats", "observatory",
                "burstobservatory",
            }
            for key, nested in value.items():
                if str(key).lower() in ignored_sections:
                    continue
                if isinstance(nested, (dict, list)):
                    walk(nested)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    if obj is not None:
        walk(obj)
    return links, discovered, xray_outbounds
