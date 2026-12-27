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
    hp=_hostport(str(server),int(port)); query={}; scheme=kind; user=""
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


def _xray_outbound_to_uri(out: dict[str, Any]) -> str | None:
    """Convert common Xray JSON outbound objects to share links without panel-specific assumptions."""
    if not isinstance(out,dict): return None
    protocol=str(out.get("protocol") or "").lower()
    if protocol not in {"vless","vmess","trojan","shadowsocks","socks","http"}: return None
    settings=out.get("settings") or {}; stream=out.get("streamSettings") or {}
    if not isinstance(settings,dict) or not isinstance(stream,dict): return None
    name=str(out.get("tag") or protocol)
    host=""; port=0; user={}
    if protocol in {"vless","vmess"}:
        vnext=settings.get("vnext") or []
        if not vnext or not isinstance(vnext[0],dict): return None
        host=str(vnext[0].get("address") or ""); port=int(vnext[0].get("port") or 0)
        users=vnext[0].get("users") or []
        if not users or not isinstance(users[0],dict): return None
        user=users[0]
    else:
        servers=settings.get("servers") or []
        if not servers or not isinstance(servers[0],dict): return None
        server=servers[0]; host=str(server.get("address") or ""); port=int(server.get("port") or 0)
        nested_users=server.get("users") or []
        user=nested_users[0] if protocol in {"socks","http"} and nested_users and isinstance(nested_users[0],dict) else server
    if not host or not (1<=port<=65535): return None
    tls_settings=stream.get("tlsSettings") or {}; reality=stream.get("realitySettings") or {}
    security=str(stream.get("security") or "none").lower()
    network=str(stream.get("network") or "tcp").lower()
    query={"type":network}
    if security in {"tls","reality"}:
        query["security"]=security
        if security=="tls":
            if tls_settings.get("serverName"): query["sni"]=tls_settings["serverName"]
            if tls_settings.get("fingerprint"): query["fp"]=tls_settings["fingerprint"]
            if tls_settings.get("alpn"): query["alpn"]=tls_settings["alpn"]
            if tls_settings.get("allowInsecure"): query["allowInsecure"]="1"
        if security=="reality":
            if reality.get("serverName"): query["sni"]=reality["serverName"]
            if reality.get("fingerprint"): query["fp"]=reality["fingerprint"]
            if reality.get("publicKey"): query["pbk"]=reality["publicKey"]
            if reality.get("shortId"): query["sid"]=reality["shortId"]
    else: query["security"]="none"
    if network=="ws":
        ws=stream.get("wsSettings") or {}; headers=ws.get("headers") or {}
        query["path"]=ws.get("path") or "/"
        if headers.get("Host"): query["host"]=headers["Host"]
    elif network=="grpc":
        grpc=stream.get("grpcSettings") or {}
        query["serviceName"]=grpc.get("serviceName") or ""
        if grpc.get("authority"): query["authority"]=grpc["authority"]
    elif network=="http":
        opts=stream.get("httpSettings") or {}; query["path"]=opts.get("path") or "/"
        hosts=opts.get("host") or []
        if hosts: query["host"]=hosts[0] if isinstance(hosts,list) else hosts
    elif network in {"httpupgrade","xhttp"}:
        opts=stream.get("httpupgradeSettings" if network=="httpupgrade" else "xhttpSettings") or {}
        query["path"]=opts.get("path") or "/"
        if opts.get("host"): query["host"]=opts["host"]
        if network=="xhttp" and opts.get("mode"): query["mode"]=opts["mode"]
        if network=="xhttp":
            # Every XHTTP tuning knob must survive the round trip, otherwise the
            # rebuilt outbound silently diverges from the source config.
            extra=dict(opts.get("extra") or {}) if isinstance(opts.get("extra"),dict) else {}
            for key in LEGACY_XHTTP_EXTRA_KEYS:
                if key in opts and key not in extra: extra[key]=opts[key]
            if extra:
                query["extra"]=json.dumps(extra,separators=(",",":"),ensure_ascii=False)
    elif network not in {"tcp","http","kcp"}:
        # A transport with no share-link mapping must not silently turn into TCP.
        return None
    hp=_hostport(host,port)
    if protocol=="vless":
        uid=str(user.get("id") or "")
        if not uid: return None
        if user.get("flow"): query["flow"]=user["flow"]
        query["encryption"]=str(user.get("encryption") or "none")
        return f"vless://{_q(uid)}@{hp}?{_query(query)}#{_q(name)}"
    if protocol=="vmess":
        # VMess carries transport details inside its JSON payload under net/host/path
        # (plus optional `mode`/`extra` for XHTTP). Read them from streamSettings
        # explicitly, otherwise VMess+XHTTP silently degrades to path "/" with no
        # mode/extra.
        vmess_host=""; vmess_path="/"; vmess_mode=""; vmess_extra: dict[str, Any] = {}
        if network=="ws":
            vmess_host=str((stream.get("wsSettings") or {}).get("headers",{}).get("Host") or "")
            vmess_path=str((stream.get("wsSettings") or {}).get("path") or "/")
        elif network=="grpc":
            vmess_path=str((stream.get("grpcSettings") or {}).get("serviceName") or "")
        elif network in {"httpupgrade","xhttp"}:
            opts=stream.get("httpupgradeSettings" if network=="httpupgrade" else "xhttpSettings") or {}
            vmess_host=str(opts.get("host") or "")
            vmess_path=str(opts.get("path") or "/")
            if network=="xhttp":
                vmess_mode=str(opts.get("mode") or "")
                if isinstance(opts.get("extra"),dict): vmess_extra=dict(opts["extra"])
                for key in LEGACY_XHTTP_EXTRA_KEYS:
                    if key in opts and key not in vmess_extra: vmess_extra[key]=opts[key]
        payload={"v":"2","ps":name,"add":host,"port":str(port),"id":str(user.get("id") or ""),
                 "aid":str(user.get("alterId") or 0),"scy":str(user.get("security") or "auto"),"net":network,"type":"none",
                 "host":vmess_host,"path":vmess_path,
                 "tls":"tls" if security=="tls" else "","sni":str(query.get("sni") or ""),"fp":str(query.get("fp") or ""),
                 "type":str((stream.get("kcpSettings") or {}).get("header",{}).get("type") or "none"),
                 "seed":str((stream.get("kcpSettings") or {}).get("seed") or "")}
        if vmess_mode: payload["mode"]=vmess_mode
        if vmess_extra: payload["extra"]=json.dumps(vmess_extra,separators=(",",":"),ensure_ascii=False)
        if not payload["id"]: return None
        return "vmess://"+base64.b64encode(json.dumps(payload,separators=(",",":"),ensure_ascii=False).encode()).decode().rstrip("=")
    if protocol=="trojan":
        password=str(user.get("password") or "")
        if not password: return None
        query["security"]=security if security in {"tls","reality"} else "tls"
        return f"trojan://{_q(password)}@{hp}?{_query(query)}#{_q(name)}"
    if protocol=="shadowsocks":
        method=str(user.get("method") or ""); password=str(user.get("password") or "")
        if not method or not password: return None
        token=base64.urlsafe_b64encode(f"{method}:{password}".encode()).decode().rstrip("=")
        return f"ss://{token}@{hp}#{_q(name)}"
    if protocol in {"socks","http"}:
        username=str(user.get("user") or user.get("username") or ""); password=str(user.get("pass") or user.get("password") or "")
        auth=f"{_q(username)}:{_q(password)}@" if username else ""
        scheme="socks5" if protocol=="socks" else "https" if security=="tls" else "http"
        return f"{scheme}://{auth}{hp}#{_q(name)}"
    return None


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


def _xray_outbound_to_uris(out: dict[str, Any]) -> list[str]:
    """Expand every endpoint/user combination for the secondary Mihomo format."""
    if not isinstance(out, dict):
        raise ValueError("Xray outbound must be an object")
    protocol = str(out.get("protocol") or "").lower()
    settings = out.get("settings")
    if not isinstance(settings, dict):
        raise ValueError("Xray outbound settings must be an object")

    endpoint_key = "vnext" if protocol in {"vless", "vmess"} else "servers"
    endpoints = settings.get(endpoint_key)
    if not isinstance(endpoints, list) or not endpoints:
        uri = _xray_outbound_to_uri(out)
        if not uri:
            raise ValueError(f"Xray {protocol} outbound cannot be converted to a share URI")
        return [uri]

    links: list[str] = []
    for endpoint_index, endpoint in enumerate(endpoints, start=1):
        if not isinstance(endpoint, dict):
            raise ValueError(f"Xray {protocol} endpoint {endpoint_index} is not an object")
        users = endpoint.get("users")
        endpoint_users = users if isinstance(users, list) and users else [None]
        for user_index, user in enumerate(endpoint_users, start=1):
            if user is not None and not isinstance(user, dict):
                raise ValueError(
                    f"Xray {protocol} endpoint {endpoint_index} user {user_index} is not an object"
                )
            clone = copy.deepcopy(out)
            clone_settings = copy.deepcopy(settings)
            clone_endpoint = copy.deepcopy(endpoint)
            if user is not None:
                clone_endpoint["users"] = [user]
            clone_settings[endpoint_key] = [clone_endpoint]
            clone["settings"] = clone_settings
            uri = _xray_outbound_to_uri(clone)
            if not uri:
                raise ValueError(
                    f"Xray {protocol} endpoint {endpoint_index} user {user_index} "
                    "cannot be converted to a Mihomo-compatible share URI"
                )
            links.append(uri)
    return links

_XRAY_NON_PROXY_PROTOCOLS = {
    "freedom", "blackhole", "dns", "loopback", "api", "observatory",
    "balancer", "selector", "direct",
}


def extract_xray_outbounds(text: str) -> list[dict[str, Any]]:
    """Extract original Xray proxy outbounds without normalizing their contents.

    The output Happ profiles use the project's standard inbound/routing shell, but
    each supported source outbound is carried forward as-is (except its profile tag
    and a few template-required defaults added later). Unsupported proxy protocols
    fail the source conversion rather than being silently dropped.
    """
    try:
        import yaml
        root = yaml.safe_load(text)
    except Exception:
        return []

    supported = {"vless", "vmess", "trojan", "shadowsocks", "socks", "http"}
    outbounds: list[dict[str, Any]] = []

    def add_outbound(value: Any, source_profile_remarks: str = "") -> None:
        if not isinstance(value, dict):
            raise ValueError("Xray outbound entry is not an object")
        protocol = str(value.get("protocol") or "").lower()
        if not protocol or protocol in _XRAY_NON_PROXY_PROTOCOLS:
            return
        if protocol not in supported:
            raise ValueError(f"Unsupported Xray outbound protocol: {protocol}")
        if not isinstance(value.get("settings"), dict):
            raise ValueError(f"Xray {protocol} outbound has no settings object")
        # A share URI is needed for the pipeline's existing label/report path only.
        # The final Happ JSON uses the untouched source outbound below.
        if not _xray_outbound_to_uri(value):
            raise ValueError(f"Xray {protocol} outbound cannot be represented as a supported node")
        preserved = copy.deepcopy(value)
        if source_profile_remarks:
            preserved["_aeryx_source_profile_remarks"] = source_profile_remarks
        outbounds.append(preserved)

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
                for item in items:
                    add_outbound(item, source_profile_remarks)
            for key, nested in value.items():
                if key == "outbounds":
                    continue
                if isinstance(nested, (dict, list)):
                    walk(nested)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(root)
    return outbounds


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
            for key, nested in value.items():
                if key in {"outbounds", "proxies"}:
                    continue
                if isinstance(nested, (dict, list)):
                    walk(nested)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    if obj is not None:
        walk(obj)
    return links, discovered, xray_outbounds
