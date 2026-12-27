from __future__ import annotations
import json, time, hashlib, re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from urllib.parse import urlsplit
from typing import Any
import yaml
from .models import ProxyNode, FetchResult, parse_endpoint, SUPPORTED_SCHEMES
from .happ_compat import summarize_happ_metadata
from .fetch import Fetcher, redact_url
from .extract import extract_uri_strings, decode_layers
from .adapters import (
    extract_structured_nodes,
    extract_xray_profiles,
    _xray_outbound_to_uri,
)
from .progress import ProgressReporter
from .routing import refresh_happ_routing
from .geolocation import CountryResolver, set_node_name

ROOT=Path(__file__).resolve().parents[2]
DEFAULT_CONFIG=ROOT/"config"/"settings.yaml"
DEFAULT_SOURCES=ROOT/"sources.txt"


def _load_yaml(path: Path) -> dict[str,Any]:
    obj=yaml.safe_load(path.read_text(encoding="utf-8-sig"))
    if not isinstance(obj,dict): raise ValueError(f"{path} must contain a YAML mapping")
    return obj


def _source_name(url: str, index: int) -> str:
    """Create a useful, credential-free label for a source-list entry."""
    try:
        parsed = urlsplit(url)
        # Paths can themselves contain opaque access tokens; keep reports credential-safe.
        host = parsed.hostname or "source"
        return str(host)[:100]
    except Exception:
        return f"source-{index}"


def _source_display_name(source: dict[str,Any], index: int) -> str:
    """Return only a safe hostname or a neutral label; never print full URLs or paths."""
    raw_url = str(source.get("url") or "").strip()
    if re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}", raw_url):
        return f"secret-source-{index}"
    if raw_url:
        return _source_name(raw_url, index)
    if source.get("file") or source.get("path"):
        return f"local-file-{index}"
    return f"source-{index}"


def _parse_txt_source(
    line: str,
    index: int,
    check_via_core: bool = False,
) -> dict[str, Any]:
    """Parse one source line with optional per-source HTTP headers."""
    parts = [part.strip() for part in line.split("|")]
    url = parts[0]
    # A complete URL may live in an Actions secret so a public sources.txt never exposes tokens.
    lower_url = url.lower()
    is_env_url = bool(re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}", url))
    is_happ_url = lower_url.startswith((
        "happ://add/",
        "happ://crypt/",
        "happ://crypt2/",
        "happ://crypt3/",
        "happ://crypt4/",
        "happ://crypt5/",
    ))
    if not lower_url.startswith(("http://", "https://")) and not is_env_url and not is_happ_url:
        raise ValueError(f"sources.txt line {index}: expected an absolute HTTP(S) URL, supported Happ add/crypt deep link, or a full ${{SECRET_NAME}} URL reference")
    headers: dict[str, str] = {}
    for raw_header in parts[1:]:
        if not raw_header:
            continue
        if ":" not in raw_header:
            raise ValueError(f"sources.txt line {index}: header must use 'Name: value' format")
        key, value = raw_header.split(":", 1)
        key, value = key.strip(), value.strip()
        if not key or not value:
            raise ValueError(f"sources.txt line {index}: header name and value must not be empty")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in key + value):
            raise ValueError(f"sources.txt line {index}: control characters are not allowed in headers")
        headers[key] = value
    item: dict[str, Any] = {
        "url": url,
        "name": f"secret-source-{index}" if is_env_url else _source_name(url, index),
        "enabled": True,
        "check_via_core": check_via_core,
    }
    if headers:
        item["headers"] = headers
    return item


def _load_sources_with_stats(path: Path) -> tuple[list[dict[str, Any]], dict[str, int]]:
    if not path.exists():
        raise FileNotFoundError(f"Source list not found: {path}")

    out: list[dict[str, Any]] = []
    seen_source_identities: set[str] = set()
    source_entries = 0
    configured_sources = 0
    repeated_source_entries_preserved = 0

    def add_source(entry: dict[str, Any], line_no: int | None = None) -> None:
        nonlocal configured_sources, repeated_source_entries_preserved
        configured_sources += 1
        identity = json.dumps(
            {
                "url": entry.get("url", ""),
                "file": entry.get("file", entry.get("path", "")),
                "headers": entry.get("headers", {}),
            },
            sort_keys=True,
            ensure_ascii=False,
            default=str,
        )
        if identity in seen_source_identities:
            repeated_source_entries_preserved += 1
        else:
            seen_source_identities.add(identity)
        # Keep every configured occurrence, even when URL and headers are identical.
        out.append(entry)

    if path.suffix.lower() == ".txt":
        # Legacy Core section headings are accepted as comments only.
        # Tunnel validation is no longer part of the subscription pipeline.
        check_via_core = False
        for line_no, raw_line in enumerate(
            path.read_text(encoding="utf-8-sig").splitlines(), 1
        ):
            line = raw_line.strip()
            if not line or line.startswith(";"):
                continue
            if line.startswith("#"):
                # Old Core section headings are now ordinary comments.
                continue

            source_entries += 1
            entry = _parse_txt_source(line, line_no, check_via_core)
            add_source(entry, line_no)
    else:
        # YAML remains supported for tests and migrations, but the project default is sources.txt.
        cfg = _load_yaml(path)
        raw = cfg.get("sources", [])
        if not isinstance(raw, list):
            raise ValueError("source YAML: 'sources' must be a list")
        source_entries = len(raw)
        for i, item in enumerate(raw):
            if isinstance(item, str):
                item = {"url": item}
            if (
                not isinstance(item, dict)
                or not (item.get("url") or item.get("file") or item.get("path"))
                or not item.get("enabled", True)
            ):
                continue
            entry = dict(item)
            entry.setdefault("name", f"source-{i + 1}")
            entry["url"] = str(entry.get("url") or "").strip()
            if not (entry["url"] or entry.get("file") or entry.get("path")):
                continue
            check_via_core = False
            if not isinstance(check_via_core, bool):
                raise ValueError(
                    f"source YAML entry {i + 1}: 'check_via_core' must be true or false"
                )
            entry["check_via_core"] = check_via_core
            add_source(entry, i + 1)

    core_sources = 0
    bypassed_sources = len(out)
    stats = {
        "source_entries": source_entries,
        "configured_sources": configured_sources,
        "unique_sources": len(seen_source_identities),
        "repeated_source_entries_preserved": repeated_source_entries_preserved,
        "core_validation_sources": core_sources,
        "core_bypassed_sources": bypassed_sources,
    }
    return out, stats


def load_sources(path: Path) -> list[dict[str,Any]]:
    """Backward-compatible source loader; preserves every configured occurrence."""
    return _load_sources_with_stats(path)[0]


def _source_key(source: dict[str,Any]) -> str:
    raw=json.dumps({"url":str(source.get("url","")),"file":str(source.get("file",source.get("path",""))),"headers":source.get("headers",{}),"check_via_core":bool(source.get("check_via_core",True))},sort_keys=True,default=str)
    return hashlib.sha256(raw.encode()).hexdigest()


def _embedded_proxy_name(uri: str, scheme: str) -> str:
    """Read names from protocols where the client label is inside Base64 payload."""
    from urllib.parse import parse_qs, urlsplit, unquote
    from .models import _decode_base64
    parsed = urlsplit(uri)
    if parsed.fragment:
        return unquote(parsed.fragment)
    try:
        payload = (parsed.netloc + parsed.path).strip()
        if scheme == "vmess":
            value = json.loads(_decode_base64(payload).decode("utf-8-sig"))
            return str(value.get("ps") or value.get("name") or "") if isinstance(value, dict) else ""
        if scheme == "ssr":
            decoded = _decode_base64(payload).decode("utf-8", "replace")
            query = decoded.partition("/?")[2]
            params = parse_qs(query, keep_blank_values=True)
            remarks = (params.get("remarks") or [""])[0]
            if not remarks:
                return ""
            try:
                raw = _decode_base64(remarks).decode("utf-8", "replace")
                return unquote(raw)
            except Exception:
                return unquote(remarks)
    except Exception:
        return ""
    return ""


def _parse_link(
    uri: str,
    source: str,
    check_via_core: bool = False,
) -> ProxyNode:
    host, port, scheme = parse_endpoint(uri)
    name = _embedded_proxy_name(uri, scheme)
    return ProxyNode(
        uri=uri.strip(),
        scheme=scheme,
        host=host,
        port=port,
        name=name,
        source=source,
        core_validation_required=check_via_core,
    )


def _safe_parse_failure_category(exc: Exception) -> str:
    """Map parser exceptions to non-sensitive categories; never expose raw payload values."""
    message = str(exc)
    if "Xray outbound entry is not an object" in message:
        return "XRAY_OUTBOUND_ENTRY_NOT_OBJECT"
    match = re.search(
        r"Unsupported Xray outbound protocol:\s*([A-Za-z0-9_-]{1,32})",
        message,
        re.IGNORECASE,
    )
    if match:
        return f"UNSUPPORTED_XRAY_PROTOCOL_{match.group(1).upper()}"
    if re.search(r"Xray .* outbound has no settings object", message, re.IGNORECASE):
        return "XRAY_OUTBOUND_MISSING_SETTINGS"
    if re.search(r"Xray .* flat settings require", message, re.IGNORECASE):
        return "XRAY_FLAT_SETTINGS_INCOMPLETE"
    if re.search(r"Xray .* outbound cannot be represented", message, re.IGNORECASE):
        return "XRAY_OUTBOUND_NOT_INDEXABLE"
    if "legacy vnext" in message.lower():
        return "XRAY_LEGACY_VNEXT_INVALID"
    if "legacy servers" in message.lower() or "server entry" in message.lower():
        return "XRAY_LEGACY_SERVERS_INVALID"
    if "hysteria" in message.lower():
        return "XRAY_HYSTERIA_SETTINGS_INVALID"
    if "base64" in message.lower():
        return "INVALID_BASE64"
    if "ipv6" in message.lower():
        return "INVALID_IPV6"
    if "port" in message.lower():
        return "INVALID_PORT"
    if "server" in message.lower() or "hostname" in message.lower():
        return "INVALID_SERVER"
    return type(exc).__name__.upper()


def _safe_json_shape(content: str) -> dict[str, Any]:
    """Summarize JSON structure without retaining hosts, credentials, IDs or config values."""
    try:
        root = json.loads(content)
    except (TypeError, ValueError):
        return {"root_type": "non-json"}

    root_type = type(root).__name__
    root_keys = (
        sorted(
            key for key in root.keys()
            if isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,48}", key)
        )[:32]
        if isinstance(root, dict)
        else []
    )
    collection_keys = {"outbounds", "proxies", "servers", "nodes", "configs", "items", "data", "result"}
    collection_lengths: Counter[str] = Counter()
    protocol_values: Counter[str] = Counter()
    xray_outbound_shapes: list[dict[str, Any]] = []
    stack = [root]
    visited = 0
    while stack and visited < 50000:
        value = stack.pop()
        visited += 1
        if isinstance(value, dict):
            protocol = str(value.get("protocol") or "").lower()
            settings = value.get("settings")
            if protocol and isinstance(settings, dict) and len(xray_outbound_shapes) < 40:
                raw_port = settings.get("port")
                try:
                    parsed_port = int(raw_port)
                    port_valid = 1 <= parsed_port <= 65535
                except (TypeError, ValueError):
                    port_valid = False
                xray_outbound_shapes.append({
                    "protocol": protocol if re.fullmatch(r"[a-z0-9_-]{1,32}", protocol) else "other",
                    "settings_keys": sorted(
                        key for key in settings.keys()
                        if isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,48}", key)
                    )[:24],
                    "has_address": bool(settings.get("address") or settings.get("server")),
                    "port_present": raw_port not in (None, ""),
                    "port_type": type(raw_port).__name__,
                    "port_valid": port_valid,
                    "has_id": bool(settings.get("id")),
                    "vnext_count": len(settings.get("vnext", [])) if isinstance(settings.get("vnext"), list) else 0,
                    "servers_count": len(settings.get("servers", [])) if isinstance(settings.get("servers"), list) else 0,
                })
            for key, nested in value.items():
                key_text = str(key).lower()
                if key_text in {"protocol", "type"} and isinstance(nested, str):
                    token = nested.strip().lower()
                    if re.fullmatch(r"[a-z0-9_-]{1,32}", token):
                        protocol_values[token] += 1
                if key_text in collection_keys and isinstance(nested, list):
                    collection_lengths[key_text] += len(nested)
                if isinstance(nested, (dict, list)):
                    stack.append(nested)
        elif isinstance(value, list):
            stack.extend(value[:50000])

    return {
        "root_type": root_type,
        "root_keys": root_keys,
        "collection_lengths": dict(sorted(collection_lengths.items())),
        "type_values": dict(sorted(protocol_values.items())[:32]),
        "xray_outbound_shapes": xray_outbound_shapes,
        "inspected_items": visited,
    }


def _parse_document(
    content: str,
    *,
    include_uri_strings: bool = True,
) -> tuple[list[str], list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse share URIs and structured outbounds separately.

    Complete Xray profile documents are authoritative structured input. In that case,
    URI-looking strings in profile metadata/rules are not assumed to be proxy nodes;
    only actual proxy outbounds are indexed.
    """
    links = extract_uri_strings(content) if include_uri_strings else []
    providers: list[dict[str, Any]] = []
    xray_outbounds: list[dict[str, Any]] = []
    for layer in decode_layers(content):
        structured, discovered, raw_xray = extract_structured_nodes(layer)
        links.extend(structured)
        providers.extend(discovered)
        xray_outbounds.extend(raw_xray)
    return links, providers, xray_outbounds


def _subscription_metadata(config: dict[str, Any], node_count: int, generated_at: datetime | None = None) -> list[str]:
    """Create Happ-compatible subscription metadata with a live timestamp/count."""
    settings = config.get("subscription", {}) or {}
    tz_name = str(settings.get("timezone", "Europe/Moscow"))
    try:
        tz = ZoneInfo(tz_name)
    except ZoneInfoNotFoundError:
        tz = timezone.utc
    moment = generated_at or datetime.now(tz)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=tz)
    moment = moment.astimezone(tz)
    timestamp = moment.strftime("%d.%m.%Y %H:%M")
    title = str(settings.get("profile_title", "AeryxVPN"))[:25]
    support_url = str(settings.get("support_url", "https://t.me/cheesyx"))
    web_page_url = str(settings.get("profile_web_page_url", "https://t.me/AeryxVPN"))
    interval = max(1, int(settings.get("profile_update_interval_hours", 1)))
    announce = (
        f"AeryxVPN · Новости: @AeryxVPN · Разработчики: @cheesyx · "
        f"обновлено: {timestamp} | конфигов: {node_count}"
    )
    # Happ documents a maximum of 200 visible characters for announce.
    announce = announce[:200]
    return [
        f"#profile-title: {title}",
        f"#support-url: {support_url}",
        f"#profile-web-page-url: {web_page_url}",
        f"#profile-update-interval: {interval}",
        f"#announce: {announce}",
    ]


def _write_subscription(
    path: Path,
    nodes: list[ProxyNode],
    routing_link: str = "",
    metadata_lines: list[str] | None = None,
):
    """Write metadata, then the Happ routing profile, then proxy URIs."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    lines = list(metadata_lines or [])
    # Happ supports routing links embedded in the subscription body. Keep it before
    # proxy records to ensure clients encounter it during subscription parsing.
    if routing_link:
        lines.append(routing_link.strip())
    lines.extend(n.uri for n in nodes)
    tmp.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    tmp.replace(path)


def _count_proxy_lines(text: str) -> int:
    prefixes = tuple(f"{scheme}://" for scheme in SUPPORTED_SCHEMES)
    return sum(1 for line in text.splitlines() if line.strip().lower().startswith(prefixes))


def _write_report(out_dir: Path, report: dict[str,Any], invalid: dict[str,Any], rejected: list[dict[str,Any]]):
    report["invalid_links"]=[{"source":v.get("source"),"reason":v.get("error")} for v in list(invalid.values())[:2000]]
    safe=[]
    for entry in rejected:
        node=entry.get("node")
        safe.append({"node":node.to_dict(include_uri=False) if node else {},"stage":entry.get("stage"),"reason":entry.get("reason")})
    report["rejections"]=safe[:5000]
    report["finished_at"]=datetime.now(timezone.utc).isoformat(timespec="seconds")
    (out_dir/"validation_report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding="utf-8")


def run_pipeline(config_path: Path=DEFAULT_CONFIG,sources_path: Path=DEFAULT_SOURCES,check_mode: str|None=None,
                 workers: int|None=None,max_runtime: int|None=None,
                 force_publish: bool=False,refresh_routing: bool=True) -> dict[str,Any]:
    started=time.monotonic(); cfg=_load_yaml(config_path)
    pcfg=cfg.get("pipeline",{}) or {}; fcfg=cfg.get("fetch",{}) or {}; ccfg=cfg.get("check",{}) or {}; ocfg=cfg.get("outputs",{}) or {}
    mode=check_mode or str(ccfg.get("mode","proxy"))
    if mode not in {"none","tcp","proxy"}: raise ValueError("check mode must be none, tcp, or proxy")
    runtime=max(20,int(max_runtime or pcfg.get("max_runtime_seconds",240)))
    deadline=started+runtime; out_dir=Path(ocfg.get("directory","output")); out_dir=out_dir if out_dir.is_absolute() else ROOT/out_dir; out_dir.mkdir(parents=True,exist_ok=True)
    progress=ProgressReporter(out_dir/"progress.jsonl", str((cfg.get("subscription", {}) or {}).get("timezone", "Europe/Berlin")))
    report={"schema_version":1,"parser":"AeryxJSON-Parser","version":"1.0.0","started_at":datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "check_mode":"disabled",
            "requested_legacy_check_mode":mode,"runtime_budget_seconds":runtime,"sources":[],"stages":[],"counts":{},"warnings":[]}
    fetcher=Fetcher(fcfg)
    initial, source_inventory = _load_sources_with_stats(sources_path)
    configured_total = len(initial)
    progress.emit(
        "sources_loaded",
        "Список источников загружен",
        source_inventory,
        console_message=(
            "[SOURCES] entries={source_entries} | configured={configured_sources} | "
            "distinct={unique_sources} | repeated_entries_preserved={repeated_source_entries_preserved}"
        ).format(**source_inventory),
    )
    # Print every configured occurrence upfront, including repeated URLs, so the log
    # reflects exactly how many entries will be processed.
    configured_manifest = [
        {
            "source_index": source_index,
            "domain": _source_display_name(source, source_index),
            "validation_policy": "format_only",
        }
        for source_index, source in enumerate(initial, 1)
    ]
    next_source_index = configured_total + 1
    for source in configured_manifest:
        progress.emit_source_queued(
            source["source_index"],
            configured_total,
            source["domain"],
        )
    progress.emit(
        "start",
        "Запуск обработки подписки",
        {
            "configured_sources": source_inventory["configured_sources"],
            "unique_sources": source_inventory["unique_sources"],
            "budget_seconds": runtime,
            "mode": mode,
        },
    )

    # Stage 1: parallel source download and bounded expansion of web panels/provider URLs.
    max_sources=max(1,min(int(fcfg.get("max_total_sources",50)),300)); max_depth=max(0,min(int(fcfg.get("follow_depth",2)),4))
    pending=[(source,0,index,True) for index,source in enumerate(initial,1)]
    seen_source_keys={_source_key(source) for source in initial}
    submitted_count=0; source_results=[]; raw_links=[]; source_profiles=[]; invalid={}; fetch_errors=0; source_parse_errors=0
    while pending and submitted_count<max_sources and time.monotonic()<deadline:
        batch=[]
        remaining=[]
        for task_offset,(source,depth,requested_index,is_configured) in enumerate(pending):
            if submitted_count>=max_sources:
                remaining.extend(pending[task_offset:])
                break
            if is_configured:
                source_index=requested_index
            else:
                key=_source_key(source)
                if key in seen_source_keys:
                    continue
                seen_source_keys.add(key)
                source_index=next_source_index
                next_source_index+=1
            submitted_count+=1
            batch.append((source,depth,source_index))
            progress.emit_source_started(
                source_index,
                configured_total if source_index<=configured_total else None,
                _source_display_name(source,source_index),
            )
        pending=remaining
        if not batch: break
        with ThreadPoolExecutor(max_workers=max(4,min(16,int(fcfg.get("workers",12))))) as pool:
            batch_progress_events=[]
            futures={
                pool.submit(fetcher.fetch, source, deadline): (source, depth, source_index)
                for source, depth, source_index in batch
            }
            for future in as_completed(futures):
                source,depth,source_index=futures[future]
                try: fr=future.result()
                except Exception as exc: fr=FetchResult(url=redact_url(str(source.get("url",""))),source_name=str(source.get("name","")),error=f"{type(exc).__name__}: source processing failed")
                source_parse_started = time.monotonic()
                source_domain = urlsplit(fr.url).hostname or _source_display_name(source, source_index)
                source_total = configured_total if source_index <= configured_total else None
                source_label = (
                    f"#{source_index:02d}/{source_total}"
                    if source_total is not None
                    else f"#{source_index:02d}"
                )
                record={"source_index":source_index,"source_label":source_label,"domain":source_domain,
                        "name":fr.source_name,"url":fr.url,"final_url":fr.final_url,"status":fr.status,"status_code":fr.status_code,
                        "content_type":fr.content_type,"bytes_downloaded":fr.bytes_downloaded,"elapsed_ms":fr.elapsed_ms,
                        "validation_policy":"format_only"}
                if getattr(fr, "client_profile", "default") != "default":
                    record["client_profile"] = fr.client_profile
                if getattr(fr, "compatibility_note", ""):
                    record["compatibility_note"] = fr.compatibility_note[:240]
                if getattr(fr, "http_diagnostic", ""):
                    record["http_diagnostic"] = fr.http_diagnostic[:500]
                happ_metadata = summarize_happ_metadata(getattr(fr, "response_metadata", {}))
                if happ_metadata:
                    record["happ_metadata"] = happ_metadata
                if fr.error or fr.status != "ok":
                    record["error"] = str(fr.error or fr.status)[:300]
                    fetch_errors += 1

                parse_error = ""
                parse_diagnostic: dict[str, Any] | None = None
                source_invalid = 0
                links: list[str] = []
                providers: list[dict[str, Any]] = []
                xray_outbounds: list[dict[str, Any]] = []
                source_profile_documents: list[dict[str, Any]] = []
                if fr.status == "ok" and fr.content:
                    # Preserve complete Happ/Xray documents before attempting to
                    # index their individual outbounds for the parallel Mihomo YAML.
                    # A non-shareable control outbound must not prevent raw JSON
                    # profile retention.
                    for layer in decode_layers(fr.content):
                        source_profile_documents = extract_xray_profiles(layer)
                        if source_profile_documents:
                            break
                    try:
                        links, providers, xray_outbounds = _parse_document(
                            fr.content,
                            include_uri_strings=not bool(source_profile_documents),
                        )
                    except Exception as exc:
                        parse_error = type(exc).__name__
                        parse_diagnostic = {
                            "category": _safe_parse_failure_category(exc),
                            "json_shape": _safe_json_shape(fr.content),
                        }
                        record["parse_diagnostic"] = parse_diagnostic
                        source_invalid += 1
                        invalid[f"{fr.source_name}:structured"] = {
                            "source": fr.source_name,
                            "error": (
                                f"structured format conversion failed "
                                f"({parse_diagnostic['category']})"
                            ),
                        }

                for profile_index, profile_document in enumerate(source_profile_documents, start=1):
                    source_profiles.append({
                        "source_index": source_index,
                        "profile_index": profile_index,
                        "source_name": fr.source_name or source_domain,
                        "profile": profile_document,
                    })

                source_nodes: list[ProxyNode] = []
                for link in links:
                    try:
                        node = _parse_link(
                            link,
                            fr.source_name,
                            check_via_core=False,
                        )
                        raw_links.append(node)
                        source_nodes.append(node)
                    except Exception as exc:
                        source_invalid += 1
                        invalid.setdefault(link, {
                            "source": fr.source_name,
                            "error": f"URI conversion failed ({type(exc).__name__})",
                        })

                for outbound in xray_outbounds:
                    try:
                        source_outbound = dict(outbound)
                        source_profile_remarks = str(
                            source_outbound.pop("_aeryx_source_profile_remarks", "") or ""
                        ).strip()
                        preserve_source_profile = bool(
                            source_outbound.pop("_aeryx_preserve_source_profile", False)
                        )
                        link = _xray_outbound_to_uri(source_outbound)
                        if not link:
                            raise ValueError("Xray outbound cannot be represented for indexing")
                        node = _parse_link(link, fr.source_name, check_via_core=False)
                        if source_profile_remarks:
                            node.name = source_profile_remarks
                        node.xray_outbound = source_outbound
                        node.passthrough_xray_profile = preserve_source_profile
                        raw_links.append(node)
                        source_nodes.append(node)
                    except Exception as exc:
                        source_invalid += 1
                        invalid.setdefault(
                            f"xray-outbound-{source_invalid}",
                            {"source": fr.source_name, "error": f"Xray outbound conversion failed ({type(exc).__name__})"},
                        )

                protocol_counts = dict(sorted(Counter(node.scheme for node in source_nodes).items()))
                record["source_profiles_preserved"] = len(source_profile_documents)
                record["parse_strategy"] = (
                    "complete_xray_profile_plus_structured_outbounds"
                    if source_profile_documents
                    else "share_uris_and_structured_outbounds"
                )
                record["links_extracted"] = len(links) + len(xray_outbounds)
                record["parsed_nodes"] = len(source_nodes)
                record["protocol_counts"] = protocol_counts
                record["invalid_links"] = source_invalid
                record["providers_discovered"] = len(providers)

                source_error_code = ""
                if fr.status != "ok":
                    if fr.status_code is not None and fr.status_code >= 400:
                        source_error_code = f"HTTP_{fr.status_code}"
                    else:
                        error_text = str(fr.error or "").strip()
                        error_name = error_text.split(":", 1)[0].strip().split(" ", 1)[0]
                        aliases = {
                            "Timeout": "TIMEOUT",
                            "ConnectTimeout": "CONNECT_TIMEOUT",
                            "ReadTimeout": "READ_TIMEOUT",
                            "ConnectionError": "CONNECTION_ERROR",
                            "SSLError": "TLS_ERROR",
                            "FileNotFoundError": "FILE_NOT_FOUND",
                            "ValueError": "INVALID_SOURCE",
                        }
                        if error_text.startswith("source URL"):
                            source_error_code = "INVALID_SOURCE_URL"
                        elif error_text.startswith("source headers"):
                            source_error_code = "INVALID_SOURCE_HEADERS"
                        elif error_text.startswith("global runtime budget"):
                            source_error_code = "RUNTIME_BUDGET_EXCEEDED"
                        else:
                            source_error_code = aliases.get(
                                error_name,
                                re.sub(r"[^A-Za-z0-9]+", "_", error_name).strip("_").upper()
                                or "FETCH_ERROR",
                            )
                elif parse_error:
                    safe_category = (
                        str((parse_diagnostic or {}).get("category") or "")
                        .strip()
                        .upper()
                    )
                    source_error_code = f"PARSE_ERROR_{parse_error.upper()}"
                    if safe_category:
                        source_error_code += f"_{safe_category}"
                elif not source_nodes and not providers and not source_profile_documents:
                    if links:
                        source_error_code = "INVALID_CONFIGS"
                    elif not fr.content.strip():
                        source_error_code = "EMPTY_RESPONSE"
                    else:
                        source_error_code = "NO_SUPPORTED_CONFIGS"

                record["parse_status"] = (
                    "error" if source_error_code else ("discovered" if providers and not source_nodes else "ok")
                )
                if source_error_code:
                    record["parse_error_code"] = source_error_code
                    if fr.status == "ok":
                        source_parse_errors += 1
                source_results.append(record)

                source_elapsed_ms = fr.elapsed_ms + round((time.monotonic() - source_parse_started) * 1000)
                # Save completion telemetry now, but print it after the batch in source order.
                # as_completed() deliberately returns whichever request finishes first.
                batch_progress_events.append({
                    "source_index": source_index,
                    "source_total": source_total,
                    "domain": source_domain,
                    "protocols": protocol_counts,
                    "elapsed_ms": source_elapsed_ms,
                    "error_code": source_error_code or None,
                    "invalid": source_invalid,
                    "providers": len(providers),
                    "status_code": fr.status_code,
                    "content_type": fr.content_type,
                    "bytes_downloaded": fr.bytes_downloaded,
                })
                if depth<max_depth and time.monotonic()<deadline:
                    for child in fr.discovered_urls+providers:
                        child_url=str(child.get("url","")).strip()
                        if child_url:
                            child_source = dict(child)
                            child_source.setdefault(
                                "check_via_core", False
                            )
                            pending.append((child_source, depth + 1, 0, False))
            for event in sorted(batch_progress_events, key=lambda item: item["source_index"]):
                progress.emit_source(
                    event["domain"],
                    event["protocols"],
                    event["elapsed_ms"],
                    error_code=event["error_code"],
                    invalid=event["invalid"],
                    providers=event["providers"],
                    source_index=event["source_index"],
                    source_total=event["source_total"],
                    status_code=event["status_code"],
                    content_type=event["content_type"],
                    bytes_downloaded=event["bytes_downloaded"],
                )
        progress.emit("fetch_batch", "Завершён пакет источников", {"sources_done":len(source_results),"parsed_nodes_so_far":len(raw_links),"fetch_errors":fetch_errors})
    if submitted_count >= max_sources and pending:
        report["warnings"].append(f"Nested source discovery capped at {max_sources} URLs")
    elif pending:
        report["warnings"].append(
            "Source collection stopped before all discovered feeds were processed; the previous subscription will be retained."
        )
    source_results.sort(key=lambda item: int(item.get("source_index", 0)))
    source_profiles.sort(
        key=lambda item: (int(item["source_index"]), int(item["profile_index"]))
    )
    structured_output_path = out_dir / str(ocfg.get("structured_file", "parsed_proxies.json"))
    structured_output_path.with_name("source_profiles.json").write_text(
        json.dumps(source_profiles, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    processed_source_indexes = {
        int(item.get("source_index", 0))
        for item in source_results
    }
    unprocessed_source_records = [
        {
            "source_index": int(item["source_index"]),
            "source_label": f"#{int(item['source_index']):02d}/{configured_total}",
            "domain": str(item.get("domain") or "unknown-source"),
            "validation_policy": str(item.get("validation_policy") or "format_only"),
            "status": "not_processed",
            "parse_status": "not_processed",
            "parse_error_code": "NOT_PROCESSED",
            "parsed_nodes": 0,
            "protocol_counts": {},
            "invalid_links": 0,
            "providers_discovered": 0,
        }
        for item in configured_manifest
        if int(item["source_index"]) not in processed_source_indexes
    ]
    source_processing_incomplete = bool(pending) or bool(unprocessed_source_records)
    report["source_processing_incomplete"] = source_processing_incomplete
    report["sources"] = sorted(
        [*source_results, *unprocessed_source_records],
        key=lambda item: int(item.get("source_index", 0)),
    )
    report["stages"].append({"name":"fetch_and_parse","configured_sources":len(initial),"source_entries":source_inventory["source_entries"],
                             "repeated_source_entries_preserved":source_inventory["repeated_source_entries_preserved"],"submitted_sources":submitted_count,
                             "fetched_sources":len(source_results),"fetch_errors":fetch_errors,
                             "raw_links":len(raw_links),"invalid_links":len(invalid),"elapsed_seconds":round(time.monotonic()-started,2)})
    progress.emit("fetch_and_parse", "Источники разобраны", {
        "configured":len(initial),"submitted":submitted_count,"processed":len(source_results),
        "links":len(raw_links),"invalid":len(invalid),"errors":fetch_errors
    })
    parsed_protocols = dict(Counter(node.scheme for node in raw_links))
    progress.emit_total_report("REPORT", len(raw_links), parsed_protocols)
    # Keep every parsed configuration in its original occurrence order.
    nodes = list(raw_links)
    report["stages"].append({"name":"preserve_duplicates","input":len(raw_links),"output":len(nodes),"removed":0,"elapsed_seconds":round(time.monotonic()-started,2)})
    progress.emit_count_stage(
        "PARSED CONFIGURATIONS",
        len(raw_links),
        len(nodes),
        parsed_protocols,
        dict(Counter(node.scheme for node in nodes)),
    )
    if not nodes and not source_profiles:
        report["counts"]={
            "source_entries":source_inventory["source_entries"],
            "configured_sources":source_inventory["configured_sources"],
            "repeated_source_entries_preserved":source_inventory["repeated_source_entries_preserved"],
            "submitted_sources":submitted_count,
            "fetched_sources":len(source_results),
            "source_errors":fetch_errors,
            "raw_links":len(raw_links),
            "parsed_nodes":0,
            "core_validation_sources":source_inventory["core_validation_sources"],
            "core_bypassed_sources":source_inventory["core_bypassed_sources"],
            "accepted":0,
        }
        report["source_summary"] = progress.emit_source_summary(
            source_results,
            source_inventory,
            configured_manifest=configured_manifest,
            submitted_total=submitted_count,
            parsed_configs=len(raw_links),
            preserved_configs=0,
        )
        report["warnings"].append("No valid proxy nodes were extracted; the previous final subscription was left unchanged.")
        progress.emit("stop", "Остановка: не найдено ни одной валидной конфигурации", {"accepted":0})
        _write_report(out_dir,report,invalid,[]); return report

    # Blocklist and DNS/IP-CIDR filtering have been removed entirely.
    kept = list(nodes)
    rejected: list[dict[str, Any]] = []

    # Stage 2: preserve all parsed nodes. Network/tunnel checks are intentionally disabled.
    check_start = time.monotonic()
    candidate = list(kept)
    for node in candidate:
        node.core_validation_required = False
        node.check_status = "not_checked_core_bypassed"
        node.check_reason = "network_validation_disabled"
        node.validation_confidence = "not_checked"
        node.elapsed_ms = None
        node.validation_votes = {}
        node.validation_report = {}

    report["endpoint_diagnostics"] = {
        "handled_by": "none",
        "separate_tcp_precheck": False,
        "total": 0,
        "all_kept_nodes": len(kept),
        "network_checks_enabled": False,
    }
    report["validation"] = {
        "requested_legacy_mode": mode,
        "effective_mode": "none",
        "engine": "disabled",
        "core_version": None,
        "status_counts": {"not_checked_core_bypassed": len(candidate)},
        "core_validation_required_nodes": 0,
        "core_bypassed_nodes": len(candidate),
        "network_checks_enabled": False,
        "note": "The parser performs source fetching and format conversion only. It does not test DNS, TCP, proxy connectivity, or tunnel availability.",
        "elapsed_seconds": round(time.monotonic() - check_start, 2),
    }
    report["stages"].append({
        "name": "network_validation_disabled",
        "input": len(kept),
        "output": len(candidate),
        "removed": 0,
        "elapsed_seconds": round(time.monotonic() - check_start, 2),
    })
    progress.emit(
        "network_validation",
        "Сетевые проверки отключены; все разобранные конфигурации сохранены",
        {"input": len(kept), "preserved": len(candidate), "removed": 0},
        summary=True,
    )

    # Resolve country labels for grouping; an unknown country never removes a node.
    lcfg = cfg.get("location", {}) or {}
    db_value = str(lcfg.get("database_path", "output/dbip-country-lite.mmdb"))
    db_path = Path(db_value)
    if not db_path.is_absolute():
        db_path = ROOT / db_path
    resolver = None
    location_counts: dict[str, int] = {}
    try:
        resolver = CountryResolver(db_path)
        for node in candidate:
            ip_candidates = [node.endpoint_ip] if node.endpoint_ip else []
            labels = [node.name, node.source]
            country = resolver.resolve(ip_candidates, labels, node.host)
            if country is None:
                from .geolocation import Country
                country = Country("EU", "Europe", "fallback_unknown")
            set_node_name(node, country)
            location_counts[country.code] = location_counts.get(country.code, 0) + 1
        report["locations"] = {
            "database_available": resolver.available,
            "named": len(candidate),
            "country_counts": location_counts,
            "unknown_country_fallback": "EU",
        }
    except Exception as exc:
        report["warnings"].append(
            f"Country labeling unavailable ({type(exc).__name__}); all nodes retained in EU fallback group."
        )
        from .geolocation import Country
        for node in candidate:
            set_node_name(node, Country("EU", "Europe", "fallback"))
        report["locations"] = {
            "database_available": False,
            "named": len(candidate),
            "country_counts": {"EU": len(candidate)},
        }
    finally:
        if resolver is not None:
            resolver.close()

    # The Happ routing profile is part of the delivered subscription body, not just a
    # sidecar artifact. Refresh it, or use the last known-good deep link if refresh is
    # explicitly disabled/failed. Never publish without it when routing is configured.
    rcfg = cfg.get("routing", {}) or {}
    routing_enabled = bool(rcfg.get("happ_enabled", True))
    include_routing = bool(rcfg.get("include_in_subscription", True))
    routing_link = ""
    routing_ready = not (routing_enabled and include_routing)
    profile_path = ROOT / str(rcfg.get("profile_path", "routing/HAPP-ROUTING.JSON"))
    deeplink_path = ROOT / str(rcfg.get("deeplink_path", "routing/HAPP-ROUTING.DEEPLINK"))

    def load_existing_routing_link() -> str:
        try:
            value = deeplink_path.read_text(encoding="utf-8-sig").strip()
            # Validate shape and payload before reusing it from a previous run.
            import base64
            marker = "happ://routing/onadd/"
            if not value.startswith(marker):
                return ""
            encoded = value[len(marker):].strip()
            decoded = base64.b64decode(encoded + "=" * (-len(encoded) % 4), validate=True)
            profile = json.loads(decoded.decode("utf-8"))
            if not isinstance(profile, dict) or not {"Name", "GlobalProxy", "RouteOrder"}.issubset(profile):
                return ""
            return value
        except Exception:
            return ""

    if routing_enabled and include_routing:
        if refresh_routing:
            try:
                routing_link = refresh_happ_routing(profile_path, deeplink_path)
                routing_ready = bool(routing_link)
            except Exception as exc:
                report["warnings"].append(f"Happ routing refresh failed: {type(exc).__name__}: {str(exc)[:180]}")
        if not routing_link:
            routing_link = load_existing_routing_link()
            routing_ready = bool(routing_link)
            if routing_ready:
                report["warnings"].append("Using the last known-good Happ routing deep link because refresh did not produce a new link.")
        if not routing_ready:
            report["warnings"].append("Happ routing profile is required but unavailable; publication is blocked to avoid emitting a subscription without routing.")
    elif not include_routing:
        routing_ready = True
    report["routing"] = {"enabled": routing_enabled, "included_in_subscription": include_routing,
                          "ready": routing_ready, "profile_name": str(rcfg.get("profile_path", "routing/HAPP-ROUTING.JSON"))}

    ratio = len(candidate) / max(1, len(nodes))
    final_path = out_dir / str(ocfg.get("subscription_file", "AeryxJSON-ENGINE-RAW"))
    candidate_path = out_dir / str(ocfg.get("candidate_file", "parsed.candidate.txt"))
    previous_count = _count_proxy_lines(final_path.read_text(encoding="utf-8", errors="replace")) if final_path.exists() else 0
    metadata_lines = _subscription_metadata(cfg, len(candidate))
    effective_routing_link = routing_link if include_routing and routing_enabled else ""
    _write_subscription(candidate_path, candidate, effective_routing_link, metadata_lines)
    # A failed or unrecognized individual source must not block an otherwise
    # usable refresh. Publish the configurations collected from successful feeds,
    # while making the partial result explicit in the report. Hard safety stops
    # remain for empty output, invalid conversions, routing failures and incomplete
    # source processing.
    partial_update = bool(fetch_errors or source_parse_errors)
    if partial_update:
        report["warnings"].append(
            "Partial source update: "
            f"{fetch_errors} source(s) could not be fetched and "
            f"{source_parse_errors} source(s) returned no usable supported configuration; "
            "their configurations are omitted from this update."
        )

    safe = (
        routing_ready
        and bool(candidate)
        and not invalid
        and not source_processing_incomplete
    )
    if safe:
        _write_subscription(final_path, candidate, effective_routing_link, metadata_lines)
        publish = {
            "status": "published",
            "subscription_file": str(final_path),
            "candidate_file": str(candidate_path),
            "partial": partial_update,
            "failed_sources": fetch_errors,
            "unusable_sources": source_parse_errors,
        }
    else:
        publish = {
            "status": "safety_stop_existing_kept" if final_path.exists() else "safety_stop_candidate_only",
            "subscription_file": str(final_path),
            "candidate_file": str(candidate_path),
        }
        if not routing_ready:
            reason = "required Happ routing profile is missing or invalid"
        elif source_processing_incomplete:
            reason = "source/time budget ended before all configured or discovered feeds were processed"
        elif invalid:
            reason = f"{len(invalid)} extracted configuration(s) could not be represented; no partial subscription was published"
        else:
            reason = "no parsed configurations"
        report["warnings"].append(f"Publication stopped: {reason}. Final subscription unchanged.")
    structured_path = out_dir / str(ocfg.get("structured_file", "parsed_proxies.json"))
    structured_path.write_text(
        json.dumps([n.to_dict() for n in candidate], ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    (out_dir/str(ocfg.get("rejected_file","rejected_proxies.txt"))).write_text("\n".join(str(x["uri"]) for x in rejected)+("\n" if rejected else ""),encoding="utf-8")
    report["counts"]={"source_entries":source_inventory["source_entries"],
                       "configured_sources":source_inventory["configured_sources"],
                       "repeated_source_entries_preserved":source_inventory["repeated_source_entries_preserved"],
                       "submitted_sources":submitted_count,"fetched_sources":len(source_results),
                       "source_errors":fetch_errors,"source_parse_errors":source_parse_errors,
                       "source_processing_incomplete":source_processing_incomplete,
                       "raw_links":len(raw_links),"parsed_nodes":len(nodes),
                       "source_profiles_preserved":len(source_profiles),
                       "probe_rejected":0,
                       "location_rejected":0,
                       "core_validation_required_nodes":0,
                       "core_bypassed_nodes":len(nodes),
                       "core_bypassed_candidates":len(candidate),
                       "candidate_nodes":len(candidate),"previous_subscription_nodes":previous_count,"total_elapsed_seconds":round(time.monotonic()-started,2)}
    publish.update({"previous_count":previous_count,"candidate_count":len(candidate),"ratio":round(ratio,4),"force_publish":force_publish})
    report["publish"]=publish
    report["source_summary"] = progress.emit_source_summary(
        source_results,
        source_inventory,
        configured_manifest=configured_manifest,
        submitted_total=submitted_count,
        parsed_configs=len(raw_links),
        preserved_configs=len(nodes),
    )
    progress.emit("publication", "Решение по публикации", {
        "status": publish.get("status"),
        "candidate_count": len(candidate),
        "previous_count": previous_count,
        "network_validation": "disabled",
    })
    report["progress_file"]="output/progress.jsonl (runner artifact; not committed to the public subscription repository)"
    _write_report(out_dir,report,invalid,rejected)
    return report
