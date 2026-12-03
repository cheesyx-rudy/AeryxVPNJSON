from __future__ import annotations
import json, time, hashlib, re
from importlib import metadata
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from urllib.parse import urlsplit
from typing import Any
import yaml
from .models import ProxyNode, FetchResult, parse_endpoint, SUPPORTED_SCHEMES
from .fetch import Fetcher, redact_url
from .extract import extract_uri_strings, decode_layers
from .adapters import extract_structured_nodes
from .filtering import load_blocklists, NetworkIndex, evaluate_endpoint, parse_networks
from .checks import (detect_cores, validate_nodes, PROBE_URLS, DEFAULT_MIN_SUCCESSFUL_PROBES, DEFAULT_REQUIRE_INDEPENDENT_PROVIDERS)
from .core_validation import validate_nodes_with_core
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
    check_via_core: bool = True,
) -> dict[str, Any]:
    """Parse one source line and preserve its Core-validation section."""
    parts = [part.strip() for part in line.split("|")]
    url = parts[0]
    # A complete URL may live in an Actions secret so a public sources.txt never exposes tokens.
    is_env_url = bool(re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}", url))
    if not url.lower().startswith(("http://", "https://")) and not is_env_url:
        raise ValueError(f"sources.txt line {index}: expected an absolute HTTP(S) URL or a full ${{SECRET_NAME}} URL reference")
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
    seen: dict[str, bool] = {}
    source_entries = 0
    configured_sources = 0
    duplicates_skipped = 0

    def add_source(entry: dict[str, Any], line_no: int | None = None) -> None:
        nonlocal configured_sources, duplicates_skipped
        configured_sources += 1
        check_via_core = bool(entry.get("check_via_core", True))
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
        previous_policy = seen.get(identity)
        if previous_policy is not None:
            if previous_policy != check_via_core:
                where = f" on line {line_no}" if line_no is not None else ""
                raise ValueError(
                    "The same source is listed in both Core-validation sections"
                    f"{where}; keep each source in exactly one section."
                )
            duplicates_skipped += 1
            return
        seen[identity] = check_via_core
        out.append(entry)

    if path.suffix.lower() == ".txt":
        # Old flat lists remain compatible: entries before any section header
        # default to Core validation, preserving the previous parser behaviour.
        check_via_core = True
        for line_no, raw_line in enumerate(
            path.read_text(encoding="utf-8-sig").splitlines(), 1
        ):
            line = raw_line.strip()
            if not line or line.startswith(";"):
                continue
            if line.startswith("#"):
                heading = " ".join(line[1:].strip().casefold().split())
                if heading == "проверять через ядро":
                    check_via_core = True
                elif heading == "не проверять через ядро":
                    check_via_core = False
                # All other hash-prefixed lines are ordinary comments.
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
            check_via_core = entry.get("check_via_core", True)
            if not isinstance(check_via_core, bool):
                raise ValueError(
                    f"source YAML entry {i + 1}: 'check_via_core' must be true or false"
                )
            entry["check_via_core"] = check_via_core
            add_source(entry, i + 1)

    core_sources = sum(1 for item in out if item.get("check_via_core", True))
    bypassed_sources = len(out) - core_sources
    stats = {
        "source_entries": source_entries,
        "configured_sources": configured_sources,
        "unique_sources": len(out),
        "duplicates_skipped": duplicates_skipped,
        "core_validation_sources": core_sources,
        "core_bypassed_sources": bypassed_sources,
    }
    return out, stats


def load_sources(path: Path) -> list[dict[str,Any]]:
    """Backward-compatible source loader; exact duplicates are removed, not shared domains."""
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
    check_via_core: bool = True,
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


def _parse_document(content: str) -> tuple[list[str],list[dict[str,Any]]]:
    """Parse plain/Base64 share links and structured Xray/sing-box JSON layers."""
    links = extract_uri_strings(content)
    providers: list[dict[str, Any]] = []
    # Some panels Base64-wrap a complete Xray/sing-box JSON object, not a URI list.
    # Decode each bounded layer and run the structured adapters on it as well.
    for layer in decode_layers(content):
        structured, discovered = extract_structured_nodes(layer)
        links.extend(structured)
        providers.extend(discovered)
    unique: list[str] = []
    seen: set[str] = set()
    for link in links:
        if link not in seen:
            unique.append(link); seen.add(link)
    unique_providers: list[dict[str, Any]] = []
    seen_providers: set[str] = set()
    for provider in providers:
        key = json.dumps(provider, sort_keys=True, ensure_ascii=False, default=str)
        if key not in seen_providers:
            unique_providers.append(provider); seen_providers.add(key)
    return unique, unique_providers


def _static_networks(config: dict[str,Any]) -> list:
    out=[]
    for value in config.get("manual_cidrs",[]) or []: out.extend(parse_networks(str(value)))
    value=config.get("manual_cidrs_file")
    if value:
        p=Path(value)
        if not p.is_absolute(): p=ROOT/p
        if p.exists(): out.extend(parse_networks(p.read_text(encoding="utf-8",errors="replace")))
    return sorted(set(out),key=lambda n:(n.version,int(n.network_address),n.prefixlen))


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
                 workers: int|None=None,max_runtime: int|None=None,skip_blocklist: bool=False,
                 force_publish: bool=False,refresh_routing: bool=True) -> dict[str,Any]:
    started=time.monotonic(); cfg=_load_yaml(config_path)
    pcfg=cfg.get("pipeline",{}) or {}; fcfg=cfg.get("fetch",{}) or {}; ccfg=cfg.get("check",{}) or {}; bcfg=cfg.get("blocklists",{}) or {}; ocfg=cfg.get("outputs",{}) or {}
    mode=check_mode or str(ccfg.get("mode","proxy"))
    if mode not in {"none","tcp","proxy"}: raise ValueError("check mode must be none, tcp, or proxy")
    worker_count=max(1,min(int(workers or ccfg.get("workers",32)),96)); runtime=max(20,int(max_runtime or pcfg.get("max_runtime_seconds",240)))
    deadline=started+runtime; out_dir=Path(ocfg.get("directory","output")); out_dir=out_dir if out_dir.is_absolute() else ROOT/out_dir; out_dir.mkdir(parents=True,exist_ok=True)
    cache=Path(bcfg.get("cache_path","output/blocklist_cache.json")); cache=cache if cache.is_absolute() else ROOT/cache
    progress=ProgressReporter(out_dir/"progress.jsonl", str((cfg.get("subscription", {}) or {}).get("timezone", "Europe/Berlin")))
    report={"schema_version":1,"parser":"AeryxJSON-Parser","version":"1.0.0","started_at":datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "check_mode":mode,"runtime_budget_seconds":runtime,"sources":[],"stages":[],"counts":{},"warnings":[]}
    fetcher=Fetcher(fcfg)
    initial, source_inventory = _load_sources_with_stats(sources_path)
    configured_unique = len(initial)
    progress.emit(
        "sources_loaded",
        "Список источников загружен",
        source_inventory,
        console_message=(
            "[SOURCES] entries={source_entries} | configured={configured_sources} | "
            "unique={unique_sources} | exact_duplicates_skipped={duplicates_skipped}"
        ).format(**source_inventory),
    )
    # Print every configured entry upfront. The numbered identity keeps two different
    # subscriptions on the same hostname visibly separate in the Actions log.
    configured_manifest = [
        {
            "source_index": source_index,
            "domain": _source_display_name(source, source_index),
            "validation_policy": "core" if source.get("check_via_core", True) else "skip_core",
        }
        for source_index, source in enumerate(initial, 1)
    ]
    source_index_by_key = {
        _source_key(source): source_index
        for source_index, source in enumerate(initial, 1)
    }
    next_source_index = configured_unique + 1
    for source in configured_manifest:
        progress.emit_source_queued(
            source["source_index"],
            configured_unique,
            source["domain"],
        )
    progress.emit(
        "start",
        "Запуск обработки подписки",
        {
            "configured_sources": source_inventory["configured_sources"],
            "unique_sources": configured_unique,
            "budget_seconds": runtime,
            "mode": mode,
        },
    )

    # Stage 1: parallel source download and bounded expansion of web panels/provider URLs.
    max_sources=max(1,min(int(fcfg.get("max_total_sources",50)),300)); max_depth=max(0,min(int(fcfg.get("follow_depth",2)),4))
    pending=[(s,0) for s in initial]; submitted=set(); source_results=[]; raw_links=[]; invalid={}; fetch_errors=0
    while pending and len(submitted)<max_sources and time.monotonic()<deadline:
        batch=[]
        for source,depth in pending:
            key=_source_key(source)
            if key in submitted: continue
            source_index = source_index_by_key.get(key)
            if source_index is None:
                source_index = next_source_index
                next_source_index += 1
                source_index_by_key[key] = source_index
            submitted.add(key)
            batch.append((source,depth,source_index))
            progress.emit_source_started(
                source_index,
                configured_unique if source_index <= configured_unique else None,
                _source_display_name(source, source_index),
            )
            if len(submitted)>=max_sources: break
        pending=[]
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
                source_total = configured_unique if source_index <= configured_unique else None
                source_label = (
                    f"#{source_index:02d}/{source_total}"
                    if source_total is not None
                    else f"#{source_index:02d}"
                )
                record={"source_index":source_index,"source_label":source_label,"domain":source_domain,
                        "name":fr.source_name,"url":fr.url,"final_url":fr.final_url,"status":fr.status,"status_code":fr.status_code,
                        "content_type":fr.content_type,"bytes_downloaded":fr.bytes_downloaded,"elapsed_ms":fr.elapsed_ms,
                        "validation_policy":"core" if source.get("check_via_core", True) else "skip_core"}
                if getattr(fr, "client_profile", "default") != "default":
                    record["client_profile"] = fr.client_profile
                if getattr(fr, "compatibility_note", ""):
                    record["compatibility_note"] = fr.compatibility_note[:240]
                if getattr(fr, "http_diagnostic", ""):
                    record["http_diagnostic"] = fr.http_diagnostic[:500]
                if fr.error:
                    record["error"]=fr.error[:300]
                    fetch_errors+=1

                parse_error = ""
                links: list[str] = []
                providers: list[dict[str, Any]] = []
                if fr.status == "ok" and fr.content:
                    try:
                        links, providers = _parse_document(fr.content)
                    except Exception as exc:
                        parse_error = type(exc).__name__

                source_nodes: list[ProxyNode] = []
                source_invalid = 0
                for link in links:
                    try:
                        node = _parse_link(
                            link,
                            fr.source_name,
                            check_via_core=bool(source.get("check_via_core", True)),
                        )
                        raw_links.append(node)
                        source_nodes.append(node)
                    except Exception as exc:
                        source_invalid += 1
                        invalid.setdefault(link, {"source": fr.source_name, "error": str(exc)[:180]})

                protocol_counts = dict(sorted(Counter(node.scheme for node in source_nodes).items()))
                record["links_extracted"] = len(links)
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
                    source_error_code = f"PARSE_ERROR_{parse_error.upper()}"
                elif not source_nodes and not providers:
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
                })
                if depth<max_depth and time.monotonic()<deadline:
                    for child in fr.discovered_urls+providers:
                        child_url=str(child.get("url","")).strip()
                        if child_url:
                            child_source = dict(child)
                            child_source.setdefault(
                                "check_via_core", bool(source.get("check_via_core", True))
                            )
                            pending.append((child_source, depth + 1))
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
                )
        progress.emit("fetch_batch", "Завершён пакет источников", {"sources_done":len(source_results),"unique_nodes_so_far":len(raw_links),"fetch_errors":fetch_errors})
        if len(submitted)>=max_sources and pending: report["warnings"].append(f"Nested source discovery capped at {max_sources} URLs")
    source_results.sort(key=lambda item: int(item.get("source_index", 0)))
    processed_source_indexes = {
        int(item.get("source_index", 0))
        for item in source_results
    }
    unprocessed_source_records = [
        {
            "source_index": int(item["source_index"]),
            "source_label": f"#{int(item['source_index']):02d}/{configured_unique}",
            "domain": str(item.get("domain") or "unknown-source"),
            "validation_policy": str(item.get("validation_policy") or "core"),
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
    report["sources"] = sorted(
        [*source_results, *unprocessed_source_records],
        key=lambda item: int(item.get("source_index", 0)),
    )
    report["stages"].append({"name":"fetch_and_parse","configured_sources":len(initial),"source_entries":source_inventory["source_entries"],
                             "duplicates_skipped":source_inventory["duplicates_skipped"],"submitted_sources":len(submitted),
                             "fetched_sources":len(source_results),"fetch_errors":fetch_errors,
                             "raw_links":len(raw_links),"invalid_links":len(invalid),"elapsed_seconds":round(time.monotonic()-started,2)})
    progress.emit("fetch_and_parse", "Источники разобраны", {
        "configured":len(initial),"submitted":len(submitted),"processed":len(source_results),
        "links":len(raw_links),"invalid":len(invalid),"errors":fetch_errors
    })
    parsed_protocols = dict(Counter(node.scheme for node in raw_links))
    progress.emit_total_report("REPORT", len(raw_links), parsed_protocols)
    # Exact dedupe (only remove remarks); auth and transport options remain part of identity.
    nodes = []
    seen_nodes: dict[str, ProxyNode] = {}
    for node in raw_links:
        existing = seen_nodes.get(node.identity)
        if existing is None:
            seen_nodes[node.identity] = node
            nodes.append(node)
        elif node.core_validation_required and not existing.core_validation_required:
            # If an identical node appears in both source groups, the stricter
            # policy wins so it cannot evade Core validation through duplication.
            existing.core_validation_required = True
    report["stages"].append({"name":"deduplicate","input":len(raw_links),"output":len(nodes),"removed":len(raw_links)-len(nodes),"elapsed_seconds":round(time.monotonic()-started,2)})
    progress.emit_count_stage(
        "DEDUPLICATION",
        len(raw_links),
        len(nodes),
        parsed_protocols,
        dict(Counter(node.scheme for node in nodes)),
    )
    if not nodes:
        report["counts"]={
            "source_entries":source_inventory["source_entries"],
            "configured_sources":source_inventory["configured_sources"],
            "unique_configured_sources":configured_unique,
            "exact_duplicate_sources_skipped":source_inventory["duplicates_skipped"],
            "submitted_sources":len(submitted),
            "fetched_sources":len(source_results),
            "source_errors":fetch_errors,
            "raw_links":len(raw_links),
            "unique_nodes":0,
            "core_validation_sources":source_inventory["core_validation_sources"],
            "core_bypassed_sources":source_inventory["core_bypassed_sources"],
            "accepted":0,
        }
        report["source_summary"] = progress.emit_source_summary(
            source_results,
            source_inventory,
            configured_manifest=configured_manifest,
            submitted_total=len(submitted),
            parsed_configs=len(raw_links),
            unique_configs=0,
        )
        report["warnings"].append("No valid proxy nodes were extracted; the previous final subscription was left unchanged.")
        progress.emit("stop", "Остановка: не найдено ни одной валидной конфигурации", {"accepted":0})
        _write_report(out_dir,report,invalid,[]); return report

    # Stage 2: IP/CIDR filtering. Feed failures are fail-open for external lists; private/non-global IPs stay blocked.
    bstart=time.monotonic(); networks=[]; bdetails={"status":"skipped","network_count":0,"sources":[]}
    if not skip_blocklist and bcfg.get("enabled",True):
        try: networks,bdetails=load_blocklists(bcfg,cache,workers=int(bcfg.get("workers",6)),deadline=deadline)
        except Exception as exc: bdetails={"status":"unavailable_fail_open","network_count":0,"error":f"{type(exc).__name__}: {exc}"}
    networks.extend(_static_networks(bcfg)); index=NetworkIndex(networks)
    hosts=sorted({n.host for n in nodes}); endpoint_info={}
    with ThreadPoolExecutor(max_workers=min(48,max(4,worker_count))) as pool:
        futures={pool.submit(evaluate_endpoint,host,index,bcfg,deadline):host for host in hosts}
        for future in as_completed(futures):
            host=futures[future]
            try: endpoint_info[host]=future.result()
            except Exception as exc: endpoint_info[host]={"host":host,"resolved_ips":[],"resolve_status":f"error:{type(exc).__name__}","blocked_matches":[],"non_global_ips":[],"blocked":False}
    kept=[]; rejected=[]; unresolved=0
    for node in nodes:
        info=endpoint_info.get(node.host,{"resolved_ips":[],"resolve_status":"not_checked","blocked":False})
        node.endpoint_ip=(info.get("allowed_ips") or info.get("resolved_ips") or [None])[0]
        if info.get("resolve_status") not in {"resolved","literal"}: unresolved+=1
        if info.get("blocked"):
            node.check_status="blocked_ip"; reason=[]
            if info.get("blocked_matches"): reason.append("CIDR denylist match")
            if info.get("non_global_ips"): reason.append("non-global address")
            rejected.append({"uri":node.uri,"stage":"blocklist","reason":", ".join(reason),"node":node})
        else: kept.append(node)
    report["blocklist"]={**bdetails,"network_count":len(networks),"filtered":len(nodes)-len(kept),"unresolved_hosts":unresolved}
    report["stages"].append({"name":"ip_cidr_filter","input":len(nodes),"output":len(kept),"removed":len(nodes)-len(kept),"unresolved_hosts":unresolved,"elapsed_seconds":round(time.monotonic()-bstart,2)})
    progress.emit_count_stage(
        "DNS/IP-CIDR FILTER",
        len(nodes),
        len(kept),
        dict(Counter(node.scheme for node in nodes)),
        dict(Counter(node.scheme for node in kept)),
    )

    # Stage 3: run AeryxVPN Core only for sources assigned to the Core section.
    # All nodes still pass structural parsing, DNS/IP-CIDR filtering and format-specific
    # output validation. The bypass section skips only this Core tunnel-validation step.
    check_start = time.monotonic()
    cores = detect_cores(ROOT)
    report["cores"] = {key: Path(value).name for key, value in cores.items()}
    core_validation_nodes = [node for node in kept if node.core_validation_required]
    bypass_core_nodes = [node for node in kept if not node.core_validation_required]

    for node in bypass_core_nodes:
        if mode == "proxy":
            node.check_status = "not_checked_core_bypassed"
            node.check_reason = "source_policy_skip_core_validation"
            node.validation_confidence = "not_checked"
            node.elapsed_ms = None
            node.validation_votes = {}
            node.validation_report = {}

    core_version = None
    if mode == "proxy" and core_validation_nodes:
        import aeryx_core

        core_version = metadata.version("aeryxvpn-core")
        if core_version != "2.0.0" or getattr(aeryx_core, "__version__", None) != core_version:
            raise RuntimeError(
                f"Expected AeryxVPN Core 2.0.0 at runtime; "
                f"distribution={core_version}, module={getattr(aeryx_core, '__version__', 'unknown')}"
            )
        if not cores:
            report["warnings"].append(
                "AeryxVPN Core 2.0.0 is installed, but no Xray, sing-box, or Mihomo binary "
                "is available. Core-assigned sources cannot be tunnel-validated; "
                "explicitly bypassed sources remain eligible for publication."
            )
    elif mode == "proxy":
        report["warnings"].append(
            "All configured sources bypass AeryxVPN Core; Core tunnel validation was not run."
        )

    report["endpoint_diagnostics"] = {
        "handled_by": "aeryx_core" if mode == "proxy" and core_validation_nodes else "not_run",
        "separate_tcp_precheck": False,
        "total": len(core_validation_nodes) if mode == "proxy" else len(kept),
        "all_kept_nodes": len(kept),
        "core_validation_nodes": len(core_validation_nodes),
        "core_bypassed_nodes": len(bypass_core_nodes),
    }
    before = len(kept)
    probe_targets = []
    for url in ccfg.get("test_urls", []) or []:
        url = str(url).strip()
        if url.startswith(("https://", "http://")):
            parsed_url = urlsplit(url)
            if parsed_url.path.rstrip("/").endswith("/generate_204"):
                expected = {204}
            else:
                expected = {200}
            probe_targets.append((url, expected))
    if not probe_targets:
        probe_targets = PROBE_URLS
    minimum_successes = max(
        1, int(ccfg.get("minimum_successful_probes", DEFAULT_MIN_SUCCESSFUL_PROBES))
    )
    require_independent = bool(
        ccfg.get("require_independent_probe_domains", DEFAULT_REQUIRE_INDEPENDENT_PROVIDERS)
    )

    moshub_request_path = out_dir / "moshub-request.json"
    if mode == "proxy" and core_validation_nodes:
        moshub_nodes = [
            {
                "candidate_id": hashlib.sha256(node.identity.encode("utf-8")).hexdigest(),
                "uri": node.uri,
                "source": node.source,
                "name": node.name,
            }
            for node in core_validation_nodes
        ]
        moshub_payload = {
            "schema_version": 1,
            "parser_kind": "json",
            "core_version": "2.0.0",
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "validation": {
                "per_node_timeout_seconds": float(ccfg.get("per_node_timeout_seconds", 10)),
                "minimum_successful_probes": minimum_successes,
                "require_independent_probe_domains": require_independent,
                "retry_single_success": bool(ccfg.get("retry_single_success", True)),
                "stability_samples": int(ccfg.get("stability_samples", 3)),
                "stability_interval_seconds": float(ccfg.get("stability_interval_seconds", 0.2)),
                "probe_targets": [
                    {"url": url, "accepted_statuses": sorted(accepted)}
                    for url, accepted in probe_targets
                ],
            },
            "nodes": moshub_nodes,
        }
        moshub_request_path.write_text(
            json.dumps(moshub_payload, ensure_ascii=False, separators=(",", ":")),
            encoding="utf-8",
        )
        try:
            moshub_request_display_path = moshub_request_path.relative_to(ROOT).as_posix()
        except ValueError:
            moshub_request_display_path = str(moshub_request_path)
        report["moshub_export"] = {
            "status": "ready",
            "request_file": moshub_request_display_path,
            "candidate_count": len(moshub_nodes),
            "stage": "after_ip_filter_before_local_tunnel_validation",
        }
        progress.emit(
            "moshub_export",
            "Подготовлен пакет для независимой проверки Mos.Hub",
            {"candidates": len(moshub_nodes), "core_version": "2.0.0"},
        )
    elif mode == "proxy":
        report["moshub_export"] = {
            "status": "skipped_no_core_sources",
            "candidate_count": 0,
        }

    if len(probe_targets) < minimum_successes and mode == "proxy" and core_validation_nodes:
        report["warnings"].append(
            f"Only {len(probe_targets)} health target(s) configured. High-confidence quorum is "
            f"{minimum_successes}; a single exact response will be retried and assigned lower "
            "confidence instead of being discarded."
        )

    check_workers = max(
        1,
        min(
            worker_count,
            int(ccfg.get("max_concurrent_core_probes", ccfg.get("workers", 12))),
            32,
        ),
    )
    validation_queue = core_validation_nodes if mode == "proxy" else kept
    validation_stride = max(1, len(validation_queue) // 10)

    def validation_progress(done, total, counts):
        if done == 1 or done == total or done % validation_stride == 0:
            successful = sum(
                value for key, value in counts.items() if key.startswith("proxy_ok")
            )
            progress.emit(
                "tunnel_validation",
                f"Туннельная проверка: {done}/{total}",
                {
                    "passed": successful,
                    "completed": done,
                    "total": total,
                    "statuses": counts,
                },
                summary=True,
            )

    progress.emit_total_report(
        "VALIDATION QUEUE",
        len(validation_queue),
        dict(Counter(node.scheme for node in validation_queue)),
    )
    progress.emit(
        "validation_policy",
        "Применена политика проверки источников",
        {
            "core_validation_nodes": len(core_validation_nodes),
            "core_bypassed_nodes": len(bypass_core_nodes),
        },
    )

    if mode == "proxy":
        if core_validation_nodes and cores:
            core_status_counts = validate_nodes_with_core(
                core_validation_nodes,
                cores,
                workers=check_workers,
                deadline=deadline,
                per_node_timeout=float(ccfg.get("per_node_timeout_seconds", 10)),
                targets=probe_targets,
                minimum_successes=minimum_successes,
                require_independent_providers=require_independent,
                retry_single_success=bool(ccfg.get("retry_single_success", True)),
                stability_samples=int(ccfg.get("stability_samples", 2)),
                progress_callback=validation_progress,
            )
        else:
            core_status_counts = Counter()
            for node in core_validation_nodes:
                node.check_status = "not_checked"
                node.check_reason = "core_binary_unavailable"
                node.validation_confidence = "unknown"
                core_status_counts[node.check_status] += 1

        status_counter = Counter(core_status_counts)
        status_counter.update(
            Counter(node.check_status for node in bypass_core_nodes)
        )
        status_counts = dict(status_counter)
    else:
        status_counts = validate_nodes(
            kept, cores, mode, check_workers, deadline,
            float(ccfg.get("per_node_timeout_seconds", 10)), probe_targets,
            minimum_successes, require_independent,
            progress_callback=validation_progress,
            retry_single_success=bool(ccfg.get("retry_single_success", True)),
        )

    effective_mode = "proxy" if mode == "proxy" else mode
    # Aggregate probe observations so the next scheduled report explains why nodes passed/failed.
    probe_observations=Counter()
    failure_reasons=Counter()
    for node in kept:
        if (mode != "proxy" or node.core_validation_required) and not node.check_status.startswith("proxy_ok"):
            failure_reasons[(node.check_reason or node.check_status).split(";")[0][:120]] += 1
        for fragment in (node.check_reason or "").split(";"):
            if "=" not in fragment:
                continue
            host,result=fragment.split("=",1)
            host=host.strip().lower()
            if "." in host and len(host)<255:
                probe_observations[f"{host} {result.strip()[:70]}"] += 1
    confidence_counts={}
    for node in kept:
        if node.check_status.startswith("proxy_ok"):
            confidence_counts[node.validation_confidence]=confidence_counts.get(node.validation_confidence,0)+1
    vote_positive = sum(1 for n in kept for v in n.validation_votes.values() if v is not None and v > 0)
    vote_negative = sum(1 for n in kept for v in n.validation_votes.values() if v is not None and v < 0)
    node_results = [
        {
            "candidate_id": hashlib.sha256(n.identity.encode("utf-8")).hexdigest(),
            "scheme": n.scheme, "host": n.host, "port": n.port, "name": n.name,
            "status": n.check_status, "confidence": n.validation_confidence,
            "core_validation_required": n.core_validation_required,
            "elapsed_ms": n.elapsed_ms,
            "validation_score": n.validation_score, "validation_votes": n.validation_votes,
            "successful_probes": n.successful_probe_count, "probe_targets": n.probe_target_count,
            "reason_code": ((n.check_reason or n.check_status).split(";")[0])[:120],
            "core_validation_report": n.validation_report or None,
        }
        for n in kept
    ]
    report["validation"] = {
        "requested_mode": mode,
        "effective_mode": effective_mode,
        "engine": "aeryx_core" if mode == "proxy" and core_validation_nodes else ("not_run" if mode == "proxy" else "legacy"),
        "core_version": core_version,
        "status_counts": status_counts,
        "core_validation_required_nodes": len(core_validation_nodes),
        "core_bypassed_nodes": len(bypass_core_nodes),
        "core_bypassed_policy": "download_parse_filter_and_publish_without_aeryx_core_tunnel_validation",
        "confidence_counts": confidence_counts,
        "endpoint_diagnostics": report["endpoint_diagnostics"],
        "elapsed_seconds": round(time.monotonic() - check_start, 2),
        "workers": check_workers,
        "stage_vote_totals": {
            "positive": vote_positive,
            "negative": vote_negative,
            "net": vote_positive - vote_negative,
        },
        "node_results": node_results,
        "health_policy": {
            "preferred_successful_probes": minimum_successes,
            "require_independent_probe_domains_for_high_confidence": require_independent,
            "single_exact_probe_retry": bool(ccfg.get("retry_single_success", True)),
            "targets": [
                {"host": urlsplit(url).hostname, "accepted_statuses": sorted(accepted)}
                for url, accepted in probe_targets
            ],
        },
        "probe_observations": [
            {"result": key, "count": value}
            for key, value in probe_observations.most_common(100)
        ],
        "common_failure_reasons": [
            {"reason": key, "count": value}
            for key, value in failure_reasons.most_common(30)
        ],
    }
    report["stages"].append({
        "name": "parallel_validation",
        "input": len(validation_queue),
        "core_bypassed": len(bypass_core_nodes) if mode == "proxy" else 0,
        "status_counts": status_counts,
        "elapsed_seconds": round(time.monotonic() - check_start, 2),
    })
    progress.emit(
        "tunnel_validation",
        "Обработка по политике проверки завершена",
        {
            "input": before,
            "validated_by_core": len(core_validation_nodes) if mode == "proxy" else before,
            "bypassed_core": len(bypass_core_nodes) if mode == "proxy" else 0,
            "passed": sum(value for key, value in status_counts.items() if key.startswith("proxy_ok")),
            "bypass_retained": len(bypass_core_nodes) if mode == "proxy" else 0,
            "confidence": confidence_counts,
            "statuses": status_counts,
            "elapsed_seconds": round(time.monotonic() - check_start, 2),
        },
    )
    if mode == "proxy":
        candidate = [
            node
            for node in kept
            if node.check_status.startswith("proxy_ok")
            or node.check_status == "not_checked_core_bypassed"
        ]
        duplicate_variants = [
            node
            for node in kept
            if node.core_validation_required and node.check_status == "proxy_duplicate_core"
        ]
        duplicate_ids = {id(node) for node in duplicate_variants}
        candidate_ids = {id(node) for node in candidate}
        rejected.extend(
            {
                "uri": node.uri,
                "stage": "probe",
                "reason": node.check_reason or node.check_status,
                "node": node,
            }
            for node in core_validation_nodes
            if id(node) not in candidate_ids and id(node) not in duplicate_ids
        )
        rejected.extend(
            {
                "uri": node.uri,
                "stage": "near_duplicate",
                "reason": node.check_reason or "duplicate account variant",
                "node": node,
            }
            for node in duplicate_variants
        )
        group_ids = {
            (node.check_reason or "").partition("duplicate_account_variant:")[2].rsplit(": ", 1)[0]
            for node in duplicate_variants
            if (node.check_reason or "").startswith("duplicate_account_variant:")
            and ":" in (node.check_reason or "")
        }
        report["validation"]["redundancy"] = {
            "engine": "aeryx_core",
            "policy": "same_protocol_endpoint_and_strong_account_credentials",
            "groups": len(group_ids),
            "input_accepted_variants": len(candidate) + len(duplicate_variants),
            "published_variants": len(candidate),
            "removed_variants": len(duplicate_variants),
        }
        if duplicate_variants:
            report["stages"].append({
                "name": "core_redundancy_collapse",
                "input": len(candidate) + len(duplicate_variants),
                "output": len(candidate),
                "removed": len(duplicate_variants),
                "groups": len(group_ids),
            })
            progress.emit(
                "redundancy_collapse",
                "Core схлопнул подтверждённые варианты одного аккаунта",
                {
                    "input": len(candidate) + len(duplicate_variants),
                    "kept": len(candidate),
                    "removed": len(duplicate_variants),
                    "groups": len(group_ids),
                },
            )
    else:
        # TCP is diagnostic only. Don't destroy a valid node solely because TCP was briefly refused.
        candidate = kept
        if mode == "tcp":
            report["warnings"].append(
                "TCP mode is diagnostic, not a proxy-handshake test; structurally valid nodes are retained."
            )

    # Resolve a country per candidate and replace all old/noisy labels with a stable name.
    # IP geolocation is preferred; existing config/source labels and ccTLDs are fallbacks.
    lcfg = cfg.get("location", {}) or {}
    db_value = str(lcfg.get("database_path", "output/dbip-country-lite.mmdb"))
    db_path = Path(db_value)
    if not db_path.is_absolute():
        db_path = ROOT / db_path
    require_country = bool(lcfg.get("require_country", False))
    resolver = None
    location_counts: dict[str, int] = {}
    located_candidate: list[ProxyNode] = []
    try:
        resolver = CountryResolver(db_path)
        if require_country and not resolver.available:
            report["warnings"].append(f"Country database not found at {db_path}; candidates will need a country from the source/config label or hostname TLD.")
        for node in candidate:
            info = endpoint_info.get(node.host, {})
            ip_candidates = []
            for ip in [node.endpoint_ip, *(info.get("allowed_ips") or []), *(info.get("resolved_ips") or [])]:
                if ip and ip not in ip_candidates:
                    ip_candidates.append(str(ip))
            labels = [node.name, node.source]
            country = resolver.resolve(ip_candidates, labels, node.host)
            if country is None:
                if require_country:
                    rejected.append({"uri": node.uri, "stage": "location", "reason": "country could not be determined from IP, source/config label, or host country suffix", "node": node})
                    continue
                # In non-production diagnostic configurations, make uncertainty explicit
                # rather than leaving the URI with no generated label. Production sets
                # require_country=true, where this fallback is prohibited.
                from .geolocation import Country
                country = Country("EU", "Europe", "fallback_unknown")
            set_node_name(node, country)
            located_candidate.append(node)
            location_counts[country.code] = location_counts.get(country.code, 0) + 1
        old_candidate_count = len(candidate)
        candidate = located_candidate
        report["locations"] = {"database_available": resolver.available, "database_path": str(db_path),
                               "named": len(candidate), "rejected_unresolved": old_candidate_count-len(candidate),
                               "country_counts": location_counts,
                               "methods": "IP geolocation first; config/source label and country-code TLD fallback"}
    except Exception as exc:
        report["warnings"].append(f"Country labeling failed: {type(exc).__name__}: {str(exc)[:180]}")
        report["locations"] = {"database_available": False, "named": 0, "error": type(exc).__name__}
        if require_country:
            for node in candidate:
                rejected.append({"uri": node.uri, "stage": "location", "reason": "country geolocation unavailable; fail-closed", "node": node})
            candidate = []
        else:
            # Diagnostic/test configurations without a GeoIP database still never
            # emit nameless records. Mark the uncertainty explicitly instead.
            for node in candidate:
                from .geolocation import Country
                set_node_name(node, Country("EU", "Europe", "fallback"))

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

    min_count=max(1,int(pcfg.get("min_output_configs",5))); min_ratio=max(0.0,min(1.0,float(pcfg.get("min_output_ratio",0.02))))
    ratio=len(candidate)/max(1,len(nodes)); final_path=out_dir/str(ocfg.get("subscription_file","AeryxVPN"))
    candidate_path=out_dir/str(ocfg.get("candidate_file","proxies.candidate.txt"))
    previous_count = _count_proxy_lines(final_path.read_text(encoding="utf-8", errors="replace")) if final_path.exists() else 0
    metadata_lines = _subscription_metadata(cfg, len(candidate))
    effective_routing_link = routing_link if include_routing and routing_enabled else ""
    _write_subscription(candidate_path, candidate, effective_routing_link, metadata_lines)
    # Automatic publication in proxy mode requires a usable validation core and at
    # least one positive real tunnel check. Otherwise retain the previous final file;
    # the candidate/report remain available for diagnostics or an explicit override.
    validation_ready = True
    if mode == "proxy":
        core_required_count = len(core_validation_nodes)
        core_accepted_count = sum(
            1 for node in candidate
            if node.core_validation_required and node.check_status.startswith("proxy_ok")
        )
        bypass_candidate_count = sum(
            1 for node in candidate if node.check_status == "not_checked_core_bypassed"
        )
        validation_ready = (
            core_required_count == 0
            or core_accepted_count > 0
            or bypass_candidate_count > 0
        )
    safe=(validation_ready and routing_ready and len(candidate)>=min_count and ratio>=min_ratio) or force_publish
    if safe:
        _write_subscription(final_path, candidate, effective_routing_link, metadata_lines)
        publish={"status":"published","subscription_file":str(final_path),"candidate_file":str(candidate_path)}
    else:
        publish={"status":"safety_stop_existing_kept" if final_path.exists() else "safety_stop_candidate_only","subscription_file":str(final_path),"candidate_file":str(candidate_path)}
        details=[]
        if not validation_ready: details.append("no Core-validated or explicitly Core-bypassed candidates are eligible for publication")
        if not routing_ready: details.append("required Happ routing profile is missing or invalid")
        if len(candidate)<min_count: details.append(f"only {len(candidate)} candidates (minimum {min_count})")
        if ratio<min_ratio: details.append(f"candidate ratio {ratio:.1%} below {min_ratio:.1%}")
        report["warnings"].append("Safety stop: " + "; ".join(details) + ". Final subscription unchanged.")
    (out_dir/str(ocfg.get("structured_file","parsed_proxies.json"))).write_text(json.dumps([n.to_dict() for n in candidate],ensure_ascii=False,indent=2),encoding="utf-8")
    (out_dir/str(ocfg.get("rejected_file","rejected_proxies.txt"))).write_text("\n".join(str(x["uri"]) for x in rejected)+("\n" if rejected else ""),encoding="utf-8")
    report["counts"]={"source_entries":source_inventory["source_entries"],
                       "configured_sources":source_inventory["configured_sources"],
                       "unique_configured_sources":configured_unique,
                       "exact_duplicate_sources_skipped":source_inventory["duplicates_skipped"],
                       "submitted_sources":len(submitted),"fetched_sources":len(source_results),
                       "source_errors":fetch_errors,"raw_links":len(raw_links),"unique_nodes":len(nodes),
                       "blocked":sum(1 for x in rejected if x["stage"]=="blocklist"),"probe_rejected":sum(1 for x in rejected if x["stage"]=="probe"),
                       "location_rejected":sum(1 for x in rejected if x["stage"]=="location"),
                       "core_validation_required_nodes":len(core_validation_nodes) if mode=="proxy" else 0,
                       "core_bypassed_nodes":len(bypass_core_nodes) if mode=="proxy" else 0,
                       "core_bypassed_candidates":sum(1 for n in candidate if n.check_status=="not_checked_core_bypassed"),
                       "candidate_nodes":len(candidate),"previous_subscription_nodes":previous_count,"total_elapsed_seconds":round(time.monotonic()-started,2)}
    publish.update({"previous_count":previous_count,"candidate_count":len(candidate),"ratio":round(ratio,4),"force_publish":force_publish})
    report["publish"]=publish
    report["source_summary"] = progress.emit_source_summary(
        source_results,
        source_inventory,
        configured_manifest=configured_manifest,
        submitted_total=len(submitted),
        parsed_configs=len(raw_links),
        unique_configs=len(nodes),
    )
    progress.emit("publication", "Решение по публикации", {"status":publish.get("status"),"candidate_count":len(candidate),"previous_count":previous_count,"confidence":confidence_counts})
    report["progress_file"]="output/progress.jsonl (runner artifact; not committed to the public subscription repository)"
    _write_report(out_dir,report,invalid,rejected)
    return report
