from __future__ import annotations

import ipaddress
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Iterable

import requests

from .models import ProxyNode

DEFAULT_ASN_LIST_URL = (
    "https://raw.githubusercontent.com/RKPchannel/RKP_bypass_configs/"
    "refs/heads/main/wl_hostings.txt"
)
MAX_CACHE_ENTRIES = 8000


def parse_asn_provider_list(text: str) -> dict[int, str]:
    """Parse '<ASN><whitespace><provider name>' records."""
    providers: dict[int, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        match = re.match(r"^(?:AS)?(\d+)\s+(.+?)\s*$", line, re.IGNORECASE)
        if not match:
            continue
        asn = int(match.group(1))
        name = match.group(2).strip()
        if 1 <= asn <= 4_294_967_295 and name:
            providers[asn] = name
    return providers


def build_cymru_dns_name(value: str) -> str:
    """Build Team Cymru IPv4/IPv6 origin-ASN TXT query name."""
    address = ipaddress.ip_address(str(value).strip().split("%", 1)[0])
    if address.version == 4:
        return ".".join(reversed(address.exploded.split("."))) + ".origin.asn.cymru.com"
    nibbles = address.exploded.replace(":", "")
    return ".".join(reversed(nibbles)) + ".origin6.asn.cymru.com"


def parse_cymru_txt_records(records: Iterable[str | bytes]) -> list[dict[str, Any]]:
    """Parse every origin record; a prefix may be announced by multiple ASNs."""
    results: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()
    for raw in records:
        text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
        fields = [part.strip() for part in text.strip().strip('"').split("|")]
        if len(fields) < 2:
            continue
        asn_values = re.findall(r"\d+", fields[0])
        try:
            prefix = ipaddress.ip_network(fields[1], strict=False)
        except (ValueError, TypeError):
            continue
        for raw_asn in asn_values:
            asn = int(raw_asn)
            key = (asn, prefix.with_prefixlen)
            if 1 <= asn <= 4_294_967_295 and key not in seen:
                seen.add(key)
                results.append({"asn": asn, "prefix": prefix.with_prefixlen})
    return results


def parse_cymru_txt(records: Iterable[str | bytes]) -> dict[str, Any] | None:
    """Compatibility helper returning the first valid origin record."""
    parsed = parse_cymru_txt_records(records)
    return parsed[0] if parsed else None


def _lookup_cymru_dns(ip: str, timeout_seconds: float) -> dict[str, Any] | None:
    """Resolve one public IP through Team Cymru's DNS TXT origin-ASN service."""
    import dns.resolver

    resolver = dns.resolver.Resolver(configure=True)
    timeout = max(0.25, float(timeout_seconds))
    resolver.timeout = timeout
    try:
        answer = resolver.resolve(
            build_cymru_dns_name(ip),
            "TXT",
            lifetime=timeout,
            search=False,
        )
        records = []
        for record in answer:
            chunks = getattr(record, "strings", None)
            if chunks:
                records.append(
                    "".join(
                        chunk.decode("utf-8", errors="replace")
                        if isinstance(chunk, bytes)
                        else str(chunk)
                        for chunk in chunks
                    )
                )
            else:
                records.append(record.to_text().strip('"'))
        origins = parse_cymru_txt_records(records)
        if not origins:
            return None
        return {
            "asn": origins[0]["asn"],
            "prefix": origins[0]["prefix"],
            "origins": origins,
        }
    except Exception:
        return None


def _read_cache(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError, TypeError):
        return {}


def _write_cache(path: Path, cache: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(cache, ensure_ascii=False, separators=(",", ":")),
        encoding="utf-8",
    )
    temporary.replace(path)


def load_asn_provider_list(
    config: dict[str, Any],
    cache: dict[str, Any],
    deadline: float | None = None,
) -> tuple[dict[int, str], dict[str, Any]]:
    """Download the provider list; use a bounded-age cache if the source is unavailable."""
    url = str(config.get("list_url") or DEFAULT_ASN_LIST_URL).strip()
    now = time.time()
    cache_hours = max(1.0, float(config.get("list_cache_hours", 720)))
    cached = cache.get("provider_list") or {}
    cached_providers = parse_asn_provider_list(
        "\n".join(
            f"{asn}\t{name}"
            for asn, name in (cached.get("providers") or {}).items()
        )
    )
    cached_at = float(cached.get("fetched_at") or 0)
    timeout = max(0.5, float(config.get("list_timeout_seconds", 8)))
    if deadline is not None:
        remaining = deadline - time.monotonic()
        timeout = min(timeout, remaining) if remaining > 0.25 else 0

    error_name = ""
    if timeout > 0:
        session = requests.Session()
        session.trust_env = False
        try:
            response = session.get(
                url,
                timeout=(min(3.0, timeout), timeout),
                headers={
                    "User-Agent": "AeryxJSON-Parser/1.0 ASN-priority",
                    "Accept": "text/plain, */*",
                },
            )
            response.raise_for_status()
            body = response.content
            if len(body) > 512 * 1024:
                raise ValueError("ASN provider list exceeds 512 KiB")
            providers = parse_asn_provider_list(body.decode("utf-8-sig", errors="replace"))
            if not providers:
                raise ValueError("ASN provider list contains no valid records")
            cache["provider_list"] = {
                "fetched_at": now,
                "providers": {str(asn): name for asn, name in providers.items()},
            }
            return providers, {
                "status": "fresh",
                "provider_count": len(providers),
                "source": url,
                "bytes": len(body),
            }
        except Exception as exc:
            error_name = type(exc).__name__
        finally:
            session.close()

    age_hours = max(0.0, (now - cached_at) / 3600) if cached_at else None
    if cached_providers and cached_at and age_hours <= cache_hours:
        return cached_providers, {
            "status": "cached",
            "provider_count": len(cached_providers),
            "source": url,
            "cache_age_hours": round(age_hours, 1),
            "refresh_error": error_name or "runtime_deadline",
        }
    return {}, {
        "status": "unavailable",
        "provider_count": 0,
        "source": url,
        "error": error_name or "runtime_deadline",
        "cache_age_hours": round(age_hours, 1) if age_hours is not None else None,
    }


def _public_ips_for_node(
    node: ProxyNode,
    endpoint_info: dict[str, dict[str, Any]],
) -> list[str]:
    info = endpoint_info.get(node.host, {})
    values = [
        *(info.get("allowed_ips") or []),
        *(info.get("resolved_ips") or []),
        node.endpoint_ip,
    ]
    result: list[str] = []
    seen: set[str] = set()
    for raw in values:
        value = str(raw or "").strip().split("%", 1)[0]
        if not value or value in seen:
            continue
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if address.is_global:
            seen.add(address.compressed)
            result.append(address.compressed)
    return result


def apply_asn_priority(
    nodes: list[ProxyNode],
    endpoint_info: dict[str, dict[str, Any]],
    config: dict[str, Any],
    cache_path: Path,
    deadline: float | None = None,
) -> dict[str, Any]:
    """Stable-sort listed-ASN nodes first. This stage never filters nodes."""
    if not bool(config.get("enabled", False)):
        return {
            "status": "disabled", "provider_count": 0, "priority_nodes": 0,
            "other_known_nodes": 0, "unknown_nodes": len(nodes), "nodes_removed": 0,
        }

    cache = _read_cache(cache_path)
    providers, feed_info = load_asn_provider_list(config, cache, deadline)
    if not providers:
        return {
            "status": "unavailable", "provider_count": 0, "priority_nodes": 0,
            "other_known_nodes": 0, "unknown_nodes": len(nodes),
            "feed": feed_info, "nodes_removed": 0,
        }

    node_ips = {id(node): _public_ips_for_node(node, endpoint_info) for node in nodes}
    unique_ips = list(dict.fromkeys(ip for values in node_ips.values() for ip in values))
    ip_cache = cache.get("ip_asn") or {}
    ttl_hours = max(1.0, float(config.get("lookup_cache_hours", 24)))
    negative_ttl_minutes = max(1.0, float(config.get("negative_cache_minutes", 15)))
    now = time.time()
    results: dict[str, dict[str, Any] | None] = {}
    pending: list[str] = []
    cache_hits = 0

    for ip in unique_ips:
        cached = ip_cache.get(ip)
        checked_at = float((cached or {}).get("checked_at") or 0)
        record = (cached or {}).get("result")
        ttl = ttl_hours * 3600 if isinstance(record, dict) else negative_ttl_minutes * 60
        if cached is not None and checked_at and (now - checked_at) <= ttl:
            results[ip] = record if isinstance(record, dict) else None
            cache_hits += 1
        else:
            pending.append(ip)

    max_unique_ips = max(1, int(config.get("max_unique_ips", 512)))
    capped_ips = max(0, len(pending) - max_unique_ips)
    lookup_ips = pending[:max_unique_ips]
    timeout_seconds = max(0.25, float(config.get("lookup_timeout_seconds", 1.8)))
    workers = max(1, min(int(config.get("lookup_workers", 24)), 48))
    lookup_failures = 0

    def lookup_one(ip: str) -> dict[str, Any] | None:
        timeout = timeout_seconds
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0.25:
                return None
            timeout = min(timeout, remaining)
        return _lookup_cymru_dns(ip, timeout)

    with ThreadPoolExecutor(max_workers=min(workers, max(1, len(lookup_ips)))) as pool:
        futures = {pool.submit(lookup_one, ip): ip for ip in lookup_ips}
        for future in as_completed(futures):
            ip = futures[future]
            try:
                result = future.result()
            except Exception:
                result = None
            if result is None:
                lookup_failures += 1
            results[ip] = result

    checked_at = time.time()
    updated_cache = dict(ip_cache)
    for ip in lookup_ips:
        updated_cache[ip] = {"checked_at": checked_at, "result": results.get(ip)}
    if len(updated_cache) > MAX_CACHE_ENTRIES:
        newest = sorted(
            updated_cache.items(),
            key=lambda item: float((item[1] or {}).get("checked_at") or 0),
            reverse=True,
        )[:MAX_CACHE_ENTRIES]
        updated_cache = dict(newest)
    cache["ip_asn"] = updated_cache

    priority_counts: dict[int, int] = {}
    priority_nodes = other_known_nodes = unknown_nodes = 0
    for node in nodes:
        candidates = [
            (ip, results[ip])
            for ip in node_ips.get(id(node), [])
            if ip in results and isinstance(results[ip], dict)
        ]
        expanded = [
            (ip, origin)
            for ip, record in candidates
            for origin in (
                record.get("origins")
                if isinstance(record.get("origins"), list) and record.get("origins")
                else [record]
            )
            if isinstance(origin, dict) and origin.get("asn") is not None
        ]
        preferred = next(
            ((ip, origin) for ip, origin in expanded if int(origin.get("asn") or 0) in providers),
            None,
        )
        selected = preferred or (expanded[0] if expanded else None)
        node.asn = int(selected[1]["asn"]) if selected else None
        node.asn_prefix = str(selected[1].get("prefix") or "") if selected else ""
        node.asn_priority = bool(preferred)
        node.asn_name = providers.get(node.asn, "") if preferred and node.asn is not None else ""
        if preferred:
            priority_nodes += 1
            priority_counts[node.asn] = priority_counts.get(node.asn, 0) + 1
        elif selected:
            other_known_nodes += 1
        else:
            unknown_nodes += 1

    nodes.sort(key=lambda node: not node.asn_priority)

    try:
        _write_cache(cache_path, cache)
        cache_write_status = "ok"
    except OSError:
        cache_write_status = "failed"

    mapped_ips = sum(1 for value in results.values() if isinstance(value, dict))
    provider_rows = [
        {"asn": asn, "provider": providers.get(asn, ""), "nodes": count}
        for asn, count in sorted(priority_counts.items(), key=lambda item: (-item[1], item[0]))
    ]
    return {
        "status": "ok" if mapped_ips else "lookup_unavailable",
        "feed": feed_info,
        "provider_count": len(providers),
        "unique_public_ips": len(unique_ips),
        "lookup_attempts": len(lookup_ips),
        "lookup_cache_hits": cache_hits,
        "mapped_ips": mapped_ips,
        "lookup_failures": lookup_failures,
        "lookup_cap": max_unique_ips,
        "lookup_cap_skipped_ips": capped_ips,
        "priority_nodes": priority_nodes,
        "other_known_nodes": other_known_nodes,
        "unknown_nodes": unknown_nodes,
        "nodes_removed": 0,
        "ordering": "listed_asn_first_stable",
        "priority_asn_counts": provider_rows,
        "cache_write": cache_write_status,
    }
