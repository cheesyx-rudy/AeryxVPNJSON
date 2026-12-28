"""Build one Happ-compatible Xray JSON-array subscription.

The published AeryxVPN.json is one JSON array. Every array element is one
visible Happ profile (one country, plus a global Auto profile), and every
profile contains all compatible nodes for its scope with Xray burstObservatory +
leastPing balancing. The metadata and build report are non-importable sidecars.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import shutil
import tempfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

from .adapters import _xray_outbound_to_uri, expand_xray_outbound_to_flat
from .geolocation import Country, CountryResolver, RUSSIAN_COUNTRY_NAMES, country_from_label, flag_for_code
from .xray_builder import (
    build_xray_json_profile,
    outbound_dependency_tags,
    uri_to_xray_outbound,
    validate_xray_profile_outbound_dependencies,
)

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INPUT = ROOT / "output" / "engine" / "parsed_proxies.json"
DEFAULT_CONFIG = ROOT / "config" / "settings.yaml"
DEFAULT_OUTPUT = ROOT / "output" / "publish"

_XRAY_CONTROL_PROTOCOLS = {
    "freedom", "blackhole", "dns", "loopback", "api", "observatory",
    "balancer", "selector", "direct", "mixed", "fragment", "leastload",
    "leastping",
}


def _source_profile_outbound_counts(
    profiles: list[dict[str, Any]],
) -> tuple[int, int]:
    """Count all preserved outbounds and the remote proxy outbounds among them."""
    outbound_count = 0
    proxy_outbound_count = 0
    for profile in profiles:
        outbounds = profile.get("outbounds", [])
        if not isinstance(outbounds, list):
            continue
        for outbound in outbounds:
            if not isinstance(outbound, dict):
                continue
            outbound_count += 1
            protocol = str(outbound.get("protocol") or "").lower()
            if not protocol or protocol in _XRAY_CONTROL_PROTOCOLS:
                continue
            if protocol == "socks":
                settings = outbound.get("settings")
                if isinstance(settings, dict) and not (
                    settings.get("servers")
                    or (settings.get("address") and settings.get("port"))
                ):
                    continue
            proxy_outbound_count += 1
    return outbound_count, proxy_outbound_count


def _source_outbound_identity(outbound: dict[str, Any]) -> tuple[str, ...]:
    """Identify a single remote endpoint/user across legacy and flat Xray layouts."""
    settings = outbound.get("settings")
    if not isinstance(settings, dict):
        return ()
    protocol = str(outbound.get("protocol") or "").lower()
    fields = (
        "address", "port", "id", "password", "method",
        "user", "pass", "flow", "version", "auth",
    )
    values = [protocol]
    for key in fields:
        value = settings.get(key)
        values.append("" if value is None else json.dumps(value, ensure_ascii=False, sort_keys=True))
    return tuple(values)


def _source_outbound_signature(outbound: dict[str, Any]) -> str:
    """Compare complete expanded outbounds while ignoring their source-local tag."""
    value = copy.deepcopy(outbound)
    value.pop("tag", None)
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _find_source_profile_for_outbound(
    record: dict[str, Any],
    outbound: dict[str, Any],
    profiles: list[dict[str, Any]],
) -> dict[str, Any] | None:
    """Match a parsed node to its source profile without confusing same-server endpoints."""
    identity = _source_outbound_identity(outbound)
    if not identity:
        return None
    signature = _source_outbound_signature(outbound)

    source_name = str(record.get("name") or "").strip()
    named_candidates = [
        profile for profile in profiles
        if source_name and str(profile.get("remarks") or profile.get("name") or "").strip() == source_name
    ]

    def find_matches(candidates: list[dict[str, Any]], *, exact: bool) -> list[dict[str, Any]]:
        matches: list[dict[str, Any]] = []
        for profile in candidates:
            source_outbounds = profile.get("outbounds")
            if not isinstance(source_outbounds, list):
                continue
            matched = False
            for source_item in source_outbounds:
                if not isinstance(source_item, dict):
                    continue
                try:
                    flattened = expand_xray_outbound_to_flat(source_item)
                except (TypeError, ValueError, KeyError):
                    continue
                for item in flattened:
                    if exact:
                        matched = _source_outbound_signature(item) == signature
                    else:
                        matched = _source_outbound_identity(item) == identity
                    if matched:
                        break
                if matched:
                    break
            if matched:
                matches.append(profile)
        return matches

    # A full match includes stream settings and proxy-chain fields. Prefer it so
    # identical server credentials in separate source profiles cannot cross-wire.
    exact_matches = find_matches(named_candidates, exact=True) if named_candidates else []
    if not exact_matches:
        exact_matches = find_matches(profiles, exact=True)
    if len(exact_matches) == 1:
        return exact_matches[0]
    if len(exact_matches) > 1:
        return None

    # Compatibility fallback for legacy transformations that alter harmless fields.
    # Only use the weaker endpoint identity when it points to one unambiguous profile.
    identity_candidates = find_matches(named_candidates or profiles, exact=False)
    if len(identity_candidates) == 1:
        return identity_candidates[0]
    return None


class SourceProfileDependencyError(ValueError):
    """A source proxy requires an auxiliary outbound that cannot be resolved safely."""


def _source_profile_dependencies(
    record: dict[str, Any],
    outbound: dict[str, Any],
    profiles: list[dict[str, Any]],
    template_tags: set[str],
) -> list[dict[str, Any]]:
    """Copy the exact source outbounds required by dialer/proxy references."""
    pending = list(outbound_dependency_tags(outbound))
    if not pending:
        return []

    profile = _find_source_profile_for_outbound(record, outbound, profiles)
    if profile is None:
        raise SourceProfileDependencyError(
            "A complete source Xray profile could not be matched to a proxy "
            "that references auxiliary outbounds."
        )

    source_outbounds = profile.get("outbounds")
    if not isinstance(source_outbounds, list):
        raise SourceProfileDependencyError("A matched source Xray profile has no outbounds array")
    by_tag: dict[str, dict[str, Any]] = {}
    for item in source_outbounds:
        if not isinstance(item, dict) or not item.get("tag"):
            continue
        tag = str(item["tag"])
        if tag in by_tag:
            raise SourceProfileDependencyError(
                f"Source profile {profile.get('remarks')!r} contains duplicate outbound tag {tag!r}"
            )
        by_tag[tag] = item

    dependencies: list[dict[str, Any]] = []
    visited: set[str] = set()
    while pending:
        tag = pending.pop(0)
        if tag in visited:
            continue
        visited.add(tag)
        dependency = by_tag.get(tag)
        if dependency is None:
            if tag in template_tags:
                continue
            raise SourceProfileDependencyError(
                f"Source profile {profile.get('remarks')!r} references missing "
                f"outbound dependency {tag!r}."
            )
        dependencies.append(copy.deepcopy(dependency))
        pending.extend(outbound_dependency_tags(dependency))
    return dependencies


def _load_config(path: Path) -> dict[str, Any]:
    obj = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
    if not isinstance(obj, dict):
        raise ValueError("settings.yaml must contain a JSON/YAML object")
    return obj


def _label_candidates(node: dict[str, Any]) -> list[str]:
    values = [str(node.get("name") or ""), str(node.get("source_name") or ""), str(node.get("source") or "")]
    uri = str(node.get("uri") or "")
    try:
        fragment = urlsplit(uri).fragment
        if fragment:
            values.insert(0, unquote(fragment))
    except Exception:
        pass
    return [v for v in values if v]


def _get_country(node: dict[str, Any], resolver: CountryResolver | None = None) -> Country | None:
    """Resolve country by public endpoint IP first; use explicit labels/TLD only as fallback."""
    uri = str(node.get("uri") or "")
    try:
        host = str(node.get("host") or urlsplit(uri).hostname or "")
    except Exception:
        host = str(node.get("host") or "")
    ips: list[str] = []
    for key in ("endpoint_ip", "resolved_ip", "resolved_ips", "allowed_ips"):
        value = node.get(key)
        if isinstance(value, (list, tuple, set)):
            ips.extend(str(item) for item in value if item)
        elif value:
            ips.append(str(value))
    labels = _label_candidates(node)
    if resolver is not None:
        country = resolver.resolve(ips, labels, host)
        if country:
            return country
    for label in labels:
        country = country_from_label(label, method="parser_label")
        if country:
            return country
    return None


def _write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _country_sort(code: str) -> tuple[bool, str]:
    return (code != "EU", code)



def _country_profile_name(country: Country) -> str:
    # The provided working Happ profiles use Russian labels; unknown names keep their source label.
    label = RUSSIAN_COUNTRY_NAMES.get(country.name, country.name)
    return f"{flag_for_code(country.code)} {label}"


_LTE_NAME_PATTERN = re.compile(
    r"(?<!\w)(?:бс|bs)(?!\w)|"
    r"бел(?:ый|ые|ых|ого|ому|ыми|ым|ую)?[\s._-]*списк\w*|"
    r"обход[\s._/-]*(?:бс|bs|бел(?:ый|ые|ых|ого|ому|ыми|ым|ую)?[\s._-]*списк\w*)|"
    r"(?<!\w)white[\s_-]*lists?(?!\w)|(?<!\w)whitelist(?:s)?(?!\w)|"
    r"(?<!\w)allowlist(?:s)?(?!\w)|(?<!\w)bypass(?:ing)?(?!\w)|"
    r"(?<!\w)(?:lte|4g|5g)(?!\w)|"
    r"(?<!\w)(?:mobile|cellular)[\s_-]+(?:internet|network|data)(?!\w)|"
    r"(?<!\w)anti[\s_-]*block(?:ing)?(?!\w)|"
    r"анти[\s._/-]*блок(?:иров\w*)?|"
    r"обход[\s._/-]*(?:блокиров\w*|dpi)|"
    r"(?<!\w)dpi[\s._/-]*обход\w*(?!\w)|"
    r"мобильн\w*[\s._/-]+(?:интернет|сет\w*|доступ|связ\w*)",
    re.IGNORECASE,
)


def _has_lte_label(*values: Any) -> bool:
    """Recognize whitelist/bypass and mobile-network labels that should be marked LTE."""
    return any(
        _LTE_NAME_PATTERN.search(str(value))
        for value in values
        if value is not None and str(value).strip()
    )


def _profile_source_records(
    profile: dict[str, Any],
    all_records: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Find parsed nodes represented by a complete source profile's outbounds."""
    identities: set[tuple[str, ...]] = set()
    source_outbounds = profile.get("outbounds")
    if isinstance(source_outbounds, list):
        for source_item in source_outbounds:
            if not isinstance(source_item, dict):
                continue
            try:
                flattened = expand_xray_outbound_to_flat(source_item)
            except (TypeError, ValueError, KeyError):
                continue
            identities.update(
                identity for item in flattened
                if (identity := _source_outbound_identity(item))
            )
    if not identities:
        return []
    return [
        record for record in all_records
        if _source_outbound_identity(record.get("xray") or {}) in identities
    ]


def _profile_has_lte_label(
    profile: dict[str, Any],
    matched_records: list[dict[str, Any]],
) -> bool:
    labels: list[str] = []
    for key in ("remarks", "name", "title", "profileName", "profile_name"):
        value = profile.get(key)
        if value:
            labels.append(str(value))
    for outbound in profile.get("outbounds", []) or []:
        if not isinstance(outbound, dict):
            continue
        for key in ("tag", "name", "remarks", "remark", "title"):
            value = outbound.get(key)
            if value:
                labels.append(str(value))
    return _has_lte_label(*labels) or any(
        bool(record.get("is_lte")) for record in matched_records
    )


def _profile_location_name(
    profile: dict[str, Any],
    matched_records: list[dict[str, Any]],
    countries: dict[str, Country],
) -> str:
    """Prefer an explicit country in the source JSON name; preserve its LTE marker."""
    country = None
    # The source profile's own name is authoritative. A profile can contain
    # endpoints in several countries while its original JSON remarks still
    # intentionally identify the country/region the provider assigned it.
    for key in ("remarks", "name", "title", "profileName", "profile_name"):
        label = str(profile.get(key) or "").strip()
        if label:
            country = country_from_label(label, method="parser_label")
            if country:
                break

    # Some feeds put the country only in outbound names/tags, not at profile level.
    if country is None:
        for outbound in profile.get("outbounds", []) or []:
            if not isinstance(outbound, dict):
                continue
            for key in ("name", "remarks", "remark", "title", "tag"):
                label = str(outbound.get(key) or "").strip()
                if label:
                    country = country_from_label(label, method="parser_label")
                    if country:
                        break
            if country:
                break

    # If the source supplied no country label, fall back to parsed endpoint geography.
    if country is not None:
        base_name = _country_profile_name(country)
    else:
        codes = {
            str(record.get("country") or "").upper()
            for record in matched_records
            if record.get("country")
        }
        if len(codes) == 1:
            code = next(iter(codes))
            country = countries.get(code)
            base_name = _country_profile_name(country) if country else "🌐 Неизвестная локация"
        elif len(codes) > 1:
            base_name = "🌐 Разные локации"
        else:
            base_name = "🌐 Неизвестная локация"

    if _profile_has_lte_label(profile, matched_records):
        return f"{base_name} • LTE"
    return base_name


def _record_has_lte_label(
    record: dict[str, Any],
    outbound: dict[str, Any],
    source_profiles: list[dict[str, Any]],
) -> bool:
    labels = _label_candidates(record)
    for key in ("remarks", "tag", "profile_name", "title"):
        value = record.get(key)
        if value:
            labels.append(str(value))
    if _has_lte_label(*labels):
        return True

    if not bool(record.get("passthrough_xray_profile")):
        return False
    profile = _find_source_profile_for_outbound(record, outbound, source_profiles)
    if profile is None:
        return False
    if _profile_has_lte_label(profile, []):
        return True

    identity = _source_outbound_identity(outbound)
    for source_item in profile.get("outbounds", []) or []:
        if not isinstance(source_item, dict):
            continue
        try:
            flattened = expand_xray_outbound_to_flat(source_item)
        except (TypeError, ValueError, KeyError):
            continue
        if any(_source_outbound_identity(item) == identity for item in flattened):
            if _has_lte_label(
                source_item.get("tag"),
                source_item.get("name"),
                source_item.get("remarks"),
                source_item.get("remark"),
                source_item.get("title"),
            ):
                return True
    return False


def _build_profiles(
    grouped: dict[str, list[dict[str, Any]]],
    countries: dict[str, Country],
    settings: dict[str, Any],
    source_profiles: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    xcfg = settings.get("xray_json", {}) or {}
    burst_observatory = xcfg.get("burst_observatory", {}) or {}
    socks_port = int(xcfg.get("inbound_socks_port", 10808))
    if not isinstance(burst_observatory, dict):
        raise ValueError("json_subscription.xray_json.burst_observatory must be an object")

    source_profiles = source_profiles or []
    all_records = [
        record for country_records in grouped.values() for record in country_records
    ]
    ordered_groups = sorted(
        grouped.items(),
        key=lambda item: (-len(item[1]), _country_sort(item[0])),
    )

    country_profile_rows: list[dict[str, Any]] = []
    for code, country_records in ordered_groups:
        country = countries[code]
        if not country_records:
            continue
        name = _country_profile_name(country)
        country_profile_rows.append({
            "code": code,
            "name": country.name,
            "flag": flag_for_code(code),
            "profile_name": name,
            "node_count": len(country_records),
            "core_validation_policy": "disabled",
            "core_validation_required": False,
            "core_bypassed_node_count": len(country_records),
            "core_validated_node_count": 0,
            "core_bypassed_nodes_first": False,
            "balancer_tag": "balancer",
            "balancing": "burstObservatory+leastPing",
        })

    # One global Auto profile contains every extracted compatible node.
    profiles: list[dict[str, Any]] = []
    if all_records:
        auto_name = str(xcfg.get("auto_profile_name", "🇪🇺 Автовыбор"))
        profiles.append(build_xray_json_profile(auto_name, all_records, burst_observatory, socks_port))

    # Keep complete source profiles as individual location profiles. Their original
    # Xray fields, inbounds, DNS, routing and auxiliary outbounds remain untouched;
    # only the visible profile name is normalized to its resolved location.
    covered_record_ids: set[int] = set()
    for source_profile in source_profiles:
        matched_records = _profile_source_records(source_profile, all_records)
        covered_record_ids.update(id(record) for record in matched_records)
        normalized_profile = copy.deepcopy(source_profile)
        normalized_profile["remarks"] = _profile_location_name(
            normalized_profile, matched_records, countries
        )
        profiles.append(normalized_profile)

    # URI-only nodes (or parsed nodes not represented in a full source profile)
    # still need location profiles. Split LTE-marked and regular nodes so one
    # marked config does not incorrectly label every config in that country.
    fallback_groups: dict[tuple[str, bool], list[dict[str, Any]]] = defaultdict(list)
    for code, country_records in ordered_groups:
        for record in country_records:
            if id(record) not in covered_record_ids:
                fallback_groups[(code, bool(record.get("is_lte")))].append(record)

    ordered_fallback_groups = sorted(
        fallback_groups.items(),
        key=lambda item: (-len(item[1]), _country_sort(item[0][0]), item[0][1]),
    )
    for (code, is_lte), records in ordered_fallback_groups:
        if not records:
            continue
        name = _country_profile_name(countries[code])
        if is_lte:
            name = f"{name} • LTE"
        profiles.append(
            build_xray_json_profile(name, records, burst_observatory, socks_port)
        )

    return profiles, country_profile_rows


def _build_country_outputs_in_place(
    input_path: Path = DEFAULT_INPUT,
    output_dir: Path = DEFAULT_OUTPUT,
    config_path: Path = DEFAULT_CONFIG,
    repository: str = "",
    branch: str = "main",
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """Build one Xray JSON array and metadata/report sidecars in a staging directory."""
    cfg = _load_config(config_path)
    jcfg = cfg.get("json_subscription", {}) or {}
    outcfg = jcfg.get("output", {}) or {}
    xcfg = jcfg.get("xray_json", {}) or {}
    if not bool(xcfg.get("enabled", True)):
        raise ValueError("Xray JSON array output must be enabled")
    burst_cfg = xcfg.get("burst_observatory", {}) or {}
    raw = json.loads(input_path.read_text(encoding="utf-8-sig"))
    if not isinstance(raw, list):
        raise ValueError("parsed_proxies.json must contain a list")
    source_profiles_path = input_path.with_name("source_profiles.json")
    source_profile_records = (
        json.loads(source_profiles_path.read_text(encoding="utf-8-sig"))
        if source_profiles_path.exists()
        else []
    )
    if not isinstance(source_profile_records, list):
        raise ValueError("source_profiles.json must contain a list")
    all_source_profiles: list[dict[str, Any]] = []
    preserved_source_profiles: list[dict[str, Any]] = []
    invalid_source_profile_count = 0
    for profile_record in source_profile_records:
        if not isinstance(profile_record, dict) or not isinstance(profile_record.get("profile"), dict):
            raise ValueError("source_profiles.json contains an invalid profile record")
        source_profile = copy.deepcopy(profile_record["profile"])
        all_source_profiles.append(source_profile)
        try:
            validate_xray_profile_outbound_dependencies(source_profile)
        except ValueError:
            # Do not publish a full source profile that is already structurally broken.
            # Its independently shareable proxy records can still be emitted below.
            invalid_source_profile_count += 1
        else:
            preserved_source_profiles.append(copy.deepcopy(source_profile))

    location_cfg = cfg.get("location", {}) or {}
    db_path_raw = str(location_cfg.get("database_path", "output/dbip-country-lite.mmdb"))
    db_path = Path(db_path_raw)
    if not db_path.is_absolute():
        db_path = ROOT / db_path
    resolver = CountryResolver(db_path)

    resolved: dict[str, Country] = {}
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    conversion_failures = 0
    conversion_failure_reasons: dict[str, int] = {}
    xray_omitted_protocols: dict[str, int] = {}
    xhttp_extra_omitted_count = 0
    xhttp_extra_omission_reasons: dict[str, int] = {}
    source_dependency_omitted_config_count = 0
    try:
        template_document = json.loads(
            (ROOT / "config" / "xray-profile-template.json").read_text(encoding="utf-8-sig")
        )
        template_tags = {
            str(item.get("tag"))
            for item in template_document.get("outbounds", [])
            if isinstance(item, dict) and item.get("tag")
        }
    except (OSError, ValueError, AttributeError):
        template_tags = set()

    try:
        for index, obj in enumerate(raw, start=1):
            if not isinstance(obj, dict):
                raise ValueError(f"Input record {index} is not an object; refusing to publish a partial subscription")
            uri = str(obj.get("uri") or "").strip()
            source_outbound = obj.get("xray_outbound")
            # Index shareable outbounds from complete source profiles too. The
            # original profile is appended below unchanged; these generated entries
            # make its proxy nodes available in country profiles and global Auto.
            record_xhttp_diagnostics: list[dict[str, str]] = []
            try:
                if isinstance(source_outbound, dict):
                    outbound_items = expand_xray_outbound_to_flat(source_outbound)
                else:
                    if not uri:
                        raise ValueError("input record has no share URI or raw Xray outbound")
                    outbound_items = [uri_to_xray_outbound(uri, diagnostics=record_xhttp_diagnostics)]
                if not outbound_items:
                    raise ValueError("xray_adapter_returned_no_outbound")
            except ValueError as exc:
                reason_text = str(exc)
                if reason_text.startswith("xray_protocol_unsupported:"):
                    protocol = str(obj.get("scheme") or uri.partition(":")[0] or "unknown").lower()
                    xray_omitted_protocols[protocol] = xray_omitted_protocols.get(protocol, 0) + 1
                    continue
                if reason_text == "REALITY public key (pbk) missing":
                    # This URI cannot work as REALITY without its public key. Do not
                    # invent a key or silently downgrade it to TLS; skip this one
                    # malformed source entry and keep publishing independent nodes.
                    conversion_failures += 1
                    reason_code = "reality_public_key_missing"
                    conversion_failure_reasons[reason_code] = (
                        conversion_failure_reasons.get(reason_code, 0) + 1
                    )
                    continue
                conversion_failures += 1
                reason = f"{type(exc).__name__}: {reason_text[:180]}"
                context: list[str] = []
                try:
                    parsed_uri = urlsplit(uri)
                    if parsed_uri.scheme:
                        context.append(f"scheme={parsed_uri.scheme.lower()}")
                    if parsed_uri.hostname:
                        context.append(f"host={parsed_uri.hostname}")
                    extra_values = parse_qs(parsed_uri.query, keep_blank_values=True).get("extra", [])
                    if extra_values:
                        candidate = extra_values[0]
                        decoded_depth = None
                        for depth in range(5):
                            try:
                                parsed_extra = json.loads(candidate)
                            except (TypeError, ValueError):
                                parsed_extra = None
                            if isinstance(parsed_extra, dict):
                                decoded_depth = depth
                                break
                            decoded = unquote(candidate)
                            if decoded == candidate:
                                break
                            candidate = decoded
                        context.append(
                            f"xhttp_extra_length={len(extra_values[0])},"
                            f"json_decode_depth={decoded_depth if decoded_depth is not None else 'invalid'}"
                        )
                except (TypeError, ValueError):
                    pass
                source_value = str(obj.get("source") or obj.get("source_url") or "")
                try:
                    source_domain = urlsplit(source_value).hostname
                except ValueError:
                    source_domain = None
                if source_domain:
                    context.append(f"source={source_domain}")
                label = str(obj.get("name") or obj.get("source_name") or "").replace("\\n", " ").strip()
                if label:
                    context.append(f"label={label[:80]}")
                context_suffix = f" [{'; '.join(context)}]" if context else ""
                raise ValueError(
                    f"Input record {index} cannot be represented as an Xray outbound ({reason})"
                    f"{context_suffix}; the previous subscription remains untouched."
                ) from exc
            except Exception as exc:
                conversion_failures += 1
                reason = f"{type(exc).__name__}: {str(exc)[:180]}"
                raise ValueError(
                    f"Input record {index} cannot be represented as an Xray outbound ({reason}); "
                    "the previous subscription remains untouched."
                ) from exc

            for diagnostic in record_xhttp_diagnostics:
                xhttp_extra_omitted_count += 1
                reason_code = str(diagnostic.get("reason") or "unknown")
                xhttp_extra_omission_reasons[reason_code] = (
                    xhttp_extra_omission_reasons.get(reason_code, 0) + 1
                )

            for outbound_index, outbound in enumerate(outbound_items, start=1):
                if not isinstance(outbound, dict) or not outbound.get("protocol"):
                    conversion_failures += 1
                    raise ValueError(
                        f"Input record {index}, endpoint {outbound_index} did not produce a valid Xray outbound; "
                        "previous subscription remains untouched."
                    )

                # URI-origin records already carry the exact input URI. Only raw
                # Xray JSON needs a derived URI for country-label resolution.
                output_uri = (
                    _xray_outbound_to_uri(outbound)
                    if isinstance(source_outbound, dict)
                    else uri
                )
                if not output_uri:
                    conversion_failures += 1
                    raise ValueError(
                        f"Input record {index}, endpoint {outbound_index} cannot be represented for indexing; "
                        "previous subscription remains untouched."
                    )

                country_record = dict(obj)
                country_record["uri"] = output_uri
                country = _get_country(country_record, resolver)
                if country is None:
                    # Country is presentation metadata, not a reason to discard a node.
                    country = Country("EU", "Europe", "fallback_unknown")
                code = country.code.upper()
                resolved[code] = country

                # A complete source profile may have auxiliary outbounds such as
                # freedom/fragment. Carry the exact definitions into the generated
                # Auto/country wrappers; xray_builder deduplicates identical ones and
                # rewrites references when source profiles use different definitions.
                try:
                    dependencies = (
                        _source_profile_dependencies(
                            obj,
                            outbound,
                            all_source_profiles,
                            template_tags,
                        )
                        if outbound_dependency_tags(outbound)
                        else []
                    )
                except SourceProfileDependencyError:
                    # This individual outbound cannot be represented without changing
                    # its proxy chain. Skip it, but keep building every independent node.
                    source_dependency_omitted_config_count += 1
                    continue

                grouped[code].append({
                    "uri": output_uri,
                    "xray": copy.deepcopy(outbound),
                    "dependent_outbounds": dependencies,
                    "country": code,
                    "is_lte": _record_has_lte_label(obj, outbound, all_source_profiles),
                    "core_bypassed": True,
                    "preserve_source_fields": isinstance(source_outbound, dict),
                })
    finally:
        resolver.close()

    if grouped:
        profiles, country_profile_rows = _build_profiles(
            grouped, resolved, jcfg, preserved_source_profiles
        )
    elif preserved_source_profiles:
        # Keep a complete source profile even when no shareable Xray node could be
        # extracted from it. Without extracted nodes there is no honest Auto profile
        # or geolocation to synthesize.
        profiles, country_profile_rows = copy.deepcopy(preserved_source_profiles), []
    else:
        raise ValueError(
            "No Xray-compatible configurations or complete source Xray profiles were extracted; "
            "previous files were not touched."
        )

    # Source profiles are placed immediately after the single global Auto profile
    # when parsed nodes exist; otherwise they remain the only available profiles.
    source_profile_start_index = 2 if grouped else 1
    preserved_source_profile_indices = list(
        range(
            source_profile_start_index,
            source_profile_start_index + len(preserved_source_profiles),
        )
    )
    # A generated proxy must never retain a dangling dialerProxy/proxySettings
    # reference. Validate generated and normalized source profiles before
    # writing the publication candidate.
    for profile_index, profile in enumerate(profiles, start=1):
        try:
            validate_xray_profile_outbound_dependencies(profile)
        except ValueError as exc:
            remarks = str(profile.get("remarks") or f"profile-{profile_index}")
            raise ValueError(
                f"Happ profile {remarks!r} contains an unresolved outbound dependency: {exc}; "
                "previous subscriptions remain untouched."
            ) from exc
    total_nodes = sum(row["node_count"] for row in country_profile_rows)
    preserved_source_outbound_count, preserved_source_proxy_outbound_count = (
        _source_profile_outbound_counts(preserved_source_profiles)
    )
    total_proxy_config_count = total_nodes + preserved_source_proxy_outbound_count
    country_summaries = [
        {
            "code": row["code"],
            "name": row["name"],
            "flag": row["flag"],
            "profile_name": row["profile_name"],
            "profile_names": [row["profile_name"]],
            "node_count": row["node_count"],
            "core_validated_node_count": row["core_validated_node_count"],
            "core_bypassed_node_count": row["core_bypassed_node_count"],
        }
        for row in country_profile_rows
    ]
    country_summaries.sort(
        key=lambda row: (-row["node_count"], _country_sort(row["code"])),
    )
    outdir = Path(output_dir)
    outdir.mkdir(parents=True, exist_ok=True)
    subscription_name = str(outcfg.get("subscription_file", "AeryxVPN.json"))
    metadata_name = str(outcfg.get("metadata_file", "AeryxVPN.metadata.json"))
    subscription_path = outdir / subscription_name
    _write_json(subscription_path, profiles)
    profile_hash = hashlib.sha256(subscription_path.read_bytes()).hexdigest()

    tz_name = str(jcfg.get("timezone", "Europe/Berlin"))
    try:
        tz = ZoneInfo(tz_name)
    except ZoneInfoNotFoundError:
        tz = timezone.utc
        tz_name = "UTC"
    moment = generated_at or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    moment_utc = moment.astimezone(timezone.utc)
    updated_at = moment_utc.isoformat(timespec="seconds").replace("+00:00", "Z")
    updated_local = moment.astimezone(tz).strftime("%d.%m.%Y %H:%M")
    raw_url = f"https://raw.githubusercontent.com/{repository}/{branch or 'main'}/{subscription_name}" if repository else subscription_name
    burst_cfg = xcfg.get("burst_observatory", {}) or {}
    auto_profile_included = bool(grouped)
    balancing = {
        "engine": "Xray-core",
        "per_country": "burstObservatory+leastPing",
        "global_auto_profile": auto_profile_included,
        "connectivity": str(burst_cfg.get("connectivity", "https://browser.yandex.ru/generate_204")),
        "destination": str(burst_cfg.get("destination", "https://www.google.com")),
        "interval": str(burst_cfg.get("interval", "15s")),
        "sampling": int(burst_cfg.get("sampling", 4)),
        "timeout": str(burst_cfg.get("timeout", "2s")),
        "method": "client-side; each profile measures its own nodes",
    }
    metadata = {
        "schema_version": "1.1.0",
        "metadata": {
            "title": str(jcfg.get("title", "AeryxVPN")),
            "project": "AeryxVPN",
            "description": "Happ-совместимая JSON-подписка. Создаётся один общий профиль «Автовыбор», исходные профили сохраняются с названиями локаций. Проверки доступности туннелей не выполняются.",
            "format": "happ-xray-json-array",
            "subscription_file": subscription_name,
            "subscription_url": raw_url,
            "support_url": str(jcfg.get("support_url", "https://t.me/cheesyx")),
            "website_url": str(jcfg.get("website_url", "https://t.me/AeryxVPN")),
            "generated_at": updated_at,
            "updated_at_local": updated_local,
            "timezone": tz_name,
            "update_interval_hours": max(1, int(jcfg.get("update_interval_hours", 6))),
            "country_count": len(country_summaries),
            "country_profile_count": len(country_profile_rows),
            "validated_config_count": total_nodes,
            "xray_omitted_config_count": sum(xray_omitted_protocols.values()),
            "xray_omitted_protocol_counts": dict(sorted(xray_omitted_protocols.items())),
            "conversion_failures": conversion_failures,
            "conversion_failure_reasons": dict(sorted(conversion_failure_reasons.items())),
            "aeryx_core_validated_input_count": 0,
            "aeryx_core_bypassed_input_count": total_nodes,
            "core_validation_policy": "disabled",
            "profile_count": len(profiles),
            "auto_profile_included": auto_profile_included,
            "auto_profile_name": str(xcfg.get("auto_profile_name", "🇪🇺 Автовыбор")),
            "preserved_source_profile_count": len(preserved_source_profiles),
            "invalid_source_profile_count": invalid_source_profile_count,
            "source_dependency_omitted_config_count": source_dependency_omitted_config_count,
            "preserved_source_profile_indices": preserved_source_profile_indices,
            "preserved_source_outbound_count": preserved_source_outbound_count,
            "preserved_source_proxy_outbound_count": preserved_source_proxy_outbound_count,
            "total_proxy_config_count": total_proxy_config_count,
            "balancing": balancing,
            "profile_sha256": profile_hash,
            "countries": country_summaries,
            "country_profiles": country_profile_rows,
            "core_bypassed_nodes_first": False,
            "profile_template_revision": "1.5.2",
            "note": (
                "Metadata sidecar only. Import AeryxVPN.json; it is a JSON array with one global Auto profile and individual source profiles renamed by resolved location. "
                "Every representable Xray configuration is converted without tunnel, TCP, or DNS checks. "
                "VLESS REALITY links missing the mandatory public key are omitted and counted; no key is fabricated and no TLS downgrade is attempted. "
                "Protocols unavailable in Xray are counted separately here and remain in the Mihomo YAML output when supported by Mihomo. "
                "No Xray-core, TCP, DNS, or tunnel-availability checks are performed before publication. "
                "Complete source Xray profiles retain their original Xray fields, inbounds, DNS, routing and outbounds; only the visible remarks are normalized to the resolved location and receive an LTE marker when their profile/configuration names indicate whitelist bypass or mobile-network use. "
                "Their shareable outbounds are also included in the global Auto profile. URI-only configurations without a complete source profile are grouped by location. "
                "preserved_source_outbound_count includes every raw outbound in source profiles; preserved_source_proxy_outbound_count excludes Xray control/local outbounds. "
                "total_proxy_config_count combines the global Auto proxy occurrences with proxy outbounds in the individual source profiles; validated_config_count retains its legacy generated-input meaning. "
                "Structurally invalid source profiles are not preserved as standalone Happ entries; proxy nodes are retained individually only when their required outbound dependencies can be resolved without rewriting the chain. "
                "Routing is self-contained for generated profiles and does not require external GeoSite/GeoIP files."
            ),
        },
    }
    _write_json(outdir / metadata_name, metadata)
    report = {
        "status": "built",
        "generated_at": updated_at,
        "input_records": len(raw),
        "network_validation_enabled": False,
        "core_tunnel_validation_enabled": False,
        "published_config_count": total_nodes,
        "country_count": len(country_summaries),
        "country_profile_count": len(country_profile_rows),
        "profile_count": len(profiles),
        "preserved_source_profile_count": len(preserved_source_profiles),
        "invalid_source_profile_count": invalid_source_profile_count,
        "source_dependency_omitted_config_count": source_dependency_omitted_config_count,
        "preserved_source_profile_indices": preserved_source_profile_indices,
        "preserved_source_outbound_count": preserved_source_outbound_count,
        "preserved_source_proxy_outbound_count": preserved_source_proxy_outbound_count,
        "total_proxy_config_count": total_proxy_config_count,
        "countries": country_summaries,
        "country_profiles": country_profile_rows,
        "core_bypassed_nodes_first": False,
        "conversion_failures": conversion_failures,
        "conversion_failure_reasons": dict(sorted(conversion_failure_reasons.items())),
        "xhttp_extra_omitted_count": xhttp_extra_omitted_count,
        "xhttp_extra_omission_reasons": dict(sorted(xhttp_extra_omission_reasons.items())),
        "xray_omitted_config_count": sum(xray_omitted_protocols.values()),
        "xray_omitted_protocol_counts": dict(sorted(xray_omitted_protocols.items())),
        "xray_validation_required_after_build": False,
        "files_written": [subscription_name, metadata_name, "build-report.json"],
        "subscription_sha256": profile_hash,
        "balancing": balancing,
        "note": (
            "All representable Xray-compatible records were converted; no deduplication or network reachability checks were performed. "
            "VLESS REALITY links missing the mandatory public key are omitted and counted; no key is fabricated and no TLS downgrade is attempted. "
            "Non-Xray protocols are counted in xray_omitted_protocol_counts and are retained in the separate Mihomo YAML when supported. "
            "Complete source Xray profiles remain individual location entries; only their visible remarks are normalized. One global Auto profile contains the extracted compatible nodes. "
            "Source profiles with missing or duplicate outbound dependencies are excluded as standalone entries; individual proxy nodes that need unavailable dependencies are omitted rather than rewritten. "
            "Malformed optional XHTTP extra objects are omitted without removing their proxy nodes; omissions are counted in xhttp_extra_omitted_count. "
            "No configuration reachability or core validation is performed."
        ),
    }
    _write_json(outdir / "build-report.json", report)
    return report


def build_country_outputs(
    input_path: Path = DEFAULT_INPUT,
    output_dir: Path = DEFAULT_OUTPUT,
    config_path: Path = DEFAULT_CONFIG,
    repository: str = "",
    branch: str = "main",
    generated_at: datetime | None = None,
    xray_binary: str | Path | None = None,
) -> dict[str, Any]:
    """Build to a sibling staging directory and swap only after successful generation."""
    target = Path(output_dir)
    target.parent.mkdir(parents=True, exist_ok=True)
    backup = target.with_name(f".{target.name}.previous")
    if not target.exists() and backup.exists():
        backup.replace(target)
    elif target.exists() and backup.exists():
        shutil.rmtree(backup) if backup.is_dir() else backup.unlink()
    staging = Path(tempfile.mkdtemp(prefix=f".{target.name}.staging-", dir=target.parent))
    try:
        report = _build_country_outputs_in_place(
            input_path=input_path, output_dir=staging, config_path=config_path,
            repository=repository, branch=branch, generated_at=generated_at,
        )
        if backup.exists():
            shutil.rmtree(backup) if backup.is_dir() else backup.unlink()
        had_target = target.exists()
        if had_target:
            target.replace(backup)
        try:
            staging.replace(target)
        except Exception:
            if had_target and backup.exists() and not target.exists():
                backup.replace(target)
            raise
        if backup.exists():
            shutil.rmtree(backup) if backup.is_dir() else backup.unlink()
        return report
    except Exception:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description="Build one Happ-compatible AeryxVPN Xray JSON-array subscription")
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--repository", default="", help="GitHub owner/repo for raw subscription URL metadata")
    parser.add_argument("--branch", default="main")
    args = parser.parse_args()
    try:
        report = build_country_outputs(
            args.input, args.output, args.config, args.repository, args.branch,
        )
    except Exception as exc:
        print(json.dumps({"status": "safety_stop", "error_type": type(exc).__name__, "message": str(exc)}, ensure_ascii=False), flush=True)
        return 2
    print(json.dumps({k: report[k] for k in ("status", "published_config_count", "country_count", "profile_count", "invalid_source_profile_count", "source_dependency_omitted_config_count", "countries", "conversion_failures", "conversion_failure_reasons", "xhttp_extra_omitted_count", "xhttp_extra_omission_reasons", "files_written")}, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
