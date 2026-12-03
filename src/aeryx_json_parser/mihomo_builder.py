"""Build a complete Mihomo/Clash YAML subscription for FlClash."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import tempfile
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from aeryx_core import MihomoConfigBuilder, ShareURIAdapter

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INPUT = ROOT / "output" / "engine" / "parsed_proxies.json"
DEFAULT_CONFIG = ROOT / "config" / "settings.yaml"
DEFAULT_OUTPUT_DIR = ROOT / "output" / "publish"
LOCAL_BUILDER_PORT = 23000


def _load_yaml(path: Path) -> dict[str, Any]:
    value = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
    if not isinstance(value, dict):
        raise ValueError("settings.yaml must contain a YAML mapping")
    return value


def _unique_name(value: str, used: set[str]) -> str:
    base = " ".join(value.split()).strip()[:100] or "AeryxVPN node"
    if base in {"DIRECT", "REJECT", "PASS", "♻️ Авто", "🚀 Выбор сервера"}:
        base = f"Node | {base}"
    candidate = base
    suffix = 2
    while candidate in used:
        marker = f" ({suffix})"
        candidate = f"{base[:100 - len(marker)]}{marker}"
        suffix += 1
    used.add(candidate)
    return candidate


def build_document(
    records: list[dict[str, Any]],
    settings: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Convert only tunnel-validated records into one complete Mihomo config."""
    section = settings.get("mihomo_subscription", {}) or {}
    if not bool(section.get("enabled", True)):
        raise ValueError("Mihomo subscription generation is disabled")

    build_cfg = section.get("config", {}) or {}
    minimum = max(1, int(section.get("minimum_total_configs", 5)))
    adapter = ShareURIAdapter()
    builder = MihomoConfigBuilder()
    proxies: list[dict[str, Any]] = []
    used_names: set[str] = set()
    fingerprints: set[str] = set()
    skipped: Counter[str] = Counter()
    protocols: Counter[str] = Counter()
    validated_input = 0
    core_bypassed_input = 0

    for record in records:
        if not isinstance(record, dict):
            skipped["invalid_record"] += 1
            continue
        status = str(record.get("check_status") or "")
        core_bypassed = (
            status == "not_checked_core_bypassed"
            and record.get("core_validation_required") is False
        )
        if not status.startswith("proxy_ok") and not core_bypassed:
            skipped["not_tunnel_validated"] += 1
            continue
        if core_bypassed:
            core_bypassed_input += 1
        else:
            validated_input += 1

        uri = str(record.get("uri") or "").strip()
        if not uri:
            skipped["missing_uri"] += 1
            continue

        try:
            candidates = adapter.parse(uri, source_name="AeryxVPN")
            if not candidates:
                skipped["share_uri_parse_failed"] += 1
                continue

            for candidate in candidates:
                fingerprint = str(candidate.fingerprint)
                if fingerprint in fingerprints:
                    skipped["duplicate_node"] += 1
                    continue

                # Core owns protocol conversion. Only its Mihomo-compatible output
                # is reused; the isolated local listener/group shell is discarded.
                isolated = builder.build(candidate, LOCAL_BUILDER_PORT)
                isolated_proxies = isolated.get("proxies")
                if not isinstance(isolated_proxies, list) or len(isolated_proxies) != 1:
                    skipped["invalid_core_output"] += 1
                    continue

                proxy = dict(isolated_proxies[0])
                raw_name = (
                    str(record.get("name") or "").strip()
                    or str(candidate.label or "").strip()
                    or f"{candidate.protocol.value.upper()} "
                       f"{candidate.endpoint.host}:{candidate.endpoint.port}"
                )
                proxy["name"] = _unique_name(raw_name, used_names)
                proxies.append(proxy)
                fingerprints.add(fingerprint)
                protocols[str(proxy.get("type") or candidate.protocol.value)] += 1
        except Exception as exc:
            # Never include the raw share URI or credentials in build reports.
            skipped[type(exc).__name__] += 1

    if len(proxies) < minimum:
        raise ValueError(
            "Safety stop: only "
            f"{len(proxies)} Mihomo-compatible, tunnel-validated nodes; "
            f"minimum is {minimum}. The previous YAML subscription was not touched. "
            f"Skipped records: {dict(skipped)}"
        )

    node_names = [proxy["name"] for proxy in proxies]
    auto_name = str(build_cfg.get("auto_group_name", "♻️ Авто")).strip() or "♻️ Авто"
    selector_name = (
        str(build_cfg.get("selector_group_name", "🚀 Выбор сервера")).strip()
        or "🚀 Выбор сервера"
    )
    if auto_name == selector_name or auto_name in node_names or selector_name in node_names:
        raise ValueError(
            "Mihomo proxy-group names must be unique and separate from proxy names"
        )
    test_url = str(
        build_cfg.get("auto_test_url", "https://www.gstatic.com/generate_204")
    )
    interval = max(60, int(build_cfg.get("auto_test_interval_seconds", 300)))
    tolerance = max(0, int(build_cfg.get("auto_test_tolerance", 50)))

    document: dict[str, Any] = {
        "mixed-port": int(build_cfg.get("mixed_port", 7890)),
        "allow-lan": False,
        "bind-address": "127.0.0.1",
        "mode": "rule",
        "log-level": str(build_cfg.get("log_level", "warning")),
        "ipv6": bool(build_cfg.get("ipv6", False)),
        "unified-delay": True,
        "tcp-concurrent": True,
        "profile": {
            "store-selected": True,
        },
        "proxies": proxies,
        "proxy-groups": [
            {
                "name": auto_name,
                "type": "url-test",
                "url": test_url,
                "interval": interval,
                "tolerance": tolerance,
                "proxies": node_names,
            },
            {
                "name": selector_name,
                "type": "select",
                "proxies": [auto_name, *node_names, "DIRECT"],
            },
        ],
        "rules": [f"MATCH,{selector_name}"],
    }

    report = {
        "status": "built",
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds").replace(
            "+00:00", "Z"
        ),
        "input_records": len(records),
        "tunnel_validated_input_records": validated_input,
        "core_bypassed_input_records": core_bypassed_input,
        "published_config_count": len(proxies),
        "protocol_counts": dict(sorted(protocols.items())),
        "skipped_counts": dict(sorted(skipped.items())),
        "subscription_sha256": "",
        "note": (
            "Complete Mihomo/Clash YAML profile. Core-assigned nodes must pass "
            "AeryxVPN Core tunnel validation; explicitly bypassed records skip only "
            "that stage. Every published node must still be supported by the Mihomo "
            "adapter and the complete YAML is checked by the official Mihomo binary. "
            "No raw source URLs or rejected share links are written to this report."
        ),
    }
    return document, report


def _atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    file_descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(file_descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
        os.replace(temporary_name, path)
    except Exception:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise


def build_subscription(
    input_path: Path = DEFAULT_INPUT,
    output_path: Path | None = None,
    config_path: Path = DEFAULT_CONFIG,
) -> dict[str, Any]:
    settings = _load_yaml(config_path)
    records = json.loads(input_path.read_text(encoding="utf-8-sig"))
    if not isinstance(records, list):
        raise ValueError("parsed_proxies.json must contain a JSON list")

    document, report = build_document(records, settings)
    if output_path is None:
        output_cfg = (settings.get("mihomo_subscription", {}) or {}).get("output", {}) or {}
        filename = str(output_cfg.get("subscription_file", "AeryxVPN.yaml"))
        output_path = DEFAULT_OUTPUT_DIR / filename
    yaml_text = yaml.safe_dump(
        document,
        allow_unicode=True,
        sort_keys=False,
        width=120,
    )
    report["subscription_sha256"] = hashlib.sha256(
        yaml_text.encode("utf-8")
    ).hexdigest()

    # Publish the configuration atomically: a failed build never truncates the
    # last good local output. GitHub Actions copies it to the public root only
    # after the official Mihomo binary accepts it.
    _atomic_write(Path(output_path), yaml_text)
    report_path = Path(output_path).with_name("mihomo-build-report.json")
    _atomic_write(
        report_path,
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
    )
    return report


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build the AeryxVPN Mihomo/Clash YAML subscription"
    )
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    args = parser.parse_args()

    report = build_subscription(
        input_path=args.input,
        output_path=args.output,
        config_path=args.config,
    )
    print(
        "Mihomo YAML built: "
        f"{report['published_config_count']} nodes; "
        f"protocols={report['protocol_counts']}; "
        f"skipped={report['skipped_counts']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
