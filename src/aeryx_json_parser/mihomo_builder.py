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
from .share_uri import build_singbox_outbound, singbox_outbound_to_mihomo
from .adapters import _xray_outbound_to_uris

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
    """Convert every parsed share URI to a Mihomo proxy mapping.

    This is format conversion only. No tunnel, TCP, DNS, or reachability checks run.
    Any unsupported conversion fails the YAML build instead of silently dropping a node.
    """
    section = settings.get("mihomo_subscription", {}) or {}
    if not bool(section.get("enabled", True)):
        raise ValueError("Mihomo subscription generation is disabled")

    build_cfg = section.get("config", {}) or {}
    proxies: list[dict[str, Any]] = []
    used_names: set[str] = set()
    protocols: Counter[str] = Counter()
    failures: list[str] = []
    conversion_failure_reasons: Counter[str] = Counter()

    for index, record in enumerate(records, start=1):
        if not isinstance(record, dict):
            failures.append(f"record-{index}: invalid record object")
            continue

        raw_outbound = record.get("xray_outbound")
        if isinstance(raw_outbound, dict):
            try:
                uris = _xray_outbound_to_uris(raw_outbound)
            except Exception as exc:
                if str(exc) == "REALITY public key (pbk) missing":
                    conversion_failure_reasons["reality_public_key_missing"] += 1
                    continue
                failures.append(f"record-{index}: {type(exc).__name__}: {str(exc)[:160]}")
                continue
            if not uris:
                failures.append(f"record-{index}: original Xray outbound cannot be expanded for Mihomo")
                continue
        else:
            uri = str(record.get("uri") or "").strip()
            uris = [uri] if uri else []
            if not uris:
                failures.append(f"record-{index}: missing URI")
                continue

        for uri_index, uri in enumerate(uris, start=1):
            try:
                intermediate = build_singbox_outbound(uri)
                proxy = singbox_outbound_to_mihomo(intermediate)
                if not proxy.get("type") or not proxy.get("server") or not proxy.get("port"):
                    raise ValueError("incomplete Mihomo proxy mapping")
                raw_name = (
                    str(record.get("name") or "").strip()
                    or str(intermediate.get("tag") or "").strip()
                    or f"{str(proxy['type']).upper()} {proxy['server']}:{proxy['port']}"
                )
                if len(uris) > 1:
                    raw_name = f"{raw_name} [{uri_index}]"
                proxy["name"] = _unique_name(raw_name, used_names)
                proxies.append(proxy)
                protocols[str(proxy.get("type") or "unknown")] += 1
            except Exception as exc:
                if str(exc) == "REALITY public key (pbk) missing":
                    conversion_failure_reasons["reality_public_key_missing"] += 1
                    continue
                failures.append(
                    f"record-{index}-endpoint-{uri_index}: "
                    f"{type(exc).__name__}: {str(exc)[:160]}"
                )

    if failures:
        preview = "; ".join(failures[:20])
        raise ValueError(
            f"Mihomo conversion failed for {len(failures)} of {len(records)} records; "
            f"no partial YAML will be generated. {preview}"
        )
    if not proxies:
        raise ValueError("No supported nodes were available for Mihomo YAML generation")

    node_names = [proxy["name"] for proxy in proxies]
    auto_name = str(build_cfg.get("auto_group_name", "♻️ Авто")).strip() or "♻️ Авто"
    selector_name = (
        str(build_cfg.get("selector_group_name", "🚀 Выбор сервера")).strip()
        or "🚀 Выбор сервера"
    )
    if auto_name == selector_name or auto_name in node_names or selector_name in node_names:
        raise ValueError("Mihomo proxy-group names must be unique and separate from proxy names")

    test_url = str(build_cfg.get("auto_test_url", "https://www.gstatic.com/generate_204"))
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
        "profile": {"store-selected": True},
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
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "input_records": len(records),
        "published_config_count": len(proxies),
        "protocol_counts": dict(sorted(protocols.items())),
        "conversion_failures": sum(conversion_failure_reasons.values()),
        "conversion_failure_reasons": dict(sorted(conversion_failure_reasons.items())),
        "note": (
            "Mihomo YAML was generated from every representable input URI. VLESS "
            "REALITY links missing the mandatory public key are omitted and counted; "
            "no key is fabricated and no TLS downgrade is attempted. This stage "
            "performs format conversion only; no reachability checks are run."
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
        f"conversion_failures={report['conversion_failures']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
