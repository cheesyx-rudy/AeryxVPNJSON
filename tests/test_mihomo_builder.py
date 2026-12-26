from __future__ import annotations

import json
from pathlib import Path

PUBLIC_KEY = "B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9_AsrhtHHw"


def _record(index: int, status: str = "proxy_ok") -> dict[str, str]:
    uri = (
        f"vless://11111111-1111-4111-8111-{index:012d}@node{index}.example.com:443?"
        f"security=reality&sni=example.com&pbk={PUBLIC_KEY}&sid=abcd&type=tcp#Node-{index}"
    )
    return {
        "uri": uri,
        "name": f"Node {index}",
        "scheme": "vless",
        "check_status": status,
    }


def _settings(minimum: int = 5) -> dict:
    return {
        "mihomo_subscription": {
            "enabled": True,
            "minimum_total_configs": minimum,
            "config": {
                "mixed_port": 7890,
                "auto_test_interval_seconds": 300,
                "auto_test_tolerance": 50,
            },
        }
    }


def test_build_document_creates_complete_clash_profile() -> None:
    from aeryx_json_parser.mihomo_builder import build_document

    records = [_record(index) for index in range(1, 6)]
    records.append(_record(6, status="tcp_failed"))

    document, report = build_document(records, _settings())

    assert len(document["proxies"]) == 5
    assert len({proxy["name"] for proxy in document["proxies"]}) == 5
    assert document["mixed-port"] == 7890
    assert document["allow-lan"] is False
    assert document["mode"] == "rule"
    assert document["proxy-groups"][0]["type"] == "url-test"
    assert document["proxy-groups"][1]["type"] == "select"
    assert document["rules"] == ["MATCH,🚀 Выбор сервера"]
    assert report["published_config_count"] == 5
    assert report["skipped_counts"]["not_tunnel_validated"] == 1


def test_core_bypassed_records_are_kept_in_mihomo_subscription() -> None:
    from aeryx_json_parser.mihomo_builder import build_document

    records = [_record(index) for index in range(1, 5)]
    bypassed = _record(5, status="not_checked_core_bypassed")
    bypassed["core_validation_required"] = False
    records.append(bypassed)

    document, report = build_document(records, _settings())

    assert len(document["proxies"]) == 5
    assert report["tunnel_validated_input_records"] == 4
    assert report["core_bypassed_input_records"] == 1
    assert any(proxy["name"] == "Node 5" for proxy in document["proxies"])


def test_safety_stop_when_too_few_mihomo_compatible_nodes() -> None:
    import pytest

    from aeryx_json_parser.mihomo_builder import build_document

    with pytest.raises(ValueError, match="Safety stop"):
        build_document([_record(index) for index in range(1, 5)], _settings())


def test_build_subscription_writes_valid_yaml_and_safe_report(tmp_path: Path) -> None:
    import yaml

    from aeryx_json_parser.mihomo_builder import build_subscription

    input_path = tmp_path / "parsed_proxies.json"
    config_path = tmp_path / "settings.yaml"
    output_path = tmp_path / "AeryxVPN.yaml"

    input_path.write_text(
        json.dumps([_record(index) for index in range(1, 6)]),
        encoding="utf-8",
    )
    config_path.write_text(
        yaml.safe_dump(_settings(), allow_unicode=True),
        encoding="utf-8",
    )

    report = build_subscription(
        input_path=input_path,
        output_path=output_path,
        config_path=config_path,
    )

    document = yaml.safe_load(output_path.read_text(encoding="utf-8"))
    report_path = tmp_path / "mihomo-build-report.json"
    safe_report = json.loads(report_path.read_text(encoding="utf-8"))

    assert len(document["proxies"]) == 5
    assert report["subscription_sha256"] == safe_report["subscription_sha256"]
    assert report["subscription_sha256"]
    assert "uri" not in safe_report


def test_exact_duplicate_fingerprint_occurrences_are_kept() -> None:
    from aeryx_json_parser.mihomo_builder import build_document

    repeated = _record(1)
    records = [_record(index) for index in range(1, 6)]
    records.append(dict(repeated))
    document, report = build_document(records, _settings())

    assert len(document["proxies"]) == 6
    assert len({proxy["name"] for proxy in document["proxies"]}) == 6
    assert sum(proxy["server"] == "node1.example.com" for proxy in document["proxies"]) == 2
    assert report["published_config_count"] == 6
    assert "duplicate_node" not in report["skipped_counts"]
