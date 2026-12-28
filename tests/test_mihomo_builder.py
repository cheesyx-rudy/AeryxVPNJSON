from __future__ import annotations

import json
from pathlib import Path

PUBLIC_KEY = "B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9_AsrhtHHw"


def _record(index: int, status: str = "not_checked_core_bypassed") -> dict[str, str]:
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


def _settings() -> dict:
    return {
        "mihomo_subscription": {
            "enabled": True,
            "config": {
                "mixed_port": 7890,
                "auto_test_interval_seconds": 300,
                "auto_test_tolerance": 50,
            },
        }
    }


def test_build_document_keeps_all_records_regardless_of_legacy_check_status() -> None:
    from aeryx_json_parser.mihomo_builder import build_document

    records = [_record(index) for index in range(1, 6)]
    records.append(_record(6, status="tcp_failed"))

    document, report = build_document(records, _settings())

    assert len(document["proxies"]) == 6
    assert len({proxy["name"] for proxy in document["proxies"]}) == 6
    assert document["mixed-port"] == 7890
    assert document["allow-lan"] is False
    assert document["mode"] == "rule"
    assert document["proxy-groups"][0]["type"] == "url-test"
    assert document["proxy-groups"][1]["type"] == "select"
    assert document["rules"] == ["MATCH,🚀 Выбор сервера"]
    assert report["published_config_count"] == 6
    assert report["conversion_failures"] == 0


def test_exact_duplicate_occurrences_are_kept_in_mihomo_subscription() -> None:
    from aeryx_json_parser.mihomo_builder import build_document

    repeated = _record(1)
    records = [_record(index) for index in range(1, 6)]
    records.append(dict(repeated))
    document, report = build_document(records, _settings())

    assert len(document["proxies"]) == 6
    assert len({proxy["name"] for proxy in document["proxies"]}) == 6
    assert sum(proxy["server"] == "node1.example.com" for proxy in document["proxies"]) == 2
    assert report["published_config_count"] == 6


def test_small_valid_input_is_not_filtered_by_minimum_count() -> None:
    from aeryx_json_parser.mihomo_builder import build_document

    document, report = build_document([_record(1)], _settings())
    assert len(document["proxies"]) == 1
    assert report["published_config_count"] == 1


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



def test_hysteria2_mport_and_hop_interval_are_preserved_for_mihomo() -> None:
    from aeryx_json_parser.mihomo_builder import build_document

    uri = (
        "hysteria2://secret@hy2.example.org:443?sni=front.example.org"
        "&obfs=salamander&obfs-password=mask-secret"
        "&mport=20000-50000&mportHopInt=15-30#hy2"
    )
    document, report = build_document(
        [{"uri": uri, "name": "Hysteria2 with port hopping"}],
        _settings(),
    )

    proxy = document["proxies"][0]
    assert proxy["type"] == "hysteria2"
    assert proxy["ports"] == "20000-50000"
    assert proxy["hop-interval"] == "15-30"
    assert proxy["obfs"] == "salamander"
    assert proxy["obfs-password"] == "mask-secret"
    assert report["published_config_count"] == 1


def test_raw_xray_outbound_expands_all_endpoints_and_users_for_mihomo() -> None:
    from aeryx_json_parser.adapters import _xray_outbound_to_uri
    from aeryx_json_parser.mihomo_builder import build_document

    raw = {
        "protocol": "vless",
        "tag": "multi",
        "settings": {
            "vnext": [
                {"address": "one.example.org", "port": 443, "users": [
                    {"id": "11111111-1111-4111-8111-111111111111", "encryption": "none"},
                    {"id": "22222222-2222-4222-8222-222222222222", "encryption": "none"},
                ]},
                {"address": "two.example.org", "port": 8443, "users": [
                    {"id": "33333333-3333-4333-8333-333333333333", "encryption": "none"},
                ]},
            ]
        },
        "streamSettings": {
            "network": "tcp",
            "security": "tls",
            "tlsSettings": {"serverName": "front.example.org"},
        },
    }
    record = {
        "uri": _xray_outbound_to_uri(raw),
        "name": "Multi-node source",
        "xray_outbound": raw,
    }

    document, report = build_document([record], _settings())

    assert len(document["proxies"]) == 3
    assert {proxy["server"] for proxy in document["proxies"]} == {
        "one.example.org",
        "two.example.org",
    }
    assert len({proxy["name"] for proxy in document["proxies"]}) == 3
    assert report["published_config_count"] == 3



def test_xray_raw_transport_is_treated_as_tcp_for_mihomo() -> None:
    from aeryx_json_parser.mihomo_builder import build_document

    uri = (
        "vless://11111111-1111-4111-8111-111111111111@raw.example.org:443?"
        "security=tls&sni=front.example.org&type=raw#Legacy-raw"
    )
    document, report = build_document([{"uri": uri, "name": "Legacy raw transport"}], _settings())

    proxy = document["proxies"][0]
    assert proxy["type"] == "vless"
    assert proxy["server"] == "raw.example.org"
    assert proxy["port"] == 443
    # Mihomo's default transport is TCP; do not emit a nonstandard "raw" value.
    assert "network" not in proxy
    assert report["published_config_count"] == 1


def test_ssr_uri_maps_to_native_mihomo_ssr_fields() -> None:
    import base64

    from aeryx_json_parser.mihomo_builder import build_document

    encode = lambda value: base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
    payload = (
        "ssr.example.org:8388:auth_aes128_md5:aes-128-cfb:plain:"
        + encode("ssr-secret")
        + "/?obfsparam="
        + encode("front.example.org")
        + "&protoparam="
        + encode("protocol-data")
    )
    uri = "ssr://" + encode(payload)

    document, report = build_document([{"uri": uri, "name": "SSR test"}], _settings())

    proxy = document["proxies"][0]
    assert proxy["type"] == "ssr"
    assert proxy["server"] == "ssr.example.org"
    assert proxy["port"] == 8388
    assert proxy["cipher"] == "aes-128-cfb"
    assert proxy["password"] == "ssr-secret"
    assert proxy["protocol"] == "auth_aes128_md5"
    assert proxy["obfs"] == "plain"
    assert proxy["obfs-param"] == "front.example.org"
    assert proxy["protocol-param"] == "protocol-data"
    assert report["published_config_count"] == 1



def test_missing_reality_public_key_is_counted_and_does_not_block_other_nodes() -> None:
    from aeryx_json_parser.mihomo_builder import build_document

    malformed = _record(99)
    malformed["name"] = "Broken REALITY node"
    malformed["uri"] = (
        "vless://99999999-9999-4999-8999-999999999999@ru-kz.x8lab.org:443?"
        "security=reality&sni=ru-kz.x8lab.org&type=tcp#Europe"
    )
    document, report = build_document([_record(1), malformed, _record(2)], _settings())

    assert len(document["proxies"]) == 2
    assert {proxy["server"] for proxy in document["proxies"]} == {
        "node1.example.com",
        "node2.example.com",
    }
    assert report["published_config_count"] == 2
    assert report["conversion_failures"] == 1
    assert report["conversion_failure_reasons"] == {"reality_public_key_missing": 1}
