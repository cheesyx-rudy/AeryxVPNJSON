from __future__ import annotations

import json

from aeryx_json_parser.adapters import extract_structured_nodes, extract_xray_outbounds
from aeryx_json_parser.xray_builder import uri_to_xray_outbound

UUID_A = "11111111-1111-4111-8111-111111111111"
UUID_B = "22222222-2222-4222-8222-222222222222"


def _vless_outbound(address: str, users: list[dict[str, str]]) -> dict:
    return {
        "protocol": "vless",
        "tag": address,
        "settings": {
            "vnext": [
                {
                    "address": address,
                    "port": 443,
                    "users": users,
                }
            ]
        },
        "streamSettings": {
            "network": "ws",
            "security": "tls",
            "tlsSettings": {"serverName": "cdn.example.org"},
            "wsSettings": {
                "path": "/socket",
                "headers": {"Host": "cdn.example.org"},
            },
        },
    }


def test_xray_outbound_preserves_every_server_and_user_object() -> None:
    outbound = {
        "protocol": "vless",
        "tag": "multi",
        "settings": {
            "vnext": [
                {"address": "one.example.org", "port": 443, "users": [
                    {"id": UUID_A, "encryption": "none"},
                    {"id": UUID_B, "encryption": "none"},
                ]},
                {"address": "two.example.org", "port": 8443, "users": [
                    {"id": UUID_A, "encryption": "none"},
                ]},
            ]
        },
        "streamSettings": {
            "network": "tcp",
            "security": "tls",
            "tlsSettings": {"serverName": "cdn.example.org", "alpn": ["h2", "http/1.1"]},
        },
        "extraSourceField": {"must": "remain unchanged"},
    }
    source = json.dumps({"outbounds": [outbound, {"protocol": "freedom", "tag": "direct"}]})

    links, providers, raw = extract_structured_nodes(source)

    assert links == []
    assert providers == []
    assert raw == [outbound]
    assert len(raw[0]["settings"]["vnext"]) == 2
    assert len(raw[0]["settings"]["vnext"][0]["users"]) == 2
    assert raw[0]["extraSourceField"] == {"must": "remain unchanged"}


def test_bare_xray_outbound_array_is_supported() -> None:
    source = [
        _vless_outbound("one.example.org", [{"id": UUID_A, "encryption": "none"}]),
        _vless_outbound("two.example.org", [{"id": UUID_B, "encryption": "none"}]),
    ]

    links, providers, raw = extract_structured_nodes(json.dumps(source))

    assert links == []
    assert providers == []
    assert len(raw) == 2
    assert raw[0]["settings"]["vnext"][0]["address"] == "one.example.org"
    assert raw[1]["settings"]["vnext"][0]["address"] == "two.example.org"


def test_happ_json_profile_array_keeps_every_original_proxy_outbound() -> None:
    source = [
        {"remarks": "🇪🇺 Автовыбор", "outbounds": [
            {"protocol": "vless", "tag": "proxy-1", "settings": {
                "vnext": [{"address": "one.example.org", "port": 443, "users": [{"id": UUID_A, "encryption": "none"}]}]
            }, "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "one.example.org"}}},
            {"protocol": "freedom", "tag": "direct"},
        ]},
        {"remarks": "🇩🇪 Германия", "outbounds": [
            {"protocol": "vless", "tag": "proxy-1", "settings": {
                "vnext": [{"address": "two.example.org", "port": 443, "users": [{"id": UUID_B, "encryption": "none"}]}]
            }, "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "two.example.org"}}},
            {"protocol": "freedom", "tag": "direct"},
        ]},
    ]

    raw = extract_xray_outbounds(json.dumps(source))

    assert len(raw) == 2
    assert raw[0]["settings"]["vnext"][0]["address"] == "one.example.org"
    assert raw[1]["settings"]["vnext"][0]["address"] == "two.example.org"


def test_xray_reality_and_xhttp_settings_remain_unchanged() -> None:
    original = {
        "protocol": "vless",
        "tag": "xhttp-node",
        "settings": {
            "vnext": [{"address": "node.example.org", "port": 443, "users": [
                {"id": UUID_A, "encryption": "none", "flow": "xtls-rprx-vision"}
            ]}]
        },
        "streamSettings": {
            "network": "xhttp",
            "security": "reality",
            "realitySettings": {
                "serverName": "front.example.org",
                "fingerprint": "chrome",
                "publicKey": "public-key",
                "shortId": "abcd",
                "spiderX": "/edge",
            },
            "xhttpSettings": {
                "path": "/upload",
                "mode": "stream-one",
                "host": "front.example.org",
                "extra": {"noSSEHeader": True, "scMaxEachPostBytes": "100000"},
            },
        },
    }

    raw = extract_xray_outbounds(json.dumps({"outbounds": [original]}))

    assert raw == [original]
    assert raw[0]["streamSettings"]["realitySettings"]["spiderX"] == "/edge"
    assert raw[0]["streamSettings"]["xhttpSettings"]["extra"]["noSSEHeader"] is True


def test_happ_profile_remarks_are_carried_as_separate_grouping_metadata() -> None:
    remarks = "🇩🇪 Германия"
    original = _vless_outbound(
        "one.example.org",
        [{"id": UUID_A, "encryption": "none"}],
    )
    source = [{"remarks": remarks, "outbounds": [original]}]

    links, providers, raw = extract_structured_nodes(json.dumps(source))

    assert links == []
    assert providers == []
    assert len(raw) == 1
    assert raw[0]["_aeryx_source_profile_remarks"] == remarks
    raw[0].pop("_aeryx_source_profile_remarks")
    assert raw[0] == original


def test_malformed_non_proxy_outbound_does_not_create_a_phantom_proxy() -> None:
    document = {
        "outbounds": [
            {"protocol": "freedom", "tag": "direct"},
            {"protocol": "blackhole", "tag": "block"},
        ]
    }
    links, providers, raw = extract_structured_nodes(json.dumps(document))
    assert links == []
    assert providers == []
    assert raw == []