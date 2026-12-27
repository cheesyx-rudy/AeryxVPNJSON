from __future__ import annotations

import json

from aeryx_json_parser.adapters import extract_structured_nodes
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


def test_xray_outbound_expands_every_server_and_user() -> None:
    document = {
        "outbounds": [
            {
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
                    "tlsSettings": {"serverName": "cdn.example.org"},
                },
            },
            {"protocol": "freedom", "tag": "direct"},
        ]
    }

    links, providers = extract_structured_nodes(json.dumps(document))

    assert len(links) == 3
    assert providers == []
    rebuilt = [uri_to_xray_outbound(link) for link in links]
    assert [(item["settings"]["vnext"][0]["address"], item["settings"]["vnext"][0]["users"][0]["id"])
            for item in rebuilt] == [
                ("one.example.org", UUID_A),
                ("one.example.org", UUID_B),
                ("two.example.org", UUID_A),
            ]


def test_bare_xray_outbound_array_is_supported() -> None:
    source = [
        _vless_outbound("one.example.org", [{"id": UUID_A, "encryption": "none"}]),
        _vless_outbound("two.example.org", [{"id": UUID_B, "encryption": "none"}]),
    ]

    links, _ = extract_structured_nodes(json.dumps(source))

    assert len(links) == 2
    assert "one.example.org" in links[0]
    assert "two.example.org" in links[1]


def test_happ_json_profile_array_is_flattened_to_all_proxy_nodes() -> None:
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

    links, _ = extract_structured_nodes(json.dumps(source))

    assert len(links) == 2
    assert any("one.example.org" in link for link in links)
    assert any("two.example.org" in link for link in links)


def test_xray_reality_and_xhttp_settings_survive_structured_conversion() -> None:
    document = {
        "outbounds": [
            {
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
        ]
    }

    links, _ = extract_structured_nodes(json.dumps(document))

    assert len(links) == 1
    assert "security=reality" in links[0]
    assert "pbk=public-key" in links[0]
    assert "spx=%2Fedge" in links[0]
    rebuilt = uri_to_xray_outbound(links[0])
    xhttp = rebuilt["streamSettings"]["xhttpSettings"]
    assert xhttp["mode"] == "stream-one"
    assert xhttp["extra"] == {"noSSEHeader": True, "scMaxEachPostBytes": "100000"}


def test_malformed_non_proxy_outbound_does_not_create_a_phantom_proxy() -> None:
    document = {
        "outbounds": [
            {"protocol": "freedom", "tag": "direct"},
            {"protocol": "blackhole", "tag": "block"},
        ]
    }
    links, _ = extract_structured_nodes(json.dumps(document))
    assert links == []
