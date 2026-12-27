from __future__ import annotations

import json

from aeryx_json_parser.adapters import (
    extract_structured_nodes,
    extract_xray_outbounds,
    extract_xray_profiles,
)
from aeryx_json_parser.xray_builder import uri_to_xray_outbound

UUID_A = "11111111-1111-4111-8111-111111111111"
UUID_B = "22222222-2222-4222-8222-222222222222"


def _vless_outbound(address: str, users: list[dict[str, str]]) -> dict:
    return {
        "protocol": "vless",
        "tag": address,
        "settings": {
            "vnext": [{
                "address": address,
                "port": 443,
                "users": users,
            }]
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


def test_xray_outbound_expands_every_server_and_user_to_flat_schema() -> None:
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
    assert len(raw) == 3
    assert [(item["settings"]["address"], item["settings"]["port"], item["settings"]["id"])
            for item in raw] == [
                ("one.example.org", 443, UUID_A),
                ("one.example.org", 443, UUID_B),
                ("two.example.org", 8443, UUID_A),
            ]
    assert all("vnext" not in item["settings"] for item in raw)
    assert all(item["extraSourceField"] == {"must": "remain unchanged"} for item in raw)
    assert all(item["settings"]["encryption"] == "none" for item in raw)


def test_bare_xray_outbound_array_is_supported_and_flattened() -> None:
    source = [
        _vless_outbound("one.example.org", [{"id": UUID_A, "encryption": "none"}]),
        _vless_outbound("two.example.org", [{"id": UUID_B, "encryption": "none"}]),
    ]

    links, providers, raw = extract_structured_nodes(json.dumps(source))

    assert links == []
    assert providers == []
    assert len(raw) == 2
    assert raw[0]["settings"]["address"] == "one.example.org"
    assert raw[1]["settings"]["address"] == "two.example.org"
    assert raw[0]["streamSettings"]["wsSettings"]["host"] == "cdn.example.org"
    assert "headers" not in raw[0]["streamSettings"]["wsSettings"]


def test_happ_json_profile_array_keeps_every_proxy_and_country_remarks() -> None:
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
    assert raw[0]["settings"]["address"] == "one.example.org"
    assert raw[1]["settings"]["address"] == "two.example.org"
    assert raw[1]["_aeryx_source_profile_remarks"] == "🇩🇪 Германия"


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

    assert len(raw) == 1
    assert raw[0]["settings"] == {
        "address": "node.example.org",
        "port": 443,
        "id": UUID_A,
        "encryption": "none",
        "flow": "xtls-rprx-vision",
    }
    assert raw[0]["streamSettings"] == original["streamSettings"]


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
    assert raw[0]["settings"]["address"] == "one.example.org"
    assert raw[0]["settings"]["id"] == UUID_A
    assert raw[0]["streamSettings"]["wsSettings"]["host"] == "cdn.example.org"


def test_xray_hysteria2_json_outbound_is_preserved_and_projected() -> None:
    original = {
        "tag": "hy2-source",
        "protocol": "hysteria",
        "settings": {
            "version": 2,
            "address": "hy2.example.org",
            "port": 443,
        },
        "streamSettings": {
            "network": "hysteria",
            "method": "hysteria",
            "security": "tls",
            "tlsSettings": {"serverName": "front.example.org"},
            "hysteriaSettings": {"version": 2, "auth": "secret"},
            "finalmask": {
                "udp": [
                    {"type": "salamander", "settings": {"password": "mask-secret"}},
                    {"type": "udphop", "settings": {
                        "mode": "intervalremote",
                        "interval": "15-30",
                        "remotePorts": "20000-50000",
                    }},
                ]
            },
        },
        "sourceSpecificField": {"keep": True},
    }

    links, providers, raw = extract_structured_nodes(json.dumps({"outbounds": [original]}))

    assert links == []
    assert providers == []
    assert len(raw) == 1
    assert raw[0] == original
    from aeryx_json_parser.adapters import _xray_outbound_to_uris
    uri = _xray_outbound_to_uris(raw[0])[0]
    assert uri.startswith("hysteria2://secret@hy2.example.org:443")
    assert "obfs=salamander" in uri
    assert "obfs-password=mask-secret" in uri
    assert "mport=20000-50000" in uri
    assert "mportHopInt=15-30" in uri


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


def test_xray_profile_inbounds_are_not_misread_as_proxy_outbounds() -> None:
    profile = {
        "remarks": "🇩🇪 Germany",
        "inbounds": [
            {
                "tag": "local-socks",
                "listen": "127.0.0.1",
                "port": 10808,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
            },
            {
                "tag": "local-mixed",
                "listen": "127.0.0.1",
                "port": 10809,
                "protocol": "mixed",
                "settings": {"udp": True},
            },
        ],
        "outbounds": [
            _vless_outbound(
                "proxy.example.org",
                [{"id": UUID_A, "encryption": "none"}],
            ),
            {"protocol": "freedom", "tag": "direct", "settings": {}},
            {"protocol": "blackhole", "tag": "block", "settings": {}},
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [],
            "balancers": [
                {
                    "tag": "balancer",
                    "selector": ["proxy"],
                    "strategy": {"type": "leastPing"},
                }
            ],
        },
    }
    source = json.dumps([profile])

    links, providers, raw = extract_structured_nodes(source)
    preserved = extract_xray_profiles(source)

    assert links == []
    assert providers == []
    assert len(raw) == 1
    assert raw[0]["protocol"] == "vless"
    assert raw[0]["settings"]["address"] == "proxy.example.org"
    assert raw[0]["_aeryx_source_profile_remarks"] == "🇩🇪 Germany"
    assert raw[0]["_aeryx_preserve_source_profile"] is True
    assert preserved == [profile]
