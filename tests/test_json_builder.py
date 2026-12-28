import base64
import copy
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote

import aeryx_json_parser.json_builder as json_builder
from aeryx_json_parser.json_builder import build_country_outputs
from aeryx_json_parser.xray_builder import (
    build_xray_json_profile,
    uri_to_xray_outbound,
    validate_xray_profile_outbound_dependencies,
)

UUIDS = [
    "11111111-1111-4111-8111-111111111111",
    "22222222-2222-4222-8222-222222222222",
    "33333333-3333-4333-8333-333333333333",
    "44444444-4444-4444-8444-444444444444",
    "55555555-5555-4555-8555-555555555555",
]


def node(code: str, country: str, i: int, status="proxy_ok_high", scheme="vless"):
    flag = {"DE": "🇩🇪", "US": "🇺🇸", "NL": "🇳🇱"}[code]
    label = quote(f"{flag} {country} • AeryxVPN", safe="")
    host_prefix = "de" if code == "DE" else "us"
    host = f"{host_prefix}{i}.example.org"
    if scheme == "hysteria2":
        uri = f"hysteria2://password-{i}@{host}:443?sni={host}#{label}"
    else:
        uri = f"vless://{UUIDS[i-1]}@{host}:443?encryption=none&security=tls&sni={host}&type=tcp#{label}"
    return {
        "uri": uri,
        "scheme": scheme,
        "host": host,
        "port": 443,
        "name": f"{flag} {country} • AeryxVPN",
        "check_status": status,
        "validation_confidence": "high",
    }


class UnifiedJSONBuilderTests(unittest.TestCase):
    def _fixture(self, root: Path):
        input_file = root / "parsed_proxies.json"
        records = [
            node("DE", "Germany", 1),
            node("DE", "Germany", 2),
            node("DE", "Germany", 3, scheme="hysteria2"),
            node("US", "United States", 4),
            node("US", "United States", 5),
            node("DE", "Germany", 1, status="tcp_open"),  # duplicate occurrence must be preserved
        ]
        input_file.write_text(json.dumps(records, ensure_ascii=False), encoding="utf-8")
        cfg_path = root / "settings.yaml"
        cfg = Path(__file__).resolve().parents[1] / "config" / "settings.yaml"
        cfg_path.write_text(cfg.read_text(encoding="utf-8"), encoding="utf-8")
        return input_file, cfg_path

    def _build(self, root: Path):
        source, config = self._fixture(root)
        out = root / "publish"
        report = build_country_outputs(
            source, out, config, "cheesyx-rudy/aeryx-json-parser", "main",
            datetime(2026, 10, 27, 12, 0, tzinfo=timezone.utc),
        )
        return out, report

    def test_publishing_workflow_does_not_run_core_or_reachability_checks(self):
        workflow = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "update-json.yml"
        text = workflow.read_text(encoding="utf-8")
        self.assertNotIn("Validate every Happ profile with Xray-core", text)
        self.assertNotIn("Validate FlClash YAML with official Mihomo", text)
        self.assertNotIn("install_cores.py", text)

    def test_emits_one_happ_json_array_and_metadata_sidecar(self):
        with tempfile.TemporaryDirectory() as td:
            out, report = self._build(Path(td))
            self.assertEqual(report["status"], "built")
            self.assertEqual(report["published_config_count"], 6)
            self.assertEqual(report["country_count"], 2)
            self.assertEqual(report["profile_count"], 3)  # Germany, USA, global Auto
            self.assertTrue((out / "AeryxVPN.json").is_file())
            self.assertTrue((out / "AeryxVPN.metadata.json").is_file())
            profiles = json.loads((out / "AeryxVPN.json").read_text(encoding="utf-8"))
            self.assertIsInstance(profiles, list)
            self.assertEqual(len(profiles), 3)
            self.assertEqual(profiles[0]["remarks"], "🇪🇺 Автовыбор")
            self.assertEqual(
                [profile["remarks"] for profile in profiles[1:]],
                ["🇩🇪 Германия", "🇺🇸 США"],
            )
            self.assertFalse((out / "index.json").exists())
            self.assertFalse((out / "countries").exists())
            self.assertFalse((out / "xray").exists())
            metadata = json.loads((out / "AeryxVPN.metadata.json").read_text(encoding="utf-8"))["metadata"]
            self.assertEqual(metadata["format"], "happ-xray-json-array")
            self.assertEqual(metadata["validated_config_count"], 6)
            self.assertEqual(metadata["country_count"], 2)
            self.assertEqual(metadata["profile_count"], 3)
            self.assertEqual(metadata["profile_template_revision"], "1.5.2")
            self.assertEqual(metadata["core_validation_policy"], "disabled")
            self.assertEqual(metadata["aeryx_core_validated_input_count"], 0)
            self.assertEqual(metadata["aeryx_core_bypassed_input_count"], 6)
            self.assertFalse(metadata["core_bypassed_nodes_first"])
            self.assertTrue(all(
                row["core_validation_policy"] == "disabled"
                and row["core_validated_node_count"] == 0
                and row["core_bypassed_node_count"] == row["node_count"]
                and row["core_bypassed_nodes_first"] is False
                for row in metadata["country_profiles"]
            ))
            self.assertIn("does not require external GeoSite/GeoIP files", metadata["note"])
            self.assertEqual(metadata["generated_at"], "2026-10-27T12:00:00Z")
            self.assertIn("https://raw.githubusercontent.com/cheesyx-rudy/aeryx-json-parser/main/AeryxVPN.json", metadata["subscription_url"])

    def test_one_auto_profile_and_geography_only_profile_names(self):
        with tempfile.TemporaryDirectory() as td:
            out, report = self._build(Path(td))
            profiles = json.loads((out / "AeryxVPN.json").read_text(encoding="utf-8"))
            self.assertEqual(report["profile_count"], 3)
            self.assertEqual(profiles[0]["remarks"], "🇪🇺 Автовыбор")
            self.assertEqual(
                [profile["remarks"] for profile in profiles[1:]],
                ["🇩🇪 Германия", "🇺🇸 США"],
            )
            self.assertTrue(report["balancing"]["global_auto_profile"])

    def test_global_auto_profile_is_created_even_for_one_node(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source, config = self._fixture(root)
            records = json.loads(source.read_text(encoding="utf-8"))[:1]
            source.write_text(json.dumps(records, ensure_ascii=False), encoding="utf-8")
            out = root / "publish"
            report = build_country_outputs(source, out, config, "owner/repo", "main")
            profiles = json.loads((out / "AeryxVPN.json").read_text(encoding="utf-8"))
            self.assertEqual(report["profile_count"], 2)
            self.assertEqual([item["remarks"] for item in profiles], ["🇪🇺 Автовыбор", "🇩🇪 Германия"])

    def test_country_profiles_are_separate_happ_list_rows(self):
        with tempfile.TemporaryDirectory() as td:
            out, _ = self._build(Path(td))
            profiles = json.loads((out / "AeryxVPN.json").read_text(encoding="utf-8"))
            by_name = {item["remarks"]: item for item in profiles}
            self.assertEqual(set(by_name), {"🇩🇪 Германия", "🇺🇸 США", "🇪🇺 Автовыбор"})
            for profile in profiles:
                self.assertIsNone(profile["meta"])

    def test_each_country_profile_matches_reference_template_and_balances_with_burst_observatory(self):
        with tempfile.TemporaryDirectory() as td:
            out, _ = self._build(Path(td))
            profiles = json.loads((out / "AeryxVPN.json").read_text(encoding="utf-8"))
            for profile in profiles:
                by_tag = {item["tag"]: item for item in profile["outbounds"]}
                self.assertEqual(profile["outbounds"][0]["tag"], "proxy-1")
                self.assertEqual(by_tag["direct"]["protocol"], "freedom")
                self.assertEqual(by_tag["block"]["protocol"], "blackhole")
                self.assertEqual(profile["burstObservatory"]["subjectSelector"], ["proxy"])
                ping_config = profile["burstObservatory"]["pingConfig"]
                self.assertEqual(ping_config["connectivity"], "https://browser.yandex.ru/generate_204")
                self.assertEqual(ping_config["destination"], "https://connectivitycheck.gstatic.com/generate_204")
                self.assertEqual(ping_config["httpMethod"], "GET")
                self.assertEqual(ping_config["interval"], "15s")
                self.assertEqual(ping_config["sampling"], 4)
                self.assertEqual(ping_config["timeout"], "2s")
                balancer = profile["routing"]["balancers"][0]
                self.assertEqual(balancer["strategy"]["type"], "leastPing")
                self.assertNotIn("fallbackTag", balancer)
                self.assertEqual(balancer["tag"], "balancer")
                self.assertEqual(balancer["selector"], ["proxy"])
                self.assertTrue(any(rule.get("balancerTag") == balancer["tag"] and rule.get("network") == "tcp,udp" for rule in profile["routing"]["rules"]))
                self.assertEqual(profile["inbounds"][0]["tag"], "socks")
                self.assertEqual(profile["inbounds"][1]["tag"], "http")
                self.assertEqual(len(profile["routing"]["rules"]), 18)
                self.assertEqual(profile["routing"]["domainStrategy"], "AsIs")
                rules = profile["routing"]["rules"]
                telegram_domain_index = next(i for i, rule in enumerate(rules) if "domain:t.me" in rule.get("domain", []))
                russian_domain_index = next(i for i, rule in enumerate(rules) if "domain:ru" in rule.get("domain", []))
                catchall_index = next(i for i, rule in enumerate(rules) if rule.get("balancerTag") == "balancer" and rule.get("network") == "tcp,udp")
                russian_domains = set(rules[russian_domain_index]["domain"])
                self.assertEqual(rules[russian_domain_index]["outboundTag"], "direct")
                self.assertTrue({"domain:ru", "domain:su", "domain:xn--p1ai", "domain:yandex.ru", "domain:vk.com", "domain:sberbank.ru", "domain:gosuslugi.ru"}.issubset(russian_domains))
                self.assertLess(telegram_domain_index, russian_domain_index)
                self.assertLess(russian_domain_index, catchall_index)
                block_domains_index = next(i for i, rule in enumerate(rules) if "domain:oneme.ru" in rule.get("domain", []))
                push_direct_index = next(i for i, rule in enumerate(rules) if "domain:push.apple.com" in rule.get("domain", []))
                roblox_proxy_index = next(i for i, rule in enumerate(rules) if "domain:roblox.com" in rule.get("domain", []))
                self.assertEqual(rules[block_domains_index]["outboundTag"], "block")
                self.assertEqual(rules[push_direct_index]["outboundTag"], "direct")
                self.assertEqual(rules[roblox_proxy_index]["balancerTag"], "balancer")
                self.assertLess(block_domains_index, russian_domain_index)
                self.assertLess(push_direct_index, russian_domain_index)
                self.assertLess(roblox_proxy_index, russian_domain_index)
                self.assertTrue({"domain:ya.ru", "domain:sber.ru", "domain:okko.tv", "domain:ngenix.net"}.issubset(russian_domains))
                self.assertFalse(any(value.startswith("geosite:") for rule in rules for value in rule.get("domain", [])))
                self.assertFalse(any(value.startswith("geoip:") for rule in rules for value in rule.get("ip", [])))
                self.assertFalse(any("flaregate.dedyn.io" in json.dumps(rule) for rule in profile["routing"]["rules"]))
                self.assertFalse(any("138.124.110.69" in json.dumps(rule) for rule in profile["routing"]["rules"]))
                profile_text = json.dumps(profile, ensure_ascii=False)
                self.assertNotIn("geosite:WH-DIRECT", profile_text)
                self.assertNotIn("geosite:STD-DIRECT", profile_text)
                self.assertNotIn("geoip:WH-DIRECT", profile_text)
                self.assertNotIn("geoip:STD-DIRECT", profile_text)
                self.assertIn("policy", profile)
                self.assertIn("metrics", profile)
                self.assertEqual(profile["meta"], None)
                node_tags = [item["tag"] for item in profile["outbounds"] if item["tag"].startswith("proxy-")]
                self.assertEqual(node_tags, [f"proxy-{i}" for i in range(1, len(node_tags) + 1)])
                self.assertTrue(all("sockopt" in item.get("streamSettings", {}) for item in profile["outbounds"] if item.get("protocol") not in {"freedom", "blackhole"} and "streamSettings" in item))
                tags = [item["tag"] for item in profile["outbounds"]]
                self.assertEqual(len(tags), len(set(tags)))

    def test_source_xray_outbound_is_preserved_in_happ_profile(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source, config = self._fixture(root)
            records = json.loads(source.read_text(encoding="utf-8"))
            original = {
                "protocol": "vless",
                "tag": "original-source-tag",
                "settings": {
                    "vnext": [
                        {
                            "address": "one.example.org",
                            "port": 443,
                            "users": [
                                {"id": UUIDS[0], "encryption": "none", "flow": "xtls-rprx-vision"},
                                {"id": UUIDS[1], "encryption": "none"},
                            ],
                        },
                        {
                            "address": "two.example.org",
                            "port": 8443,
                            "users": [{"id": UUIDS[2], "encryption": "none"}],
                        },
                    ]
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "reality",
                    "realitySettings": {
                        "serverName": "front.example.org",
                        "publicKey": "source-public-key",
                        "shortId": "1234",
                        "spiderX": "/edge",
                    },
                    "xhttpSettings": {
                        "path": "/upload",
                        "mode": "stream-one",
                        "extra": {"noSSEHeader": True, "scMaxEachPostBytes": "100000"},
                    },
                },
                "sourceSpecificField": {"keep": ["every", "value"]},
            }
            records[0]["xray_outbound"] = original
            source.write_text(json.dumps(records, ensure_ascii=False), encoding="utf-8")

            out = root / "publish"
            report = build_country_outputs(source, out, config, "owner/repo", "main")
            profiles = json.loads((out / "AeryxVPN.json").read_text(encoding="utf-8"))
            country_profile = next(profile for profile in profiles if profile["remarks"] == "🇩🇪 Германия")
            outbounds = [item for item in country_profile["outbounds"] if item.get("protocol") == "vless"]
            self.assertEqual(len(outbounds), 5)
            expanded_source_outbounds = outbounds[:3]
            self.assertEqual(
                [item["tag"] for item in expanded_source_outbounds],
                ["proxy-1", "proxy-2", "proxy-3"],
            )
            self.assertEqual(
                [(item["settings"]["address"], item["settings"]["port"], item["settings"]["id"]) for item in expanded_source_outbounds],
                [
                    ("one.example.org", 443, UUIDS[0]),
                    ("one.example.org", 443, UUIDS[1]),
                    ("two.example.org", 8443, UUIDS[2]),
                ],
            )
            for outbound in expanded_source_outbounds:
                self.assertEqual(outbound["streamSettings"], original["streamSettings"])
                self.assertEqual(outbound["streamSettings"]["realitySettings"], original["streamSettings"]["realitySettings"])
                self.assertEqual(outbound["streamSettings"]["xhttpSettings"], original["streamSettings"]["xhttpSettings"])
                self.assertEqual(outbound["sourceSpecificField"], original["sourceSpecificField"])
            self.assertEqual(report["published_config_count"], 8)

    def test_all_parsed_occurrences_are_kept_without_network_validation(self):
        with tempfile.TemporaryDirectory() as td:
            out, report = self._build(Path(td))
            profiles = json.loads((out / "AeryxVPN.json").read_text(encoding="utf-8"))
            country_profiles = [p for p in profiles if p["remarks"] != "🇪🇺 Автовыбор"]
            node_count = sum(
                item["protocol"] not in {"freedom", "blackhole"}
                for profile in country_profiles
                for item in profile["outbounds"]
            )
            self.assertEqual(node_count, 6)
            self.assertFalse(report["network_validation_enabled"])
            self.assertFalse(report["core_tunnel_validation_enabled"])

    def test_legacy_core_statuses_do_not_filter_any_input_record(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source, config = self._fixture(root)
            records = json.loads(source.read_text(encoding="utf-8"))
            records.append(dict(records[0], check_status="not_checked_core_bypassed", core_validation_required=False))
            source.write_text(json.dumps(records, ensure_ascii=False), encoding="utf-8")

            out = root / "publish"
            report = build_country_outputs(source, out, config, "cheesyx-rudy/AeryxVPNJSON", "main")
            self.assertEqual(report["published_config_count"], 7)
            self.assertEqual(report["country_count"], 2)
            self.assertEqual(report["country_profile_count"], 2)
            self.assertEqual(report["profile_count"], 3)
            metadata = json.loads((out / "AeryxVPN.metadata.json").read_text(encoding="utf-8"))["metadata"]
            self.assertEqual(metadata["validated_config_count"], 7)

    def test_all_nodes_are_kept_regardless_of_legacy_check_status(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source, config = self._fixture(root)
            records = json.loads(source.read_text(encoding="utf-8"))
            appended = node("DE", "Germany", 1, status="not_checked_core_bypassed")
            appended["uri"] = appended["uri"].replace(
                "de1.example.org", "de6.example.org"
            ).replace(UUIDS[0], "66666666-6666-4666-8666-666666666666")
            appended["host"] = "de6.example.org"
            appended["name"] = "Германия"
            records.append(appended)
            source.write_text(json.dumps(records, ensure_ascii=False), encoding="utf-8")

            out = root / "publish"
            report = build_country_outputs(source, out, config, "cheesyx-rudy/AeryxVPNJSON", "main")
            self.assertEqual(report["published_config_count"], 7)
            self.assertEqual(report["input_records"], 7)
            self.assertFalse(report["network_validation_enabled"])
            self.assertFalse(report["core_tunnel_validation_enabled"])
            self.assertEqual(report["country_count"], 2)
            self.assertEqual(report["country_profile_count"], 2)
            self.assertEqual(report["profile_count"], 3)
            profiles = json.loads((out / "AeryxVPN.json").read_text(encoding="utf-8"))
            self.assertEqual(
                [profile["remarks"] for profile in profiles],
                ["🇪🇺 Автовыбор", "🇩🇪 Германия", "🇺🇸 США"],
            )

            def proxy_nodes(profile):
                return [
                    item for item in profile["outbounds"]
                    if item.get("protocol") not in {"freedom", "blackhole"}
                ]

            auto = next(profile for profile in profiles if profile["remarks"] == "🇪🇺 Автовыбор")
            germany = next(profile for profile in profiles if profile["remarks"] == "🇩🇪 Германия")
            germany_nodes = proxy_nodes(germany)
            auto_nodes = proxy_nodes(auto)
            self.assertEqual(len(germany_nodes), 5)
            self.assertEqual(len(auto_nodes), 7)
            self.assertEqual(germany_nodes[-1]["settings"]["address"], "de6.example.org")
            self.assertEqual(auto_nodes[4]["settings"]["address"], "de6.example.org")
            self.assertEqual(
                [item["tag"] for item in germany_nodes],
                [f"proxy-{index}" for index in range(1, 6)],
            )
            metadata = json.loads((out / "AeryxVPN.metadata.json").read_text(encoding="utf-8"))["metadata"]
            self.assertEqual(metadata["country_count"], 2)
            self.assertEqual(metadata["country_profile_count"], 2)
            self.assertEqual(metadata["validated_config_count"], 7)

    def test_converter_builds_reality_and_ws_using_xray_fields(self):
        uri = (
            "vless://11111111-1111-4111-8111-111111111111@de.example.org:443"
            "?encryption=none&security=reality&sni=www.example.com&pbk=PUBKEY&sid=1234&fp=chrome"
            "&spx=%2F&type=ws&host=www.example.com&path=%2Fsocket#Germany"
        )
        out = uri_to_xray_outbound(uri)
        self.assertEqual(out["protocol"], "vless")
        self.assertEqual(out["settings"]["encryption"], "none")
        stream = out["streamSettings"]
        self.assertEqual(stream["security"], "reality")
        self.assertEqual(stream["realitySettings"]["publicKey"], "PUBKEY")
        self.assertEqual(stream["realitySettings"]["spiderX"], "/")
        self.assertEqual(stream["network"], "ws")
        self.assertEqual(stream["wsSettings"]["host"], "www.example.com")

    def test_converter_accepts_reality_public_key_query_aliases(self):
        base = "vless://11111111-1111-4111-8111-111111111111@de.example.org:443"
        query_variants = (
            "security=reality&PBK=PUBKEY&sid=1234",
            "security=reality&publicKey=PUBKEY&sid=1234",
            "security=reality&public_key=PUBKEY&sid=1234",
            "security=reality&public-key=PUBKEY&sid=1234",
            "security=reality&pbk=&pbk=PUBKEY&sid=1234",
        )
        for query in query_variants:
            with self.subTest(query=query):
                outbound = uri_to_xray_outbound(f"{base}?{query}#x")
                self.assertEqual(
                    outbound["streamSettings"]["realitySettings"]["publicKey"],
                    "PUBKEY",
                )

    def test_converter_builds_grpc_shadowsocks_and_hysteria2(self):
        trojan = uri_to_xray_outbound("trojan://secret@de.example.org:443?sni=de.example.org&type=grpc&serviceName=svc#x")
        self.assertEqual(trojan["protocol"], "trojan")
        self.assertEqual(trojan["streamSettings"]["grpcSettings"]["serviceName"], "svc")
        ss_uri = "ss://" + base64.urlsafe_b64encode(b"aes-256-gcm:secret").decode().rstrip("=") + "@de.example.org:8388#x"
        ss = uri_to_xray_outbound(ss_uri)
        self.assertEqual(ss["protocol"], "shadowsocks")
        self.assertEqual(ss["settings"]["method"], "aes-256-gcm")
        hy2 = uri_to_xray_outbound("hy2://secret@de.example.org:443?sni=de.example.org&obfs=salamander&obfs-password=mask#x")
        self.assertEqual(hy2["protocol"], "hysteria")
        self.assertEqual(hy2["settings"]["version"], 2)
        self.assertEqual(hy2["streamSettings"]["hysteriaSettings"]["auth"], "secret")
        self.assertEqual(hy2["streamSettings"]["finalmask"]["udp"][0]["type"], "salamander")

    def test_https_proxy_preserves_tls_sni_fingerprint_and_alpn(self):
        outbound = uri_to_xray_outbound(
            "https://user:secret@proxy.example.org:443?sni=tls.example.org&fp=firefox&alpn=h2"
        )
        self.assertEqual(outbound["protocol"], "http")
        tls = outbound["streamSettings"]["tlsSettings"]
        self.assertEqual(tls["serverName"], "tls.example.org")
        self.assertEqual(tls["fingerprint"], "firefox")
        self.assertEqual(tls["alpn"], ["h2"])

    def test_reality_spiderx_is_not_unquoted_twice(self):
        uri = (
            "vless://11111111-1111-4111-8111-111111111111@de.example.org:443"
            "?encryption=none&security=reality&sni=www.example.com&pbk=PUBKEY&sid=1234"
            "&spx=%252Falready-escaped&type=tcp#x"
        )
        outbound = uri_to_xray_outbound(uri)
        self.assertEqual(outbound["streamSettings"]["realitySettings"]["spiderX"], "%2Falready-escaped")

    def test_xhttp_extra_query_is_decoded_once(self):
        extra = {"path": "/percent%2Fkept", "header": "X-Test"}
        encoded_extra = quote(json.dumps(extra, separators=(",", ":")), safe="")
        uri = (
            "vless://11111111-1111-4111-8111-111111111111@de.example.org:443"
            "?security=tls&type=xhttp&extra=" + encoded_extra + "#x"
        )
        outbound = uri_to_xray_outbound(uri)
        self.assertEqual(outbound["streamSettings"]["xhttpSettings"]["extra"], extra)

    def test_xhttp_extra_multi_encoded_json_is_decoded_safely(self):
        extra = {"path": "/percent%2Fkept", "header": "X-Test"}
        payload = json.dumps(extra, separators=(",", ":"))
        for encoding_layers in range(2, 7):
            with self.subTest(encoding_layers=encoding_layers):
                encoded_extra = payload
                for _ in range(encoding_layers):
                    encoded_extra = quote(encoded_extra, safe="")
                uri = (
                    "vless://11111111-1111-4111-8111-111111111111@de.example.org:443"
                    "?security=tls&type=xhttp&extra=" + encoded_extra + "#x"
                )
                outbound = uri_to_xray_outbound(uri)
                self.assertEqual(
                    outbound["streamSettings"]["xhttpSettings"]["extra"],
                    extra,
                )

    def test_xhttp_extra_scalar_is_omitted_without_dropping_proxy(self):
        uri = (
            f"vless://{UUIDS[0]}@de.example.org:443"
            "?security=tls&type=xhttp&path=%2Fedge&mode=packet-up&extra=1#x"
        )
        diagnostics = []

        outbound = uri_to_xray_outbound(uri, diagnostics=diagnostics)
        settings = outbound["streamSettings"]["xhttpSettings"]

        self.assertEqual(outbound["protocol"], "vless")
        self.assertEqual(outbound["settings"]["address"], "de.example.org")
        self.assertEqual(settings["path"], "/edge")
        self.assertEqual(settings["mode"], "packet-up")
        self.assertNotIn("extra", settings)
        self.assertEqual(
            diagnostics,
            [{"field": "xhttp.extra", "reason": "valid_json_not_object"}],
        )

    def test_xhttp_extra_invalid_text_is_omitted_and_reported(self):
        uri = (
            f"vless://{UUIDS[0]}@de.example.org:443"
            "?security=tls&type=xhttp&path=%2Fedge&extra=invalid#x"
        )
        diagnostics = []

        outbound = uri_to_xray_outbound(uri, diagnostics=diagnostics)

        self.assertEqual(
            outbound["streamSettings"]["xhttpSettings"]["path"],
            "/edge",
        )
        self.assertEqual(
            diagnostics,
            [{"field": "xhttp.extra", "reason": "invalid_json"}],
        )

    def test_json_builder_reports_omitted_optional_xhttp_extra_and_keeps_node(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            input_file, config_path = self._fixture(root)
            records = json.loads(input_file.read_text(encoding="utf-8"))
            records[0]["uri"] = (
                f"vless://{UUIDS[0]}@de1.example.org:443"
                "?security=tls&type=xhttp&path=%2Fedge&mode=packet-up&extra=1#x"
            )
            input_file.write_text(json.dumps(records, ensure_ascii=False), encoding="utf-8")

            output_dir = root / "publish"
            report = build_country_outputs(
                input_file,
                output_dir,
                config_path,
                "cheesyx-rudy/AeryxVPNJSON",
                "main",
                datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc),
            )

            self.assertEqual(report["status"], "built")
            self.assertEqual(report["xhttp_extra_omitted_count"], 1)
            self.assertEqual(
                report["xhttp_extra_omission_reasons"],
                {"valid_json_not_object": 1},
            )
            self.assertEqual(report["published_config_count"], len(records))

            profiles = json.loads(
                (output_dir / "AeryxVPN.json").read_text(encoding="utf-8")
            )
            matching_outbounds = []
            for profile in profiles:
                for outbound in profile.get("outbounds", []):
                    if (
                        isinstance(outbound, dict)
                        and outbound.get("protocol") == "vless"
                        and (outbound.get("settings") or {}).get("address") == "de1.example.org"
                        and (outbound.get("streamSettings") or {}).get("network") == "xhttp"
                    ):
                        matching_outbounds.append(outbound)

            self.assertTrue(matching_outbounds)
            for outbound in matching_outbounds:
                xhttp_settings = outbound["streamSettings"]["xhttpSettings"]
                self.assertEqual(xhttp_settings["path"], "/edge")
                self.assertEqual(xhttp_settings["mode"], "packet-up")
                self.assertNotIn("extra", xhttp_settings)

    def test_xhttp_extra_survives_xray_json_uri_round_trip(self):
        from aeryx_json_parser.adapters import _xray_outbound_to_uri

        original = {
            "protocol": "vless",
            "tag": "xhttp-node",
            "settings": {"vnext": [{"address": "de.example.org", "port": 443, "users": [{"id": UUIDS[0], "encryption": "none"}]}]},
            "streamSettings": {
                "network": "xhttp",
                "security": "tls",
                "tlsSettings": {"serverName": "cdn.example.org", "fingerprint": "chrome"},
                "xhttpSettings": {
                    "path": "/assets",
                    "mode": "stream-up",
                    "host": "cdn.example.org",
                    "extra": {"noSSEHeader": True, "scMaxEachPostBytes": "1000000", "xmux": {"maxConcurrency": "16-32"}},
                },
            },
        }
        uri = _xray_outbound_to_uri(original)
        self.assertIsNotNone(uri)
        rebuilt = uri_to_xray_outbound(uri)["streamSettings"]["xhttpSettings"]
        self.assertEqual(rebuilt["path"], "/assets")
        self.assertEqual(rebuilt["mode"], "stream-up")
        self.assertEqual(rebuilt["host"], "cdn.example.org")
        self.assertEqual(rebuilt["extra"], original["streamSettings"]["xhttpSettings"]["extra"])

    def test_xhttp_legacy_top_level_settings_are_folded_into_extra(self):
        from aeryx_json_parser.adapters import _xray_outbound_to_uri

        original = {
            "protocol": "vless",
            "tag": "legacy-xhttp",
            "settings": {"vnext": [{"address": "de.example.org", "port": 443, "users": [{"id": UUIDS[0], "encryption": "none"}]}]},
            "streamSettings": {
                "network": "xhttp",
                "security": "tls",
                "tlsSettings": {"serverName": "de.example.org"},
                "xhttpSettings": {"path": "/up", "mode": "auto", "host": "cdn.example.org", "xPaddingBytes": "100-1000", "noSSEHeader": True},
            },
        }
        rebuilt = uri_to_xray_outbound(_xray_outbound_to_uri(original))["streamSettings"]["xhttpSettings"]
        self.assertEqual(rebuilt["extra"], {"xPaddingBytes": "100-1000", "noSSEHeader": True})

    def test_mihomo_xhttp_opts_are_kept_in_uri(self):
        from aeryx_json_parser.adapters import clash_proxy_to_uri

        proxy = {
            "name": "mihomo-xhttp", "type": "vless", "server": "de.example.org", "port": 443, "uuid": UUIDS[0],
            "tls": True, "servername": "cdn.example.org", "network": "xhttp",
            "xhttp-opts": {"path": "/up", "host": "cdn.example.org", "mode": "stream-one", "x-padding-bytes": "100-1000"},
        }
        uri = clash_proxy_to_uri(proxy)
        self.assertIn("type=xhttp", uri)
        self.assertIn("path=%2Fup", uri)
        self.assertIn("mode=stream-one", uri)
        rebuilt = uri_to_xray_outbound(uri)["streamSettings"]["xhttpSettings"]
        self.assertEqual(rebuilt["path"], "/up")
        self.assertEqual(rebuilt["mode"], "stream-one")
        self.assertEqual(rebuilt["extra"]["xPaddingBytes"], "100-1000")

    def test_sing_box_plain_tls_is_not_misread_as_reality(self):
        from aeryx_json_parser.adapters import _singbox_outbound_to_uri

        plain = {"type": "vless", "tag": "n", "server": "de.example.org", "server_port": 443, "uuid": UUIDS[0],
                 "tls": {"enabled": True, "server_name": "de.example.org"}}
        uri = _singbox_outbound_to_uri(plain)
        self.assertIn("security=tls", uri)
        self.assertNotIn("pbk=", uri)
        self.assertEqual(uri_to_xray_outbound(uri)["streamSettings"]["security"], "tls")

        reality = {"type": "vless", "tag": "r", "server": "de.example.org", "server_port": 443, "uuid": UUIDS[0],
                   "tls": {"enabled": True, "server_name": "de.example.org", "reality": {"public_key": "PBK", "short_id": "12ab"}}}
        uri2 = _singbox_outbound_to_uri(reality)
        self.assertIn("security=reality", uri2)
        self.assertIn("pbk=PBK", uri2)
        self.assertEqual(uri_to_xray_outbound(uri2)["streamSettings"]["security"], "reality")

    def test_xhttp_validator_config_keeps_extra(self):
        extra = quote(json.dumps({"noSSEHeader": True, "xmux": {"maxConnections": "2-3"}}, separators=(",", ":")), safe="")
        uri = (
            "vless://11111111-1111-4111-8111-111111111111@de.example.org:443"
            "?security=tls&type=xhttp&path=%2Fup&host=cdn.example.org&mode=stream-up&extra=" + extra + "#x"
        )
        cfg = uri_to_xray_outbound(uri)
        xhttp = cfg["streamSettings"]["xhttpSettings"]
        self.assertEqual(xhttp["mode"], "stream-up")
        self.assertEqual(xhttp["extra"], {"noSSEHeader": True, "xmux": {"maxConnections": "2-3"}})

    def test_converter_builds_vmess_socks_and_httpupgrade(self):
        payload = {
            "add": "de.example.org", "port": "443", "id": UUIDS[0], "aid": "0",
            "scy": "auto", "net": "ws", "type": "none", "host": "cdn.example.org",
            "path": "/socket", "tls": "tls", "sni": "de.example.org",
        }
        encoded = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode().rstrip("=")
        vmess = uri_to_xray_outbound(f"vmess://{encoded}#Germany")
        self.assertEqual(vmess["protocol"], "vmess")
        self.assertEqual(vmess["streamSettings"]["network"], "ws")
        self.assertEqual(vmess["streamSettings"]["wsSettings"]["path"], "/socket")
        self.assertEqual(vmess["streamSettings"]["wsSettings"]["host"], "cdn.example.org")

        socks = uri_to_xray_outbound("socks://user:pass@de.example.org:1080#Germany")
        self.assertEqual(socks["protocol"], "socks")
        self.assertEqual({k: socks["settings"][k] for k in ("user", "pass")}, {"user": "user", "pass": "pass"})

        upgrade = uri_to_xray_outbound("vless://11111111-1111-4111-8111-111111111111@de.example.org:443?security=tls&type=httpupgrade&host=cdn.example.org&path=%2Fconnect&sni=de.example.org#Germany")
        self.assertEqual(upgrade["streamSettings"]["network"], "httpupgrade")
        self.assertEqual(upgrade["streamSettings"]["httpupgradeSettings"]["host"], "cdn.example.org")

    def test_legacy_allow_insecure_is_never_emitted_for_modern_xray(self):
        outbound = uri_to_xray_outbound(
            "vless://11111111-1111-4111-8111-111111111111@de.example.org:443"
            "?security=tls&type=tcp&sni=de.example.org&allowInsecure=1#legacy-insecure"
        )
        tls = outbound["streamSettings"]["tlsSettings"]
        self.assertNotIn("allowInsecure", tls)
        self.assertEqual(tls["serverName"], "de.example.org")

    def test_explicit_modern_tls_pin_and_verify_name_are_preserved(self):
        pin = "a" * 64
        outbound = uri_to_xray_outbound(
            "vless://11111111-1111-4111-8111-111111111111@de.example.org:443"
            f"?security=tls&sni=de.example.org&pinnedPeerCertSha256={pin}&verifyPeerCertByName=de.example.org#pinned"
        )
        tls = outbound["streamSettings"]["tlsSettings"]
        self.assertEqual(tls["pinnedPeerCertSha256"], pin)
        self.assertEqual(tls["verifyPeerCertByName"], "de.example.org")

    def test_hysteria2_maps_to_native_xray_hysteria_outbound(self):
        uri = (
            "hysteria2://secret@hy2.example.org:443?sni=front.example.org"
            "&obfs=salamander&obfs-password=mask-secret&mport=20000-50000&mportHopInt=15-30#hy2"
        )
        outbound = uri_to_xray_outbound(uri)

        self.assertEqual(outbound["protocol"], "hysteria")
        self.assertEqual(outbound["settings"]["version"], 2)
        self.assertEqual(outbound["settings"]["address"], "hy2.example.org")
        self.assertEqual(outbound["settings"]["port"], 443)
        self.assertEqual(outbound["streamSettings"]["network"], "hysteria")
        self.assertEqual(outbound["streamSettings"]["method"], "hysteria")
        self.assertEqual(outbound["streamSettings"]["hysteriaSettings"]["version"], 2)
        masks = outbound["streamSettings"]["finalmask"]["udp"]
        self.assertEqual(masks[0]["type"], "salamander")
        self.assertEqual(masks[0]["settings"]["password"], "mask-secret")
        self.assertEqual(masks[1]["type"], "udphop")
        self.assertEqual(masks[1]["settings"], {
            "mode": "intervalremote",
            "interval": "15-30",
            "remotePorts": "20000-50000",
        })

    def test_public_ip_without_tls_is_converted_without_pre_filtering(self):
        uri = "vless://11111111-1111-4111-8111-111111111111@8.8.8.8:443?encryption=none&type=tcp#Plain IP"
        outbound = uri_to_xray_outbound(uri)
        self.assertEqual(outbound["protocol"], "vless")
        self.assertEqual(outbound["settings"]["address"], "8.8.8.8")

    def test_unsupported_xray_protocols_are_rejected_instead_of_published_broken(self):
        for uri in [
            "tuic://11111111-1111-4111-8111-111111111111:password@de.example.org:443?sni=de.example.org#x",
            "anytls://password@de.example.org:443?sni=de.example.org#x",
            "hysteria://password@de.example.org:443?sni=de.example.org#x",
        ]:
            with self.subTest(scheme=uri.split(":", 1)[0]):
                with self.assertRaises(ValueError):
                    uri_to_xray_outbound(uri)

    def test_diagnostics_do_not_expose_proxy_uris_or_passwords(self):
        with tempfile.TemporaryDirectory() as td:
            out, _ = self._build(Path(td))
            report = (out / "build-report.json").read_text(encoding="utf-8")
            metadata = (out / "AeryxVPN.metadata.json").read_text(encoding="utf-8")
            self.assertNotIn("vless://", report)
            self.assertNotIn("password-3", report)
            self.assertNotIn("vless://", metadata)
            self.assertNotIn("password-3", metadata)

    def test_missing_reality_public_key_skips_only_that_node_and_builds_remaining_nodes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source, config = self._fixture(root)
            records = json.loads(source.read_text(encoding="utf-8"))
            malformed = node("DE", "Germany", 1)
            malformed["uri"] = (
                "vless://11111111-1111-4111-8111-111111111111@ru-kz.x8lab.org:443"
                "?encryption=none&security=reality&sni=ru-kz.x8lab.org&type=tcp#Europe"
            )
            malformed["name"] = "Europe"
            records.insert(0, malformed)
            source.write_text(json.dumps(records, ensure_ascii=False), encoding="utf-8")

            out = root / "publish"
            report = build_country_outputs(source, out, config, "owner/repo", "main")
            profiles = json.loads((out / "AeryxVPN.json").read_text(encoding="utf-8"))
            auto_nodes = [
                item for item in profiles[0]["outbounds"]
                if item.get("protocol") not in {"freedom", "blackhole"}
            ]
            self.assertEqual(report["status"], "built")
            self.assertEqual(report["published_config_count"], 6)
            self.assertEqual(report["conversion_failures"], 1)
            self.assertEqual(
                report["conversion_failure_reasons"],
                {"reality_public_key_missing": 1},
            )
            self.assertFalse(any(
                item.get("settings", {}).get("address") == "ru-kz.x8lab.org"
                for item in auto_nodes
            ))
            metadata = json.loads(
                (out / "AeryxVPN.metadata.json").read_text(encoding="utf-8")
            )["metadata"]
            self.assertEqual(metadata["conversion_failures"], 1)
            self.assertEqual(
                metadata["conversion_failure_reasons"],
                {"reality_public_key_missing": 1},
            )

    def test_safety_stop_preserves_existing_previous_subscription(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            input_file = root / "parsed_proxies.json"
            input_file.write_text("[]", encoding="utf-8")
            out = root / "publish"
            out.mkdir()
            previous = out / "AeryxVPN.json"
            previous.write_text('[{"existing":true}]', encoding="utf-8")
            config = Path(__file__).resolve().parents[1] / "config" / "settings.yaml"
            with self.assertRaisesRegex(ValueError, "No Xray-compatible configurations"):
                build_country_outputs(input_file, out, config)
            self.assertEqual(previous.read_text(encoding="utf-8"), '[{"existing":true}]')

    def test_failed_late_build_preserves_previous_complete_output(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source, config = self._fixture(root)
            out = root / "publish"
            out.mkdir()
            previous = out / "AeryxVPN.json"
            previous.write_text('[{"previous":true}]', encoding="utf-8")
            original_writer = json_builder._write_json

            def fail_metadata(path, value):
                if Path(path).name == "AeryxVPN.metadata.json":
                    raise RuntimeError("simulated late write failure")
                return original_writer(path, value)

            with patch.object(json_builder, "_write_json", side_effect=fail_metadata):
                with self.assertRaisesRegex(RuntimeError, "simulated late write failure"):
                    build_country_outputs(source, out, config, "owner/repo", "main")
            self.assertEqual(previous.read_text(encoding="utf-8"), '[{"previous":true}]')
            self.assertFalse(any(p.name.startswith(".publish.staging-") for p in root.iterdir()))


if __name__ == "__main__":
    unittest.main()


def test_exact_duplicate_uri_occurrences_are_kept_in_happ_json(tmp_path):
    case = UnifiedJSONBuilderTests()
    source, config = case._fixture(tmp_path)
    records = json.loads(source.read_text(encoding="utf-8"))
    records.insert(1, dict(records[0]))
    source.write_text(json.dumps(records, ensure_ascii=False), encoding="utf-8")
    out = tmp_path / "publish"
    report = build_country_outputs(
        source,
        out,
        config,
        "cheesyx-rudy/AeryxVPNJSON",
        "main",
        datetime(2026, 10, 27, 12, 0, tzinfo=timezone.utc),
    )
    assert report["published_config_count"] == 7
    metadata = json.loads((out / "AeryxVPN.metadata.json").read_text(encoding="utf-8"))
    assert metadata["metadata"]["validated_config_count"] == 7



def test_source_profile_only_is_preserved_without_fabricating_auto_or_country_profiles(tmp_path):
    case = UnifiedJSONBuilderTests()
    source, config = case._fixture(tmp_path)
    source.write_text("[]", encoding="utf-8")
    profile = {
        "remarks": "Original only profile",
        "inbounds": [{"tag": "in", "protocol": "socks", "listen": "127.0.0.1", "port": 1080}],
        "outbounds": [{"tag": "wg", "protocol": "wireguard", "settings": {"privateKey": "preserve"}}],
        "routing": {"rules": [{"type": "field", "domain": ["domain:unchanged.example"]}]},
        "dns": {"servers": ["9.9.9.9"]},
    }
    (tmp_path / "source_profiles.json").write_text(
        json.dumps([{"source_index": 1, "profile_index": 1, "profile": profile}], ensure_ascii=False),
        encoding="utf-8",
    )
    out = tmp_path / "publish"
    report = build_country_outputs(source, out, config, "owner/repo", "main")
    profiles = json.loads((out / "AeryxVPN.json").read_text(encoding="utf-8"))
    metadata = json.loads((out / "AeryxVPN.metadata.json").read_text(encoding="utf-8"))["metadata"]
    assert profiles == [profile]
    assert report["country_count"] == 0
    assert report["profile_count"] == 1
    assert metadata["auto_profile_included"] is False
    assert metadata["countries"] == []


def test_complete_source_profile_is_appended_without_rewriting_outer_fields(tmp_path):
    case = UnifiedJSONBuilderTests()
    source, config = case._fixture(tmp_path)
    records = json.loads(source.read_text(encoding="utf-8"))
    records[0]["passthrough_xray_profile"] = True
    records[0]["name"] = "🇩🇪 Germany • Untouched source profile"
    records[0]["xray_outbound"] = {
        "protocol": "vless",
        "tag": "source-proxy",
        "settings": {"address": "node.example", "port": 443, "id": UUIDS[0], "encryption": "none"},
        "streamSettings": {"sockopt": {"dialerProxy": "fragment"}},
    }
    source.write_text(json.dumps(records, ensure_ascii=False), encoding="utf-8")
    profile = {
        "remarks": "Untouched source profile",
        "meta": {"source": "fixture"},
        "inbounds": [{"tag": "source-in", "protocol": "socks", "listen": "127.0.0.1", "port": 1080}],
        "outbounds": [
            {
                "tag": "source-proxy",
                "protocol": "vless",
                "settings": {
                    "address": "node.example",
                    "port": 443,
                    "id": "11111111-1111-4111-8111-111111111111",
                    "encryption": "none",
                },
                "streamSettings": {"sockopt": {"dialerProxy": "fragment"}},
            },
            {
                "tag": "fragment",
                "protocol": "freedom",
                "settings": {
                    "fragment": {
                        "packets": "1-1",
                        "length": "10-20",
                        "interval": "10-20",
                    }
                },
            },
            {"tag": "source-local-socks", "protocol": "socks", "settings": {"auth": "noauth", "udp": True}},
            {"tag": "direct", "protocol": "freedom", "settings": {}},
        ],
        "routing": {"domainStrategy": "AsIs", "rules": [{"type": "field", "domain": ["domain:keep.example"]}]},
        "dns": {"servers": ["9.9.9.9"]},
        "unknownOuterField": {"nested": [1, {"keep": True}]},
    }
    (tmp_path / "source_profiles.json").write_text(
        json.dumps([{"source_index": 1, "profile_index": 1, "profile": profile}], ensure_ascii=False),
        encoding="utf-8",
    )

    out = tmp_path / "publish"
    report = build_country_outputs(source, out, config, "owner/repo", "main")
    profiles = json.loads((out / "AeryxVPN.json").read_text(encoding="utf-8"))
    expected_source_profile = dict(profile)
    expected_source_profile["remarks"] = "🇩🇪 Германия"
    assert profiles[1] == expected_source_profile
    assert report["preserved_source_profile_count"] == 1
    assert report["preserved_source_outbound_count"] == 4
    assert report["preserved_source_proxy_outbound_count"] == 1
    assert report["total_proxy_config_count"] == 7
    metadata = json.loads((out / "AeryxVPN.metadata.json").read_text(encoding="utf-8"))["metadata"]
    assert metadata["preserved_source_profile_indices"] == [2]
    assert metadata["preserved_source_outbound_count"] == 4
    assert metadata["preserved_source_proxy_outbound_count"] == 1
    assert metadata["total_proxy_config_count"] == 7
    auto_profile = profiles[0]
    auto_nodes = [
        item for item in auto_profile["outbounds"]
        if item.get("protocol") not in {"freedom", "blackhole"}
    ]
    assert len(auto_nodes) == 6
    auto_by_tag = {item["tag"]: item for item in auto_profile["outbounds"]}
    assert auto_by_tag["proxy-1"]["streamSettings"]["sockopt"]["dialerProxy"] == "fragment"
    assert auto_by_tag["fragment"]["settings"] == {
        "fragment": {"packets": "1-1", "length": "10-20", "interval": "10-20"}
    }
    assert profiles[1]["remarks"] == "🇩🇪 Германия"
    validate_xray_profile_outbound_dependencies(auto_profile)
    validate_xray_profile_outbound_dependencies(profiles[1])


def test_location_profiles_are_renamed_and_lte_labels_are_marked(tmp_path):
    case = UnifiedJSONBuilderTests()
    source, config = case._fixture(tmp_path)
    records = json.loads(source.read_text(encoding="utf-8"))[:1]
    records[0]["passthrough_xray_profile"] = True
    records[0]["name"] = "🇩🇪 Germany • Белые списки / Обход БС / LTE"
    outbound = uri_to_xray_outbound(records[0]["uri"])
    outbound["tag"] = "stock-proxy"
    records[0]["xray_outbound"] = outbound
    source.write_text(json.dumps(records, ensure_ascii=False), encoding="utf-8")

    source_profile = {
        "remarks": "Stock provider profile",
        "meta": {"keep": True},
        "inbounds": [{"tag": "source-in", "protocol": "socks", "listen": "127.0.0.1", "port": 1080}],
        "outbounds": [dict(outbound)],
        "routing": {"rules": [{"type": "field", "domain": ["domain:preserve.example"]}]},
        "dns": {"servers": ["9.9.9.9"]},
    }
    (tmp_path / "source_profiles.json").write_text(
        json.dumps([{"source_index": 1, "profile_index": 1, "profile": source_profile}], ensure_ascii=False),
        encoding="utf-8",
    )

    out = tmp_path / "publish"
    report = build_country_outputs(source, out, config, "owner/repo", "main")
    profiles = json.loads((out / "AeryxVPN.json").read_text(encoding="utf-8"))
    assert report["profile_count"] == 2  # one global Auto + one complete source profile
    assert [profile["remarks"] for profile in profiles] == [
        "🇪🇺 Автовыбор",
        "🇩🇪 Германия • LTE",
    ]
    auto_tags = [item["tag"] for item in profiles[0]["outbounds"] if item.get("protocol") == "vless"]
    assert auto_tags == ["proxy-1 • LTE"]
    assert profiles[1]["meta"] == {"keep": True}
    assert profiles[1]["routing"] == source_profile["routing"]
    assert profiles[1]["dns"] == source_profile["dns"]
    assert profiles[1]["outbounds"] == source_profile["outbounds"]


def test_lte_name_detector_recognizes_common_variants():
    for label in (
        "БС",
        "Польша • Белые списки",
        "Обход БС",
        "обход белых списков",
        "Whitelist",
        "White list",
        "BС bypass",
        "LTE",
        "LTE DE 01",
        "4G",
        "5G",
        "Mobile Internet",
        "Cellular network",
        "Мобильный интернет",
        "Мобильная сеть",
        "обход блокировок",
        "DPI обход",
        "Антиблок",
    ):
        assert json_builder._has_lte_label(label), label
    for label in ("Германия", "Польша #2", "обычная конфигурация", "4 games", "mobile client"):
        assert not json_builder._has_lte_label(label), label


def test_uri_only_nodes_with_lte_labels_get_a_separate_lte_profile(tmp_path):
    case = UnifiedJSONBuilderTests()
    source, config = case._fixture(tmp_path)
    records = json.loads(source.read_text(encoding="utf-8"))
    records[0]["name"] = "Germany LTE"
    source.write_text(json.dumps(records, ensure_ascii=False), encoding="utf-8")

    out = tmp_path / "publish"
    build_country_outputs(source, out, config, "owner/repo", "main")
    profiles = json.loads((out / "AeryxVPN.json").read_text(encoding="utf-8"))
    names = [profile["remarks"] for profile in profiles]

    assert "🇩🇪 Германия • LTE" in names
    assert "🇩🇪 Германия" in names
    lte_profile = next(profile for profile in profiles if profile["remarks"] == "🇩🇪 Германия • LTE")
    lte_nodes = [
        item for item in lte_profile["outbounds"]
        if item.get("protocol") not in {"freedom", "blackhole"}
    ]
    assert len(lte_nodes) == 1
    assert lte_nodes[0]["tag"].endswith("• LTE")


def test_source_profile_matching_uses_full_outbound_before_endpoint_identity():
    base_settings = {
        "address": "shared.example",
        "port": 443,
        "id": UUIDS[0],
        "encryption": "none",
    }
    outbound_a = {
        "tag": "same-endpoint-a",
        "protocol": "vless",
        "settings": dict(base_settings),
        "streamSettings": {"sockopt": {"dialerProxy": "fragment"}},
    }
    outbound_b = {
        "tag": "same-endpoint-b",
        "protocol": "vless",
        "settings": dict(base_settings),
        "streamSettings": {"sockopt": {"dialerProxy": "proxy"}},
    }
    fragment = {"tag": "fragment", "protocol": "freedom", "settings": {}}
    proxy = {"tag": "proxy", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}}
    profile_a = {"remarks": "Repeated profile name", "outbounds": [outbound_a, fragment]}
    profile_b = {"remarks": "Repeated profile name", "outbounds": [outbound_b, proxy]}

    record = {"name": "Repeated profile name"}
    matched = json_builder._find_source_profile_for_outbound(
        record, outbound_b, [profile_a, profile_b]
    )

    assert matched is profile_b
    dependencies = json_builder._source_profile_dependencies(
        record, outbound_b, [profile_a, profile_b], {"direct", "block"}
    )
    assert dependencies == [proxy]


def test_invalid_source_profile_does_not_abort_publish_and_only_dangling_node_is_omitted(tmp_path):
    case = UnifiedJSONBuilderTests()
    source, config = case._fixture(tmp_path)
    records = json.loads(source.read_text(encoding="utf-8"))

    broken_record = dict(records[0])
    broken_record["passthrough_xray_profile"] = True
    broken_outbound = uri_to_xray_outbound(broken_record["uri"])
    broken_outbound["tag"] = "zero-proxy"
    broken_outbound.setdefault("streamSettings", {}).setdefault("sockopt", {})["dialerProxy"] = "proxy"
    broken_record["xray_outbound"] = broken_outbound
    broken_record["name"] = "🇪🇺 Zero | Автовыбор"
    records[0] = broken_record
    source.write_text(json.dumps(records, ensure_ascii=False), encoding="utf-8")

    source_profile = {
        "remarks": "🇪🇺 Zero | Автовыбор",
        "inbounds": [],
        "outbounds": [copy.deepcopy(broken_outbound)],
        "routing": {"rules": []},
        "dns": {"servers": ["1.1.1.1"]},
    }
    (tmp_path / "source_profiles.json").write_text(
        json.dumps(
            [{"source_index": 1, "profile_index": 1, "profile": source_profile}],
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    out = tmp_path / "publish"
    report = build_country_outputs(
        source, out, config, "owner/repo", "main",
        datetime(2026, 10, 27, 12, 0, tzinfo=timezone.utc),
    )
    profiles = json.loads((out / "AeryxVPN.json").read_text(encoding="utf-8"))
    metadata = json.loads((out / "AeryxVPN.metadata.json").read_text(encoding="utf-8"))["metadata"]

    assert report["status"] == "built"
    assert report["invalid_source_profile_count"] == 1
    assert report["source_dependency_omitted_config_count"] == 1
    assert report["published_config_count"] == 5
    assert report["preserved_source_profile_count"] == 0
    assert all(profile["remarks"] != "🇪🇺 Zero | Автовыбор" for profile in profiles)
    assert metadata["invalid_source_profile_count"] == 1
    assert metadata["source_dependency_omitted_config_count"] == 1

    auto = next(profile for profile in profiles if profile["remarks"] == "🇪🇺 Автовыбор")
    proxy_nodes = [
        item for item in auto["outbounds"]
        if item.get("protocol") not in {"freedom", "blackhole"}
    ]
    assert len(proxy_nodes) == 5
    validate_xray_profile_outbound_dependencies(auto)


def test_xray_unsupported_nodes_are_counted_without_blocking_compatible_json(tmp_path):
    case = UnifiedJSONBuilderTests()
    source, config = case._fixture(tmp_path)
    records = json.loads(source.read_text(encoding="utf-8"))
    records.extend([
        {
            "uri": "tuic://11111111-1111-4111-8111-111111111111:secret@tuic.example.org:443?sni=example.org",
            "scheme": "tuic",
            "host": "tuic.example.org",
            "port": 443,
            "name": "TUIC",
        },
        {
            "uri": "anytls://secret@anytls.example.org:443?sni=example.org",
            "scheme": "anytls",
            "host": "anytls.example.org",
            "port": 443,
            "name": "AnyTLS",
        },
        {
            "uri": "hysteria://secret@hy.example.org:443?sni=example.org",
            "scheme": "hysteria",
            "host": "hy.example.org",
            "port": 443,
            "name": "Hysteria v1",
        },
    ])
    source.write_text(json.dumps(records, ensure_ascii=False), encoding="utf-8")
    out = tmp_path / "publish"
    report = build_country_outputs(source, out, config, "owner/repo", "main")
    assert report["xray_omitted_config_count"] == 3
    assert report["xray_omitted_protocol_counts"] == {
        "anytls": 1,
        "hysteria": 1,
        "tuic": 1,
    }
    metadata = json.loads((out / "AeryxVPN.metadata.json").read_text(encoding="utf-8"))["metadata"]
    assert metadata["xray_omitted_config_count"] == 3
    assert metadata["validated_config_count"] == 6



def test_auto_profile_keeps_distinct_fragment_dependencies_for_each_source_proxy():
    fragment_default = {
        "tag": "fragment",
        "protocol": "freedom",
        "settings": {
            "fragment": {
                "packets": "1-1",
                "length": "10-20",
                "interval": "10-20",
            }
        },
    }
    fragment_russia = {
        "tag": "fragment",
        "protocol": "freedom",
        "settings": {
            "fragment": {
                "packets": "1-1",
                "length": "10-20",
                "interval": "10-20",
                "maxSplit": 3,
            }
        },
    }

    def source_record(index: int, fragment: dict) -> dict:
        return {
            "xray": {
                "tag": "source-proxy",
                "protocol": "vless",
                "settings": {
                    "address": f"node-{index}.example",
                    "port": 443,
                    "id": UUIDS[index - 1],
                    "encryption": "none",
                },
                "streamSettings": {"sockopt": {"dialerProxy": "fragment"}},
            },
            "dependent_outbounds": [fragment],
            "preserve_source_fields": True,
        }

    profile = build_xray_json_profile(
        "🇪🇺 Автовыбор",
        [source_record(1, fragment_default), source_record(2, fragment_russia)],
    )
    by_tag = {item["tag"]: item for item in profile["outbounds"]}

    assert by_tag["proxy-1"]["streamSettings"]["sockopt"]["dialerProxy"] == "fragment"
    assert by_tag["proxy-2"]["streamSettings"]["sockopt"]["dialerProxy"] == "fragment-2"
    assert by_tag["fragment"]["settings"] == fragment_default["settings"]
    assert by_tag["fragment-2"]["settings"] == fragment_russia["settings"]
    assert len(by_tag) == len(profile["outbounds"])
    validate_xray_profile_outbound_dependencies(profile)


def test_identical_source_dependencies_are_deduplicated_in_generated_profiles():
    fragment = {
        "tag": "fragment",
        "protocol": "freedom",
        "settings": {"fragment": {"packets": "1-1", "length": "10-20", "interval": "10-20"}},
    }
    records = []
    for index in (1, 2):
        records.append({
            "xray": {
                "tag": "source-proxy",
                "protocol": "vless",
                "settings": {
                    "address": f"node-{index}.example",
                    "port": 443,
                    "id": UUIDS[index - 1],
                    "encryption": "none",
                },
                "streamSettings": {"sockopt": {"dialerProxy": "fragment"}},
            },
            "dependent_outbounds": [fragment],
            "preserve_source_fields": True,
        })
    profile = build_xray_json_profile("Germany", records)
    fragment_outbounds = [item for item in profile["outbounds"] if item.get("tag", "").startswith("fragment")]
    assert [item["tag"] for item in fragment_outbounds] == ["fragment"]
    assert all(
        item["streamSettings"]["sockopt"]["dialerProxy"] == "fragment"
        for item in profile["outbounds"]
        if item.get("tag", "").startswith("proxy-")
    )
    validate_xray_profile_outbound_dependencies(profile)


def test_profile_dependency_validation_rejects_dangling_dialer_proxy_reference():
    broken = {
        "remarks": "broken fixture",
        "outbounds": [{
            "tag": "proxy-1",
            "protocol": "vless",
            "settings": {},
            "streamSettings": {"sockopt": {"dialerProxy": "missing-fragment"}},
        }],
    }
    with unittest.TestCase().assertRaisesRegex(ValueError, "missing-fragment"):
        validate_xray_profile_outbound_dependencies(broken)



def test_source_profile_country_name_wins_over_mixed_endpoint_geography():
    profile = {"remarks": "Germany | White Lists", "outbounds": []}
    matched = [{"country": "DE"}, {"country": "US"}]
    result = json_builder._profile_location_name(
        profile,
        matched,
        {"DE": json_builder.Country("DE", "Germany", "test")},
    )
    assert result == "🇩🇪 Германия • LTE"

def test_source_outbound_country_name_and_lte_are_preserved():
    profile = {
        "remarks": "Provider nodes",
        "outbounds": [{"tag": "🇫🇮 Finland LTE", "protocol": "vless"}],
    }
    result = json_builder._profile_location_name(
        profile,
        [{"country": "DE"}, {"country": "US"}],
        {"FI": json_builder.Country("FI", "Finland", "test")},
    )
    assert result == "🇫🇮 Финляндия • LTE"
