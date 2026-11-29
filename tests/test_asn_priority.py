import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aeryx_json_parser.asn_priority import (
    apply_asn_priority,
    build_cymru_dns_name,
    parse_asn_provider_list,
    parse_cymru_txt,
    parse_cymru_txt_records,
)
from aeryx_json_parser.models import ProxyNode


class ASNPriorityTests(unittest.TestCase):
    def test_parse_provider_list(self):
        providers = parse_asn_provider_list(
            "# comment\nAS1234\tExample Hosting\n"
            "5678   Другой провайдер\n; skipped\nbad line\n"
        )
        self.assertEqual(providers, {1234: "Example Hosting", 5678: "Другой провайдер"})

    def test_build_cymru_dns_name_ipv4(self):
        self.assertEqual(
            build_cymru_dns_name("8.8.4.4"),
            "4.4.8.8.origin.asn.cymru.com",
        )

    def test_build_cymru_dns_name_ipv6(self):
        name = build_cymru_dns_name("2001:4860:4860::8888")
        self.assertTrue(name.endswith(".origin6.asn.cymru.com"))
        self.assertTrue(name.startswith("8.8.8.8.0.0.0.0."))

    def test_parse_cymru_txt(self):
        result = parse_cymru_txt(["64500 | 203.0.113.0/24 | RU | ripencc | 2024-01-01"])
        self.assertEqual(result, {"asn": 64500, "prefix": "203.0.113.0/24"})

    def test_parse_cymru_multiple_origin_records(self):
        records = parse_cymru_txt_records([
            "13335 | 203.0.113.0/24 | US | arin | 2024-01-01",
            "64500 | 203.0.113.0/24 | RU | ripencc | 2024-01-01",
        ])
        self.assertEqual([record["asn"] for record in records], [13335, 64500])
        self.assertEqual(parse_cymru_txt([
            "13335 | 203.0.113.0/24 | US | arin | 2024-01-01",
            "64500 | 203.0.113.0/24 | RU | ripencc | 2024-01-01",
        ])["asn"], 13335)

    def test_listed_asn_nodes_are_sorted_first_without_removal(self):
        priority = ProxyNode("vless://id@priority.example:443", "vless", "priority.example", 443)
        ordinary = ProxyNode("vless://id@ordinary.example:443", "vless", "ordinary.example", 443)
        nodes = [ordinary, priority]
        endpoint_info = {
            "priority.example": {"allowed_ips": ["8.8.8.8"], "resolved_ips": ["8.8.8.8"]},
            "ordinary.example": {"allowed_ips": ["1.1.1.1"], "resolved_ips": ["1.1.1.1"]},
        }

        def lookup(ip, timeout):
            if ip == "8.8.8.8":
                return {"asn": 64500, "prefix": "8.8.8.0/24"}
            return {"asn": 13335, "prefix": "1.1.1.0/24"}

        with tempfile.TemporaryDirectory() as temp_dir:
            cache_path = Path(temp_dir) / "asn-cache.json"
            with patch(
                "aeryx_json_parser.asn_priority.load_asn_provider_list",
                return_value=({64500: "Example Hosting"}, {"status": "fresh"}),
            ), patch(
                "aeryx_json_parser.asn_priority._lookup_cymru_dns",
                side_effect=lookup,
            ):
                report = apply_asn_priority(
                    nodes,
                    endpoint_info,
                    {"enabled": True, "lookup_workers": 2},
                    cache_path,
                )

        self.assertEqual([node.host for node in nodes], ["priority.example", "ordinary.example"])
        self.assertTrue(nodes[0].asn_priority)
        self.assertEqual(nodes[0].asn, 64500)
        self.assertEqual(nodes[0].asn_name, "Example Hosting")
        self.assertFalse(nodes[1].asn_priority)
        self.assertEqual(len(nodes), 2)
        self.assertEqual(report["priority_nodes"], 1)
        self.assertEqual(report["other_known_nodes"], 1)
        self.assertEqual(report["nodes_removed"], 0)

    def test_unavailable_list_fails_open(self):
        first = ProxyNode("vless://id@a.example:443", "vless", "a.example", 443)
        second = ProxyNode("vless://id@b.example:443", "vless", "b.example", 443)
        nodes = [first, second]
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch(
                "aeryx_json_parser.asn_priority.load_asn_provider_list",
                return_value=({}, {"status": "unavailable"}),
            ):
                report = apply_asn_priority(
                    nodes, {}, {"enabled": True}, Path(temp_dir) / "asn-cache.json"
                )
        self.assertEqual(nodes, [first, second])
        self.assertEqual(report["status"], "unavailable")
        self.assertEqual(report["nodes_removed"], 0)


if __name__ == "__main__":
    unittest.main()
