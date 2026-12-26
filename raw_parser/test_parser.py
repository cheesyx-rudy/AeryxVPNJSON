from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from parser import (
    extract_without_deduplication,
    load_sources,
    parse_source_line,
    write_subscription,
)


class RawParserTests(unittest.TestCase):
    def test_repeated_text_uri_occurrences_are_preserved(self):
        uri = "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#same"
        found, _ = extract_without_deduplication(f"{uri}\n{uri}\n")
        self.assertEqual(found, [uri, uri])

    def test_repeated_structured_nodes_are_preserved(self):
        yaml_text = """proxies:
  - name: first
    type: socks5
    server: 127.0.0.1
    port: 1080
  - name: second
    type: socks5
    server: 127.0.0.1
    port: 1080
"""
        found, _ = extract_without_deduplication(yaml_text)
        self.assertEqual(len(found), 2)
        self.assertEqual(found[0].split("#", 1)[0], found[1].split("#", 1)[0])

    def test_source_headers_are_parsed(self):
        source = parse_source_line(
            "https://example.com/sub | User-Agent: Test/1.0 | Authorization: Bearer ${TOKEN}",
            7,
        )
        self.assertEqual(source["headers"]["User-Agent"], "Test/1.0")
        self.assertEqual(source["headers"]["Authorization"], "Bearer ${TOKEN}")

    def test_source_file_keeps_repeated_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sources.txt"
            path.write_text(
                "https://example.com/sub\nhttps://example.com/sub\n",
                encoding="utf-8",
            )
            self.assertEqual(len(load_sources(path)), 2)

    def test_output_is_plain_lines_and_keeps_duplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "subscription.txt"
            write_subscription(path, ["vless://one", "vless://one"])
            self.assertEqual(
                path.read_text(encoding="utf-8"),
                "vless://one\nvless://one\n",
            )


if __name__ == "__main__":
    unittest.main()
