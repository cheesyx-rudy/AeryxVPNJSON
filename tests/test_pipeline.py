from __future__ import annotations

import io
import json
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import yaml

from aeryx_json_parser import pipeline
from aeryx_json_parser.models import FetchResult

UUID = "11111111-1111-4111-8111-111111111111"


def _settings(root: Path, *, routing_enabled: bool = False) -> Path:
    config = root / "settings.yaml"
    config.write_text(
        yaml.safe_dump(
            {
                "pipeline": {"max_runtime_seconds": 20},
                "fetch": {"max_total_sources": 20, "follow_depth": 0, "workers": 3},
                "check": {"mode": "proxy", "workers": 2},
                "location": {"database_path": str(root / "missing-country.mmdb"), "require_country": True},
                "routing": {
                    "happ_enabled": routing_enabled,
                    "include_in_subscription": True,
                    "profile_path": str(root / "missing-routing.json"),
                    "deeplink_path": str(root / "missing-routing.deeplink"),
                },
                "outputs": {
                    "directory": str(root / "out"),
                    "subscription_file": "AeryxVPN.txt",
                    "candidate_file": "candidate.txt",
                    "structured_file": "parsed.json",
                    "rejected_file": "rejected.txt",
                },
            },
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    return config


def _fetch_result(url: str, content: str, name: str = "source") -> FetchResult:
    return FetchResult(
        url=url,
        final_url=url,
        status="ok",
        status_code=200,
        content_type="text/plain",
        bytes_downloaded=len(content.encode("utf-8")),
        content=content,
        source_name=name,
    )


class PipelineFormatOnlyTests(unittest.TestCase):
    def test_proxy_mode_does_not_run_network_checks_and_keeps_all_nodes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sources = root / "sources.txt"
            sources.write_text("https://source.example/sub\n", encoding="utf-8")
            config = _settings(root)
            content = (
                f"vless://{UUID}@one.example:443?security=tls#one\n"
                f"vless://{UUID}@two.example:443?security=tls#two\n"
                f"vless://{UUID}@two.example:443?security=tls#two\n"
            )
            fake = _fetch_result("https://source.example/sub", content)
            with patch.object(pipeline.Fetcher, "fetch", return_value=fake):
                report = pipeline.run_pipeline(
                    config,
                    sources,
                    check_mode="proxy",
                    refresh_routing=False,
                )

            self.assertEqual(report["publish"]["status"], "published")
            self.assertEqual(report["counts"]["parsed_nodes"], 3)
            self.assertEqual(report["counts"]["candidate_nodes"], 3)
            self.assertEqual(report["counts"]["probe_rejected"], 0)
            self.assertEqual(report["counts"]["location_rejected"], 0)
            self.assertFalse(report["validation"]["network_checks_enabled"])
            self.assertEqual(report["validation"]["effective_mode"], "none")

            published = (root / "out" / "AeryxVPN.txt").read_text(encoding="utf-8")
            self.assertEqual(sum(line.startswith("vless://") for line in published.splitlines()), 3)
            records = json.loads((root / "out" / "parsed.json").read_text(encoding="utf-8"))
            self.assertEqual(len(records), 3)
            self.assertTrue(all(item["check_status"] == "not_checked_core_bypassed" for item in records))

    def test_xray_json_response_reaches_pipeline_without_losing_outbound_fields(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sources = root / "sources.txt"
            sources.write_text("https://source.example/sub\n", encoding="utf-8")
            config = _settings(root)
            outbound = {
                "protocol": "vless",
                "tag": "source-tag",
                "settings": {
                    "vnext": [{
                        "address": "node.example.org",
                        "port": 443,
                        "users": [{"id": UUID, "encryption": "none"}],
                    }]
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "reality",
                    "realitySettings": {
                        "serverName": "front.example.org",
                        "publicKey": "public-key",
                        "shortId": "1234",
                        "spiderX": "/edge",
                    },
                    "xhttpSettings": {
                        "path": "/upload",
                        "mode": "stream-one",
                        "extra": {"noSSEHeader": True, "scMaxEachPostBytes": "100000"},
                    },
                },
                "unknownFutureField": {"must": "be retained"},
            }
            content = json.dumps({"outbounds": [outbound, {"protocol": "freedom", "tag": "direct"}]})
            fake = _fetch_result("https://source.example/sub", content)

            with patch.object(pipeline.Fetcher, "fetch", return_value=fake):
                report = pipeline.run_pipeline(
                    config,
                    sources,
                    check_mode="proxy",
                    refresh_routing=False,
                )

            self.assertEqual(report["publish"]["status"], "published")
            self.assertEqual(report["counts"]["parsed_nodes"], 1)
            parsed = json.loads((root / "out" / "parsed.json").read_text(encoding="utf-8"))
            self.assertEqual(len(parsed), 1)
            preserved = parsed[0]["xray_outbound"]
            self.assertEqual(
                preserved["settings"],
                {
                    "address": "node.example.org",
                    "port": 443,
                    "id": UUID,
                    "encryption": "none",
                },
            )
            self.assertEqual(
                preserved["streamSettings"]["xhttpSettings"]["extra"]["noSSEHeader"],
                True,
            )
            self.assertEqual(preserved["unknownFutureField"], {"must": "be retained"})

    def test_source_cap_prevents_publication_with_unprocessed_feeds(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sources = root / "sources.txt"
            first_url = "https://first.example/sub"
            second_url = "https://second.example/sub"
            sources.write_text(first_url + "\n" + second_url + "\n", encoding="utf-8")
            config = _settings(root)
            values = yaml.safe_load(config.read_text(encoding="utf-8"))
            values["fetch"]["max_total_sources"] = 1
            config.write_text(yaml.safe_dump(values), encoding="utf-8")

            output_dir = root / "out"
            output_dir.mkdir()
            published = output_dir / "AeryxVPN.txt"
            previous = "vless://old@old.example:443#previous\n"
            published.write_text(previous, encoding="utf-8")
            good = _fetch_result(
                first_url,
                f"vless://{UUID}@first.example:443?security=tls#first",
                "first.example",
            )

            with patch.object(pipeline.Fetcher, "fetch", return_value=good) as fetch:
                report = pipeline.run_pipeline(
                    config,
                    sources,
                    check_mode="none",
                    refresh_routing=False,
                )

            self.assertEqual(fetch.call_count, 1)
            self.assertTrue(report["source_processing_incomplete"])
            self.assertEqual(report["publish"]["status"], "safety_stop_existing_kept")
            self.assertEqual(published.read_text(encoding="utf-8"), previous)
            self.assertTrue(any("source/time budget" in item for item in report["warnings"]))

    def test_successful_empty_or_unrecognized_source_allows_partial_publication(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sources = root / "sources.txt"
            good_url = "https://good.example/sub"
            empty_url = "https://empty.example/sub"
            sources.write_text(good_url + "\n" + empty_url + "\n", encoding="utf-8")
            config = _settings(root)
            output_dir = root / "out"
            output_dir.mkdir()
            published = output_dir / "AeryxVPN.txt"
            previous = "vless://old@old.example:443#previous\n"
            published.write_text(previous, encoding="utf-8")

            good = _fetch_result(
                good_url,
                f"vless://{UUID}@good.example:443?security=tls#good",
                "good.example",
            )
            empty = _fetch_result(
                empty_url,
                "This HTTP 200 response contains no supported proxy configuration.",
                "empty.example",
            )

            def fake_fetch(source, deadline=None):
                return good if source["url"] == good_url else empty

            with patch.object(pipeline.Fetcher, "fetch", side_effect=fake_fetch):
                report = pipeline.run_pipeline(
                    config,
                    sources,
                    check_mode="none",
                    refresh_routing=False,
                )

            self.assertEqual(report["publish"]["status"], "published")
            self.assertTrue(report["publish"]["partial"])
            self.assertEqual(report["counts"]["source_parse_errors"], 1)
            published_text = published.read_text(encoding="utf-8")
            self.assertIn(f"vless://{UUID}@good.example:443", published_text)
            self.assertNotIn("old@old.example", published_text)
            self.assertTrue(any("Partial source update" in item for item in report["warnings"]))

    def test_multiple_fetch_errors_allow_partial_publication(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sources = root / "sources.txt"
            good_url = "https://good.example/sub"
            bad_urls = [
                "https://unavailable-one.example/sub",
                "https://unavailable-two.example/sub",
            ]
            sources.write_text("\n".join([good_url, *bad_urls]) + "\n", encoding="utf-8")
            config = _settings(root)
            output_dir = root / "out"
            output_dir.mkdir()
            published = output_dir / "AeryxVPN.txt"
            previous = "vless://old@old.example:443#previous\n"
            published.write_text(previous, encoding="utf-8")

            good = _fetch_result(
                good_url,
                f"vless://{UUID}@good.example:443?security=tls#good",
                "good.example",
            )
            bad_results = {
                url: FetchResult(
                    url=url,
                    final_url=url,
                    status="error",
                    status_code=503,
                    error="HTTP 503",
                    source_name=url.split("/")[2],
                )
                for url in bad_urls
            }

            def fake_fetch(source, deadline=None):
                return good if source["url"] == good_url else bad_results[source["url"]]

            with patch.object(pipeline.Fetcher, "fetch", side_effect=fake_fetch):
                report = pipeline.run_pipeline(
                    config,
                    sources,
                    check_mode="none",
                    refresh_routing=False,
                )

            self.assertEqual(report["publish"]["status"], "published")
            self.assertTrue(report["publish"]["partial"])
            self.assertEqual(report["counts"]["source_errors"], 2)
            published_text = published.read_text(encoding="utf-8")
            self.assertIn(f"vless://{UUID}@good.example:443", published_text)
            self.assertNotIn("old@old.example", published_text)
            self.assertTrue(any("Partial source update" in item for item in report["warnings"]))

    def test_all_sources_failed_does_not_publish_an_empty_subscription(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sources = root / "sources.txt"
            urls = [
                "https://unavailable-one.example/sub",
                "https://unavailable-two.example/sub",
            ]
            sources.write_text("\n".join(urls) + "\n", encoding="utf-8")
            config = _settings(root)
            output_dir = root / "out"
            output_dir.mkdir()
            published = output_dir / "AeryxVPN.txt"
            previous = "vless://old@old.example:443#previous\n"
            published.write_text(previous, encoding="utf-8")
            failures = {
                url: FetchResult(
                    url=url,
                    final_url=url,
                    status="error",
                    status_code=503,
                    error="HTTP 503",
                    source_name=url.split("/")[2],
                )
                for url in urls
            }

            with patch.object(
                pipeline.Fetcher, "fetch",
                side_effect=lambda source, deadline=None: failures[source["url"]],
            ):
                report = pipeline.run_pipeline(
                    config,
                    sources,
                    check_mode="none",
                    refresh_routing=False,
                )

            self.assertEqual(report["counts"]["source_errors"], 2)
            self.assertEqual(published.read_text(encoding="utf-8"), previous)
            self.assertTrue(any("No valid proxy nodes" in item for item in report["warnings"]))

    def test_unconvertible_entry_prevents_partial_publication(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sources = root / "sources.txt"
            sources.write_text("https://source.example/sub\n", encoding="utf-8")
            config = _settings(root)
            output_dir = root / "out"
            output_dir.mkdir()
            published = output_dir / "AeryxVPN.txt"
            previous = "vless://old@old.example:443#previous\n"
            published.write_text(previous, encoding="utf-8")

            content = (
                f"vless://{UUID}@valid.example:443?security=tls#valid\n"
                f"vless://{UUID}@invalid.example:70000?security=tls#invalid\n"
            )
            fake = _fetch_result("https://source.example/sub", content)
            with patch.object(pipeline.Fetcher, "fetch", return_value=fake):
                report = pipeline.run_pipeline(
                    config,
                    sources,
                    check_mode="none",
                    refresh_routing=False,
                )

            self.assertEqual(report["publish"]["status"], "safety_stop_existing_kept")
            self.assertEqual(published.read_text(encoding="utf-8"), previous)
            self.assertEqual(report["counts"]["candidate_nodes"], 1)
            self.assertEqual(len(report["invalid_links"]), 1)
            self.assertIn("URI conversion failed", report["invalid_links"][0]["reason"])

    def test_unknown_country_never_blocks_publication(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sources = root / "sources.txt"
            sources.write_text("https://source.example/sub\n", encoding="utf-8")
            config = _settings(root)
            content = f"vless://{UUID}@unknown.example:443?security=tls#unknown\n"
            fake = _fetch_result("https://source.example/sub", content)
            with patch.object(pipeline.Fetcher, "fetch", return_value=fake):
                report = pipeline.run_pipeline(
                    config,
                    sources,
                    check_mode="none",
                    refresh_routing=False,
                )

            self.assertEqual(report["publish"]["status"], "published")
            self.assertEqual(report["counts"]["location_rejected"], 0)
            self.assertEqual(report["locations"]["country_counts"], {"EU": 1})
            self.assertIn("unknown.example", (root / "out" / "AeryxVPN.txt").read_text(encoding="utf-8"))

    def test_cli_allows_only_clean_source_profile_only_runs(self):
        from aeryx_json_parser import __main__ as parser_main
        clean_report = {
            "counts": {
                "parsed_nodes": 0,
                "source_profiles_preserved": 1,
                "source_errors": 0,
                "source_parse_errors": 0,
                "source_processing_incomplete": False,
            },
            "publish": {"status": "safety_stop_candidate_only"},
        }
        with (
            patch.object(parser_main, "run_pipeline", return_value=clean_report),
            patch("sys.argv", ["aeryx-json-parser"]),
        ):
            self.assertEqual(parser_main.main(), 0)

        unsafe_report = {
            "counts": {
                "parsed_nodes": 0,
                "source_profiles_preserved": 1,
                "source_errors": 1,
                "source_parse_errors": 0,
                "source_processing_incomplete": False,
            },
            "publish": {"status": "safety_stop_existing_kept"},
        }
        with (
            patch.object(parser_main, "run_pipeline", return_value=unsafe_report),
            patch("sys.argv", ["aeryx-json-parser"]),
        ):
            self.assertEqual(parser_main.main(), 1)

    def test_sources_txt_accepts_happ_add_and_crypt_urls(self):
        with tempfile.TemporaryDirectory() as td:
            sources = Path(td) / "sources.txt"
            sources.write_text(
                "happ://add/https://provider.example/sub\n"
                "happ://crypt5/opaque-payload\n",
                encoding="utf-8",
            )
            loaded = pipeline.load_sources(sources)
        self.assertEqual(len(loaded), 2)
        self.assertTrue(loaded[0]["url"].startswith("happ://add/"))
        self.assertTrue(loaded[1]["url"].startswith("happ://crypt5/"))

    def test_legacy_core_headings_are_comments_and_do_not_create_validation_policies(self):
        with tempfile.TemporaryDirectory() as td:
            sources = Path(td) / "sources.txt"
            sources.write_text(
                "#Проверять через ядро\n"
                "https://one.example/sub\n"
                "#Не проверять через ядро\n"
                "https://two.example/sub\n",
                encoding="utf-8",
            )

            loaded, stats = pipeline._load_sources_with_stats(sources)

            self.assertEqual(len(loaded), 2)
            self.assertTrue(all(item["check_via_core"] is False for item in loaded))
            self.assertEqual(stats["core_validation_sources"], 0)
            self.assertEqual(stats["core_bypassed_sources"], 2)

    def test_flat_sources_default_to_format_only(self):
        with tempfile.TemporaryDirectory() as td:
            sources = Path(td) / "sources.txt"
            sources.write_text(
                "https://one.example/sub\nhttps://two.example/sub\n",
                encoding="utf-8",
            )
            loaded = pipeline.load_sources(sources)
            self.assertEqual(len(loaded), 2)
            self.assertTrue(all(item["check_via_core"] is False for item in loaded))

    def test_duplicate_configured_sources_are_both_fetched_and_published(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sources = root / "sources.txt"
            source_url = "https://source.example/sub"
            sources.write_text(source_url + "\n" + source_url + "\n", encoding="utf-8")
            config = _settings(root)
            content = f"vless://{UUID}@same.example:443?security=tls#same"
            fake = _fetch_result(source_url, content)

            with patch.object(pipeline.Fetcher, "fetch", return_value=fake) as fetch:
                report = pipeline.run_pipeline(
                    config,
                    sources,
                    check_mode="none",
                    refresh_routing=False,
                )

            self.assertEqual(fetch.call_count, 2)
            self.assertEqual(report["counts"]["parsed_nodes"], 2)
            self.assertEqual(report["source_summary"]["processed_total"], 2)
            published = (root / "out" / "AeryxVPN.txt").read_text(encoding="utf-8")
            self.assertEqual(sum(line.startswith("vless://") for line in published.splitlines()), 2)

    def test_parallel_source_results_are_logged_in_source_order(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sources = root / "sources.txt"
            urls = [
                "https://one.example/sub",
                "https://two.example/sub",
                "https://three.example/sub",
            ]
            sources.write_text("\n".join(urls) + "\n", encoding="utf-8")
            config = _settings(root)
            delays = {urls[0]: 0.12, urls[1]: 0.06, urls[2]: 0.01}

            def fake_fetch(source, deadline=None):
                time.sleep(delays[source["url"]])
                return _fetch_result(source["url"], "no supported proxy links here", source["name"])

            output = io.StringIO()
            with patch.object(pipeline.Fetcher, "fetch", side_effect=fake_fetch), redirect_stdout(output):
                report = pipeline.run_pipeline(
                    config,
                    sources,
                    check_mode="none",
                    refresh_routing=False,
                )

            import re

            source_lines = [
                re.sub(r"\x1b\[[0-9;]*m", "", line)
                for line in output.getvalue().splitlines()
                if "[SOURCE]" in line
            ]
            self.assertEqual(len(source_lines), 3)
            self.assertIn("[SOURCE] #01/3 one.example", source_lines[0])
            self.assertIn("[SOURCE] #02/3 two.example", source_lines[1])
            self.assertIn("[SOURCE] #03/3 three.example", source_lines[2])
            self.assertEqual([item["source_index"] for item in report["sources"]], [1, 2, 3])

    def test_missing_required_happ_routing_profile_keeps_previous_subscription(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sources = root / "sources.txt"
            sources.write_text("https://source.example/sub\n", encoding="utf-8")
            config = _settings(root, routing_enabled=True)
            out = root / "out"
            out.mkdir()
            final = out / "AeryxVPN.txt"
            previous = "vless://old@old.example:443#old\n"
            final.write_text(previous, encoding="utf-8")
            content = f"vless://{UUID}@node.example:443?security=tls#node"
            fake = _fetch_result("https://source.example/sub", content)

            with (
                patch.object(pipeline.Fetcher, "fetch", return_value=fake),
                patch.object(pipeline, "refresh_happ_routing", side_effect=OSError("test failure")),
            ):
                report = pipeline.run_pipeline(
                    config,
                    sources,
                    check_mode="none",
                    refresh_routing=True,
                )

            self.assertEqual(report["publish"]["status"], "safety_stop_existing_kept")
            self.assertEqual(final.read_text(encoding="utf-8"), previous)
            self.assertFalse(report["routing"]["ready"])


if __name__ == "__main__":
    unittest.main()



def test_complete_source_xray_profile_is_preserved_in_sidecar(tmp_path: Path) -> None:
    sources = tmp_path / "sources.txt"
    sources.write_text("https://source.example/profile.json\n", encoding="utf-8")
    config = _settings(tmp_path)
    profile = {
        "remarks": "Original source profile",
        "meta": {"owner": "original"},
        "inbounds": [{"tag": "original-inbound", "protocol": "socks", "listen": "127.0.0.1", "port": 1080}],
        "outbounds": [
            {
                "tag": "original-proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "node.example.org",
                        "port": 443,
                        "users": [{"id": UUID, "encryption": "none"}],
                    }]
                },
                "streamSettings": {"network": "tcp"},
                "unknownFutureField": {"preserve": [1, 2, 3]},
            },
            {"tag": "direct", "protocol": "freedom", "settings": {}},
        ],
        "routing": {"domainStrategy": "AsIs", "rules": [{"type": "field", "domain": ["domain:example.org"]}]},
        "dns": {"servers": ["9.9.9.9"]},
        "customExtension": {"mustRemain": True},
    }
    fake = _fetch_result(
        "https://source.example/profile.json",
        json.dumps(profile, ensure_ascii=False),
    )

    with patch.object(pipeline.Fetcher, "fetch", return_value=fake):
        report = pipeline.run_pipeline(
            config,
            sources,
            check_mode="none",
            refresh_routing=False,
        )

    assert report["publish"]["status"] == "published"
    structured = json.loads((tmp_path / "out" / "parsed.json").read_text(encoding="utf-8"))
    assert len(structured) == 1
    assert structured[0]["passthrough_xray_profile"] is True
    preserved = json.loads(
        (tmp_path / "out" / "source_profiles.json").read_text(encoding="utf-8")
    )
    assert len(preserved) == 1
    assert preserved[0]["profile"] == profile
