from __future__ import annotations

import hashlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

from tools import install_cores


class GitHubApiTests(unittest.TestCase):
    def test_release_metadata_request_uses_github_token(self) -> None:
        payload = b'{"tag_name":"v-test","assets":[]}'
        with (
            patch.dict(os.environ, {"GITHUB_TOKEN": "ghs-test-token"}),
            patch.object(install_cores.urllib.request, "urlopen", return_value=io.BytesIO(payload)) as request,
        ):
            result = install_cores.get_json(
                "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
            )

        self.assertEqual(result["tag_name"], "v-test")
        sent_request = request.call_args.args[0]
        self.assertEqual(
            sent_request.get_header("Authorization"),
            "Bearer ghs-test-token",
        )

    def test_retries_transient_release_metadata_http_error(self) -> None:
        url = "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
        transient = HTTPError(url, 503, "Service Unavailable", {}, None)
        payload = b'{"tag_name":"v-test"}'
        with (
            patch.dict(os.environ, {"GITHUB_TOKEN": "ghs-test-token"}),
            patch.object(
                install_cores.urllib.request,
                "urlopen",
                side_effect=[transient, io.BytesIO(payload)],
            ) as request,
            patch.object(install_cores.time, "sleep") as sleep,
        ):
            result = install_cores.get_json(url)

        self.assertEqual(result["tag_name"], "v-test")
        self.assertEqual(request.call_count, 2)
        sleep.assert_called_once()

    def test_retries_rate_limited_release_metadata_request(self) -> None:
        url = "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
        limited = HTTPError(
            url,
            403,
            "rate limit exceeded",
            {"X-RateLimit-Remaining": "0"},
            io.BytesIO(b'{"message":"API rate limit exceeded"}'),
        )
        payload = b'{"tag_name":"v-test"}'
        with (
            patch.dict(os.environ, {"GITHUB_TOKEN": "ghs-test-token"}),
            patch.object(
                install_cores.urllib.request,
                "urlopen",
                side_effect=[limited, io.BytesIO(payload)],
            ) as request,
            patch.object(install_cores.time, "sleep") as sleep,
        ):
            result = install_cores.get_json(url)

        self.assertEqual(result["tag_name"], "v-test")
        self.assertEqual(request.call_count, 2)
        sleep.assert_called_once()

    def test_does_not_retry_forbidden_metadata_request(self) -> None:
        url = "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
        forbidden = HTTPError(url, 403, "Forbidden", {}, io.BytesIO(b"Forbidden"))
        with (
            patch.dict(os.environ, {"GITHUB_TOKEN": "ghs-test-token"}),
            patch.object(
                install_cores.urllib.request,
                "urlopen",
                side_effect=forbidden,
            ) as request,
        ):
            with self.assertRaises(HTTPError):
                install_cores.get_json(url)
        request.assert_called_once()


class DownloadRetryTests(unittest.TestCase):
    def test_retries_transient_release_asset_http_error(self) -> None:
        url = "https://github.com/XTLS/Xray-core/releases/download/v-test/Xray-linux-64.zip"
        transient = HTTPError(url, 503, "Service Unavailable", {}, None)
        with tempfile.TemporaryDirectory() as temp_dir:
            destination = Path(temp_dir) / "xray.zip"
            with (
                patch.object(
                    install_cores.urllib.request,
                    "urlopen",
                    side_effect=[transient, io.BytesIO(b"archive")],
                ),
                patch.object(install_cores.time, "sleep") as sleep,
            ):
                install_cores.download(url, destination)
            self.assertEqual(destination.read_bytes(), b"archive")
            self.assertFalse(destination.with_name(destination.name + ".part").exists())
            sleep.assert_called_once()

    def test_download_uses_authenticated_asset_api_and_verifies_digest(self) -> None:
        payload = b"official-core-archive"
        digest = "sha256:" + hashlib.sha256(payload).hexdigest()
        url = "https://api.github.com/repos/XTLS/Xray-core/releases/assets/12345"
        with tempfile.TemporaryDirectory() as temp_dir:
            destination = Path(temp_dir) / "xray.zip"
            with (
                patch.dict(os.environ, {"GITHUB_TOKEN": "ghs-test-token"}),
                patch.object(
                    install_cores.urllib.request,
                    "urlopen",
                    return_value=io.BytesIO(payload),
                ) as request,
            ):
                install_cores.download(
                    url,
                    destination,
                    expected_digest=digest,
                )

            sent_request = request.call_args.args[0]
            self.assertEqual(sent_request.get_header("Authorization"), "Bearer ghs-test-token")
            self.assertEqual(destination.read_bytes(), payload)

    def test_rejects_release_asset_with_wrong_digest(self) -> None:
        url = "https://github.com/XTLS/Xray-core/releases/download/v-test/Xray-linux-64.zip"
        with tempfile.TemporaryDirectory() as temp_dir:
            destination = Path(temp_dir) / "xray.zip"
            with patch.object(
                install_cores.urllib.request,
                "urlopen",
                return_value=io.BytesIO(b"corrupted"),
            ):
                with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                    install_cores.download(
                        url,
                        destination,
                        expected_digest="sha256:" + ("0" * 64),
                    )
            self.assertFalse(destination.exists())
            self.assertFalse(destination.with_name(destination.name + ".part").exists())

    def test_does_not_retry_permanent_not_found(self) -> None:
        url = "https://github.com/XTLS/Xray-core/releases/download/v-test/missing.zip"
        missing = HTTPError(url, 404, "Not Found", {}, None)
        with tempfile.TemporaryDirectory() as temp_dir:
            destination = Path(temp_dir) / "missing.zip"
            with patch.object(
                install_cores.urllib.request,
                "urlopen",
                side_effect=missing,
            ) as request:
                with self.assertRaises(HTTPError):
                    install_cores.download(url, destination)
            request.assert_called_once()
            self.assertFalse(destination.exists())

class MihomoInstallerTests(unittest.TestCase):
    def test_installs_official_mihomo_gzip_binary(self) -> None:
        import gzip

        payload = b"mihomo-test-binary"
        archive_bytes = gzip.compress(payload)
        digest = "sha256:" + hashlib.sha256(archive_bytes).hexdigest()
        asset = {
            "name": "mihomo-linux-amd64-compatible-v1.19.33.gz",
            "id": 12345,
            "digest": digest,
            "browser_download_url": (
                "https://github.com/MetaCubeX/mihomo/releases/download/"
                "v1.19.33/mihomo-linux-amd64-compatible-v1.19.33.gz"
            ),
        }

        def fake_download(url: str, destination: Path, **kwargs: object) -> None:
            self.assertEqual(url, "https://api.github.com/repos/MetaCubeX/mihomo/releases/assets/12345")
            self.assertEqual(kwargs.get("expected_digest"), digest)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(archive_bytes)

        with tempfile.TemporaryDirectory() as temp_dir:
            tools_dir = Path(temp_dir)
            with (
                patch.object(
                    install_cores,
                    "get_json",
                    return_value={"tag_name": "v1.19.33", "assets": [asset]},
                ),
                patch.object(install_cores, "download", side_effect=fake_download),
                patch.dict(os.environ, {"GITHUB_TOKEN": "ghs-test-token"}),
            ):
                result = install_cores.install_archive(
                    "MetaCubeX/mihomo",
                    "mihomo",
                    "linux",
                    "amd64",
                    tools_dir,
                )

            binary = tools_dir / "mihomo"
            self.assertEqual(result["version"], "v1.19.33")
            self.assertEqual(result["asset"], asset["name"])
            self.assertEqual(binary.read_bytes(), payload)
            self.assertTrue(binary.stat().st_mode & 0o100)


class XrayGeodataInstallerTests(unittest.TestCase):
    def test_installs_both_official_geodata_assets_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            staging = root / "release"
            nested = staging / "assets"
            nested.mkdir(parents=True)
            (nested / "geoip.dat").write_bytes(b"official-geoip")
            (nested / "geosite.dat").write_bytes(b"official-geosite")
            tools_dir = root / "tools"

            result = install_cores.install_xray_geodata(staging, tools_dir)

            self.assertEqual(
                result,
                {"geoip.dat": "geoip.dat", "geosite.dat": "geosite.dat"},
            )
            self.assertEqual((tools_dir / "geoip.dat").read_bytes(), b"official-geoip")
            self.assertEqual((tools_dir / "geosite.dat").read_bytes(), b"official-geosite")

    def test_missing_geodata_asset_does_not_replace_existing_files(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            staging = root / "release"
            staging.mkdir()
            (staging / "geoip.dat").write_bytes(b"new-geoip")
            tools_dir = root / "tools"
            tools_dir.mkdir()
            (tools_dir / "geoip.dat").write_bytes(b"old-geoip")
            (tools_dir / "geosite.dat").write_bytes(b"old-geosite")

            with self.assertRaisesRegex(RuntimeError, "geosite.dat"):
                install_cores.install_xray_geodata(staging, tools_dir)

            self.assertEqual((tools_dir / "geoip.dat").read_bytes(), b"old-geoip")
            self.assertEqual((tools_dir / "geosite.dat").read_bytes(), b"old-geosite")

    def test_empty_geodata_asset_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            staging = root / "release"
            staging.mkdir()
            (staging / "geoip.dat").write_bytes(b"geoip")
            (staging / "geosite.dat").write_bytes(b"")

            with self.assertRaisesRegex(RuntimeError, "geosite.dat"):
                install_cores.install_xray_geodata(staging, root / "tools")




if __name__ == "__main__":
    unittest.main()
