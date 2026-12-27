import os
import json
import tempfile
import unittest
import base64
from pathlib import Path
from unittest.mock import patch

from aeryx_json_parser.fetch import Fetcher, redact_url
from aeryx_json_parser.models import FetchResult
from aeryx_json_parser.pipeline import load_sources


class FakeResponse:
    def __init__(self, content=None, status_code=200, content_type='text/plain; charset=utf-8', url=None, headers=None):
        self.status_code = status_code
        self.url = url or 'https://panel.example/api/subscription?token=SECRET'
        self.headers = {'Content-Type': content_type, **(headers or {})}
        self._content = content if content is not None else b'vless://11111111-1111-4111-8111-111111111111@node.example:443#node\n'

    def __enter__(self): return self
    def __exit__(self, *args): return False
    def raise_for_status(self):
        if self.status_code >= 400:
            import requests
            raise requests.HTTPError(f'HTTP {self.status_code}')
    def iter_content(self, chunk_size=65536):
        yield self._content


class FetchTests(unittest.TestCase):
    def test_transient_http_502_is_retried_and_recovers(self):
        url = "https://panel.example/sub"
        with patch("requests.Session.get", side_effect=[
            FakeResponse(status_code=502, url=url),
            FakeResponse(content=b"vless://11111111-1111-4111-8111-111111111111@node.example:443#recovered", url=url),
        ]) as get:
            with patch("time.sleep"):
                result = Fetcher({"retries": 3}).fetch({"url": url})

        self.assertEqual(get.call_count, 2)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.status_code, 200)
        self.assertIn("recovered", result.content)

    def test_all_query_values_are_redacted(self):
        result=redact_url('https://example.test/sub?id=public&anything=SECRET&x=1#frag')
        self.assertNotIn('SECRET',result)
        self.assertNotIn('public',result)
        self.assertNotIn('frag',result)
        self.assertIn('id=%2A%2A%2A',result)
        path_result=redact_url('https://example.test/sub/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN')
        self.assertNotIn('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN',path_result)
        self.assertIn('/sub/***',path_result)

    def test_custom_headers_and_env_values_are_preserved(self):
        with patch.dict(os.environ, {'PANEL_TOKEN':'token-value'}):
            with patch('requests.Session.get', return_value=FakeResponse()) as get:
                result=Fetcher({'retries':0}).fetch({
                    'name':'private-panel',
                    'url':'https://panel.example/api/subscription?token=SECRET',
                    'headers':{'Authorization':'Bearer ${PANEL_TOKEN}','X-Client':'Android','X-App-Version':'4.7.1','User-Agent':'Happ/4.7.1'}
                })
        self.assertEqual(result.status,'ok')
        sent=get.call_args.kwargs['headers']
        self.assertEqual(sent['Authorization'],'Bearer token-value')
        self.assertEqual(sent['X-Client'],'Android')
        self.assertEqual(sent['X-App-Version'],'4.7.1')
        self.assertEqual(sent['User-Agent'],'Happ/4.7.1')
        self.assertNotIn('SECRET',result.url)
        self.assertNotIn('SECRET',result.final_url)

    def test_url_can_use_env_token_and_provider_headers_list(self):
        with patch.dict(os.environ, {'SUB_TOKEN':'url-secret'}):
            with patch('requests.Session.get', return_value=FakeResponse()) as get:
                result=Fetcher({'retries':0}).fetch({'name':'source','url':'https://panel.example/api?token=${SUB_TOKEN}',
                                                     'headers':{'User-Agent':['Happ/4.7.1','fallback']}})
        self.assertEqual(result.status,'ok')
        self.assertNotIn('url-secret',result.url)
        self.assertEqual(get.call_args.kwargs['headers']['User-Agent'],'Happ/4.7.1')

    def test_plain_txt_source_list_and_comments(self):
        with tempfile.TemporaryDirectory() as td:
            src=Path(td)/'sources.txt'
            src.write_text('# comment\n\nhttps://example.org/subscription\n; ignored\nhttps://example.org/subscription\n',encoding='utf-8')
            sources=load_sources(src)
        self.assertEqual(len(sources),2)
        self.assertEqual(
            [source['url'] for source in sources],
            ['https://example.org/subscription', 'https://example.org/subscription'],
        )
        self.assertEqual([source['name'] for source in sources], ['example.org', 'example.org'])

    def test_txt_source_headers_and_env_placeholder(self):
        with tempfile.TemporaryDirectory() as td:
            src=Path(td)/'sources.txt'
            src.write_text('https://panel.example/api/sub?key=secret | User-Agent: Happ/4.7.1/Android | Authorization: Bearer ${PANEL_TOKEN} | X-App-Version: 4.7.1\n',encoding='utf-8')
            sources=load_sources(src)
        self.assertEqual(len(sources),1)
        self.assertEqual(sources[0]['headers']['User-Agent'],'Happ/4.7.1/Android')
        self.assertEqual(sources[0]['headers']['Authorization'],'Bearer ${PANEL_TOKEN}')
        self.assertEqual(sources[0]['headers']['X-App-Version'],'4.7.1')
        self.assertNotIn('secret',sources[0]['name'])

    def test_sources_txt_accepts_full_url_environment_secret_reference(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / 'sources.txt'
            src.write_text('${WEP_SOURCE_URL}\n', encoding='utf-8')
            values = load_sources(src)
        self.assertEqual(len(values), 1)
        self.assertEqual(values[0]['url'], '${WEP_SOURCE_URL}')
        self.assertEqual(values[0]['name'], 'secret-source-1')

    def test_txt_source_rejects_malformed_header_line(self):
        with tempfile.TemporaryDirectory() as td:
            src=Path(td)/'sources.txt'
            src.write_text('https://panel.example/sub | broken-header-without-colon\n',encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'header must use'):
                load_sources(src)



    def test_happ_body_metadata_is_removed_and_overrides_response_headers(self):
        from aeryx_json_parser.happ_compat import summarize_happ_metadata

        url = "https://panel.example/subscription"
        body = (
            "#profile-title: Body title\n"
            "#subscription-userinfo: upload=1; download=22; total=100; expire=1800000000\n"
            "# provider comment\n"
            "happ://routing/off\n"
            "vless://11111111-1111-4111-8111-111111111111@node.example:443#node\n"
        )
        response = FakeResponse(content=body.encode(), url=url, headers={
            "profile-title": "Header title",
            "support-url": "https://user:pass@support.example/private-token?token=hidden",
        })
        with patch("requests.Session.get", return_value=response):
            result = Fetcher({"retries": 0}).fetch({"url": url})

        self.assertEqual(result.content, "vless://11111111-1111-4111-8111-111111111111@node.example:443#node")
        self.assertEqual(result.response_metadata["profile-title"], "Body title")
        summary = summarize_happ_metadata(result.response_metadata)
        self.assertEqual(summary["profile-title"], "Body title")
        self.assertEqual(summary["subscription-userinfo"]["download"], 22)
        self.assertTrue(summary["routing-profile-provided"])
        self.assertNotIn("opaque-payload", json.dumps(summary))
        self.assertNotIn("token=hidden", json.dumps(summary))
        self.assertNotIn("user:pass", json.dumps(summary))
        self.assertEqual(summary["support-url"], "https://support.example")

    def test_happ_base64_subscription_body_is_decoded_once(self):
        url = "https://panel.example/subscription"
        body = "#profile-title: Encoded title\nvless://11111111-1111-4111-8111-111111111111@node.example:443#node"
        encoded = base64.b64encode(body.encode()).decode()
        with patch("requests.Session.get", return_value=FakeResponse(content=encoded.encode(), url=url)):
            result = Fetcher({"retries": 0}).fetch({"url": url})
        self.assertIn("vless://", result.content)
        self.assertEqual(result.response_metadata["profile-title"], "Encoded title")

    def test_encrypt_tag_prevents_guessing_at_encrypted_response_body(self):
        url = "https://panel.example/subscription"
        ciphertext = "Q2lwaGVydGV4dFN0YXJ0c0hlcmVCdXRPbmV2ZXJQYXJzZQ=="
        response = FakeResponse(content=ciphertext.encode(), url=url, headers={"Encrypt-Tag": "key02"})
        with patch("requests.Session.get", return_value=response):
            result = Fetcher({"retries": 0}).fetch({"url": url})
        self.assertEqual(result.content, ciphertext)
        self.assertEqual(result.response_metadata["encrypt-tag"], "key02")

    def test_source_can_supply_a_real_hwid_and_override_happ_device_fields(self):
        url = "https://panel.example/subscription"
        with patch("requests.Session.get", return_value=FakeResponse(url=url)) as get:
            Fetcher({"retries": 0}).fetch({
                "url": url,
                "headers": {"X-HWID": "0123456789abcdef", "X-Device-Model": "Configured device"},
            })
        sent = get.call_args.kwargs["headers"]
        self.assertEqual(sent["X-HWID"], "0123456789abcdef")
        self.assertEqual(sent["X-Device-Model"], "Configured device")
        self.assertEqual(sent["X-Device-OS"], "iOS")

    def test_happ_user_agent_matches_supplied_parser_and_supports_override(self):
        from aeryx_json_parser.happ_compat import build_happ_user_agent

        self.assertEqual(
            build_happ_user_agent({}),
            "Happ/4.4.1/ios CFNetwork/3860.300.31 Darwin/24.3.0",
        )
        self.assertEqual(
            build_happ_user_agent({
                "platform": "Android",
                "app_version": "4.4.1",
                "os_version": "15",
                "device_model": "Test phone",
            }),
            "Happ/4.4.1/android Dalvik/2.1.0 (Linux; U; Android 15; Test phone)",
        )
        self.assertEqual(
            build_happ_user_agent({"user_agent": "CustomClient/9.0"}),
            "CustomClient/9.0",
        )

    def test_happ_add_deeplink_is_resolved_before_http_fetch(self):
        target = "https://provider.example/subscription?token=hidden"
        with patch("requests.Session.get", return_value=FakeResponse(url=target)) as get:
            result = Fetcher({"retries": 0}).fetch({
                "name": "happ-add",
                "url": "happ://add/" + target,
            })
        self.assertEqual(result.status, "ok")
        self.assertEqual(get.call_args.args[0], target)
        self.assertNotIn("hidden", result.url)

    def test_happ_profile_is_sent_on_the_first_source_request(self):
        url = "https://panel.example/subscription"
        with patch.dict(os.environ, {"HAPP_HWID": ""}):
            with patch("requests.Session.get", return_value=FakeResponse(url=url)) as get:
                result = Fetcher({"retries": 0}).fetch({"name": "source", "url": url})

        self.assertEqual(get.call_count, 1)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.client_profile, "happ-ios")
        sent = get.call_args.kwargs["headers"]
        self.assertEqual(
            sent["User-Agent"],
            "Happ/4.4.1/ios CFNetwork/3860.300.31 Darwin/24.3.0",
        )
        self.assertRegex(
            sent["X-HWID"],
            r"^[A-F0-9]{8}-[A-F0-9]{4}-4[A-F0-9]{3}-8[A-F0-9]{3}-[A-F0-9]{12}$",
        )
        self.assertEqual(sent["X-Device-OS"], "iOS")
        self.assertEqual(sent["X-Ver-OS"], "18.3")
        self.assertEqual(sent["X-Device-Model"], "iPhone 16 Pro Max")
        self.assertEqual(sent["Accept"], "*/*")

    def test_explicit_source_headers_override_shared_happ_profile(self):
        url = "https://panel.example/subscription"
        with patch("requests.Session.get", return_value=FakeResponse(url=url)) as get:
            result = Fetcher({"retries": 0}).fetch({
                "url": url,
                "headers": {
                    "user-agent": "CustomClient/9.0",
                    "Accept": "application/yaml",
                    "X-Device-Model": "Custom Device",
                },
            })

        sent = get.call_args.kwargs["headers"]
        self.assertEqual(sent["user-agent"], "CustomClient/9.0")
        self.assertEqual(sent["Accept"], "application/yaml")
        self.assertEqual(sent["X-Device-Model"], "Custom Device")
        self.assertEqual(result.client_profile, "custom-user-agent")

    def test_happ_profile_uses_only_explicit_hwid_secret(self):
        url = "https://panel.example/subscription"
        with patch.dict(os.environ, {"HAPP_HWID": "0123456789abcdef"}):
            with patch("requests.Session.get", return_value=FakeResponse(url=url)) as get:
                result = Fetcher({"retries": 0}).fetch({"name": "source", "url": url})

        self.assertEqual(get.call_count, 1)
        self.assertEqual(result.status, "ok")
        sent = get.call_args.kwargs["headers"]
        self.assertEqual(sent["X-HWID"], "0123456789abcdef")
        self.assertEqual(sent["X-Device-OS"], "iOS")
        self.assertEqual(sent["X-Ver-OS"], "18.3")

    def test_invalid_hwid_falls_back_to_generated_uuid(self):
        url = "https://panel.example/subscription"
        with patch.dict(os.environ, {"HAPP_HWID": "invalid HWID"}):
            with patch("requests.Session.get", return_value=FakeResponse(url=url)) as get:
                Fetcher({"retries": 0}).fetch({"name": "source", "url": url})
        sent = get.call_args.kwargs["headers"]
        self.assertRegex(
            sent["X-HWID"],
            r"^[A-F0-9]{8}-[A-F0-9]{4}-4[A-F0-9]{3}-8[A-F0-9]{3}-[A-F0-9]{12}$",
        )
        self.assertEqual(sent["X-Device-OS"], "iOS")

    def test_happ_profile_resolves_source_url_from_github_secret(self):
        url = "https://panel.example/subscription?token=hidden-value"
        with patch.dict(os.environ, {"WEP_SOURCE_URL": url, "HAPP_HWID": ""}):
            with patch("requests.Session.get", return_value=FakeResponse(url=url)) as get:
                result = Fetcher({"retries": 0}).fetch({"name": "source", "url": "${WEP_SOURCE_URL}"})

        self.assertEqual(get.call_count, 1)
        self.assertEqual(result.client_profile, "happ-ios")
        self.assertEqual(result.status, "ok")
        self.assertNotIn("hidden-value", result.url)
        self.assertNotIn("hidden-value", result.final_url)

    def test_happ_profile_does_not_repeat_a_failed_or_unrecognized_request(self):
        url = "https://panel.example/subscription"
        with patch("requests.Session.get", return_value=FakeResponse(content=b"No subscription payload", url=url)) as get:
            result = Fetcher({"retries": 0}).fetch({"url": url})

        self.assertEqual(get.call_count, 1)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.client_profile, "happ-ios")

    def test_moshub_raw_url_uses_gitlab_api_after_http_403(self):
        source_url = "https://hub.mos.ru/team/project/-/raw/main/subscriptions/list.txt"
        api_url = (
            "https://hub.mos.ru/api/v4/projects/team%2Fproject/"
            "repository/files/subscriptions%2Flist.txt/raw?ref=main"
        )
        payload = (
            "vless://11111111-1111-4111-8111-111111111111@node.example:443#moshub\n"
        ).encode()
        with patch("requests.Session.get", side_effect=[
            FakeResponse(status_code=403, url=source_url),
            FakeResponse(content=payload, url=api_url),
        ]) as get:
            result = Fetcher({"retries": 0}).fetch({"name": "moshub", "url": source_url})

        self.assertEqual(get.call_count, 2)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.client_profile, "moshub-gitlab-api-raw")
        self.assertIn("returned HTTP 403", result.compatibility_note)
        self.assertEqual(result.url, source_url)
        self.assertIn("/api/v4/projects/team%2Fproject/repository/files/", get.call_args.args[0])

    def test_moshub_blob_url_is_retried_as_raw_route(self):
        source_url = "https://hub.mos.ru/team/project/-/blob/main/subscriptions/list.txt"
        raw_url = "https://hub.mos.ru/team/project/-/raw/main/subscriptions/list.txt"
        payload = (
            "vless://11111111-1111-4111-8111-111111111111@node.example:443#moshub\n"
        ).encode()
        with patch("requests.Session.get", side_effect=[
            FakeResponse(status_code=403, url=source_url),
            FakeResponse(content=payload, url=raw_url),
        ]) as get:
            result = Fetcher({"retries": 0}).fetch({"url": source_url})

        self.assertEqual(get.call_count, 2)
        self.assertEqual(get.call_args_list[1].args[0], raw_url)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.client_profile, "moshub-raw-route")

    def test_moshub_files_api_base64_response_is_decoded(self):
        source_url = "https://hub.mos.ru/team/project/-/raw/main/sub.txt"
        payload = (
            "vless://11111111-1111-4111-8111-111111111111@node.example:443#moshub\n"
        ).encode()
        files_api = (
            "https://hub.mos.ru/api/v4/projects/team%2Fproject/"
            "repository/files/sub.txt?ref=main"
        )
        api_raw = (
            "https://hub.mos.ru/api/v4/projects/team%2Fproject/"
            "repository/files/sub.txt/raw?ref=main"
        )
        response_json = json.dumps({
            "encoding": "base64",
            "content": base64.b64encode(payload).decode(),
        }).encode()
        with patch("requests.Session.get", side_effect=[
            FakeResponse(status_code=403, url=source_url),
            FakeResponse(status_code=403, url=api_raw),
            FakeResponse(content=response_json, content_type="application/json", url=files_api),
        ]) as get:
            result = Fetcher({"retries": 0}).fetch({"url": source_url})

        self.assertEqual(get.call_count, 3)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.client_profile, "moshub-gitlab-files-api")
        self.assertIn("vless://", result.content)
        self.assertEqual(result.bytes_downloaded, len(payload))

    def test_moshub_fallback_is_not_used_for_other_hosts(self):
        source_url = "https://hub.mos.ru.example.org/team/project/-/raw/main/sub.txt"
        with patch("requests.Session.get", return_value=FakeResponse(status_code=403, url=source_url)) as get:
            result = Fetcher({"retries": 0}).fetch({"url": source_url})

        self.assertEqual(get.call_count, 1)
        self.assertEqual(result.status_code, 403)
        self.assertEqual(result.client_profile, "happ-ios")

    def test_moshub_fallback_is_only_triggered_for_http_403(self):
        source_url = "https://hub.mos.ru/team/project/-/raw/main/sub.txt"
        with patch("requests.Session.get", return_value=FakeResponse(status_code=404, url=source_url)) as get:
            result = Fetcher({"retries": 0}).fetch({"url": source_url})

        self.assertEqual(get.call_count, 1)
        self.assertEqual(result.status_code, 404)
        self.assertEqual(result.client_profile, "happ-ios")

    def test_http_403_response_diagnostic_classifies_cloudflare_without_logging_body(self):
        source_url = "https://hub.mos.ru/team/project/-/raw/main/subscription.txt"
        response_body = (
            b"<!doctype html><html><head><title>Attention Required! | Cloudflare</title>"
            b"</head><body>Cloudflare Ray ID: abc123</body></html>"
        )
        with patch("requests.Session.get", return_value=FakeResponse(
            content=response_body,
            status_code=403,
            content_type="text/html",
            url=source_url,
            headers={"Server": "cloudflare", "CF-Ray": "abc123-FRA"},
        )):
            result = Fetcher({"retries": 0, "moshub_compatibility_fallback": False}).fetch(
                {"url": source_url}
            )

        self.assertEqual(result.status_code, 403)
        self.assertIn("server=cloudflare", result.http_diagnostic)
        self.assertIn("cf_ray=abc123-FRA", result.http_diagnostic)
        self.assertIn("cloudflare_or_edge_block", result.http_diagnostic)
        self.assertIn("title=Attention Required!", result.http_diagnostic)
        self.assertNotIn("Ray ID: abc123", result.http_diagnostic)

    def test_moshub_fallback_diagnostics_include_each_403_response(self):
        source_url = "https://hub.mos.ru/team/project/-/raw/main/subscription.txt"
        with patch("requests.Session.get", side_effect=[
            FakeResponse(status_code=403, url=source_url, headers={"Server": "edge-proxy"}),
            FakeResponse(status_code=403, url="https://hub.mos.ru/api/v4/projects/team%2Fproject/repository/files/subscription.txt/raw?ref=main", headers={"Server": "edge-proxy"}),
            FakeResponse(status_code=403, url="https://hub.mos.ru/api/v4/projects/team%2Fproject/repository/files/subscription.txt?ref=main", headers={"Server": "edge-proxy"}),
        ]):
            result = Fetcher({"retries": 0}).fetch({"url": source_url})

        self.assertEqual(result.status_code, 403)
        self.assertIn("initial=HTTP 403", result.http_diagnostic)
        self.assertIn("gitlab-api-raw=HTTP 403 (server=edge-proxy", result.http_diagnostic)
        self.assertIn("gitlab-files-api=HTTP 403 (server=edge-proxy", result.http_diagnostic)

    def test_ordinary_valid_subscription_is_not_fetched_twice(self):
        with patch('requests.Session.get', return_value=FakeResponse()) as get:
            result = Fetcher({'retries': 0}).fetch({'url': 'https://panel.example/sub'})
        self.assertEqual(result.status, 'ok')
        self.assertEqual(result.client_profile, 'happ-ios')
        self.assertEqual(get.call_count, 1)

    def test_local_file_source_load_and_fetch(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); src=root/'subscription.txt'
            src.write_text('vless://11111111-1111-4111-8111-111111111111@node.example:443',encoding='utf-8')
            yaml_path=root/'sources.yaml'
            yaml_path.write_text(f'sources:\n  - name: local\n    file: {src.as_posix()}\n',encoding='utf-8')
            sources=load_sources(yaml_path)
            self.assertEqual(len(sources),1)
            self.assertEqual(sources[0]['url'],'')
            result=Fetcher({}).fetch(sources[0])
            self.assertEqual(result.status,'ok')
            self.assertIn('vless://',result.content)

if __name__=='__main__': unittest.main()
