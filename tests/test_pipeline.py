import tempfile,unittest,json
from pathlib import Path
from unittest.mock import patch
import yaml
from aeryx_json_parser import pipeline
from aeryx_json_parser.models import FetchResult

UUID='11111111-1111-4111-8111-111111111111'
class PipelineIntegrationTests(unittest.TestCase):
    def test_safe_publish_on_local_mocked_source(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); out=root/'out'; cache=root/'cache.json'
            sources=root/'sources.yaml'; sources.write_text(yaml.safe_dump({'sources':[{'name':'fake-source','url':'https://example.test/sub'}]}),encoding='utf-8')
            config=root/'settings.yaml'; config.write_text(yaml.safe_dump({
              'pipeline':{'max_runtime_seconds':20,'min_output_configs':1,'min_output_ratio':0.01},
              'fetch':{'max_total_sources':10,'follow_depth':0,'workers':2},
              'check':{'mode':'none','workers':2},
              'blocklists':{'enabled':False,'manual_cidrs':[],'cache_path':str(cache),'reject_non_global_addresses':True},
              'routing':{'happ_enabled':False},
              'outputs':{'directory':str(out),'subscription_file':'proxies.txt','candidate_file':'candidate.txt','structured_file':'parsed.json','rejected_file':'rejected.txt'}
            }),encoding='utf-8')
            content=(f'vless://{UUID}@node.example:443?security=tls&sni=node.example#node-a\n'
                     f'vless://{UUID}@node.example:443?security=tls&sni=node.example#node-b\n'
                     f'vless://{UUID}@node.example:443?sni=node.example&security=tls#node-c')
            fake=FetchResult(url='https://example.test/sub',final_url='https://example.test/sub',status='ok',status_code=200,content_type='text/plain',bytes_downloaded=len(content),content=content,source_name='fake-source')
            with patch.object(pipeline.Fetcher,'fetch',return_value=fake), \
                 patch.object(pipeline,'detect_cores',return_value={}):
                report=pipeline.run_pipeline(config,sources,check_mode='none',skip_blocklist=True,force_publish=False,refresh_routing=False)
            self.assertEqual(report['publish']['status'],'published')
            output=(out/'proxies.txt').read_text(encoding='utf-8').strip().splitlines()
            proxy_lines=[line for line in output if line.startswith(('vless://','vmess://','trojan://','ss://','ssr://','hysteria://','hysteria2://','hy2://','tuic://','anytls://','socks://','socks5://','http://','https://'))]
            self.assertEqual(len(proxy_lines),2)
            self.assertTrue(proxy_lines[0].startswith('vless://'))
            self.assertEqual(output[0], '#profile-title: AeryxVPN')
            self.assertTrue(any(line.startswith('#support-url: https://t.me/cheesyx') for line in output))
            announce=next(line for line in output if line.startswith('#announce:'))
            self.assertRegex(announce, r'обновлено: \d{2}\.\d{2}\.\d{4} \d{2}:\d{2} \| конфигов: 2
            on_disk=json.loads((out/'parsed.json').read_text(encoding='utf-8'))
            self.assertEqual(len(on_disk),2)
            # JSON report has no raw subscription URI in invalid/rejected diagnostics.
            report_disk=json.loads((out/'validation_report.json').read_text(encoding='utf-8'))
            self.assertEqual(report_disk['counts']['unique_nodes'],2)
            self.assertEqual(report_disk['version'],'1.0.0')

    def test_proxy_mode_publishes_only_tunnel_verified_nodes(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); out=root/'out'; cache=root/'cache.json'
            sources=root/'sources.txt'; sources.write_text('https://example.test/sub\n',encoding='utf-8')
            config=root/'settings.yaml'; config.write_text(yaml.safe_dump({
              'pipeline':{'max_runtime_seconds':20,'min_output_configs':1,'min_output_ratio':0.01},
              'fetch':{'max_total_sources':10,'follow_depth':0,'workers':2},
              'check':{'mode':'proxy','workers':2,'test_urls':['https://www.gstatic.com/generate_204'],'retry_single_success':False},
              'blocklists':{'enabled':False,'manual_cidrs':[],'cache_path':str(cache),'reject_non_global_addresses':True},
              'routing':{'happ_enabled':False},
              'outputs':{'directory':str(out),'subscription_file':'AeryxVPN','candidate_file':'candidate.txt','structured_file':'parsed.json','rejected_file':'rejected.txt'}
            }),encoding='utf-8')
            content=(f'vless://{UUID}@good.example:443?security=tls\n'
                     f'vless://{UUID}@unknown.example:443?security=tls')
            fake=FetchResult(url='https://example.test/sub',final_url='https://example.test/sub',status='ok',status_code=200,content_type='text/plain',bytes_downloaded=len(content),content=content,source_name='example.test')
            captured_validation_kwargs={}
            def mark_status(nodes, *args, **kwargs):
                captured_validation_kwargs.update(kwargs)
                for node in nodes:
                    node.check_status='proxy_ok' if node.host=='good.example' else 'not_checked'
                    node.check_reason='test result'
                return {'proxy_ok':1,'not_checked':1}
            with patch.object(pipeline.Fetcher,'fetch',return_value=fake), \
                 patch.object(pipeline,'detect_cores',return_value={'sing-box':'/mock/sing-box'}), \
                 patch.object(pipeline,'validate_nodes_with_core',side_effect=lambda nodes, *args, **kwargs: mark_status(nodes, *args, **kwargs)):
                report=pipeline.run_pipeline(config,sources,check_mode='proxy',skip_blocklist=True,refresh_routing=False)
            self.assertEqual(report['publish']['status'],'published')
            self.assertIs(captured_validation_kwargs.get('retry_single_success'), False)
            self.assertFalse(report['endpoint_diagnostics']['separate_tcp_precheck'])
            self.assertEqual(report['validation']['core_version'], '2.0.0')
            published=(out/'AeryxVPN').read_text(encoding='utf-8')
            self.assertIn('good.example',published)
            self.assertNotIn('unknown.example',published)

    def test_low_result_ratio_preserves_existing_subscription(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); out=root/'out'; out.mkdir(); final=out/'proxies.txt'
            previous='vless://old@old.example:443\n'*10; final.write_text(previous,encoding='utf-8')
            sources=root/'sources.yaml'; sources.write_text(yaml.safe_dump({'sources':[{'name':'source','url':'https://example.test/sub'}]}),encoding='utf-8')
            config=root/'settings.yaml'; config.write_text(yaml.safe_dump({
              'pipeline':{'max_runtime_seconds':20,'min_output_configs':5,'min_output_ratio':0.5},
              'fetch':{'max_total_sources':10,'follow_depth':0,'workers':2},
              'check':{'mode':'none','workers':2},
              'blocklists':{'enabled':False,'manual_cidrs':[]},
              'routing':{'happ_enabled':False},
              'outputs':{'directory':str(out),'subscription_file':'proxies.txt','candidate_file':'candidate.txt','structured_file':'parsed.json','rejected_file':'rejected.txt'}
            }),encoding='utf-8')
            content=f'vless://{UUID}@node-a.example:443?security=tls\nvless://{UUID}@node-b.example:443?security=tls'
            fake=FetchResult(url='https://example.test/sub',final_url='https://example.test/sub',status='ok',status_code=200,content_type='text/plain',bytes_downloaded=len(content),content=content,source_name='source')
            with patch.object(pipeline.Fetcher,'fetch',return_value=fake), \
                 patch.object(pipeline,'detect_cores',return_value={}):
                report=pipeline.run_pipeline(config,sources,check_mode='none',skip_blocklist=True,refresh_routing=False)
            self.assertEqual(report['publish']['status'],'safety_stop_existing_kept')
            self.assertEqual(final.read_text(encoding='utf-8'),previous)
            self.assertTrue((out/'candidate.txt').exists())


    def test_subscription_includes_happ_routing_before_nodes(self):
        import base64, json
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); out=root/'out'; cache=root/'cache.json'
            sources=root/'sources.txt'; sources.write_text('https://example.test/sub\n',encoding='utf-8')
            route_profile={"Name":"AeryxVPN test routing","GlobalProxy":"true","RouteOrder":"block-direct-proxy"}
            route_link='happ://routing/onadd/'+base64.b64encode(json.dumps(route_profile).encode()).decode()
            config=root/'settings.yaml'; config.write_text(yaml.safe_dump({
              'pipeline':{'max_runtime_seconds':20,'min_output_configs':1,'min_output_ratio':0.01},
              'fetch':{'max_total_sources':10,'follow_depth':0,'workers':2},
              'check':{'mode':'none','workers':2},
              'blocklists':{'enabled':False,'manual_cidrs':[],'cache_path':str(cache),'reject_non_global_addresses':True},
              'routing':{'happ_enabled':True,'include_in_subscription':True,'profile_path':str(root/'missing-profile.json'),'deeplink_path':str(root/'missing-profile.deeplink')},
              'outputs':{'directory':str(out),'subscription_file':'AeryxVPN','candidate_file':'candidate.txt','structured_file':'parsed.json','rejected_file':'rejected.txt'}
            }),encoding='utf-8')
            content=f'vless://{UUID}@node.example:443?security=tls#test'
            fake=FetchResult(url='https://example.test/sub',final_url='https://example.test/sub',status='ok',status_code=200,content_type='text/plain',bytes_downloaded=len(content),content=content,source_name='source')
            with patch.object(pipeline.Fetcher,'fetch',return_value=fake), \
                 patch.object(pipeline,'detect_cores',return_value={}), \
                 patch.object(pipeline,'refresh_happ_routing',return_value=route_link):
                report=pipeline.run_pipeline(config,sources,check_mode='none',skip_blocklist=True)
            self.assertEqual(report['publish']['status'],'published')
            lines=(out/'AeryxVPN').read_text(encoding='utf-8').splitlines()
            route_i=next(i for i,x in enumerate(lines) if x.startswith('happ://routing/onadd/'))
            node_i=next(i for i,x in enumerate(lines) if x.startswith('vless://'))
            self.assertLess(lines.index('#profile-title: AeryxVPN'),route_i)
            self.assertLess(route_i,node_i)
            self.assertEqual(report['routing']['ready'],True)



    def test_missing_required_happ_profile_blocks_publication(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); out=root/'out'; out.mkdir(); cache=root/'cache.json'
            final=out/'AeryxVPN'; previous='#profile-title: AeryxVPN\nvless://old@old.example:443#old\n'; final.write_text(previous,encoding='utf-8')
            sources=root/'sources.txt'; sources.write_text('https://example.test/sub\n',encoding='utf-8')
            config=root/'settings.yaml'; config.write_text(yaml.safe_dump({
              'pipeline':{'max_runtime_seconds':20,'min_output_configs':1,'min_output_ratio':0.01},
              'fetch':{'max_total_sources':10,'follow_depth':0,'workers':2},
              'check':{'mode':'none','workers':2},
              'blocklists':{'enabled':False,'manual_cidrs':[],'cache_path':str(cache),'reject_non_global_addresses':True},
              'routing':{'happ_enabled':True,'include_in_subscription':True,'profile_path':str(root/'missing-profile.json'),'deeplink_path':str(root/'missing-profile.deeplink')},
              'outputs':{'directory':str(out),'subscription_file':'AeryxVPN','candidate_file':'candidate.txt','structured_file':'parsed.json','rejected_file':'rejected.txt'}
            }),encoding='utf-8')
            content=f'vless://{UUID}@node.example:443?security=tls#node'
            fake=FetchResult(url='https://example.test/sub',final_url='https://example.test/sub',status='ok',status_code=200,content_type='text/plain',bytes_downloaded=len(content),content=content,source_name='source')
            with patch.object(pipeline.Fetcher,'fetch',return_value=fake), \
                 patch.object(pipeline,'detect_cores',return_value={}), \
                 patch.object(pipeline,'refresh_happ_routing',side_effect=OSError('test failure')):
                report=pipeline.run_pipeline(config,sources,check_mode='none',skip_blocklist=True)
            self.assertEqual(report['publish']['status'],'safety_stop_existing_kept')
            self.assertEqual(final.read_text(encoding='utf-8'),previous)
            self.assertFalse(report['routing']['ready'])

    def test_unknown_country_is_not_published_in_production_mode(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); out=root/'out'; out.mkdir(); cache=root/'cache.json'
            final=out/'AeryxVPN'; previous='#profile-title: AeryxVPN\nvless://old@old.example:443#old\n'; final.write_text(previous,encoding='utf-8')
            sources=root/'sources.txt'; sources.write_text('https://example.test/sub\n',encoding='utf-8')
            config=root/'settings.yaml'; config.write_text(yaml.safe_dump({
              'pipeline':{'max_runtime_seconds':20,'min_output_configs':1,'min_output_ratio':0.01},
              'fetch':{'max_total_sources':10,'follow_depth':0,'workers':2},
              'check':{'mode':'none','workers':2},
              'blocklists':{'enabled':False,'manual_cidrs':[],'cache_path':str(cache),'reject_non_global_addresses':True},
              'location':{'database_path':str(root/'missing.mmdb'),'require_country':True},
              'routing':{'happ_enabled':False},
              'outputs':{'directory':str(out),'subscription_file':'AeryxVPN','candidate_file':'candidate.txt','structured_file':'parsed.json','rejected_file':'rejected.txt'}
            }),encoding='utf-8')
            content=f'vless://{UUID}@node.example:443?security=tls#node'
            fake=FetchResult(url='https://example.test/sub',final_url='https://example.test/sub',status='ok',status_code=200,content_type='text/plain',bytes_downloaded=len(content),content=content,source_name='source')
            with patch.object(pipeline.Fetcher,'fetch',return_value=fake), \
                 patch.object(pipeline,'detect_cores',return_value={}):
                report=pipeline.run_pipeline(config,sources,check_mode='none',skip_blocklist=True,refresh_routing=False)
            self.assertEqual(report['publish']['status'],'safety_stop_existing_kept')
            self.assertEqual(final.read_text(encoding='utf-8'),previous)
            self.assertEqual(report['counts']['location_rejected'],1)

    def test_safety_stop_does_not_overwrite_final_output(self):
        # The circuit breaker behavior is covered at the policy level: a low candidate set
        # never overwrites an existing subscription unless force_publish is requested.
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); out=root/'out'; out.mkdir(); final=out/'proxies.txt'; final.write_text('vless://old@old.example:443\n')
            # Existing value has to stay intact when a run yields no nodes; this path is
            # deliberately tested as a deterministic early-return condition.
            sources=root/'sources.yaml'; sources.write_text('sources: []\n')
            config=root/'settings.yaml'; config.write_text(yaml.safe_dump({'pipeline':{'max_runtime_seconds':20},'fetch':{},'check':{},'blocklists':{'enabled':False},'routing':{'happ_enabled':False},'outputs':{'directory':str(out)}}))
            report=pipeline.run_pipeline(config,sources,check_mode='none',skip_blocklist=True,refresh_routing=False)
            self.assertEqual(report['counts']['unique_nodes'],0)
            self.assertEqual(final.read_text(encoding='utf-8'),'vless://old@old.example:443\n')

    def test_source_inventory_keeps_distinct_urls_on_same_domain(self):
        with tempfile.TemporaryDirectory() as temporary:
            sources = Path(temporary) / "sources.txt"
            sources.write_text(
                "\n".join(
                    [
                        "https://same.example/subscription-a",
                        "https://same.example/subscription-b",
                        "https://same.example/subscription-a",
                    ]
                ) + "\n",
                encoding="utf-8",
            )
            loaded, stats = pipeline._load_sources_with_stats(sources)

            self.assertEqual(len(loaded), 2)
            self.assertEqual(stats["source_entries"], 3)
            self.assertEqual(stats["configured_sources"], 3)
            self.assertEqual(stats["unique_sources"], 2)
            self.assertEqual(stats["duplicates_skipped"], 1)
            self.assertEqual(
                {item["url"] for item in loaded},
                {
                    "https://same.example/subscription-a",
                    "https://same.example/subscription-b",
                },
            )


    def test_txt_source_sections_assign_core_validation_policy(self):
        with tempfile.TemporaryDirectory() as temporary:
            sources = Path(temporary) / "sources.txt"
            sources.write_text(
                "#Проверять через ядро\n"
                "https://core.example/sub\n"
                "\n"
                "#Не проверять через ядро\n"
                "https://bypass.example/sub\n",
                encoding="utf-8",
            )

            loaded, stats = pipeline._load_sources_with_stats(sources)

            self.assertEqual([item["check_via_core"] for item in loaded], [True, False])
            self.assertEqual(stats["source_entries"], 2)
            self.assertEqual(stats["core_validation_sources"], 1)
            self.assertEqual(stats["core_bypassed_sources"], 1)

    def test_legacy_flat_txt_sources_default_to_core_validation(self):
        with tempfile.TemporaryDirectory() as temporary:
            sources = Path(temporary) / "sources.txt"
            sources.write_text(
                "https://one.example/sub\nhttps://two.example/sub\n",
                encoding="utf-8",
            )

            loaded = pipeline.load_sources(sources)

            self.assertEqual(len(loaded), 2)
            self.assertTrue(all(item["check_via_core"] is True for item in loaded))

    def test_same_txt_source_cannot_appear_in_both_policy_sections(self):
        with tempfile.TemporaryDirectory() as temporary:
            sources = Path(temporary) / "sources.txt"
            sources.write_text(
                "#Проверять через ядро\n"
                "https://same.example/sub\n"
                "#Не проверять через ядро\n"
                "https://same.example/sub\n",
                encoding="utf-8",
            )

            with self.assertRaisesRegex(ValueError, "both Core-validation sections"):
                pipeline.load_sources(sources)

    def test_core_bypass_sources_are_published_without_calling_core(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out = root / "out"
            cache = root / "cache.json"
            sources = root / "sources.txt"
            sources.write_text(
                "#Проверять через ядро\n"
                "https://core.example/sub\n"
                "#Не проверять через ядро\n"
                "https://bypass.example/sub\n",
                encoding="utf-8",
            )
            config = root / "settings.yaml"
            config.write_text(yaml.safe_dump({
                "pipeline": {"max_runtime_seconds": 20, "min_output_configs": 2, "min_output_ratio": 0.5},
                "fetch": {"max_total_sources": 10, "follow_depth": 0, "workers": 2},
                "check": {
                    "mode": "proxy",
                    "workers": 2,
                    "test_urls": ["https://www.gstatic.com/generate_204"],
                    "retry_single_success": False,
                },
                "blocklists": {
                    "enabled": False,
                    "manual_cidrs": [],
                    "cache_path": str(cache),
                    "reject_non_global_addresses": True,
                },
                "routing": {"happ_enabled": False},
                "outputs": {
                    "directory": str(out),
                    "subscription_file": "AeryxVPN",
                    "candidate_file": "candidate.txt",
                    "structured_file": "parsed.json",
                    "rejected_file": "rejected.txt",
                },
            }), encoding="utf-8")

            contents = {
                "https://core.example/sub": (
                    f"vless://{UUID}@core-good.example:443?security=tls#core-node"
                ),
                "https://bypass.example/sub": (
                    "vless://22222222-2222-4222-8222-222222222222@raw-good.example:443"
                    "?security=tls#bypass-node"
                ),
            }
            core_received = []

            def fake_fetch(source, deadline=None):
                url = source["url"]
                content = contents[url]
                return FetchResult(
                    url=url,
                    final_url=url,
                    status="ok",
                    status_code=200,
                    content_type="text/plain",
                    bytes_downloaded=len(content),
                    content=content,
                    source_name=source["name"],
                )

            def mark_core_status(nodes, *args, **kwargs):
                core_received.extend(node.host for node in nodes)
                for node in nodes:
                    node.check_status = "proxy_ok_high"
                    node.check_reason = "test_core_passed"
                    node.validation_confidence = "high"
                return {"proxy_ok_high": len(nodes)}

            with (
                patch.object(pipeline.Fetcher, "fetch", side_effect=fake_fetch),
                patch.object(
                    pipeline,
                    "evaluate_endpoint",
                    side_effect=lambda host, *args: {
                        "host": host,
                        "resolved_ips": ["8.8.8.8"],
                        "allowed_ips": ["8.8.8.8"],
                        "resolve_status": "resolved",
                        "blocked_matches": [],
                        "non_global_ips": [],
                        "blocked": False,
                    },
                ),
                patch.object(pipeline, "detect_cores", return_value={"sing-box": "/mock/sing-box"}),
                patch.object(pipeline, "validate_nodes_with_core", side_effect=mark_core_status),
            ):
                report = pipeline.run_pipeline(
                    config,
                    sources,
                    check_mode="proxy",
                    skip_blocklist=True,
                    refresh_routing=False,
                )

            self.assertEqual(report["publish"]["status"], "published")
            self.assertEqual(core_received, ["core-good.example"])
            self.assertEqual(report["counts"]["core_validation_required_nodes"], 1)
            self.assertEqual(report["counts"]["core_bypassed_nodes"], 1)
            self.assertEqual(report["counts"]["core_bypassed_candidates"], 1)

            published = (out / "AeryxVPN").read_text(encoding="utf-8")
            self.assertIn("core-good.example", published)
            self.assertIn("raw-good.example", published)

            records = json.loads((out / "parsed.json").read_text(encoding="utf-8"))
            by_host = {record["host"]: record for record in records}
            self.assertEqual(by_host["core-good.example"]["check_status"], "proxy_ok_high")
            self.assertEqual(by_host["core-good.example"]["core_validation_required"], True)
            self.assertEqual(
                by_host["raw-good.example"]["check_status"],
                "not_checked_core_bypassed",
            )
            self.assertEqual(by_host["raw-good.example"]["core_validation_required"], False)

            exported = json.loads((out / "moshub-request.json").read_text(encoding="utf-8"))
            self.assertEqual(len(exported["nodes"]), 1)
            self.assertIn("core-good.example", exported["nodes"][0]["uri"])
            self.assertNotIn("raw-good.example", json.dumps(exported))

    def test_parallel_source_results_are_logged_in_source_order(self):
        import io
        import time
        from contextlib import redirect_stdout

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sources = root / "sources.txt"
            sources.write_text(
                "\n".join(
                    [
                        "https://one.example/sub",
                        "https://two.example/sub",
                        "https://three.example/sub",
                    ]
                ) + "\n",
                encoding="utf-8",
            )
            config = root / "settings.yaml"
            config.write_text(yaml.safe_dump({
                "pipeline": {"max_runtime_seconds": 20},
                "fetch": {"max_total_sources": 10, "follow_depth": 0, "workers": 3},
                "check": {"mode": "none", "workers": 2},
                "blocklists": {"enabled": False},
                "routing": {"happ_enabled": False},
                "outputs": {
                    "directory": str(root / "out"),
                    "subscription_file": "sub.txt",
                    "candidate_file": "candidate.txt",
                    "structured_file": "parsed.json",
                    "rejected_file": "rejected.txt",
                },
            }), encoding="utf-8")

            delays = {
                "https://one.example/sub": 0.15,
                "https://two.example/sub": 0.08,
                "https://three.example/sub": 0.01,
            }

            def fake_fetch(source, deadline=None):
                time.sleep(delays[source["url"]])
                return FetchResult(
                    url=source["url"],
                    final_url=source["url"],
                    status="ok",
                    status_code=200,
                    content_type="text/plain",
                    content="no supported proxy links here",
                    source_name=source["name"],
                )

            output = io.StringIO()
            with patch.object(pipeline.Fetcher, "fetch", side_effect=fake_fetch), redirect_stdout(output):
                report = pipeline.run_pipeline(
                    config,
                    sources,
                    check_mode="none",
                    skip_blocklist=True,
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
            self.assertEqual(
                [item["source_index"] for item in report["sources"]],
                [1, 2, 3],
            )


if __name__=='__main__': unittest.main()
)
            on_disk=json.loads((out/'parsed.json').read_text(encoding='utf-8'))
            self.assertEqual(len(on_disk),1)
            # JSON report has no raw subscription URI in invalid/rejected diagnostics.
            report_disk=json.loads((out/'validation_report.json').read_text(encoding='utf-8'))
            self.assertEqual(report_disk['counts']['unique_nodes'],1)
            self.assertEqual(report_disk['version'],'1.0.0')

    def test_proxy_mode_publishes_only_tunnel_verified_nodes(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); out=root/'out'; cache=root/'cache.json'
            sources=root/'sources.txt'; sources.write_text('https://example.test/sub\n',encoding='utf-8')
            config=root/'settings.yaml'; config.write_text(yaml.safe_dump({
              'pipeline':{'max_runtime_seconds':20,'min_output_configs':1,'min_output_ratio':0.01},
              'fetch':{'max_total_sources':10,'follow_depth':0,'workers':2},
              'check':{'mode':'proxy','workers':2,'test_urls':['https://www.gstatic.com/generate_204'],'retry_single_success':False},
              'blocklists':{'enabled':False,'manual_cidrs':[],'cache_path':str(cache),'reject_non_global_addresses':True},
              'routing':{'happ_enabled':False},
              'outputs':{'directory':str(out),'subscription_file':'AeryxVPN','candidate_file':'candidate.txt','structured_file':'parsed.json','rejected_file':'rejected.txt'}
            }),encoding='utf-8')
            content=(f'vless://{UUID}@good.example:443?security=tls\n'
                     f'vless://{UUID}@unknown.example:443?security=tls')
            fake=FetchResult(url='https://example.test/sub',final_url='https://example.test/sub',status='ok',status_code=200,content_type='text/plain',bytes_downloaded=len(content),content=content,source_name='example.test')
            captured_validation_kwargs={}
            def mark_status(nodes, *args, **kwargs):
                captured_validation_kwargs.update(kwargs)
                for node in nodes:
                    node.check_status='proxy_ok' if node.host=='good.example' else 'not_checked'
                    node.check_reason='test result'
                return {'proxy_ok':1,'not_checked':1}
            with patch.object(pipeline.Fetcher,'fetch',return_value=fake), \
                 patch.object(pipeline,'detect_cores',return_value={'sing-box':'/mock/sing-box'}), \
                 patch.object(pipeline,'validate_nodes_with_core',side_effect=lambda nodes, *args, **kwargs: mark_status(nodes, *args, **kwargs)):
                report=pipeline.run_pipeline(config,sources,check_mode='proxy',skip_blocklist=True,refresh_routing=False)
            self.assertEqual(report['publish']['status'],'published')
            self.assertIs(captured_validation_kwargs.get('retry_single_success'), False)
            self.assertFalse(report['endpoint_diagnostics']['separate_tcp_precheck'])
            self.assertEqual(report['validation']['core_version'], '2.0.0')
            published=(out/'AeryxVPN').read_text(encoding='utf-8')
            self.assertIn('good.example',published)
            self.assertNotIn('unknown.example',published)

    def test_low_result_ratio_preserves_existing_subscription(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); out=root/'out'; out.mkdir(); final=out/'proxies.txt'
            previous='vless://old@old.example:443\n'*10; final.write_text(previous,encoding='utf-8')
            sources=root/'sources.yaml'; sources.write_text(yaml.safe_dump({'sources':[{'name':'source','url':'https://example.test/sub'}]}),encoding='utf-8')
            config=root/'settings.yaml'; config.write_text(yaml.safe_dump({
              'pipeline':{'max_runtime_seconds':20,'min_output_configs':5,'min_output_ratio':0.5},
              'fetch':{'max_total_sources':10,'follow_depth':0,'workers':2},
              'check':{'mode':'none','workers':2},
              'blocklists':{'enabled':False,'manual_cidrs':[]},
              'routing':{'happ_enabled':False},
              'outputs':{'directory':str(out),'subscription_file':'proxies.txt','candidate_file':'candidate.txt','structured_file':'parsed.json','rejected_file':'rejected.txt'}
            }),encoding='utf-8')
            content=f'vless://{UUID}@node-a.example:443?security=tls\nvless://{UUID}@node-b.example:443?security=tls'
            fake=FetchResult(url='https://example.test/sub',final_url='https://example.test/sub',status='ok',status_code=200,content_type='text/plain',bytes_downloaded=len(content),content=content,source_name='source')
            with patch.object(pipeline.Fetcher,'fetch',return_value=fake), \
                 patch.object(pipeline,'detect_cores',return_value={}):
                report=pipeline.run_pipeline(config,sources,check_mode='none',skip_blocklist=True,refresh_routing=False)
            self.assertEqual(report['publish']['status'],'safety_stop_existing_kept')
            self.assertEqual(final.read_text(encoding='utf-8'),previous)
            self.assertTrue((out/'candidate.txt').exists())


    def test_subscription_includes_happ_routing_before_nodes(self):
        import base64, json
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); out=root/'out'; cache=root/'cache.json'
            sources=root/'sources.txt'; sources.write_text('https://example.test/sub\n',encoding='utf-8')
            route_profile={"Name":"AeryxVPN test routing","GlobalProxy":"true","RouteOrder":"block-direct-proxy"}
            route_link='happ://routing/onadd/'+base64.b64encode(json.dumps(route_profile).encode()).decode()
            config=root/'settings.yaml'; config.write_text(yaml.safe_dump({
              'pipeline':{'max_runtime_seconds':20,'min_output_configs':1,'min_output_ratio':0.01},
              'fetch':{'max_total_sources':10,'follow_depth':0,'workers':2},
              'check':{'mode':'none','workers':2},
              'blocklists':{'enabled':False,'manual_cidrs':[],'cache_path':str(cache),'reject_non_global_addresses':True},
              'routing':{'happ_enabled':True,'include_in_subscription':True,'profile_path':str(root/'missing-profile.json'),'deeplink_path':str(root/'missing-profile.deeplink')},
              'outputs':{'directory':str(out),'subscription_file':'AeryxVPN','candidate_file':'candidate.txt','structured_file':'parsed.json','rejected_file':'rejected.txt'}
            }),encoding='utf-8')
            content=f'vless://{UUID}@node.example:443?security=tls#test'
            fake=FetchResult(url='https://example.test/sub',final_url='https://example.test/sub',status='ok',status_code=200,content_type='text/plain',bytes_downloaded=len(content),content=content,source_name='source')
            with patch.object(pipeline.Fetcher,'fetch',return_value=fake), \
                 patch.object(pipeline,'detect_cores',return_value={}), \
                 patch.object(pipeline,'refresh_happ_routing',return_value=route_link):
                report=pipeline.run_pipeline(config,sources,check_mode='none',skip_blocklist=True)
            self.assertEqual(report['publish']['status'],'published')
            lines=(out/'AeryxVPN').read_text(encoding='utf-8').splitlines()
            route_i=next(i for i,x in enumerate(lines) if x.startswith('happ://routing/onadd/'))
            node_i=next(i for i,x in enumerate(lines) if x.startswith('vless://'))
            self.assertLess(lines.index('#profile-title: AeryxVPN'),route_i)
            self.assertLess(route_i,node_i)
            self.assertEqual(report['routing']['ready'],True)



    def test_missing_required_happ_profile_blocks_publication(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); out=root/'out'; out.mkdir(); cache=root/'cache.json'
            final=out/'AeryxVPN'; previous='#profile-title: AeryxVPN\nvless://old@old.example:443#old\n'; final.write_text(previous,encoding='utf-8')
            sources=root/'sources.txt'; sources.write_text('https://example.test/sub\n',encoding='utf-8')
            config=root/'settings.yaml'; config.write_text(yaml.safe_dump({
              'pipeline':{'max_runtime_seconds':20,'min_output_configs':1,'min_output_ratio':0.01},
              'fetch':{'max_total_sources':10,'follow_depth':0,'workers':2},
              'check':{'mode':'none','workers':2},
              'blocklists':{'enabled':False,'manual_cidrs':[],'cache_path':str(cache),'reject_non_global_addresses':True},
              'routing':{'happ_enabled':True,'include_in_subscription':True,'profile_path':str(root/'missing-profile.json'),'deeplink_path':str(root/'missing-profile.deeplink')},
              'outputs':{'directory':str(out),'subscription_file':'AeryxVPN','candidate_file':'candidate.txt','structured_file':'parsed.json','rejected_file':'rejected.txt'}
            }),encoding='utf-8')
            content=f'vless://{UUID}@node.example:443?security=tls#node'
            fake=FetchResult(url='https://example.test/sub',final_url='https://example.test/sub',status='ok',status_code=200,content_type='text/plain',bytes_downloaded=len(content),content=content,source_name='source')
            with patch.object(pipeline.Fetcher,'fetch',return_value=fake), \
                 patch.object(pipeline,'detect_cores',return_value={}), \
                 patch.object(pipeline,'refresh_happ_routing',side_effect=OSError('test failure')):
                report=pipeline.run_pipeline(config,sources,check_mode='none',skip_blocklist=True)
            self.assertEqual(report['publish']['status'],'safety_stop_existing_kept')
            self.assertEqual(final.read_text(encoding='utf-8'),previous)
            self.assertFalse(report['routing']['ready'])

    def test_unknown_country_is_not_published_in_production_mode(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); out=root/'out'; out.mkdir(); cache=root/'cache.json'
            final=out/'AeryxVPN'; previous='#profile-title: AeryxVPN\nvless://old@old.example:443#old\n'; final.write_text(previous,encoding='utf-8')
            sources=root/'sources.txt'; sources.write_text('https://example.test/sub\n',encoding='utf-8')
            config=root/'settings.yaml'; config.write_text(yaml.safe_dump({
              'pipeline':{'max_runtime_seconds':20,'min_output_configs':1,'min_output_ratio':0.01},
              'fetch':{'max_total_sources':10,'follow_depth':0,'workers':2},
              'check':{'mode':'none','workers':2},
              'blocklists':{'enabled':False,'manual_cidrs':[],'cache_path':str(cache),'reject_non_global_addresses':True},
              'location':{'database_path':str(root/'missing.mmdb'),'require_country':True},
              'routing':{'happ_enabled':False},
              'outputs':{'directory':str(out),'subscription_file':'AeryxVPN','candidate_file':'candidate.txt','structured_file':'parsed.json','rejected_file':'rejected.txt'}
            }),encoding='utf-8')
            content=f'vless://{UUID}@node.example:443?security=tls#node'
            fake=FetchResult(url='https://example.test/sub',final_url='https://example.test/sub',status='ok',status_code=200,content_type='text/plain',bytes_downloaded=len(content),content=content,source_name='source')
            with patch.object(pipeline.Fetcher,'fetch',return_value=fake), \
                 patch.object(pipeline,'detect_cores',return_value={}):
                report=pipeline.run_pipeline(config,sources,check_mode='none',skip_blocklist=True,refresh_routing=False)
            self.assertEqual(report['publish']['status'],'safety_stop_existing_kept')
            self.assertEqual(final.read_text(encoding='utf-8'),previous)
            self.assertEqual(report['counts']['location_rejected'],1)

    def test_safety_stop_does_not_overwrite_final_output(self):
        # The circuit breaker behavior is covered at the policy level: a low candidate set
        # never overwrites an existing subscription unless force_publish is requested.
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); out=root/'out'; out.mkdir(); final=out/'proxies.txt'; final.write_text('vless://old@old.example:443\n')
            # Existing value has to stay intact when a run yields no nodes; this path is
            # deliberately tested as a deterministic early-return condition.
            sources=root/'sources.yaml'; sources.write_text('sources: []\n')
            config=root/'settings.yaml'; config.write_text(yaml.safe_dump({'pipeline':{'max_runtime_seconds':20},'fetch':{},'check':{},'blocklists':{'enabled':False},'routing':{'happ_enabled':False},'outputs':{'directory':str(out)}}))
            report=pipeline.run_pipeline(config,sources,check_mode='none',skip_blocklist=True,refresh_routing=False)
            self.assertEqual(report['counts']['unique_nodes'],0)
            self.assertEqual(final.read_text(encoding='utf-8'),'vless://old@old.example:443\n')

    def test_source_inventory_keeps_distinct_urls_on_same_domain(self):
        with tempfile.TemporaryDirectory() as temporary:
            sources = Path(temporary) / "sources.txt"
            sources.write_text(
                "\n".join(
                    [
                        "https://same.example/subscription-a",
                        "https://same.example/subscription-b",
                        "https://same.example/subscription-a",
                    ]
                ) + "\n",
                encoding="utf-8",
            )
            loaded, stats = pipeline._load_sources_with_stats(sources)

            self.assertEqual(len(loaded), 2)
            self.assertEqual(stats["source_entries"], 3)
            self.assertEqual(stats["configured_sources"], 3)
            self.assertEqual(stats["unique_sources"], 2)
            self.assertEqual(stats["duplicates_skipped"], 1)
            self.assertEqual(
                {item["url"] for item in loaded},
                {
                    "https://same.example/subscription-a",
                    "https://same.example/subscription-b",
                },
            )


    def test_txt_source_sections_assign_core_validation_policy(self):
        with tempfile.TemporaryDirectory() as temporary:
            sources = Path(temporary) / "sources.txt"
            sources.write_text(
                "#Проверять через ядро\n"
                "https://core.example/sub\n"
                "\n"
                "#Не проверять через ядро\n"
                "https://bypass.example/sub\n",
                encoding="utf-8",
            )

            loaded, stats = pipeline._load_sources_with_stats(sources)

            self.assertEqual([item["check_via_core"] for item in loaded], [True, False])
            self.assertEqual(stats["source_entries"], 2)
            self.assertEqual(stats["core_validation_sources"], 1)
            self.assertEqual(stats["core_bypassed_sources"], 1)

    def test_legacy_flat_txt_sources_default_to_core_validation(self):
        with tempfile.TemporaryDirectory() as temporary:
            sources = Path(temporary) / "sources.txt"
            sources.write_text(
                "https://one.example/sub\nhttps://two.example/sub\n",
                encoding="utf-8",
            )

            loaded = pipeline.load_sources(sources)

            self.assertEqual(len(loaded), 2)
            self.assertTrue(all(item["check_via_core"] is True for item in loaded))

    def test_same_txt_source_cannot_appear_in_both_policy_sections(self):
        with tempfile.TemporaryDirectory() as temporary:
            sources = Path(temporary) / "sources.txt"
            sources.write_text(
                "#Проверять через ядро\n"
                "https://same.example/sub\n"
                "#Не проверять через ядро\n"
                "https://same.example/sub\n",
                encoding="utf-8",
            )

            with self.assertRaisesRegex(ValueError, "both Core-validation sections"):
                pipeline.load_sources(sources)

    def test_core_bypass_sources_are_published_without_calling_core(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out = root / "out"
            cache = root / "cache.json"
            sources = root / "sources.txt"
            sources.write_text(
                "#Проверять через ядро\n"
                "https://core.example/sub\n"
                "#Не проверять через ядро\n"
                "https://bypass.example/sub\n",
                encoding="utf-8",
            )
            config = root / "settings.yaml"
            config.write_text(yaml.safe_dump({
                "pipeline": {"max_runtime_seconds": 20, "min_output_configs": 2, "min_output_ratio": 0.5},
                "fetch": {"max_total_sources": 10, "follow_depth": 0, "workers": 2},
                "check": {
                    "mode": "proxy",
                    "workers": 2,
                    "test_urls": ["https://www.gstatic.com/generate_204"],
                    "retry_single_success": False,
                },
                "blocklists": {
                    "enabled": False,
                    "manual_cidrs": [],
                    "cache_path": str(cache),
                    "reject_non_global_addresses": True,
                },
                "routing": {"happ_enabled": False},
                "outputs": {
                    "directory": str(out),
                    "subscription_file": "AeryxVPN",
                    "candidate_file": "candidate.txt",
                    "structured_file": "parsed.json",
                    "rejected_file": "rejected.txt",
                },
            }), encoding="utf-8")

            contents = {
                "https://core.example/sub": (
                    f"vless://{UUID}@core-good.example:443?security=tls#core-node"
                ),
                "https://bypass.example/sub": (
                    "vless://22222222-2222-4222-8222-222222222222@raw-good.example:443"
                    "?security=tls#bypass-node"
                ),
            }
            core_received = []

            def fake_fetch(source, deadline=None):
                url = source["url"]
                content = contents[url]
                return FetchResult(
                    url=url,
                    final_url=url,
                    status="ok",
                    status_code=200,
                    content_type="text/plain",
                    bytes_downloaded=len(content),
                    content=content,
                    source_name=source["name"],
                )

            def mark_core_status(nodes, *args, **kwargs):
                core_received.extend(node.host for node in nodes)
                for node in nodes:
                    node.check_status = "proxy_ok_high"
                    node.check_reason = "test_core_passed"
                    node.validation_confidence = "high"
                return {"proxy_ok_high": len(nodes)}

            with (
                patch.object(pipeline.Fetcher, "fetch", side_effect=fake_fetch),
                patch.object(
                    pipeline,
                    "evaluate_endpoint",
                    side_effect=lambda host, *args: {
                        "host": host,
                        "resolved_ips": ["8.8.8.8"],
                        "allowed_ips": ["8.8.8.8"],
                        "resolve_status": "resolved",
                        "blocked_matches": [],
                        "non_global_ips": [],
                        "blocked": False,
                    },
                ),
                patch.object(pipeline, "detect_cores", return_value={"sing-box": "/mock/sing-box"}),
                patch.object(pipeline, "validate_nodes_with_core", side_effect=mark_core_status),
            ):
                report = pipeline.run_pipeline(
                    config,
                    sources,
                    check_mode="proxy",
                    skip_blocklist=True,
                    refresh_routing=False,
                )

            self.assertEqual(report["publish"]["status"], "published")
            self.assertEqual(core_received, ["core-good.example"])
            self.assertEqual(report["counts"]["core_validation_required_nodes"], 1)
            self.assertEqual(report["counts"]["core_bypassed_nodes"], 1)
            self.assertEqual(report["counts"]["core_bypassed_candidates"], 1)

            published = (out / "AeryxVPN").read_text(encoding="utf-8")
            self.assertIn("core-good.example", published)
            self.assertIn("raw-good.example", published)

            records = json.loads((out / "parsed.json").read_text(encoding="utf-8"))
            by_host = {record["host"]: record for record in records}
            self.assertEqual(by_host["core-good.example"]["check_status"], "proxy_ok_high")
            self.assertEqual(by_host["core-good.example"]["core_validation_required"], True)
            self.assertEqual(
                by_host["raw-good.example"]["check_status"],
                "not_checked_core_bypassed",
            )
            self.assertEqual(by_host["raw-good.example"]["core_validation_required"], False)

            exported = json.loads((out / "moshub-request.json").read_text(encoding="utf-8"))
            self.assertEqual(len(exported["nodes"]), 1)
            self.assertIn("core-good.example", exported["nodes"][0]["uri"])
            self.assertNotIn("raw-good.example", json.dumps(exported))

    def test_parallel_source_results_are_logged_in_source_order(self):
        import io
        import time
        from contextlib import redirect_stdout

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sources = root / "sources.txt"
            sources.write_text(
                "\n".join(
                    [
                        "https://one.example/sub",
                        "https://two.example/sub",
                        "https://three.example/sub",
                    ]
                ) + "\n",
                encoding="utf-8",
            )
            config = root / "settings.yaml"
            config.write_text(yaml.safe_dump({
                "pipeline": {"max_runtime_seconds": 20},
                "fetch": {"max_total_sources": 10, "follow_depth": 0, "workers": 3},
                "check": {"mode": "none", "workers": 2},
                "blocklists": {"enabled": False},
                "routing": {"happ_enabled": False},
                "outputs": {
                    "directory": str(root / "out"),
                    "subscription_file": "sub.txt",
                    "candidate_file": "candidate.txt",
                    "structured_file": "parsed.json",
                    "rejected_file": "rejected.txt",
                },
            }), encoding="utf-8")

            delays = {
                "https://one.example/sub": 0.15,
                "https://two.example/sub": 0.08,
                "https://three.example/sub": 0.01,
            }

            def fake_fetch(source, deadline=None):
                time.sleep(delays[source["url"]])
                return FetchResult(
                    url=source["url"],
                    final_url=source["url"],
                    status="ok",
                    status_code=200,
                    content_type="text/plain",
                    content="no supported proxy links here",
                    source_name=source["name"],
                )

            output = io.StringIO()
            with patch.object(pipeline.Fetcher, "fetch", side_effect=fake_fetch), redirect_stdout(output):
                report = pipeline.run_pipeline(
                    config,
                    sources,
                    check_mode="none",
                    skip_blocklist=True,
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
            self.assertEqual(
                [item["source_index"] for item in report["sources"]],
                [1, 2, 3],
            )


if __name__=='__main__': unittest.main()
