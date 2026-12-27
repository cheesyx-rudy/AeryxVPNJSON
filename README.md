# AeryxVPN Subscriptions

Automatically generated AeryxVPN subscriptions: a Happ-compatible Xray JSON array of profiles and a Mihomo / Clash Meta YAML profile for FlClash.

[English](README.md) · [Русский](README_RU.md)

## Subscription

- **JSON subscription:** [AeryxVPN.json](https://raw.githubusercontent.com/cheesyx-rudy/AeryxVPNJSON/main/AeryxVPN.json)
- **Metadata:** [AeryxVPN.metadata.json](https://raw.githubusercontent.com/cheesyx-rudy/AeryxVPNJSON/main/AeryxVPN.metadata.json)
- **Mihomo / Clash YAML (FlClash):** [AeryxVPN.yaml](https://raw.githubusercontent.com/cheesyx-rudy/AeryxVPNJSON/main/AeryxVPN.yaml)

The JSON subscription is a Happ-compatible array of Xray profiles. It contains one global Auto profile whenever at least one compatible node is available, plus separate country profiles. The YAML output is a Mihomo / Clash Meta configuration for FlClash, with both manual selection and automatic URL-test groups.

## JSON subscription features

- Separate country profiles named with the matching country flag.
- Whitelist/bypass and mobile-network profiles receive an additional `• LTE` marker.
- A global Auto profile that selects nodes using Xray.
- Client-side Xray balancing using `burstObservatory` and `leastPing`.
- Metadata with generation time and current output statistics.

GitHub Actions builds both formats when the parser run succeeds. In FlClash, add the YAML raw URL as a remote profile and configure the refresh interval in the app; the YAML file itself does not set a refresh schedule.

## Happ request compatibility

HTTP subscription-page requests use the profile from the supplied parser: Happ 4.4.1, iOS 18.3, iPhone 16 Pro Max, and `User-Agent: Happ/4.4.1/ios CFNetwork/3860.300.31 Darwin/24.3.0`. The request sends `User-Agent`, `x-hwid`, `x-device-os`, `x-ver-os`, `x-device-model` and `Accept: */*`. The UUID-shaped HWID follows the source parser's generation algorithm; in GitHub Actions it is stable for the repository across workflow runs. The `HAPP_HWID` GitHub Secret or a per-source `X-HWID` can override it. The device profile and User-Agent can also be overridden through settings and environment variables. TLS certificate verification remains enabled. No Happ device-registration, licensing, telemetry or cloud-sync endpoints are called.

The same library unwraps supported `happ://add` and `happ://crypt` … `crypt5` subscription URLs, decrypts supported AES-GCM response bodies when the URL key and `Encrypt-Tag` indicate encryption, and parses body directives, response metadata, Base64-wrapped payloads, Xray JSON, sing-box JSON and JSON arrays. The subscription body is then passed to Aeryx's own proxy-format adapters. Provider routing and other trust-boundary directives are detected but are not executed or applied to Aeryx's routing/DNS policy. TLS certificate verification remains enabled.

The integration uses the upstream `happ-sub` crate, pinned to commit `981ef4a6b7c2b9d51f35b178dfef4147d0198b56`; see `THIRD_PARTY_NOTICES.md` and `third_party/licenses/`.

## Processing and compatibility

The parser collects configured sources. Main input formats are VLESS share URIs, Xray JSON and Happ/Xray JSON arrays. Convertible sing-box, Clash/Mihomo and SIP008 formats are also supported. Supported raw Xray proxy outbounds retain their fields, including additional nested parameters. Multiple servers and users contained in one Xray outbound are expanded into separate entries. Every extracted occurrence is preserved, including exact duplicates.

Complete source Xray profiles containing `inbounds`, `outbounds` and `routing` are carried into the Happ JSON array with their original profile fields, DNS, inbounds and routing intact. JSON whitespace is normalized during serialization, but profile values and object structure are retained. Standalone Xray proxy-outbounds are grouped into Aeryx country/Auto profiles. Legacy standalone Xray `settings.vnext` and `settings.servers` outbounds are migrated to the current flat schema; WebSocket `headers.Host` is moved to `wsSettings.host`.

Complete source Xray profiles are preserved as supplied, including their original outbounds, DNS, inbounds and routing. Shareable outbounds are additionally exposed through the generated country profiles and the single global Auto profile. No Xray-core, Mihomo, TCP, DNS or tunnel-availability checks are performed; compatibility and actual server availability depend on the target client and the source configuration.

Hysteria2 share URIs support Salamander obfuscation, `mport` and `mportHopInt`. Port hopping is emitted using the current Xray `udphop` UDP mask and mapped to Mihomo's native `ports` and `hop-interval` fields.

The Happ subscription uses Xray's outbound format. Hysteria v1, TUIC, AnyTLS and SSR cannot be represented as native Xray outbounds, so those URI entries are counted in `xray_omitted_protocol_counts` and omitted only from Happ JSON. They remain in the FlClash/Mihomo YAML when its adapter supports them. A release still requires at least one Xray-compatible node or a complete source Xray profile; otherwise the paired publication is stopped and the previous files remain unchanged.

The parser performs no DNS, TCP, proxy-connectivity or tunnel-availability tests. It does not filter configurations by reachability, IP address or country. Country is used only as a display/grouping label; when it cannot be resolved, the node is placed in the Europe group.

The publishing workflow does not run Xray-core or Mihomo validation and does not test TCP, DNS, proxy connectivity or tunnel availability. The parser performs format conversion only. If a configuration cannot be represented in a target format, it is not silently rewritten; complete source Xray profiles are still carried through unchanged.

The parser no longer depends on the private AeryxVPN-Core repository.

The connected `repository_dispatch` trigger, manual GitHub Actions runs and the hourly Cloudflare trigger are preserved.

## Source data

The source list is maintained as `sources.txt` in a separate private repository. The publishing workflow encrypts it, and this repository stores only `sources.enc`; GitHub Actions decrypts the file for each parser run.

Each line contains one URL. Optional request headers can follow the URL after a `|` separator:

```text
https://example.com/subscription | Authorization: Bearer ${SUB_TOKEN} | X-Client: Android
```

Legacy comment lines `#Проверять через ядро` and `#Не проверять через ядро` are still accepted as comments; they no longer enable or disable any checks.

The decryption key, HWID and other credentials must be stored as GitHub Secrets, not in the public repository. `HAPP_HWID` is sent only when explicitly configured as a secret or provided for an individual source.

The Cloudflare panel, D1 database, GitHub backup branch, subscription mirrors and the separate AeryxMIX project are outside this parser and are not changed by its build.

## Repository contents

| Path | Purpose |
| --- | --- |
| `AeryxVPN.json` | Published JSON-array subscription |
| `AeryxVPN.metadata.json` | Metadata for the published JSON subscription |
| `AeryxVPN.yaml` | Published Mihomo / Clash YAML subscription for FlClash |
| `src/aeryx_json_parser/` | JSON parser and subscription-generation code |
| `config/` | Parser and output settings |
| `schemas/` | JSON schemas for generated data |
| `tools/` | Source decryption and helper utilities |
| `.github/workflows/` | Automation and CI workflows |
| `LICENSE`, `LICENSE-SCOPE.md` | Software license and its scope |

## License

The original software code listed in [LICENSE-SCOPE.md](LICENSE-SCOPE.md) is covered by PolyForm Strict License 1.0.0 ([LICENSE](LICENSE)).

The license scope does **not** include the published VPN subscription, configuration and source-list data, documentation, or third-party materials. This project does not claim ownership of third-party configurations or grant rights the project does not hold.
