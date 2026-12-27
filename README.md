# AeryxVPN Subscriptions

Automatically generated AeryxVPN subscriptions: a Happ-compatible Xray JSON array of profiles and a Mihomo / Clash Meta YAML profile for FlClash.

[English](README.md) · [Русский](README_RU.md)

## Subscription

- **JSON subscription:** [AeryxVPN.json](https://raw.githubusercontent.com/cheesyx-rudy/AeryxVPNJSON/main/AeryxVPN.json)
- **Metadata:** [AeryxVPN.metadata.json](https://raw.githubusercontent.com/cheesyx-rudy/AeryxVPNJSON/main/AeryxVPN.metadata.json)
- **Mihomo / Clash YAML (FlClash):** [AeryxVPN.yaml](https://raw.githubusercontent.com/cheesyx-rudy/AeryxVPNJSON/main/AeryxVPN.yaml)

The JSON subscription is a Happ-compatible array of Xray profiles. It contains a global Auto profile and separate country profiles. The YAML output is a Mihomo / Clash Meta configuration for FlClash, with both manual selection and automatic URL-test groups.

## JSON subscription features

- Separate profiles grouped by country.
- A global Auto profile that selects nodes using Xray.
- Client-side Xray balancing using `burstObservatory` and `leastPing`.
- Metadata with generation time and current output statistics.

GitHub Actions builds both formats when the parser run succeeds. In FlClash, add the YAML raw URL as a remote profile and configure the refresh interval in the app; the YAML file itself does not set a refresh schedule.

## Processing and compatibility

The parser collects configured sources. Main input formats are VLESS share URIs, Xray JSON and Happ/Xray JSON arrays. Convertible sing-box, Clash/Mihomo and SIP008 formats are also supported. Supported raw Xray proxy outbounds retain their fields, including additional nested parameters. Multiple servers and users contained in one Xray outbound are expanded into separate entries. Every extracted occurrence is preserved, including exact duplicates.

Complete source Xray profiles containing `inbounds`, `outbounds` and `routing` are carried into the Happ JSON array with their original profile fields, DNS, inbounds and routing intact. JSON whitespace is normalized during serialization, but profile values and object structure are retained. Standalone Xray proxy-outbounds are grouped into Aeryx country/Auto profiles. Legacy standalone Xray `settings.vnext` and `settings.servers` outbounds are migrated to the current flat schema; WebSocket `headers.Host` is moved to `wsSettings.host`.

The source profiles deliberately remain unchanged, including legacy nested Xray outbounds. The configured feeds also contain public-IP VLESS entries without TLS/REALITY. Newer Xray releases reject both forms: nested `settings.vnext` / `settings.servers` was removed in `v26.12.22`, and public-IP VLESS without transport encryption is rejected by newer cores. The production workflow therefore pins the official Xray-core compatibility release `v26.6.27` to validate these unchanged source profiles while keeping every configured occurrence. Separately, CI validates generated Aeryx profiles against the latest official Xray release, including current Hysteria2 UDP port hopping. The source profiles themselves are **not verified as compatible with current Xray releases**. The production pin is a compatibility measure, **not a recommendation to use an old or insecure core**: preserved plaintext VLESS entries may not work in modern Xray clients. Moving those sources to current Xray requires providers to enable TLS/REALITY and the legacy JSON format to be migrated. The parser does not silently apply those changes.

Hysteria2 share URIs support Salamander obfuscation, `mport` and `mportHopInt`. Port hopping is emitted using the current Xray `udphop` UDP mask and mapped to Mihomo's native `ports` and `hop-interval` fields.

The Happ subscription uses Xray's outbound format. Hysteria v1, TUIC, AnyTLS and SSR cannot be represented as native Xray outbounds, so those URI entries are counted in `xray_omitted_protocol_counts` and omitted only from Happ JSON. They remain in the FlClash/Mihomo YAML when its adapter supports them. A release still requires at least one Xray-compatible node or a complete source Xray profile; otherwise the paired publication is stopped and the previous files remain unchanged.

The parser performs no DNS, TCP, proxy-connectivity or tunnel-availability tests. It does not filter configurations by reachability, IP address or country. Country is used only as a display/grouping label; when it cannot be resolved, the node is placed in the Europe group.

Before publication, the complete Happ profile array is checked with the official Xray-core binary using `run -test`. The complete YAML configuration is checked separately with the official Mihomo binary. These checks verify configuration syntax and compatibility, but **do not connect to servers or establish that a node is online**. If conversion fails or the final configuration does not pass validation, the workflow does not publish a partial result and retains the previous file.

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
| `tools/` | Source decryption and validation utilities |
| `.github/workflows/` | Automation and CI workflows |
| `LICENSE`, `LICENSE-SCOPE.md` | Software license and its scope |

## License

The original software code listed in [LICENSE-SCOPE.md](LICENSE-SCOPE.md) is covered by PolyForm Strict License 1.0.0 ([LICENSE](LICENSE)).

The license scope does **not** include the published VPN subscription, configuration and source-list data, documentation, or third-party materials. This project does not claim ownership of third-party configurations or grant rights the project does not hold.
