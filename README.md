# AeryxVPN Subscriptions

Automatically generated AeryxVPN subscriptions: a Happ-compatible Xray JSON array and a Mihomo / Clash Meta YAML profile for FlClash.

[English](README.md) · [Русский](README_RU.md)

## Subscription

- **JSON subscription:** [AeryxVPN.json](https://raw.githubusercontent.com/cheesyx-rudy/AeryxVPNJSON/main/AeryxVPN.json)
- **Metadata:** [AeryxVPN.metadata.json](https://raw.githubusercontent.com/cheesyx-rudy/AeryxVPNJSON/main/AeryxVPN.metadata.json)
- **Mihomo / Clash YAML (FlClash):** [AeryxVPN.yaml](https://raw.githubusercontent.com/cheesyx-rudy/AeryxVPNJSON/main/AeryxVPN.yaml)

The JSON subscription is intended for clients that support Happ-compatible Xray JSON arrays. The YAML subscription is a complete Mihomo / Clash Meta profile for FlClash and compatible clients. It includes a manual selection group and an automatic URL-test group. Both formats are built from the same parsed and filtered nodes; each source has an explicit AeryxVPN Core validation policy.

## JSON subscription features

- Separate profiles grouped by country.
- An automatic profile for selecting a node based on measured latency.
- Client-side Xray balancing using `burstObservatory` and `leastPing`.
- Subscription metadata with the generation time and current output statistics.

The number of available nodes changes as the subscription is regenerated. The GitHub workflow rebuilds both formats on each successful parser run. In FlClash, add the YAML raw URL as a remote profile and configure the automatic update interval in the client; the YAML file itself does not set the client refresh schedule. Actual connectivity and performance depend on the network, the destination service, and the client being used.

## Processing and validation

The automated pipeline collects configured sources, extracts supported proxy entries, applies shared filtering and duplicate reduction, and builds the JSON and Mihomo YAML subscriptions. Sources in the “check with Core” section are tunnel-validated through the private **AeryxVPN Core 2.1.0**. Sources in the “do not check with Core” section skip only that Core validation and remain eligible for publication.

The Happ JSON output is one array of complete country and Auto profiles. The complete array is checked by AeryxVPN Core 2.1.0's Xray profile validator and then each profile is checked with the official Xray-core binary; the YAML profile is checked separately with the official Mihomo binary before publication. These checks cover output compatibility and syntax; they do not replace AeryxVPN Core tunnel validation for sources assigned to that section.

Publication has safety thresholds. When the run does not produce enough acceptable candidates or validation requirements are not met, the workflow keeps the previously published subscription instead of replacing it with an incomplete result.

The workflow can be started by the connected automation through `repository_dispatch`. It also supports manual runs in GitHub Actions and runs triggered by changes to `sources.enc`.

## Source data

The source list is maintained as `sources.txt` in a separate private repository. The publishing workflow encrypts it, and this repository stores only `sources.enc`; GitHub Actions decrypts the file for each parser run.

The decrypted list uses two headings:

```text
#Проверять через ядро
https://example.com/subscription-a

#Не проверять через ядро
https://example.com/subscription-b
```

The second section skips AeryxVPN Core tunnel validation but still passes through parsing, DNS/IP-CIDR filtering, and output-format compatibility checks. Legacy flat lists without headings keep the previous default: all sources use Core validation. A source must not appear in both sections.

The decryption key and other credentials must not be committed to the repository.

The parser's full production workflow depends on the separate private AeryxVPN Core repository and its read-only Actions credential. A public clone of this repository alone is therefore not a self-contained copy of the production environment.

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
