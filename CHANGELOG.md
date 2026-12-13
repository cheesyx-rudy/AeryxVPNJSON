# Changelog

## 1.1.0 — 2026-12-13

- Rebuild the Happ Xray JSON profile shell around one loopback SOCKS inbound with UDP; retain the API and metrics inbounds required by the existing routing table.
- Keep the existing 18 routing rules and leastPing balancer unchanged.
- Use the standard HTTPS HTTP 204 probe endpoint with GET, one sample, a 15-second interval, and a 3-second timeout.
- Populate the Happ metadata object and validate the complete profile array as one document.


## 1.0.1 - 2026-12-13

- Fixed the Xray burstObservatory probe target: destination now uses a dedicated HTTP 204 endpoint.
- Removed the redundant local-connectivity probe from the default profile.
- Switched to HEAD probes and increased the probe timeout from 2s to 5s.
- Added structural validation to prevent ordinary homepages from being used as probe destinations.


## 1.0.0 - 2026-11-04

- Integrated AeryxVPN Core 0.8.0 into proxy tunnel validation.
- Added a dedicated Core adapter that maps Core statuses to existing parser diagnostics.
- Kept the Happ JSON-array builder and publication schema unchanged.
- Added regression coverage for Core result mapping and URI preservation.
- Corrected package metadata to identify the JSON parser as its own distribution.


## 0.2.0 - 2026-11-04

- Added shared URI extraction utilities migrated from both parser repositories.
- Added `ShareURIAdapter` for raw and Base64-wrapped URI subscriptions.
- Added `StructuredJSONAdapter` for Xray, sing-box, Clash JSON, and SIP008 input.
- Added `ClashYAMLAdapter` using safe YAML parsing and the same structured-node path.
- Migrated the shared country resolver and Happ routing-profile utility into Core.
- Preserved the complete original JSON document and source node in each candidate payload.
- Added stable fingerprints that ignore display labels but retain transport/authentication differences.
- Added per-item parse diagnostics so one malformed node does not abort an entire subscription.
- Added regression tests for VLESS, VMess, Shadowsocks, Xray, sing-box, Clash JSON, and SIP008 adapters.

## 0.1.0 — foundation

- Добавлены общие доменные типы: протоколы, endpoint, исходные данные и модель кандидата.
- Добавлены типизированные результаты проверок и статусы валидации.
- Добавлен Validation Engine с диспетчеризацией по протоколам и ограничением конкурентности.
- Добавлены контракты входных и выходных адаптеров.
- Добавлены настройки на `pydantic-settings`, общий Loguru logger и CI workflow.
- Реальные проверки Xray/sing-box и миграция логики парсеров пока не входят в эту версию.
