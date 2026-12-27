# Third-party notices

## happ-sub

Aeryx includes the happ-sub subscription-envelope library from
https://github.com/loss-and-quick/happ-sub, pinned to commit
981ef4a6b7c2b9d51f35b178dfef4147d0198b56.

The upstream source is dual-licensed under MIT OR Apache-2.0. The upstream
license texts are included in third_party/licenses/. Aeryx uses its public
APIs for Happ request-profile construction, response-envelope parsing,
metadata/routing classification, AES-GCM subscription-body handling and
Happ encrypted-URL decoding. It does not use or reproduce the Happ vendor's
device-registration, licensing, telemetry or cloud-sync services.

The upstream builtin-url-keys feature embeds the public key material that
the happ-sub project attributes to KernelEditor/HappDecrypt at commit
8d0b97b1875446abb16a0d1b62492a404e766860. This data is distributed by the
upstream project; see its src/keys/mod.rs provenance note. No private device
identity or user-specific HWID is embedded by Aeryx.
