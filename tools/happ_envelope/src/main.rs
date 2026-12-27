use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use happ_sub::deeplink::{parse_deeplink, Deeplink};
use happ_sub::happ_request::{self, ClientOs, DeviceInfo, Identity};
use happ_sub::url_crypt::{builtin_keyring, decrypt_url};
use happ_sub::{parse, BodyEncryption, Input, Payload};
use serde_json::{json, Map, Value};
use std::io::{self, Read};
use std::time::{SystemTime, UNIX_EPOCH};

const SAFE_META_KEYS: &[&str] = &[
    "profile-title",
    "profile-update-interval",
    "profile-web-page-url",
    "support-url",
    "announce",
    "announce-url",
    "subscription-userinfo",
    "sub-info-color",
];

fn input() -> Result<Value, String> {
    let mut raw = String::new();
    io::stdin()
        .read_to_string(&mut raw)
        .map_err(|e| format!("stdin: {e}"))?;
    serde_json::from_str(&raw).map_err(|e| format!("input_json: {e}"))
}

fn string<'a>(value: &'a Value, key: &str, default: &'a str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or(default)
}

fn nonempty(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn normalized_android_hwid(value: Option<String>) -> Result<Option<String>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    let value = value.trim().to_ascii_lowercase();
    if value.is_empty() {
        return Ok(None);
    }
    if value.len() != 16 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid_hwid_format".into());
    }
    Ok(Some(value))
}

fn client_os(name: &str) -> ClientOs {
    match name.trim().to_ascii_lowercase().as_str() {
        "android" => ClientOs::Android,
        "androidtv" | "android-tv" => ClientOs::AndroidTv,
        "windows" => ClientOs::Windows,
        "linux" => ClientOs::Linux,
        "macos" | "macosx" => ClientOs::MacOs,
        "ios" => ClientOs::Ios,
        _ => ClientOs::Other(name.trim().to_string()),
    }
}

fn request_profile(value: &Value) -> Result<Value, String> {
    let platform = string(value, "platform", "Android");
    let hwid = normalized_android_hwid(nonempty(value, "hwid"))?;
    let identity = Identity {
        hwid,
        device: DeviceInfo {
            os: client_os(platform),
            os_version: string(value, "os_version", "16").to_string(),
            model: string(value, "model", "").to_string(),
            locale: string(value, "locale", "ru").to_string(),
        },
        user_agent_override: nonempty(value, "user_agent_override"),
        ..Identity::default()
    };
    let now = value
        .get("unix_seconds")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
        });
    // No provider-supplied TrustBoundary metadata is granted consent here.
    let profile = happ_request::build(&identity, None, now, |_| false);
    let headers: Vec<Value> = profile
        .headers
        .iter()
        .map(|(name, value)| json!([name, value]))
        .collect();
    Ok(json!({
        "ok": true,
        "headers": headers,
        "timeout_seconds": profile.timeout.as_secs(),
        "retries": profile.retries,
        "use_cookie_jar": profile.use_cookie_jar,
        "hwid_sent": identity.hwid.is_some(),
    }))
}

fn resolve_url(value: &Value) -> Result<Value, String> {
    let mut current = string(value, "url", "").trim().to_string();
    if current.is_empty() {
        return Err("empty_url".into());
    }
    for _ in 0..4 {
        let lower = current.to_ascii_lowercase();
        if lower.starts_with("happ://crypt") {
            current = decrypt_url(&current, builtin_keyring())
                .map_err(|_| "happ_url_decryption_failed".to_string())?;
            continue;
        }
        if lower.starts_with("happ://") {
            match parse_deeplink(&current).map_err(|_| "invalid_happ_deeplink".to_string())? {
                Deeplink::Add(url) => {
                    current = url;
                    continue;
                }
                Deeplink::Crypt { .. } => {
                    current = decrypt_url(&current, builtin_keyring())
                        .map_err(|_| "happ_url_decryption_failed".to_string())?;
                    continue;
                }
                Deeplink::Routing(_) => return Err("routing_deeplink_is_not_a_subscription_url".into()),
                _ => return Err("happ_action_is_not_a_subscription_url".into()),
            }
        }
        return Ok(json!({"ok": true, "url": current}));
    }
    Err("happ_url_wrapper_depth_exceeded".into())
}

fn headers_from_value(value: &Value) -> Vec<(String, String)> {
    let Some(object) = value.as_object() else {
        return Vec::new();
    };
    object
        .iter()
        .map(|(name, value)| {
            let text = value
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| value.to_string());
            (name.clone(), text)
        })
        .collect()
}

fn safe_metadata_value(key: &str, value: &str) -> String {
    if !matches!(
        key,
        "support-url" | "profile-web-page-url" | "announce-url"
    ) {
        return value.to_string();
    }

    let Some((scheme, rest)) = value.trim().split_once("://") else {
        return String::new();
    };
    if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") {
        return String::new();
    }
    let authority = rest
        .split(|c| matches!(c, '/' | '?' | '#'))
        .next()
        .unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("").trim();
    if host_port.is_empty() || host_port.contains(char::is_whitespace) {
        return String::new();
    }
    format!("{}://{}", scheme.to_ascii_lowercase(), host_port)
}

fn parse_response(value: &Value) -> Result<Value, String> {
    let url = string(value, "url", "");
    if url.is_empty() {
        return Err("empty_url".into());
    }
    let body_b64 = string(value, "body_b64", "");
    let body = STANDARD
        .decode(body_b64)
        .map_err(|_| "invalid_body_base64".to_string())?;
    let headers = headers_from_value(value.get("headers").unwrap_or(&Value::Null));
    let parsed = parse(&Input {
        url,
        headers: &headers,
        body: &body,
        stored: None,
        limits: Some(happ_sub::Limits {
            max_body_bytes: 20 * 1024 * 1024,
            max_decoded_bytes: 20 * 1024 * 1024,
            ..happ_sub::Limits::default()
        }),
    })
    .map_err(|e| match e {
        happ_sub::Error::Decrypt { .. } => "encrypted_body_decryption_failed".to_string(),
        happ_sub::Error::EmptyBody => "empty_subscription_body".to_string(),
        happ_sub::Error::UnknownContentType => "unknown_subscription_body".to_string(),
        happ_sub::Error::InvalidServer(_) => "invalid_xray_or_singbox_json".to_string(),
        happ_sub::Error::InvalidJsonArray(_) => "invalid_json_array".to_string(),
        happ_sub::Error::InvalidRouting(_) => "invalid_routing_metadata".to_string(),
        _ => "invalid_happ_envelope".to_string(),
    })?;

    let payload_kind = match &parsed.payload {
        Payload::Links(_) => "links",
        Payload::XrayJson(_) => "xray_json",
        Payload::SingBoxJson(_) => "singbox_json",
        Payload::JsonArray(_) => "json_array",
    };
    let content = match &parsed.payload {
        Payload::Links(items) => items.join("\n"),
        Payload::XrayJson(document) | Payload::SingBoxJson(document) => {
            serde_json::to_string(document).map_err(|_| "json_serialization_failed".to_string())?
        }
        Payload::JsonArray(items) => {
            serde_json::to_string(items).map_err(|_| "json_serialization_failed".to_string())?
        }
    };

    let mut metadata = Map::new();
    for key in SAFE_META_KEYS {
        if let Some(value) = parsed.meta.get(key) {
            metadata.insert(
                (*key).to_string(),
                Value::String(safe_metadata_value(key, value)),
            );
        }
    }
    if !parsed.routing.is_empty() || parsed.meta.routing().is_some() {
        metadata.insert(
            "routing-profile-provided".to_string(),
            Value::Bool(true),
        );
    }

    let body_decrypted = matches!(parsed.body_encryption, BodyEncryption::Decrypted { .. });
    Ok(json!({
        "ok": true,
        "content": content,
        "metadata": metadata,
        "body_decrypted": body_decrypted,
        "routing_profile_provided": !parsed.routing.is_empty() || parsed.meta.routing().is_some(),
        "warnings_count": parsed.warnings.len(),
        "payload_kind": payload_kind
    }))
}

fn run() -> Result<Value, String> {
    let value = input()?;
    match string(&value, "command", "") {
        "request-profile" => request_profile(&value),
        "resolve-url" => resolve_url(&value),
        "parse-response" => parse_response(&value),
        _ => Err("unknown_command".into()),
    }
}

fn main() {
    match run() {
        Ok(value) => println!("{value}"),
        Err(code) => println!("{}", json!({"ok": false, "error_code": code})),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_profile_uses_upstream_release_and_never_fabricates_hwid() {
        let profile = request_profile(&json!({
            "platform": "Android",
            "os_version": "16",
            "model": "Test device",
            "locale": "ru",
            "unix_seconds": 1_798_329_600u64
        }))
        .unwrap();
        let headers = profile["headers"].as_array().unwrap();
        assert_eq!(headers[0][0], "Connection");
        assert_eq!(headers[1][0], "User-agent");
        assert!(headers[1][1].as_str().unwrap().starts_with("Happ/4.13.0/Android/"));
        assert!(!headers.iter().any(|pair| pair[0] == "X-HWID"));
        assert!(headers.iter().any(|pair| pair[0] == "X-Device-OS"));
    }

    #[test]
    fn request_profile_rejects_synthetic_uuid_hwid() {
        let error = request_profile(&json!({
            "platform": "Android",
            "hwid": "123e4567-e89b-12d3-a456-426614174000"
        }))
        .unwrap_err();
        assert_eq!(error, "invalid_hwid_format");
    }

    #[test]
    fn add_deeplink_is_unwrapped_without_executing_other_actions() {
        assert_eq!(
            resolve_url(&json!({"url":"happ://add/https://example.com/sub"})).unwrap()["url"],
            "https://example.com/sub"
        );
        assert_eq!(
            resolve_url(&json!({"url":"happ://routing/off"})).unwrap_err(),
            "routing_deeplink_is_not_a_subscription_url"
        );
    }

    #[test]
    fn parses_happ_directives_and_keeps_only_safe_metadata() {
        let headers = json!({"profile-title":"Header title", "support-url":"https://user:pass@example.com/secret?q=x"});
        let body = "#profile-title: Body title\n#new-url: https://attacker.example/sub\nvless://uuid@node.example:443#node";
        let result = parse_response(&json!({
            "url":"https://example.com/sub",
            "headers":headers,
            "body_b64":STANDARD.encode(body)
        }))
        .unwrap();
        assert!(result["content"].as_str().unwrap().starts_with("vless://"));
        assert_eq!(result["metadata"]["profile-title"], "Body title");
        assert_eq!(result["metadata"]["support-url"], "https://example.com");
        assert!(!result["metadata"].to_string().contains("attacker.example"));
        assert!(!result["metadata"].to_string().contains("user:pass"));
    }
}
