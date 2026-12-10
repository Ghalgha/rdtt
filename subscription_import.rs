use base64::Engine;
use serde_json::Value;
use uuid::Uuid;
use wreq::Client;

#[derive(Clone, Debug, PartialEq)]
pub struct ImportedConnectionProfile {
    pub id: String,
    pub name: String,
    pub peer: String,
    pub vk_hashes: String,
    pub workers_per_hash: i32,
    pub listen_port: i32,
    pub password: String,
    pub traffic_mb: f64,
    pub group_id: String,
    pub use_global_hashes: bool,
    pub diag_key: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ParsedRemoteSubscription {
    pub profiles: Vec<ImportedConnectionProfile>,
    pub subscription_name: Option<String>,
    pub description: String,
    pub traffic_used_mb: f64,
    pub traffic_limit_mb: f64,
    pub updated_at: String,
    pub version: i32,
}

impl ParsedRemoteSubscription {
    fn single(profile: ImportedConnectionProfile) -> Self {
        Self {
            subscription_name: Some(profile.name.clone()),
            profiles: vec![profile],
            description: String::new(),
            traffic_used_mb: 0.0,
            traffic_limit_mb: 0.0,
            updated_at: String::new(),
            version: 0,
        }
    }
}

fn opt_string(value: Option<&Value>, default: &str) -> String {
    match value {
        None => default.to_owned(),
        Some(Value::Null) => "null".to_owned(),
        Some(Value::String(value)) => value.clone(),
        Some(value) => value.to_string(),
    }
}

fn opt_i32(value: Option<&Value>, default: i32) -> i32 {
    value.and_then(|v| {
        v.as_i64().map(|number| number as i32)
            .or_else(|| v.as_f64().map(|number| number as i32))
            .or_else(|| v.as_str().and_then(|text| {
                text.parse::<i32>().ok().or_else(|| text.parse::<f64>().ok().map(|number| number as i32))
            }))
    }).unwrap_or(default)
}

fn opt_f64(value: Option<&Value>, default: f64) -> f64 {
    value.and_then(|v| {
        v.as_f64().or_else(|| v.as_str().and_then(|text| text.parse::<f64>().ok()))
    }).unwrap_or(default)
}

fn parse_profile_object(object: &Value) -> Option<ImportedConnectionProfile> {
    let name = opt_string(object.get("name"), "Imported");
    let peer = opt_string(object.get("peer"), "");
    if peer.trim().is_empty() {
        return None;
    }
    let hashes = opt_string(object.get("hashes"), &opt_string(object.get("vkHashes"), ""));
    let workers = opt_i32(object.get("workers"), opt_i32(object.get("workersPerHash"), 9));
    let port = opt_i32(object.get("port"), opt_i32(object.get("listenPort"), 9000));
    let password = opt_string(object.get("password"), &opt_string(object.get("pass"), ""));
    let traffic = opt_f64(object.get("trafficMb"), opt_f64(object.get("trafficUsedMb"), 0.0));
    Some(ImportedConnectionProfile {
        id: Uuid::new_v4().to_string(),
        name,
        peer,
        vk_hashes: hashes.clone(),
        workers_per_hash: workers,
        listen_port: port,
        password,
        traffic_mb: if traffic < 0.0 { 0.0 } else { traffic },
        group_id: String::new(),
        use_global_hashes: hashes.trim().is_empty(),
        diag_key: opt_string(object.get("diagKey"), &opt_string(object.get("dk"), "")).trim().to_owned(),
    })
}

fn parse_profile_array(array: &[Value]) -> Vec<ImportedConnectionProfile> {
    array.iter().filter_map(parse_profile_object).collect()
}

fn parse_qwdtt_uri(raw: &str) -> Option<ImportedConnectionProfile> {
    let normalized = raw.replace("qwdtt:config", "qwdtt://config");
    let uri = url::Url::parse(&normalized).ok()?;
    let query = uri.query().unwrap_or("").replace('+', "%2B");
    let param = |name: &str| {
        url::form_urlencoded::parse(query.as_bytes())
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    };
    let name = param("name").unwrap_or_else(|| "QR Профиль".to_owned());
    let peer = param("peer")?;
    let hashes = param("hashes").unwrap_or_default();
    let workers = param("workers").and_then(|v| v.parse().ok()).unwrap_or(9);
    let port = param("port").and_then(|v| v.parse().ok()).unwrap_or(9000);
    let password = param("pass").or_else(|| param("password")).unwrap_or_default();
    Some(ImportedConnectionProfile {
        id: Uuid::new_v4().to_string(),
        name,
        peer,
        vk_hashes: hashes.clone(),
        workers_per_hash: workers,
        listen_port: port,
        password,
        traffic_mb: 0.0,
        group_id: String::new(),
        use_global_hashes: hashes.trim().is_empty(),
        diag_key: param("dk").unwrap_or_default().trim().to_owned(),
    })
}

/// Parses the same JSON, Base64 and qwdtt URI formats as the Android SubscriptionImport parser.
pub fn parse_payload(raw_text: &str) -> Option<ParsedRemoteSubscription> {
    let trimmed = raw_text.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut json_text = trimmed.to_owned();
    if !trimmed.starts_with('[') && !trimmed.starts_with('{') && !trimmed.starts_with("qwdtt:") {
        let compact: String = trimmed.chars().filter(|ch| !ch.is_ascii_whitespace()).collect();
        let decoded = base64::engine::general_purpose::STANDARD.decode(&compact)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&compact));
        if let Ok(bytes) = decoded {
            json_text = String::from_utf8_lossy(&bytes).trim().to_owned();
        }
    }

    if json_text.starts_with("qwdtt://config") || json_text.starts_with("qwdtt:config") {
        return parse_qwdtt_uri(&json_text).map(ParsedRemoteSubscription::single);
    }

    let mut description = String::new();
    let mut traffic_used = 0.0;
    let mut traffic_limit = 0.0;
    let mut updated_at = String::new();
    let mut version = 0;
    let mut suggested_name: Option<String> = None;

    if json_text.starts_with('{') {
        if let Ok(root) = serde_json::from_str::<Value>(&json_text) {
            suggested_name = {
                let name = opt_string(root.get("subscriptionName"), &opt_string(root.get("groupName"), ""));
                if name.trim().is_empty() { None } else { Some(name) }
            };
            description = opt_string(root.get("description"), &opt_string(root.get("info"), ""));
            traffic_used = opt_f64(root.get("trafficUsedMb"), opt_f64(root.get("trafficMb"), 0.0));
            traffic_limit = opt_f64(root.get("trafficLimitMb"), opt_f64(root.get("trafficLimit"), 0.0));
            updated_at = opt_string(root.get("updatedAt"), &opt_string(root.get("updated"), ""));
            version = opt_i32(root.get("version"), 0);
            let array = root.get("profiles").and_then(Value::as_array)
                .or_else(|| root.get("servers").and_then(Value::as_array));
            if let Some(array) = array {
                let profiles = parse_profile_array(array);
                if !profiles.is_empty() {
                    return Some(ParsedRemoteSubscription {
                        profiles, subscription_name: suggested_name, description,
                        traffic_used_mb: traffic_used, traffic_limit_mb: traffic_limit,
                        updated_at, version,
                    });
                }
            }
        }
    }

    if json_text.starts_with('[') {
        if let Ok(array) = serde_json::from_str::<Vec<Value>>(&json_text) {
            if let Some(first) = array.first() {
                let group_name = opt_string(first.get("groupName"), "");
                if !group_name.trim().is_empty() {
                    suggested_name = Some(group_name);
                }
            }
            let profiles = parse_profile_array(&array);
            if !profiles.is_empty() {
                return Some(ParsedRemoteSubscription {
                    profiles, subscription_name: suggested_name, description,
                    traffic_used_mb: traffic_used, traffic_limit_mb: traffic_limit,
                    updated_at, version,
                });
            }
        }
    }
    None
}

/// Fetches and parses a remote subscription using the Android client's
/// request headers, timeout and response validation.
pub async fn fetch(url: &str) -> Result<ParsedRemoteSubscription, String> {
    let trimmed = url.trim();
    if !trimmed.to_ascii_lowercase().starts_with("http://")
        && !trimmed.to_ascii_lowercase().starts_with("https://")
    {
        return Err("Адрес подписки должен начинаться с http:// или https://".to_owned());
    }
    let client = Client::builder()
        .connect_timeout(std::time::Duration::from_secs(20))
        .read_timeout(std::time::Duration::from_secs(20))
        .build()
        .map_err(|error| error.to_string())?;
    let response = client.get(trimmed)
        .header("Accept", "application/json, text/plain, */*")
        .header("User-Agent", "qWDTT-Subscription/1.0")
        .send().await.map_err(|error| error.to_string())?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("HTTP {}", status.as_u16()));
    }
    let body = response.bytes().await.map_err(|error| error.to_string())?;
    let body = String::from_utf8_lossy(&body).into_owned();
    let parsed = parse_payload(&body)
        .ok_or_else(|| "Неверный формат подписки".to_owned())?;
    if parsed.profiles.is_empty() {
        return Err("В подписке нет профилей".to_owned());
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_import_accepts_android_default_unpadded_encoding() {
        let json = br#"{"profiles":[{"peer":"peer"}]}"#;
        let encoded = base64::engine::general_purpose::STANDARD_NO_PAD.encode(json);
        assert_eq!(parse_payload(&encoded).unwrap().profiles.len(), 1);
    }

    #[test]
    fn base64_import_replaces_invalid_utf8_like_java_string_constructor() {
        let raw = br#"{"profiles":[{"peer":""#;
        let mut bytes = raw.to_vec();
        bytes.push(0xff);
        bytes.extend_from_slice(br#""}]}"#);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let parsed = parse_payload(&encoded).unwrap();
        assert_eq!(parsed.profiles[0].peer, "�");
    }

    #[test]
    fn android_opt_int_truncates_json_fractional_numbers() {
        let value: Value = serde_json::json!({"workers": 2.9, "port": -3.8});
        assert_eq!(opt_i32(value.get("workers"), 9), 2);
        assert_eq!(opt_i32(value.get("port"), 9000), -3);
    }

    #[test]
    fn android_opt_int_truncates_fractional_numeric_strings() {
        assert_eq!(opt_i32(Some(&Value::String("2.9".to_owned())), 9), 2);
        assert_eq!(opt_i32(Some(&Value::String("-3.8".to_owned())), 9), -3);
    }

    #[test]
    fn subscription_name_with_only_whitespace_is_absent() {
        let parsed = parse_payload(r#"{"subscriptionName":"   ","profiles":[{"peer":"peer"}]}"#).unwrap();
        assert_eq!(parsed.subscription_name, None);
    }

    #[test]
    fn negative_profile_traffic_is_clamped_but_nan_is_preserved() {
        let negative: Value = serde_json::json!({"peer":"peer","trafficMb":-1.0});
        assert_eq!(parse_profile_object(&negative).unwrap().traffic_mb, 0.0);
        let nan = Value::String("NaN".to_owned());
        let profile = parse_profile_object(&serde_json::json!({"peer":"peer","trafficMb":nan})).unwrap();
        assert!(profile.traffic_mb.is_nan());
    }
}
