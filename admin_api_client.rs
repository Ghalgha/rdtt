use base64::Engine;
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminPassword {
    pub password: String,
    pub label: String,
    pub vk_hash: String,
    pub ports: String,
    pub max_devices: i32,
    pub device_ids: Vec<String>,
    pub expires_at: i64,
    pub is_deactivated: bool,
    pub down_bytes: i64,
    pub up_bytes: i64,
    pub active_devices: i32,
    pub diag_key: String,
    pub raw_port: i32,
    pub direct_port: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminApiResult<T> {
    Success(T),
    Failure(String),
}

fn opt_string(value: Option<&Value>, default: &str) -> String {
    match value {
        None => default.to_owned(),
        Some(Value::Null) => "null".to_owned(),
        Some(Value::String(value)) => value.clone(),
        Some(Value::Bool(value)) => value.to_string(),
        Some(Value::Number(value)) => value.to_string(),
        Some(value @ (Value::Array(_) | Value::Object(_))) => value.to_string(),
    }
}

fn opt_i64(value: Option<&Value>, default: i64) -> i64 {
    match value {
        Some(Value::Number(number)) => number.as_i64()
            .or_else(|| number.as_f64().map(|value| value as i64))
            .unwrap_or(default),
        Some(Value::String(value)) => value.parse::<i64>().ok()
            .or_else(|| value.parse::<f64>().ok().map(|number| number as i64))
            .unwrap_or(default),
        _ => default,
    }
}

fn opt_i32(value: Option<&Value>, default: i32) -> i32 {
    match value {
        Some(Value::Number(number)) => number.as_i64()
            .map(|value| value as i32)
            .or_else(|| number.as_f64().map(|value| value as i32))
            .unwrap_or(default),
        Some(Value::String(value)) => value.parse::<i32>().ok()
            .or_else(|| value.parse::<f64>().ok().map(|number| number as i32))
            .unwrap_or(default),
        _ => default,
    }
}

fn opt_bool(value: Option<&Value>, default: bool) -> bool {
    match value {
        Some(Value::Bool(value)) => *value,
        Some(Value::String(value)) if value.eq_ignore_ascii_case("true") => true,
        Some(Value::String(value)) if value.eq_ignore_ascii_case("false") => false,
        _ => default,
    }
}

/// Port of AdminApiClient.parsePassword.
pub fn parse_password(value: &Value) -> AdminPassword {
    let device_ids = value.get("device_ids")
        .and_then(Value::as_array)
        .map(|items| items.iter().map(|item| opt_string(Some(item), "")).collect())
        .unwrap_or_default();

    AdminPassword {
        password: opt_string(value.get("password"), ""),
        label: opt_string(value.get("label"), ""),
        vk_hash: opt_string(value.get("vk_hash"), ""),
        ports: opt_string(value.get("ports"), ""),
        max_devices: opt_i32(value.get("max_devices"), 1),
        device_ids,
        expires_at: opt_i64(value.get("expires_at"), 0),
        is_deactivated: opt_bool(value.get("is_deactivated"), false),
        down_bytes: opt_i64(value.get("down_bytes"), 0),
        up_bytes: opt_i64(value.get("up_bytes"), 0),
        active_devices: opt_i32(value.get("active_devices"), 0),
        diag_key: opt_string(value.get("diag_key"), ""),
        raw_port: opt_i32(value.get("raw_port"), 0),
        direct_port: opt_i32(value.get("direct_port"), 0),
    }
}

/// Parses the listPasswords response. A missing or non-array "passwords"
/// property has the same empty-list fallback as JSONObject.optJSONArray.
pub fn parse_password_list(body: &str) -> Result<Vec<AdminPassword>, String> {
    let root: Value = serde_json::from_str(if body.is_empty() { "{}" } else { body })
        .map_err(|error| error.to_string())?;
    let root = root.as_object().ok_or_else(|| "response must be a JSON object".to_owned())?;
    let Some(items) = root.get("passwords").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut passwords = Vec::with_capacity(items.len());
    for item in items {
        if !item.is_object() {
            return Err("password entry is not a JSONObject".to_owned());
        }
        passwords.push(parse_password(item));
    }
    Ok(passwords)
}

/// Parses create/update/action responses, where the response body is one object.
pub fn parse_password_response(body: &str) -> Result<AdminPassword, String> {
    let root: Value = serde_json::from_str(if body.is_empty() { "{}" } else { body })
        .map_err(|error| error.to_string())?;
    if !root.is_object() {
        return Err("response must be a JSON object".to_owned());
    }
    Ok(parse_password(&root))
}

/// Mirrors AdminApiClient.errorMessage.
pub fn error_message(body: Option<&str>, fallback: &str) -> String {
    let Some(body) = body.filter(|body| !body.trim().is_empty()) else {
        return fallback.to_owned();
    };
    serde_json::from_str::<Value>(body).ok()
        .map(|root| opt_string(root.get("error"), ""))
        .filter(|message| !message.trim().is_empty())
        .unwrap_or_else(|| fallback.to_owned())
}

/// Mirrors AdminApiClient.baseUrl, including IPv6 literal bracketing.
pub fn base_url(host: &str, port: u16) -> String {
    let value = host.trim();
    let safe_host = if value.contains(':') && !value.starts_with('[') {
        format!("[{value}]")
    } else {
        value.to_owned()
    };
    format!("https://{safe_host}:{port}")
}

/// Encodes the form fields with application/x-www-form-urlencoded semantics.
pub fn encode_form(fields: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in fields {
        serializer.append_pair(key, value);
    }
    serializer.finish()
}

/// Builds the request body for AdminApiClient.createPassword.
pub fn create_password_form(vk_hash: &str, days: i32, max_devices: i32, label: &str) -> String {
    let mut fields = vec![
        ("vk_hash", vk_hash.to_owned()),
        ("days", days.to_string()),
        ("max_devices", max_devices.to_string()),
    ];
    if !label.trim().is_empty() {
        fields.push(("label", label.to_owned()));
    }
    let borrowed: Vec<(&str, &str)> = fields.iter()
        .map(|(key, value)| (*key, value.as_str()))
        .collect();
    encode_form(&borrowed)
}

/// Builds the request body for AdminApiClient.updatePassword.
/// Optional values are omitted; an empty label/hash is still sent when Some.
pub fn update_password_form(
    password: &str,
    label: Option<&str>,
    vk_hash: Option<&str>,
    max_devices: Option<i32>,
    days: Option<i32>,
) -> String {
    let mut fields = vec![("password", password.to_owned())];
    if let Some(value) = label { fields.push(("label", value.to_owned())); }
    if let Some(value) = vk_hash { fields.push(("vk_hash", value.to_owned())); }
    if let Some(value) = max_devices { fields.push(("max_devices", value.to_string())); }
    if let Some(value) = days { fields.push(("days", value.to_string())); }
    let borrowed: Vec<(&str, &str)> = fields.iter()
        .map(|(key, value)| (*key, value.as_str()))
        .collect();
    encode_form(&borrowed)
}

/// Builds the request body used by password actions.
pub fn password_action_form(password: &str) -> String {
    encode_form(&[("password", password)])
}

/// Builds the request body used by unbindDevice.
pub fn unbind_device_form(password: &str, device_id: &str) -> String {
    encode_form(&[("password", password), ("device_id", device_id)])
}


/// Mirrors AdminApiClient.configureServer host-key normalization.
pub fn normalize_pin_host(host: &str) -> String {
    host.trim().to_lowercase()
}

/// Decodes the saved "sha256/<base64>" certificate fingerprint.
///
/// Android Base64.DEFAULT ignores whitespace, so whitespace is removed before
/// applying the standard Base64 decoder.
pub fn decode_certificate_pin(pin: &str) -> Result<Vec<u8>, String> {
    if !pin.starts_with("sha256/") || pin.len() <= 10 {
        return Err("Сертификат админ-панели не сохранён. Обновите сервер.".to_owned());
    }
    let encoded: String = pin["sha256/".len()..]
        .chars()
        .filter(|character| !character.is_ascii_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(encoded.as_bytes())
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(encoded.as_bytes()))
        .map_err(|error| error.to_string())
}

/// Mirrors the X509TrustManager.checkServerTrusted leaf-certificate check.
/// The input is the DER-encoded first certificate in the peer chain.
pub fn verify_server_certificate(pin: &str, leaf_certificate_der: &[u8]) -> Result<(), String> {
    use sha2::{Digest, Sha256};
    use subtle::ConstantTimeEq;

    let expected = decode_certificate_pin(pin)?;
    let actual = Sha256::digest(leaf_certificate_der);
    if expected.as_slice().ct_eq(actual.as_slice()).unwrap_u8() != 1 {
        return Err("Server certificate does not match saved fingerprint".to_owned());
    }
    Ok(())
}

pub const ADMIN_API_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);
pub const ADMIN_API_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);
pub const ADMIN_API_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

#[cfg(test)]
mod response_root_tests {
    use super::*;

    #[test]
    fn password_list_rejects_non_object_roots_like_android_jsonobject() {
        assert!(parse_password_list(r#"[]"#).is_err());
        assert!(parse_password_list(r#"null"#).is_err());
        assert!(parse_password_list(r#""text""#).is_err());
    }

    #[test]
    fn password_response_rejects_non_object_roots_like_android_jsonobject() {
        assert!(parse_password_response(r#"[]"#).is_err());
        assert!(parse_password_response(r#"null"#).is_err());
        assert!(parse_password_response(r#"1"#).is_err());
    }
}

#[cfg(test)]
mod certificate_pin_tests {
    use super::*;
    use base64::Engine;
    use sha2::{Digest, Sha256};

    #[test]
    fn host_pin_key_matches_configure_server() {
        assert_eq!(normalize_pin_host("  Example.COM  "), "example.com");
    }

    #[test]
    fn certificate_pin_checks_the_sha256_of_the_leaf_der() {
        let der = b"DER encoded leaf certificate";
        let pin = format!(
            "sha256/{}",
            base64::engine::general_purpose::STANDARD.encode(Sha256::digest(der))
        );
        assert_eq!(verify_server_certificate(&pin, der), Ok(()));
        assert_eq!(
            verify_server_certificate(&pin, b"different certificate"),
            Err("Server certificate does not match saved fingerprint".to_owned())
        );
    }

    #[test]
    fn certificate_pin_accepts_default_base64_whitespace() {
        let der = b"certificate";
        let encoded = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(der));
        let split = encoded.split_at(encoded.len() / 2);
        let pin = format!("sha256/{}\n{}", split.0, split.1);
        assert_eq!(verify_server_certificate(&pin, der), Ok(()));
    }

    #[test]
    fn certificate_pin_accepts_unpadded_default_base64() {
        let der = b"certificate";
        let encoded = base64::engine::general_purpose::STANDARD_NO_PAD
            .encode(Sha256::digest(der));
        let pin = format!("sha256/{encoded}");
        assert_eq!(verify_server_certificate(&pin, der), Ok(()));
    }

    #[test]
    fn certificate_pin_requires_original_prefix_and_length() {
        assert!(decode_certificate_pin("sha256/").is_err());
        assert!(decode_certificate_pin("SHA256/AAAAAAAAAAAAAAAAAAAAAA==").is_err());
        assert!(decode_certificate_pin("sha256/not-base64!").is_err());
    }
}
