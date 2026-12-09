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
        None | Some(Value::Null) => default.to_owned(),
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
        Some(Value::String(value)) => value.parse::<i64>().unwrap_or(default),
        _ => default,
    }
}

fn opt_i32(value: Option<&Value>, default: i32) -> i32 {
    match value {
        Some(Value::Number(number)) => number.as_i64()
            .or_else(|| number.as_f64().map(|value| value as i32))
            .and_then(|value| i32::try_from(value).ok())
            .unwrap_or(default),
        Some(Value::String(value)) => value.parse::<i32>().unwrap_or(default),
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
