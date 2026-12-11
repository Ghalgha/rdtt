use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fmt;
use uuid::Uuid;
use wreq::Client;
use wreq_util::{Emulation, Profile};

use crate::turn_endpoint::turn_urls_to_addresses;

const VK_CONNECT_CLIENT_ID: &str = "8093730";
const VK_CALLS_API_HOST: &str = "api.vk.me";
const VK_CALLS_ANON_API_VERSION: &str = "5.276";
const VK_CALLS_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VkCallsFailureKind {
    Skipped,
    Setup,
    Network,
    Decode,
    VkApi,
    Captcha,
    CallUnavailable,
    OkCdnApi,
    Parse,
}

impl fmt::Display for VkCallsFailureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Skipped => "skipped",
            Self::Setup => "setup",
            Self::Network => "network",
            Self::Decode => "decode",
            Self::VkApi => "vk_api",
            Self::Captcha => "captcha",
            Self::CallUnavailable => "call_unavailable",
            Self::OkCdnApi => "okcdn_api",
            Self::Parse => "parse",
        })
    }
}

#[derive(Clone, Debug)]
pub struct VkCallsFailure {
    pub step: String,
    pub kind: VkCallsFailureKind,
    pub message: String,
}

impl fmt::Display for VkCallsFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "step={} kind={}: {}", self.step, self.kind, self.message)
    }
}

impl std::error::Error for VkCallsFailure {}

#[derive(Clone, Debug)]
pub struct CallUnavailableError {
    pub code: i64,
    pub message: String,
}

impl fmt::Display for CallUnavailableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.message.is_empty() {
            write!(f, "VK call is unavailable (error_code={})", self.code)
        } else {
            write!(f, "VK returns error: {} (error_code={})", self.message, self.code)
        }
    }
}

impl std::error::Error for CallUnavailableError {}

#[derive(Clone, Debug)]
pub struct VkCaptchaError {
    pub error_code: i64,
    pub error_msg: String,
    pub captcha_sid: String,
    pub captcha_img: String,
    pub redirect_uri: String,
    pub session_token: String,
    pub captcha_ts: String,
    pub captcha_attempt: String,
}

impl fmt::Display for VkCaptchaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.error_code != 0 && self.error_code != 14 {
            if self.error_msg.is_empty() {
                return write!(f, "VK API error {}", self.error_code);
            }
            return write!(f, "VK API error {}: {}", self.error_code, self.error_msg);
        }
        if !self.redirect_uri.is_empty() {
            return write!(f, "VK captcha required: redirect_uri, sid={:?}", self.captcha_sid);
        }
        if !self.captcha_img.is_empty() {
            return write!(f, "VK captcha required: captcha_img, sid={:?}", self.captcha_sid);
        }
        if !self.captcha_sid.is_empty() {
            return write!(f, "VK captcha required: sid={:?}", self.captcha_sid);
        }
        if !self.error_msg.is_empty() {
            return write!(f, "VK captcha required: {}", self.error_msg);
        }
        f.write_str("VK captcha required")
    }
}

impl std::error::Error for VkCaptchaError {}

#[derive(Clone, Debug)]
pub struct VkCallsApiError {
    pub code: i64,
    pub message: String,
}

impl fmt::Display for VkCallsApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.message.is_empty() {
            write!(f, "error_code={}", self.code)
        } else {
            write!(f, "error_code={} {}", self.code, self.message)
        }
    }
}

impl std::error::Error for VkCallsApiError {}

#[derive(Clone, Debug)]
pub struct VkCallsOkApiError {
    pub code: i64,
    pub message: String,
}

impl fmt::Display for VkCallsOkApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.message.is_empty() {
            write!(f, "error_code={}", self.code)
        } else {
            write!(f, "error_code={} {}", self.code, self.message)
        }
    }
}

impl std::error::Error for VkCallsOkApiError {}

fn failure(step: &str, kind: VkCallsFailureKind, error: impl fmt::Display) -> VkCallsFailure {
    VkCallsFailure {
        step: step.to_owned(),
        kind,
        message: error.to_string(),
    }
}

fn query_escape(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => encoded.push(byte as char),
            b' ' => encoded.push('+'),
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

fn value_at_path<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    let mut current = value;
    for key in keys {
        current = current.as_object()?.get(*key)?;
    }
    Some(current)
}

fn extract_string(value: &Value, keys: &[&str]) -> Result<String, String> {
    value_at_path(value, keys)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("expected string at path {}", keys.join(".")))
}

fn extract_number(value: &Value, keys: &[&str]) -> Result<f64, String> {
    value_at_path(value, keys)
        .and_then(Value::as_f64)
        .ok_or_else(|| format!("expected number at path {}", keys.join(".")))
}

fn truncate_log(value: &str, limit: usize) -> String {
    truncate_log_bytes(value.as_bytes(), limit)
}

fn truncate_log_bytes(value: &[u8], limit: usize) -> String {
    let text = String::from_utf8_lossy(value);
    if text.len() <= limit {
        return text.into_owned();
    }

    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

fn go_json_value(value: &Value) -> Value {
    match value {
        Value::Array(values) => Value::Array(values.iter().map(go_json_value).collect()),
        Value::Object(values) => {
            let sorted: BTreeMap<_, _> = values.iter().collect();
            let mut object = Map::new();
            for (key, value) in sorted {
                object.insert(key.clone(), go_json_value(value));
            }
            Value::Object(object)
        }
        other => other.clone(),
    }
}

fn go_json_marshal(value: &Value) -> String {
    serde_json::to_string(&go_json_value(value))
        .unwrap_or_default()
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

fn truncate_response(value: &Value) -> String {
    truncate_log(&go_json_marshal(value), 300)
}

fn parse_vk_captcha_error(error: &Value) -> VkCaptchaError {
    let error_code = error.get("error_code").and_then(Value::as_f64).unwrap_or(0.0) as i64;
    let redirect_uri = error.get("redirect_uri").and_then(Value::as_str).unwrap_or_default().to_owned();
    let error_msg = error.get("error_msg").and_then(Value::as_str).unwrap_or_default().to_owned();
    let captcha_img = error.get("captcha_img").and_then(Value::as_str).unwrap_or_default().to_owned();
    let captcha_sid = match error.get("captcha_sid") {
        Some(Value::String(value)) => value.clone(),
        Some(Value::Number(value)) => value.as_f64().map(|n| format!("{n:.0}")).unwrap_or_default(),
        _ => String::new(),
    };
    let session_token = url::Url::parse(&redirect_uri)
        .ok()
        .and_then(|url| url.query_pairs().find(|(key, _)| key == "session_token").map(|(_, value)| value.into_owned()))
        .unwrap_or_default();
    let captcha_ts = match error.get("captcha_ts") {
        Some(Value::String(value)) => value.clone(),
        Some(Value::Number(value)) => value.as_f64().map(|n| format!("{n:.0}")).unwrap_or_default(),
        _ => String::new(),
    };
    let captcha_attempt = match error.get("captcha_attempt") {
        Some(Value::String(value)) => value.clone(),
        Some(Value::Number(value)) => value.as_f64().map(|n| format!("{n:.0}")).unwrap_or_default(),
        _ => String::new(),
    };
    VkCaptchaError {
        error_code,
        error_msg,
        captcha_sid,
        captcha_img,
        redirect_uri,
        session_token,
        captcha_ts,
        captcha_attempt,
    }
}

fn fatal_call_error(response: &Value) -> Option<CallUnavailableError> {
    let error = response.get("error")?.as_object()?;
    let code = error.get("error_code").and_then(|value| {
        value.as_f64()
            .map(|number| number as i64)
            .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
    }).unwrap_or(0);
    if code != 951 && code != 954 && !(9000..=9999).contains(&code) {
        return None;
    }
    Some(CallUnavailableError {
        code,
        message: error.get("error_msg").and_then(Value::as_str).unwrap_or_default().to_owned(),
    })
}

fn vk_api_error(response: &Value) -> Option<VkCallsApiError> {
    let error = response.get("error")?.as_object()?;
    let code = error.get("error_code").and_then(Value::as_f64).map(|number| number as i64).unwrap_or(0);
    let message = error.get("error_msg").and_then(Value::as_str).unwrap_or_default().to_owned();
    if code == 0 && message.is_empty() {
        return None;
    }
    Some(VkCallsApiError { code, message })
}

fn ok_api_error(response: &Value) -> Option<VkCallsOkApiError> {
    let code = response.get("error_code")?.as_f64()? as i64;
    if code == 0 {
        return None;
    }
    Some(VkCallsOkApiError {
        code,
        message: response.get("error_msg").and_then(Value::as_str).unwrap_or_default().to_owned(),
    })
}

fn turn_addresses(response: &Value) -> Vec<String> {
    let Some(urls) = response.pointer("/turn_server/urls").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut addresses = Vec::new();
    for (index, value) in urls.iter().enumerate() {
        let Some(url) = value.as_str() else {
            eprintln!("[VKCalls] turn_server.urls[{index}]: не строка ({}), пропускаю", value);
            continue;
        };
        eprintln!("[VKCalls] turn_server.urls[{index}]={url}");
        addresses.extend(turn_urls_to_addresses(&[url.to_owned()]));
    }
    addresses
}

async fn post_json(
    client: &Client,
    cancellation: &tokio_util::sync::CancellationToken,
    step: &str,
    url: &str,
) -> Result<Value, VkCallsFailure> {
    let response = tokio::select! {
        _ = cancellation.cancelled() => {
            return Err(failure(step, VkCallsFailureKind::Network, "request failed: context canceled"));
        }
        result = client
            .post(url)
            .header("User-Agent", VK_CALLS_USER_AGENT)
            .header("Accept", "*/*")
            .header("Accept-Encoding", "gzip, deflate, br, zstd")
            .header("Accept-Language", "en-GB,en;q=0.9")
            .send() => {
                result.map_err(|error| failure(
                    step,
                    VkCallsFailureKind::Network,
                    format!("request failed: {error}"),
                ))?
            }
    };

    let body = tokio::select! {
        _ = cancellation.cancelled() => {
            return Err(failure(step, VkCallsFailureKind::Network, "read response: context canceled"));
        }
        result = response.bytes() => {
            result.map_err(|error| failure(
                step,
                VkCallsFailureKind::Network,
                format!("read response: {error}"),
            ))?
        }
    };

    let decoded: Option<Map<String, Value>> = serde_json::from_slice(&body).map_err(|error| {
        failure(
            step,
            VkCallsFailureKind::Decode,
            format!("unmarshal JSON: {error}, body: {}", truncate_log_bytes(&body, 200)),
        )
    })?;
    Ok(decoded.map(Value::Object).unwrap_or(Value::Null))
}

pub async fn get_vk_creds_via_vk_calls_path(
    cancellation: tokio_util::sync::CancellationToken,
    link: &str,
    stream_id: i64,
) -> Result<(String, String, Vec<String>), VkCallsFailure> {
    if std::env::var("VK_SKIP_VKCALLS").as_deref() == Ok("1") {
        return Err(failure(
            "preflight",
            VkCallsFailureKind::Skipped,
            "disabled by VK_SKIP_VKCALLS=1",
        ));
    }

    let device_id = Uuid::new_v4().to_string();
    let name = crate::namegen::generate_name();
    let link_url = query_escape(&format!("https://vk.com/call/join/{link}"));
    let name_encoded = query_escape(&name);
    let emulation = Emulation::builder()
        .profile(Profile::Chrome146)
        .build();
    let client = crate::dns_chain::configure_wreq_builder(Client::builder(), &[VK_CALLS_API_HOST, "calls.okcdn.ru", "vk.com", "id.vk.com", "api.vk.ru"], &cancellation)
        .timeout(std::time::Duration::from_secs(20))
        .emulation(emulation)
        .cookie_store(true)
        .build()
        .map_err(|error| failure("setup", VkCallsFailureKind::Setup, format!("create tls client: {error}")))?;

    eprintln!(
        "[STREAM {stream_id}] [VKCalls] Имя: {name}, device_id={device_id}, UA: {VK_CALLS_USER_AGENT}"
    );

    let step1 = "step1 auth.getAnonymToken";
    let step1_url = format!(
        "https://{VK_CALLS_API_HOST}/method/auth.getAnonymToken?v={VK_CALLS_ANON_API_VERSION}&client_id={VK_CONNECT_CLIENT_ID}&link={link_url}&device_id={device_id}&anonymName={name_encoded}&lang=en"
    );
    let response1 = post_json(&client, &cancellation, step1, &step1_url).await?;
    let anonym_token = extract_string(&response1, &["response", "token"])
        .map_err(|error| failure(step1, VkCallsFailureKind::Parse, format!("parse token: {error} (resp: {})", truncate_response(&response1))))?;
    let anonym_token_encoded = query_escape(&anonym_token);
    eprintln!("[STREAM {stream_id}] [VKCalls] Шаг 1: anonymous_token получен ({} симв.)", anonym_token.len());

    let step2 = "step2 messages.getCallPreview";
    let step2_url = format!(
        "https://{VK_CALLS_API_HOST}/method/messages.getCallPreview?v={VK_CALLS_ANON_API_VERSION}&anonymous_token={anonym_token_encoded}&device_id={device_id}&extended=1&fields=first_name,last_name,photo_200&lang=en&link={link_url}"
    );
    let response2 = post_json(&client, &cancellation, step2, &step2_url).await?;
    if let Some(call_error) = fatal_call_error(&response2) {
        eprintln!("[STREAM {stream_id}] [VKCalls] Шаг 2: ошибка звонка, повтор бесполезен: {call_error}");
        return Err(failure(step2, VkCallsFailureKind::CallUnavailable, call_error));
    }
    if let Some(api_error) = vk_api_error(&response2) {
        if api_error.code == 14 {
            if let Some(error) = response2.get("error") {
                eprintln!("[VKCalls] Ответ VK с капчей: {}", truncate_log(&go_json_marshal(error), 300));
                let captcha = parse_vk_captcha_error(error);
                eprintln!("[STREAM {stream_id}] [VKCalls] Шаг 2: VK просит капчу (sid={:?}, redirect_uri={})", captcha.captcha_sid, !captcha.redirect_uri.is_empty());
                return Err(failure(step2, VkCallsFailureKind::Captcha, captcha));
            }
        }
        return Err(failure(step2, VkCallsFailureKind::VkApi, api_error));
    }
    let user_id = extract_number(&response2, &["response", "user_id"])
        .map_err(|error| failure(step2, VkCallsFailureKind::Parse, format!("parse user_id: {error} (resp: {})", truncate_response(&response2))))?;
    let user_id = format!("{user_id:.0}");
    let secret = extract_string(&response2, &["response", "secret"])
        .map_err(|error| failure(step2, VkCallsFailureKind::Parse, format!("parse secret: {error}")))?;
    eprintln!("[STREAM {stream_id}] [VKCalls] Шаг 2: user_id={user_id}, secret получен ({} симв.)", secret.len());

    let step3 = "step3 messages.getAnonymCallToken";
    let step3_url = format!(
        "https://{VK_CALLS_API_HOST}/method/messages.getAnonymCallToken?v={VK_CALLS_ANON_API_VERSION}&anonymous_token={anonym_token_encoded}&device_id={device_id}&link={link_url}&name={name_encoded}&user_id={user_id}&secret={}&lang=en",
        query_escape(&secret)
    );
    let response3 = post_json(&client, &cancellation, step3, &step3_url).await?;
    if let Some(call_error) = fatal_call_error(&response3) {
        eprintln!("[STREAM {stream_id}] [VKCalls] Шаг 3: ошибка звонка, повтор бесполезен: {call_error}");
        return Err(failure(step3, VkCallsFailureKind::CallUnavailable, call_error));
    }
    if let Some(api_error) = vk_api_error(&response3) {
        if api_error.code == 14 {
            if let Some(error) = response3.get("error") {
                eprintln!("[VKCalls] Ответ VK с капчей: {}", truncate_log(&go_json_marshal(error), 300));
                let captcha = parse_vk_captcha_error(error);
                eprintln!("[STREAM {stream_id}] [VKCalls] Шаг 3: VK просит капчу (sid={:?}, redirect_uri={})", captcha.captcha_sid, !captcha.redirect_uri.is_empty());
                return Err(failure(step3, VkCallsFailureKind::Captcha, captcha));
            }
        }
        return Err(failure(step3, VkCallsFailureKind::VkApi, api_error));
    }
    let ok_anonym_token = extract_string(&response3, &["response", "token"])
        .map_err(|error| failure(step3, VkCallsFailureKind::Parse, format!("parse token: {error} (resp: {})", truncate_response(&response3))))?;
    eprintln!("[STREAM {stream_id}] [VKCalls] Шаг 3: OK anonymToken получен ({} симв.)", ok_anonym_token.len());

    let ok_device_id = Uuid::new_v4().to_string();
    let session_data = query_escape(&format!(
        r#"{{"version":2,"device_id":"{ok_device_id}","client_version":"1.0.1"}}"#
    ));
    let step4 = "step4 auth.anonymLogin";
    let step4_url = format!(
        "https://calls.okcdn.ru/fb.do?session_data={session_data}&method=auth.anonymLogin&format=JSON&application_key=CGMMEJLGDIHBABABA"
    );
    let response4 = post_json(&client, &cancellation, step4, &step4_url).await?;
    let session_key = extract_string(&response4, &["session_key"])
        .map_err(|error| failure(step4, VkCallsFailureKind::Parse, format!("parse session_key: {error} (resp: {})", truncate_response(&response4))))?;
    eprintln!("[STREAM {stream_id}] [VKCalls] Шаг 4: OK session_key получен ({} симв.)", session_key.len());

    let step5 = "step5 vchat.joinConversationByLink";
    let step5_url = format!(
        "https://calls.okcdn.ru/fb.do?joinLink={link}&isVideo=false&protocolVersion=5&anonymToken={ok_anonym_token}&method=vchat.joinConversationByLink&format=JSON&application_key=CGMMEJLGDIHBABABA&session_key={session_key}"
    );
    let response5 = post_json(&client, &cancellation, step5, &step5_url).await?;
    if let Some(error) = ok_api_error(&response5) {
        return Err(failure(
            step5,
            VkCallsFailureKind::OkCdnApi,
            format!("{error} (resp: {})", truncate_response(&response5)),
        ));
    }

    let username = extract_string(&response5, &["turn_server", "username"])
        .map_err(|error| failure(step5, VkCallsFailureKind::Parse, format!("parse username: {error} (resp: {})", truncate_response(&response5))))?;
    let password = extract_string(&response5, &["turn_server", "credential"])
        .map_err(|error| failure(step5, VkCallsFailureKind::Parse, format!("parse credential: {error}")))?;
    let addresses = turn_addresses(&response5);
    if addresses.is_empty() {
        return Err(failure(step5, VkCallsFailureKind::Parse, "turn_server.urls empty"));
    }

    eprintln!("[STREAM {stream_id}] [VKCalls] Готово, TURN {}", addresses.join(", "));
    Ok((username, password, addresses))
}
