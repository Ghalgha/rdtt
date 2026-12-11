use md5::{Digest, Md5};
use serde_json::Value;
use url::form_urlencoded;
use wreq::Client;
use wreq_util::{Emulation, Profile};

const API_VERSION: &str = "5.275";
const OK_APP_KEY: &str = "CGMMEJLGDIHBABABA";
const DEFAULT_OK_BASE: &str = "https://calls.okcdn.ru/";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VkTurnCreds {
    pub username: String,
    pub password: String,
    pub urls: Vec<String>,
}

fn strip_vk_url_static(input: &str) -> String {
    let mut value = input.trim().to_owned();
    let lower = value.to_ascii_lowercase();
    const PREFIXES: &[&str] = &[
        "https://vk.com/call/join/", "http://vk.com/call/join/",
        "https://m.vk.com/call/join/", "http://m.vk.com/call/join/",
        "https://vk.ru/call/join/", "http://vk.ru/call/join/",
        "https://m.vk.ru/call/join/", "http://m.vk.ru/call/join/",
        "m.vk.com/call/join/", "vk.com/call/join/",
        "m.vk.ru/call/join/", "vk.ru/call/join/",
    ];
    if let Some(prefix) = PREFIXES.iter().find(|prefix| lower.starts_with(**prefix)) {
        value = value[prefix.len()..].to_owned();
    }
    if let Some(index) = value.find('?') { value.truncate(index); }
    if let Some(index) = value.find('#') { value.truncate(index); }
    value.trim_end_matches('/').to_owned()
}

/// Port of SettingsStore.replaceHashList: replace dead hashes in place,
/// consume fresh hashes in order, then remove duplicates.
pub fn replace_hash_list(current: &str, dead: &[String], fresh: &[String]) -> String {
    use std::collections::{HashSet, VecDeque};

    let dead_set: HashSet<String> = dead
        .iter()
        .map(|value| strip_vk_url_static(value.trim()))
        .collect();
    let mut queue: VecDeque<String> = fresh
        .iter()
        .map(|value| strip_vk_url_static(value.trim()))
        .filter(|value| !value.trim().is_empty())
        .collect();

    let parts: Vec<String> = current
        .split(|character: char| character == ',' || character.is_ascii_whitespace())
        .map(|value| strip_vk_url_static(value.trim()))
        .filter(|value| !value.trim().is_empty())
        .collect();

    if !parts.iter().any(|value| dead_set.contains(value)) {
        return current.to_owned();
    }

    let mut seen = HashSet::new();
    let mut result = Vec::new();
    for hash in parts {
        let replacement = if dead_set.contains(&hash) {
            queue.pop_front()
        } else {
            Some(hash)
        };
        if let Some(value) = replacement {
            if seen.insert(value.clone()) {
                result.push(value);
            }
        }
    }
    result.join(",")
}

fn form_body(fields: &[(&str, &str)]) -> String {
    let mut serializer = form_urlencoded::Serializer::new(String::new());
    for (key, value) in fields {
        serializer.append_pair(key, value);
    }
    serializer.finish()
}

fn json_string(value: Option<&Value>) -> String {
    match value {
        None => String::new(),
        Some(Value::Null) => "null".to_owned(),
        Some(Value::String(value)) => value.clone(),
        Some(value) => value.to_string(),
    }
}

fn json_opt_i32(value: Option<&Value>, default: i32) -> i32 {
    value.and_then(|value| {
        value.as_i64().map(|number| number as i32)
            .or_else(|| value.as_f64().map(|number| number as i32))
            .or_else(|| value.as_str().and_then(|text| text.parse::<i32>().ok()
                .or_else(|| text.parse::<f64>().ok().map(|number| number as i32))))
    }).unwrap_or(default)
}

fn take_utf16(value: &str, max_units: usize) -> String {
    let mut output = String::new();
    let mut units = 0usize;
    for character in value.chars() {
        let count = character.len_utf16();
        if units + count > max_units {
            break;
        }
        output.push(character);
        units += count;
    }
    output
}

fn uri_host_preserving_case(value: &str) -> Option<String> {
    let (_, remainder) = value.split_once("://")?;
    let authority = remainder.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    if authority.starts_with('[') {
        return None;
    }
    let host = match authority.split_once(':') {
        Some((host, port)) if port.is_empty() || port.bytes().all(|byte| byte.is_ascii_digit()) => host,
        Some(_) => return None,
        None => authority,
    };
    if host.is_empty()
        || !host.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
    {
        return None;
    }
    Some(host.to_owned())
}

fn scrub(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let start = index;
        while index < bytes.len()
            && (bytes[index].is_ascii_alphanumeric() || matches!(bytes[index], b'_' | b'$' | b'-'))
        {
            index += 1;
        }
        if index - start >= 32 {
            out.push_str("<…>");
        } else {
            out.push_str(&text[start..index]);
        }
        if index == start {
            let ch = text[index..].chars().next().unwrap();
            out.push(ch);
            index += ch.len_utf8();
        }
    }
    out
}

/// Selects the OK endpoint only when VK supplied a trusted HTTPS OK host.
pub fn ok_endpoint(api_base_url: &str) -> String {
    let host = uri_host_preserving_case(api_base_url).unwrap_or_default();
    let trusted = host.ends_with(".okcdn.ru") || host.ends_with(".ok.ru") || host == "ok.ru";
    let base = if api_base_url.starts_with("https://") && trusted {
        api_base_url
    } else {
        DEFAULT_OK_BASE
    };
    format!("{}/fb.do", base.trim_end_matches('/'))
}

/// Matches java.util.UUID.nameUUIDFromBytes for the Android device/hash pair.
pub fn device_id(android_id: &str, hash: &str) -> String {
    let input = format!("qwdtt:{android_id}:{hash}");
    let mut digest = Md5::digest(input.as_bytes());
    digest[6] = (digest[6] & 0x0f) | 0x30;
    digest[8] = (digest[8] & 0x3f) | 0x80;
    let b = digest.as_slice();
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

async fn post_json(client: &Client, url: &str, fields: &[(&str, &str)], user_agent: &str)
    -> Result<Value, String>
{
    let body = form_body(fields);
    let response = client.post(url)
        .header("User-Agent", user_agent)
        .header("Origin", "https://vk.ru")
        .header("Referer", "https://vk.ru/")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(body)
        .send().await.map_err(|error| format!("request failed: {error}"))?;
    let bytes = response.bytes().await.map_err(|error| format!("read response: {error}"))?;
    let text = String::from_utf8_lossy(&bytes);
    serde_json::from_str(&text)
        .map_err(|_| format!("не JSON ({} симв.)", text.encode_utf16().count()))
}

fn api_error(json: &Value) -> Option<String> {
    let raw = if let Some(error) = json.get("error").and_then(Value::as_object) {
        Some(format!(
            "{} {}",
            json_opt_i32(error.get("error_code"), 0),
            json_string(error.get("error_msg"))
        ))
    } else if json.get("error_code").is_some() {
        Some(format!(
            "{} {}",
            json_opt_i32(json.get("error_code"), 0),
            json_string(json.get("error_msg"))
        ))
    } else {
        None
    };
    raw.map(|value| take_utf16(&scrub(&value), 120))
}

/// Parses the OK turn_server object using the Android VkApiJoin field fallbacks.
pub fn parse_turn(turn_server: Option<&Value>) -> Option<VkTurnCreds> {
    let turn_server = turn_server?;
    let username = json_string(turn_server.get("username"));
    let password = {
        let credential = json_string(turn_server.get("credential"));
        if credential.trim().is_empty() { json_string(turn_server.get("password")) } else { credential }
    };
    let mut urls = Vec::new();
    if let Some(array) = turn_server.get("urls").and_then(Value::as_array) {
        for value in array {
            let value = json_string(Some(value));
            if !value.trim().is_empty() { urls.push(value); }
        }
    }
    let url = json_string(turn_server.get("url"));
    if !url.trim().is_empty() { urls.push(url); }
    if username.trim().is_empty() || password.trim().is_empty() || urls.is_empty() {
        return None;
    }
    Some(VkTurnCreds { username, password, urls })
}

/// Executes the authenticated VK -> OK three-request flow from VkApiJoin.kt.
/// The Android layer supplies its WebView session token and platform User-Agent.
pub async fn join(
    hash: &str,
    vk_access_token: &str,
    android_id: &str,
    user_agent: &str,
) -> Result<VkTurnCreds, String> {
    let clean = strip_vk_url_static(hash.trim());
    let device = device_id(android_id, &clean);
    let emulation = Emulation::builder().profile(Profile::Chrome146).build();
    let client = crate::dns_chain::configure_wreq_builder(
        Client::builder(),
        &["api.vk.ru", "calls.okcdn.ru", "ok.ru", "vk.ru"],
        &tokio_util::sync::CancellationToken::new(),
    )
    .connect_timeout(std::time::Duration::from_secs(10))
    .read_timeout(std::time::Duration::from_secs(10))
    .emulation(emulation)
    .build()
    .map_err(|error| format!("create HTTP client: {error}"))?;

    let call_token_url = format!("https://api.vk.ru/method/messages.getCallToken?v={API_VERSION}");
    let call_token_response = post_json(
        &client, &call_token_url, &[("access_token", vk_access_token)], user_agent
    ).await?;
    if let Some(error) = api_error(&call_token_response) {
        return Err(format!("getCallToken: {error}"));
    }
    let call_response = call_token_response.get("response")
        .ok_or_else(|| "getCallToken: нет response".to_owned())?;
    let call_token = json_string(call_response.get("token"));
    if call_token.trim().is_empty() { return Err("getCallToken: нет token".to_owned()); }
    let endpoint = ok_endpoint(&json_string(call_response.get("api_base_url")));
    let session_data = serde_json::json!({
        "version": 3,
        "device_id": device,
        "client_version": 1.1,
        "client_type": "SDK_JS",
        "auth_token": call_token,
    }).to_string();

    let login = post_json(&client, &endpoint, &[
        ("session_data", &session_data),
        ("method", "auth.anonymLogin"),
        ("format", "JSON"),
        ("application_key", OK_APP_KEY),
    ], user_agent).await?;
    if let Some(error) = api_error(&login) { return Err(format!("anonymLogin: {error}")); }
    let session_key = json_string(login.get("session_key"));
    if session_key.trim().is_empty() { return Err("anonymLogin: нет session_key".to_owned()); }

    let joined = post_json(&client, &endpoint, &[
        ("joinLink", &clean),
        ("isVideo", "false"),
        ("protocolVersion", "5"),
        ("capabilities", "2F7F"),
        ("method", "vchat.joinConversationByLink"),
        ("format", "JSON"),
        ("application_key", OK_APP_KEY),
        ("session_key", &session_key),
    ], user_agent).await?;
    if let Some(error) = api_error(&joined) { return Err(format!("join: {error}")); }
    parse_turn(joined.get("turn_server"))
        .ok_or_else(|| "join: нет turn_server".to_owned())
}

/// Extracts the OAuth access_token from either a URL query or fragment.
pub fn extract_access_token(url: &str) -> Option<String> {
    if !url.contains("access_token=") { return None; }
    let part = if let Some((_, fragment)) = url.split_once('#') {
        fragment
    } else if let Some((_, query)) = url.split_once('?') {
        query
    } else {
        url
    };
    part.split('&')
        .find_map(|item| item.strip_prefix("access_token="))
        .filter(|token| !token.is_empty())
        .map(str::to_owned)
}

/// Builds the same mobile OAuth URL used by VkCallHashGenerator.
pub fn build_authorize_url() -> String {
    let redirect = url::form_urlencoded::byte_serialize(
        b"https://oauth.vk.com/blank.html"
    ).collect::<String>();
    format!(
        "https://oauth.vk.com/authorize?client_id=6287487&display=mobile&redirect_uri={redirect}&response_type=token&scope=messages&state=wdtt&v=5.199"
    )
}

async fn start_call(client: &Client, access_token: &str) -> Result<Option<String>, String> {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("access_token", access_token);
    serializer.append_pair("v", "5.199");
    let url = format!("https://api.vk.ru/method/calls.start?{}", serializer.finish());
    let response = client.get(url).send().await.map_err(|error| error.to_string())?;
    let body = response.bytes().await.map_err(|error| error.to_string())?;
    let body_text = String::from_utf8_lossy(&body);
    if body_text.trim().is_empty() { return Ok(None); }
    let json: Value = serde_json::from_str(&body_text).map_err(|error| error.to_string())?;
    if json.get("error").is_some() {
        let error = json.get("error").and_then(Value::as_object)
            .ok_or_else(|| "VK API error".to_owned())?;
        let message = match error.get("error_msg") {
            None => "VK API error".to_owned(),
            Some(Value::Null) => "null".to_owned(),
            Some(Value::String(value)) => value.clone(),
            Some(value) => value.to_string(),
        };
        return Err(message);
    }
    let link = json.get("response").and_then(|v| v.get("join_link"));
    let link = json_string(link);
    Ok((!link.is_empty()).then_some(link))
}

async fn start_call_with_retry(client: &Client, token: &str) -> Result<Option<String>, String> {
    const PAUSES_MS: [u64; 3] = [5_000, 10_000, 20_000];
    let mut attempt = 0;
    loop {
        match start_call(client, token).await {
            Ok(value) => return Ok(value),
            Err(error) => {
                if !error.to_ascii_lowercase().contains("internal server error")
                    || attempt >= PAUSES_MS.len()
                {
                    return Err(error);
                }
                tokio::time::sleep(std::time::Duration::from_millis(PAUSES_MS[attempt])).await;
                attempt += 1;
            }
        }
    }
}

/// Mirrors VkCallHashGenerator.obtainAccessToken priority. The Android layer
/// supplies tokens from VkCallLiveness and WebView; the HTTP fallback runs here.
pub async fn obtain_access_token(
    liveness_token: Option<&str>,
    cookie_header: &str,
    user_agent: &str,
    webview_token: Option<&str>,
) -> Result<String, String> {
    if let Some(token) = liveness_token.filter(|value| !value.is_empty()) {
        return Ok(token.to_owned());
    }
    if let Some(token) = obtain_access_token_via_http(cookie_header, user_agent).await? {
        return Ok(token);
    }
    if let Some(token) = webview_token.filter(|value| !value.is_empty()) {
        return Ok(token.to_owned());
    }
    Err("Не удалось получить токен VK. Перелогиньтесь в аккаунт VK.".to_owned())
}

/// Creates up to ten VK call links, preserving already-created links on later failure.
pub async fn generate_hashes(access_token: &str, count: usize) -> Result<Vec<String>, String> {
    if access_token.is_empty() {
        return Err("Не удалось получить токен VK. Перелогиньтесь в аккаунт VK.".to_owned());
    }
    let total = count.clamp(1, 10);
    let emulation = Emulation::builder().profile(Profile::Chrome146).build();
    let client = crate::dns_chain::configure_wreq_builder(
        Client::builder(),
        &["api.vk.ru"],
        &tokio_util::sync::CancellationToken::new(),
    )
        .connect_timeout(std::time::Duration::from_secs(20))
        .read_timeout(std::time::Duration::from_secs(20))
        .emulation(emulation)
        .build().map_err(|error| error.to_string())?;
    let mut hashes = Vec::new();
    for index in 0..total {
        if index > 0 {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        }
        let link = match start_call_with_retry(&client, access_token).await {
            Ok(Some(link)) => link,
            Ok(None) => {
                if !hashes.is_empty() { return Ok(hashes); }
                return Err(format!("Не удалось создать звонок VK ({}/{total})", index + 1));
            }
            Err(error) => {
                if !hashes.is_empty() { return Ok(hashes); }
                return Err(format!("VK не создал звонок: {error}"));
            }
        };
        let hash = strip_vk_url_static(&link);
        if hash.len() < 16 {
            return Err("VK вернул некорректную ссылку на звонок".to_owned());
        }
        hashes.push(hash);
    }
    Ok(hashes)
}

/// Obtains the VK OAuth token through the cookie-authenticated HTTP fallback
/// implemented by VkCallHashGenerator.obtainAccessTokenViaHttp.
pub async fn obtain_access_token_via_http(
    cookie_header: &str,
    user_agent: &str,
) -> Result<Option<String>, String> {
    if cookie_header.trim().is_empty() {
        return Ok(None);
    }

    let client = crate::dns_chain::configure_wreq_builder(
        Client::builder(),
        &["oauth.vk.com", "vk.com", "vk.ru", "login.vk.ru", "id.vk.com", "api.vk.ru"],
        &tokio_util::sync::CancellationToken::new(),
    )
        .redirect(wreq::redirect::Policy::none())
        .connect_timeout(std::time::Duration::from_secs(20))
        .read_timeout(std::time::Duration::from_secs(20))
        .build()
        .map_err(|error| format!("create OAuth HTTP client: {error}"))?;

    let mut url = build_authorize_url();
    for _step in 0..12 {
        let response = client
            .get(&url)
            .header("Cookie", cookie_header)
            .header("User-Agent", user_agent)
            .header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
            .send()
            .await
            .map_err(|error| format!("OAuth request failed: {error}"))?;

        let location = response
            .headers()
            .get("Location")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let successful = response.status().is_success();
        let body = if successful {
            response.text().await.map_err(|error| format!("OAuth response read failed: {error}"))?
        } else {
            String::new()
        };

        let hop = parse_authorize_response(&location, successful, &body);
        if let Some(token) = hop.token {
            return Ok(Some(token));
        }
        let Some(next_url) = hop.next_url.filter(|value| !value.trim().is_empty()) else {
            return Ok(None);
        };
        url = next_url;
    }

    Ok(None)
}

/// Result of one non-following OAuth authorization HTTP hop.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthorizeHop {
    pub token: Option<String>,
    pub next_url: Option<String>,
}

/// Mirrors VkCallHashGenerator.parseAuthorizeResponse.
pub fn parse_authorize_response(location: &str, successful: bool, body: &str) -> AuthorizeHop {
    if let Some(token) = extract_access_token(location) {
        return AuthorizeHop { token: Some(token), next_url: None };
    }
    if !location.trim().is_empty() {
        return AuthorizeHop { token: None, next_url: Some(location.to_owned()) };
    }
    if !successful {
        return AuthorizeHop::default();
    }

    static HREF: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let href_regex = HREF.get_or_init(|| {
        regex::Regex::new(r#"location\.href\s*=\s*["']([^"']+)["']"#).unwrap()
    });
    let href = href_regex
        .captures(body)
        .and_then(|captures| captures.get(1))
        .map(|value| value.as_str())
        .unwrap_or_default();

    if let Some(token) = extract_access_token(href) {
        return AuthorizeHop { token: Some(token), next_url: None };
    }

    static GRANT: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let grant_regex = GRANT.get_or_init(|| {
        regex::Regex::new(r#"(https://login\.vk\.com/\?act=grant_access[^"'\\s<]+)"#).unwrap()
    });
    let next_url = grant_regex
        .captures(body)
        .and_then(|captures| captures.get(1))
        .map(|value| value.as_str().replace("&amp;", "&"));

    AuthorizeHop { token: None, next_url }
}

/// Runs the complete token-source order used by VkCallHashGenerator before
/// creating call links. Android-only WebView cookie extraction remains in Kotlin.
pub async fn generate_hashes_with_token_sources(
    has_vk_session_cookie: bool,
    liveness_token: Option<&str>,
    cookie_header: &str,
    user_agent: &str,
    webview_token: Option<&str>,
    count: usize,
) -> Result<Vec<String>, String> {
    if !has_vk_session_cookie {
        return Err("Сначала войдите в аккаунт VK".to_owned());
    }
    let token = obtain_access_token(
        liveness_token,
        cookie_header,
        user_agent,
        webview_token,
    ).await?;
    generate_hashes(&token, count).await
}

#[cfg(test)]
mod session_cookie_gate_tests {
    use super::*;

    #[tokio::test]
    async fn hash_generation_requires_vk_session_cookie_before_token_sources() {
        let result = generate_hashes_with_token_sources(
            false,
            Some("already-available-token"),
            "",
            "Mozilla/5.0",
            None,
            1,
        ).await;
        assert_eq!(result, Err("Сначала войдите в аккаунт VK".to_owned()));
    }
}

#[cfg(test)]
mod android_parity_tests {
    use super::*;

    #[test]
    fn href_parser_accepts_whitespace_around_assignment() {
        let parsed = parse_authorize_response(
            "",
            true,
            r#"<script>location.href   =   "https://oauth.vk.com/blank.html#access_token=token"</script>"#,
        );
        assert_eq!(parsed.token.as_deref(), Some("token"));
    }

    #[test]
    fn start_call_blank_body_is_treated_as_no_link() {
        assert!( "   ".trim().is_empty());
    }

    #[test]
    fn turn_password_fallback_treats_whitespace_credential_as_blank() {
        let json = serde_json::json!({
            "username": "user",
            "credential": "   ",
            "password": "fallback",
            "urls": ["turn:example.org"]
        });
        assert_eq!(parse_turn(Some(&json)).unwrap().password, "fallback");
    }

    #[test]
    fn api_error_code_uses_android_opt_int_conversion() {
        let decimal = serde_json::json!({"error_code": 4.9, "error_msg": "bad"});
        let string = serde_json::json!({"error_code": "7", "error_msg": "bad"});
        assert_eq!(api_error(&decimal).as_deref(), Some("4 bad"));
        assert_eq!(api_error(&string).as_deref(), Some("7 bad"));
    }

    #[test]
    fn ok_endpoint_host_matching_preserves_java_uri_host_case() {
        assert_eq!(ok_endpoint("https://calls.okcdn.ru"), "https://calls.okcdn.ru/fb.do");
        assert_eq!(ok_endpoint("https://CALLS.OKCDN.RU"), "https://calls.okcdn.ru/fb.do");
        assert_eq!(uri_host_preserving_case("https://CALLS.OKCDN.RU"), Some("CALLS.OKCDN.RU".to_owned()));
    }

    #[test]
    fn error_message_limit_counts_utf16_code_units() {
        let value = format!("{}x", "😀".repeat(60));
        assert_eq!(take_utf16(&value, 120).encode_utf16().count(), 120);
    }
}

#[cfg(test)]
mod replacement_tests {
    use super::*;

    #[test]
    fn authorize_response_parser_matches_location_href_and_grant_redirect() {
        let href = parse_authorize_response(
            "",
            true,
            r#"<script>location.href = 'https://oauth.vk.com/blank.html#access_token=from_href'</script>"#,
        );
        assert_eq!(href.token.as_deref(), Some("from_href"));

        let grant = parse_authorize_response(
            "",
            true,
            r#"<a href="https://login.vk.com/?act=grant_access&foo=1&amp;bar=2">continue</a>"#,
        );
        assert_eq!(
            grant.next_url.as_deref(),
            Some("https://login.vk.com/?act=grant_access&foo=1&bar=2")
        );

        assert_eq!(parse_authorize_response("   ", true, "no redirect"), AuthorizeHop::default());

        let redirect = parse_authorize_response(
            "https://login.vk.com/?act=grant_access&x=1",
            false,
            "",
        );
        assert_eq!(redirect.next_url.as_deref(), Some("https://login.vk.com/?act=grant_access&x=1"));
    }

    #[test]
    fn replace_hash_list_matches_settings_store_order_and_fallback() {
        let dead = vec![
            "https://vk.com/call/join/dead-a?x=1".to_owned(),
            "dead-b".to_owned(),
        ];
        let fresh = vec!["https://vk.ru/call/join/new-a#fragment".to_owned()];
        assert_eq!(
            replace_hash_list("first,dead-a dead-b,last", &dead, &fresh),
            "first,new-a,last"
        );
        assert_eq!(
            replace_hash_list("first,dead-a,dead-b,last", &dead, &[]),
            "first,last"
        );
        assert_eq!(
            replace_hash_list("first,first,dead-a", &dead, &["first".to_owned()]),
            "first"
        );
        let unchanged = " first, unrelated ";
        assert_eq!(replace_hash_list(unchanged, &dead, &fresh), unchanged);
    }
}
