use chrono::{DateTime, Duration as ChronoDuration, Local, NaiveDateTime, Utc};
use futures_util::StreamExt;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use wreq::Client;
use wreq_util::{Emulation, Profile};

use crate::creds_teams_store::{
    TurnCredentials, load_teams_stored, save_teams_stored,
};
use crate::namegen::generate_name;
use crate::turn_endpoint::turn_urls_to_addresses;

pub const VK_AUTH_MODE_TEAMS: &str = "teams";
pub const TEAMS_LINK_PLACEHOLDER: &str = "vkteams";

const TEAMS_BASE_URL: &str = "https://u.myteam.vmailru.net/api/v149";
const TEAMS_OK_URL: &str = "https://calls.okcdn.ru/fb.do";
const TEAMS_APP_KEY: &str = "CIAPPDKGDIHBABABA";
const TEAMS_WIM_KEY: &str = "ic1zmlWFTdkiTnkL";
const TEAMS_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const TEAMS_EXPIRY_MARGIN: ChronoDuration = ChronoDuration::minutes(10);
const TEAMS_MIN_INTERVAL: Duration = Duration::from_secs(1);
const TEAMS_RATE_LIMIT_LOCKOUT: Duration = Duration::from_secs(60);
const TEAMS_ATTEMPTS: usize = 3;
const TEAMS_BUDGET_WINDOW: Duration = Duration::from_secs(10 * 60);
const TEAMS_BUDGET: usize = 20;

static TEAMS_RETRY_DELAY_NANOS: AtomicU64 = AtomicU64::new(1_000_000_000);

fn set_teams_retry_delay(delay: Duration) {
    TEAMS_RETRY_DELAY_NANOS.store(delay.as_nanos().min(u64::MAX as u128) as u64, Ordering::Relaxed);
}

#[derive(Default)]
struct TeamsRuntimeState {
    last_fetch: Option<Instant>,
    locked_until: Option<Instant>,
    recent: Vec<Instant>,
}

static TEAMS_STATE: OnceLock<Mutex<TeamsRuntimeState>> = OnceLock::new();

fn teams_state() -> &'static Mutex<TeamsRuntimeState> {
    TEAMS_STATE.get_or_init(|| Mutex::new(TeamsRuntimeState::default()))
}

const TEAMS_RAW_BYTES_START: char = '\u{F0000}';
const TEAMS_RAW_BYTES_END: char = '\u{F0001}';

fn escape_teams_markers(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        if character == TEAMS_RAW_BYTES_START || character == TEAMS_RAW_BYTES_END {
            escaped.push(TEAMS_RAW_BYTES_START);
        }
        escaped.push(character);
    }
    escaped
}

fn encode_teams_raw_bytes(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len() + 2);
    encoded.push(TEAMS_RAW_BYTES_START);
    for byte in bytes {
        encoded.push(char::from_u32(0xE000 + u32::from(*byte)).unwrap());
    }
    encoded.push(TEAMS_RAW_BYTES_END);
    encoded
}

fn decode_teams_raw_bytes(value: &str) -> Vec<u8> {
    let characters: Vec<char> = value.chars().collect();
    let mut output = Vec::with_capacity(value.len());
    let mut index = 0;
    while index < characters.len() {
        let character = characters[index];
        if character == TEAMS_RAW_BYTES_START {
            if let Some(next) = characters.get(index + 1).copied() {
                if next == TEAMS_RAW_BYTES_START || next == TEAMS_RAW_BYTES_END {
                    let mut buffer = [0; 4];
                    output.extend_from_slice(next.encode_utf8(&mut buffer).as_bytes());
                    index += 2;
                    continue;
                }
            }

            index += 1;
            while index < characters.len() && characters[index] != TEAMS_RAW_BYTES_END {
                let raw_character = characters[index];
                if (0xE000..=0xE0FF).contains(&(raw_character as u32)) {
                    output.push((raw_character as u32 - 0xE000) as u8);
                } else {
                    let mut buffer = [0; 4];
                    output.extend_from_slice(raw_character.encode_utf8(&mut buffer).as_bytes());
                }
                index += 1;
            }
            if index < characters.len() {
                index += 1;
            }
            continue;
        }

        let mut buffer = [0; 4];
        output.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
        index += 1;
    }
    output
}

fn teams_error_for_api(value: &str) -> String {
    String::from_utf8_lossy(&decode_teams_raw_bytes(value)).into_owned()
}

fn log_teams(message: impl std::fmt::Display) {
    let prefix = format!("{} ", Local::now().format("%Y/%m/%d %H:%M:%S"));
    let mut output = prefix.into_bytes();
    output.extend_from_slice(&decode_teams_raw_bytes(&message.to_string()));
    if !output.ends_with(b"\n") {
        output.push(b'\n');
    }
    let _ = std::io::stderr().lock().write_all(&output);
}

fn log_stream(stream_id: i64, message: impl std::fmt::Display) {
    log_teams(format_args!("[STREAM {stream_id}] {message}"));
}

fn go_duration(value: Duration) -> String {
    let seconds = value.as_secs();
    let nanos = value.subsec_nanos();
    if seconds >= 60 {
        return format!("{}m{}s", seconds / 60, seconds % 60);
    }
    if seconds > 0 {
        if nanos == 0 {
            return format!("{seconds}s");
        }
        let fraction = format!("{:09}", nanos);
        return format!("{seconds}.{}s", fraction.trim_end_matches('0'));
    }
    if nanos >= 1_000_000 {
        return format!("{}ms", nanos / 1_000_000);
    }
    if nanos >= 1_000 {
        return format!("{}µs", nanos / 1_000);
    }
    format!("{nanos}ns")
}

fn teams_error(error: impl std::fmt::Display) -> String {
    escape_teams_markers(&error.to_string())
}

fn sort_teams_json_keys(value: &mut Value) {
    match value {
        Value::Object(object) => {
            let mut sorted = BTreeMap::new();
            for (key, mut child) in std::mem::take(object) {
                sort_teams_json_keys(&mut child);
                sorted.insert(key, child);
            }
            object.extend(sorted);
        }
        Value::Array(values) => {
            for child in values {
                sort_teams_json_keys(child);
            }
        }
        _ => {}
    }
}

fn teams_json_marshal(value: &Value) -> Result<String, serde_json::Error> {
    let mut value = value.clone();
    sort_teams_json_keys(&mut value);
    Ok(serde_json::to_string(&value)?
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029"))
}

async fn teams_wait(
    state: &mut TeamsRuntimeState,
    attempt: usize,
    cancellation: &CancellationToken,
) -> Result<(), String> {
    let now = Instant::now();
    if let Some(locked_until) = state.locked_until {
        if let Some(left) = locked_until.checked_duration_since(now) {
            if !left.is_zero() {
                return Err(format!(
                    "VK Teams: пауза после rate limit ещё {}",
                    go_duration(Duration::from_secs(left.as_secs()))
                ));
            }
        }
    }

    state.recent.retain(|time| {
        now.checked_duration_since(*time)
            .is_some_and(|elapsed| elapsed < TEAMS_BUDGET_WINDOW)
    });
    if state.recent.len() >= TEAMS_BUDGET {
        return Err(format!(
            "VK Teams: слишком много регистраций ({} за {}), жду",
            state.recent.len(),
            go_duration(TEAMS_BUDGET_WINDOW)
        ));
    }

    let wait = if attempt > 1 {
        Duration::from_nanos(TEAMS_RETRY_DELAY_NANOS.load(Ordering::Relaxed)).saturating_mul((attempt - 1) as u32)
    } else {
        state
            .last_fetch
            .and_then(|last| now.checked_duration_since(last))
            .map(|elapsed| TEAMS_MIN_INTERVAL.saturating_sub(elapsed))
            .unwrap_or_default()
    };
    if wait.is_zero() {
        return if cancellation.is_cancelled() {
            Err("context canceled".to_owned())
        } else {
            Ok(())
        };
    }
    tokio::select! {
        _ = cancellation.cancelled() => Err("context canceled".to_owned()),
        _ = tokio::time::sleep(wait) => Ok(()),
    }
}

fn new_teams_client() -> Result<Client, String> {
    let emulation = Emulation::builder()
        .profile(Profile::Chrome146)
        .headers(false)
        .build();
    Client::builder()
        .timeout(Duration::from_secs(20))
        .emulation(emulation)
        .cookie_store(true)
        .build()
        .map_err(|error| format!("VK Teams: create tls client: {error}"))
}

async fn teams_post(
    client: &Client,
    cancellation: &CancellationToken,
    url: &str,
    content_type: &str,
    body: &str,
    header: Option<(&str, &str)>,
) -> Result<(Value, String), String> {
    let mut request = client
        .post(url)
        .header("User-Agent", TEAMS_USER_AGENT)
        .header("Accept", "*/*")
        .header("Content-Type", content_type)
        .header("Origin", "https://myteam.mail.ru")
        .header("Referer", "https://myteam.mail.ru/")
        .body(body.to_owned());
    if let Some((name, value)) = header {
        request = request.header(name, value);
    }

    tokio::select! {
        _ = cancellation.cancelled() => Err("context canceled".to_owned()),
        result = async {
            let response = request
                .send()
                .await
                .map_err(|error| teams_error(error))?;
            let status = response.status().as_u16();
            let server_date = response
                .headers()
                .get("Date")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let mut stream = response.bytes_stream();
            let mut raw = Vec::with_capacity(1 << 20);
            while raw.len() < 1 << 20 {
                let Some(chunk) = stream.next().await else {
                    break;
                };
                let chunk = chunk.map_err(|error| teams_error(error))?;
                let remaining = (1 << 20) - raw.len();
                let take = chunk.len().min(remaining);
                raw.extend_from_slice(&chunk[..take]);
                if take < chunk.len() {
                    break;
                }
            }
            let json = String::from_utf8_lossy(&raw);
            let value: Value = serde_json::from_str(&json)
                .map_err(|_| format!("HTTP {status}, ответ не JSON"))?;
            if !value.is_object() && !value.is_null() {
                return Err(format!("HTTP {status}, ответ не JSON"));
            }
            Ok((value, server_date))
        } => result,
    }
}

async fn teams_post_json(
    client: &Client,
    cancellation: &CancellationToken,
    step: &str,
    path: &str,
    payload: &Value,
    header: Option<(&str, &str)>,
) -> Result<(Value, String), String> {
    let body = teams_json_marshal(payload)
        .map_err(|error| format!("VK Teams {step}: {error}"))?;
    teams_post(
        client,
        cancellation,
        &format!("{TEAMS_BASE_URL}{path}"),
        "application/json",
        &body,
        header,
    )
    .await
    .map_err(|error| format!("VK Teams {step}: {error}"))
}

fn teams_query_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                escaped.push(byte as char);
            }
            b' ' => escaped.push('+'),
            _ => escaped.push_str(&format!("%{byte:02X}")),
        }
    }
    escaped
}

fn encode_form(values: BTreeMap<&str, String>) -> String {
    values
        .into_iter()
        .map(|(key, value)| format!("{}={}", teams_query_escape(key), teams_query_escape(&value)))
        .collect::<Vec<_>>()
        .join("&")
}

async fn teams_post_form(
    client: &Client,
    cancellation: &CancellationToken,
    step: &str,
    url: &str,
    values: BTreeMap<&str, String>,
) -> Result<(Value, String), String> {
    teams_post(
        client,
        cancellation,
        url,
        "application/x-www-form-urlencoded",
        &encode_form(values),
        None,
    )
    .await
    .map_err(|error| format!("VK Teams {step}: {error}"))
}

fn teams_find<'a>(node: &'a Value, key: &str) -> Option<&'a Value> {
    match node {
        Value::Object(object) => {
            if let Some(value) = object.get(key) {
                if !value.is_null() && value != "" {
                    return Some(value);
                }
            }
            let children: HashMap<_, _> = object.iter().collect();
            children
                .into_values()
                .find_map(|child| teams_find(child, key))
        }
        Value::Array(values) => values.iter().find_map(|child| teams_find(child, key)),
        _ => None,
    }
}

fn teams_need(step: &str, response: &Value, key: &str) -> Result<String, String> {
    if let Some(Value::String(value)) = teams_find(response, key) {
        if !value.is_empty() {
            return Ok(value.clone());
        }
    }
    Err(format!(
        "VK Teams {step}: в ответе нет {key} ({})",
        teams_error_summary(response)
    ))
}

fn truncate_teams_log(value: &str, limit: usize) -> String {
    if value.len() <= limit {
        return escape_teams_markers(value);
    }
    let prefix = &value.as_bytes()[..limit];
    match std::str::from_utf8(prefix) {
        Ok(valid) => format!("{}...", escape_teams_markers(valid)),
        Err(_) => {
            let mut encoded = encode_teams_raw_bytes(prefix);
            encoded.push_str("...");
            encoded
        }
    }
}

fn teams_error_summary(response: &Value) -> String {
    let mut parts = Vec::new();
    for key in ["error_code", "error_msg", "code", "statusCode", "statusText", "reason"] {
        match teams_find(response, key) {
            Some(Value::String(value)) => {
                parts.push(format!("{key}={}", truncate_teams_log(value, 120)));
            }
            Some(Value::Number(value)) => {
                if let Some(number) = value.as_f64() {
                    parts.push(format!("{key}={}", number as i64));
                }
            }
            _ => {}
        }
    }
    if parts.is_empty() {
        "без кода ошибки".to_owned()
    } else {
        parts.join(", ")
    }
}

fn go_minutes_duration(value: ChronoDuration) -> String {
    let minutes = value.num_minutes();
    let negative = minutes < 0;
    let minutes = minutes.abs();
    let rendered = if minutes >= 60 {
        format!("{}h{}m0s", minutes / 60, minutes % 60)
    } else if minutes > 0 {
        format!("{minutes}m0s")
    } else {
        "0s".to_owned()
    };
    if negative { format!("-{rendered}") } else { rendered }
}

fn parse_teams_http_date(value: &str) -> Option<DateTime<Utc>> {
    // net/http.ParseTime accepts RFC1123, RFC850 and ANSI C asctime dates.
    // The zone abbreviation in the two RFC forms is parsed by Go as an
    // abbreviation; unknown abbreviations have a zero offset. HTTP servers
    // normally send GMT, but do not require that spelling here.
    let parse_rfc_zone = |date: &str, format: &str| {
        let (date, zone) = date.rsplit_once(' ')?;
        if zone.is_empty() || zone.bytes().any(|byte| byte.is_ascii_whitespace()) {
            return None;
        }
        NaiveDateTime::parse_from_str(date, format)
            .ok()
            .map(|time| time.and_utc())
    };

    if let Ok(time) = DateTime::parse_from_str(value, "%a, %d %b %Y %H:%M:%S %z") {
        return Some(time.with_timezone(&Utc));
    }

    if let Some(date) = value.strip_suffix(" GMT") {
        if let Ok(time) = NaiveDateTime::parse_from_str(date, "%a, %d %b %Y %H:%M:%S") {
            return Some(time.and_utc());
        }
    }

    // Go's two-digit-year rule is fixed: 69..99 => 1969..1999,
    // 00..68 => 2000..2068. Chrono's %y pivot differs at 69.
    if let Some((prefix, rest)) = value.split_once(", ") {
        if let Some((date, clock_and_zone)) = rest.split_once(' ') {
            let mut fields = date.split('-');
            let day = fields.next()?;
            let month = fields.next()?;
            let year = fields.next()?;
            if fields.next().is_none() && year.len() == 2 {
                let short_year = year.parse::<u32>().ok()?;
                let full_year = if short_year >= 69 {
                    1900 + short_year
                } else {
                    2000 + short_year
                };
                let expanded = format!("{prefix}, {day}-{month}-{full_year} {clock_and_zone}");
                if let Some(time) =
                    parse_rfc_zone(&expanded, "%A, %d-%b-%Y %H:%M:%S")
                {
                    return Some(time);
                }
            }
        }
    }

    NaiveDateTime::parse_from_str(value, "%a %b %e %H:%M:%S %Y")
        .ok()
        .map(|time| time.and_utc())
}

fn teams_expiry(username: &str, server_date: &str, now: DateTime<Utc>) -> DateTime<Utc> {
    let fallback = now + ChronoDuration::minutes(9);
    let head = username.split_once(':').map_or(username, |(head, _)| head);
    let Ok(unix) = head.parse::<i64>() else {
        return fallback;
    };
    let server_now = parse_teams_http_date(server_date).unwrap_or(now);
    let Some(expiry) = DateTime::<Utc>::from_timestamp(unix, 0) else {
        return fallback;
    };
    let left = expiry - server_now - TEAMS_EXPIRY_MARGIN;
    if left <= ChronoDuration::zero() || left > ChronoDuration::hours(48) {
        return fallback;
    }
    now + left
}

async fn mint_teams_credentials(
    client: &Client,
    cancellation: &CancellationToken,
) -> Result<TurnCredentials, String> {
    let device_id = uuid::Uuid::new_v4().to_string();
    let mut server_date: String;

    let (response, date) = teams_post_json(
        client,
        cancellation,
        "guest",
        "/rapi/auth/guest",
        &json!({
            "reqId": format!("78200-{}", Utc::now().timestamp()),
            "params": {
                "name": generate_name(),
                "scopes": ["calls/probe"]
            }
        }),
        None,
    )
    .await?;
    server_date = date;
    let guest_token = teams_need("guest", &response, "token")?;
    let sn = teams_need("guest", &response, "sn")?;

    let mut session = BTreeMap::new();
    session.insert("ts", Utc::now().timestamp().to_string());
    session.insert("a", guest_token);
    session.insert("userSn", sn);
    session.insert("k", TEAMS_WIM_KEY.to_owned());
    session.insert("view", "online".to_owned());
    session.insert("clientName", "webVKTeams".to_owned());
    session.insert("language", "en-US".to_owned());
    session.insert("deviceId", device_id.clone());
    session.insert("sessionTimeout", "2592000".to_owned());
    session.insert(
        "assertCaps",
        "094613584C7F11D18222444553540000,0946135C4C7F11D18222444553540000".to_owned(),
    );
    session.insert("events", "myInfo,presence,webrtcMsg".to_owned());
    let (response, date) = teams_post_form(
        client,
        cancellation,
        "startSession",
        &format!("{TEAMS_BASE_URL}/wim/aim/startSession"),
        session,
    )
    .await?;
    server_date = date;
    let aimsid = teams_need("startSession", &response, "aimsid")?;

    let (response, date) = teams_post_json(
        client,
        cancellation,
        "getAuthToken",
        "/rapi/okcalls/getAuthToken",
        &json!({
            "reqId": format!("10711-{}", Utc::now().timestamp()),
            "aimsid": aimsid
        }),
        Some(("X-Teams-Aimsid", &aimsid)),
    )
    .await?;
    server_date = date;
    let auth_token = teams_need("getAuthToken", &response, "token")?;

    let session_data = teams_json_marshal(&json!({
        "version": 3,
        "device_id": device_id,
        "client_version": "1.1",
        "client_type": "SDK_JS",
        "auth_token": auth_token
    }))
    .map_err(|error| format!("VK Teams anonymLogin: {error}"))?;
    let mut anonym_login = BTreeMap::new();
    anonym_login.insert("method", "auth.anonymLogin".to_owned());
    anonym_login.insert("application_key", TEAMS_APP_KEY.to_owned());
    anonym_login.insert("format", "JSON".to_owned());
    anonym_login.insert("session_data", session_data);
    let (response, date) = teams_post_form(
        client,
        cancellation,
        "anonymLogin",
        TEAMS_OK_URL,
        anonym_login,
    )
    .await?;
    server_date = date;
    let session_key = teams_need("anonymLogin", &response, "session_key")?;

    let mut conversation = BTreeMap::new();
    conversation.insert("method", "vchat.startConversation".to_owned());
    conversation.insert("application_key", TEAMS_APP_KEY.to_owned());
    conversation.insert("format", "JSON".to_owned());
    conversation.insert("session_key", session_key);
    conversation.insert("anonymToken", auth_token);
    conversation.insert("conversationId", uuid::Uuid::new_v4().to_string());
    conversation.insert("isVideo", "false".to_owned());
    conversation.insert("protocolVersion", "6".to_owned());
    conversation.insert("createJoinLink", "true".to_owned());
    let (response, date) = teams_post_form(
        client,
        cancellation,
        "startConversation",
        TEAMS_OK_URL,
        conversation,
    )
    .await?;
    server_date = date;

    let Some(Value::Object(turn)) = teams_find(&response, "turn_server") else {
        return Err(format!(
            "VK Teams startConversation: в ответе нет turn_server ({})",
            teams_error_summary(&response)
        ));
    };
    let user = turn.get("username").and_then(Value::as_str).unwrap_or("");
    let pass = turn.get("credential").and_then(Value::as_str).unwrap_or("");
    let urls: Vec<String> = turn
        .get("urls")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let addresses = turn_urls_to_addresses(&urls);
    if user.is_empty() || pass.is_empty() || addresses.is_empty() {
        return Err("VK Teams startConversation: неполный turn_server".to_owned());
    }

    let now = Utc::now();
    Ok(TurnCredentials {
        username: user.to_owned(),
        password: pass.to_owned(),
        server_addrs: addresses,
        expires_at: teams_expiry(user, &server_date, now),
        link: String::new(),
    })
}

pub async fn fetch_teams_credentials(
    cancellation: CancellationToken,
    _link: &str,
    stream_id: i64,
) -> Result<TurnCredentials, String> {
    let cache_id = stream_id / 10;
    let mut state = teams_state().lock().await;

    if let Some(credentials) = load_teams_stored(cache_id, Utc::now()) {
        log_stream(
            stream_id,
            format_args!(
                "[VK Teams] Креды получены из кэша: TURN {}",
                credentials.server_addrs.join(", ")
            ),
        );
        return Ok(credentials);
    }

    let mut last_error = None;
    for attempt in 1..=TEAMS_ATTEMPTS {
        teams_wait(&mut state, attempt, &cancellation).await?;
        let client = new_teams_client()?;
        log_stream(
            stream_id,
            format_args!(
                "[VK Teams] Регистрирую гостя и создаю звонок (попытка {attempt}/{TEAMS_ATTEMPTS})..."
            ),
        );
        let result = mint_teams_credentials(&client, &cancellation).await;
        let fetched_at = Instant::now();
        state.last_fetch = Some(fetched_at);
        state.recent.push(fetched_at);

        match result {
            Ok(credentials) => {
                let left = credentials.expires_at - Utc::now();
                log_stream(
                    stream_id,
                    format_args!(
                        "[VK Teams] Креды получены: TURN {}, живут ещё {}",
                        credentials.server_addrs.join(", "),
                        go_minutes_duration(left)
                    ),
                );
                save_teams_stored(cache_id, credentials.clone());
                return Ok(credentials);
            }
            Err(error) => {
                last_error = Some(error.clone());
                log_stream(stream_id, format_args!("[VK Teams] Не вышло: {error}"));
                if cancellation.is_cancelled() {
                    break;
                }
                if teams_error_for_api(&error)
                    .to_ascii_lowercase()
                    .contains("rate limit")
                {
                    state.locked_until = Some(Instant::now() + TEAMS_RATE_LIMIT_LOCKOUT);
                    break;
                }
            }
        }
    }

    Err(teams_error_for_api(
        &last_error.unwrap_or_else(|| "VK Teams: credential request failed".to_owned()),
    ))
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn teams_expiry_uses_server_clock_and_margin() {
        let server_now = DateTime::parse_from_rfc2822("Tue, 01 Jan 2030 12:00:00 GMT")
            .unwrap()
            .with_timezone(&Utc);
        let device_now = server_now - ChronoDuration::days(1);
        let expiry = teams_expiry("1893528000:user", &server_now.to_rfc2822(), device_now);
        assert_eq!(
            expiry - device_now,
            ChronoDuration::hours(8) - TEAMS_EXPIRY_MARGIN
        );
    }

    #[test]
    fn teams_error_summary_does_not_expose_tokens() {
        let response = json!({
            "error_code": 4,
            "error_msg": "Rate limit",
            "secret_token": "LEAK"
        });
        let summary = teams_error_summary(&response);
        assert!(summary.contains("Rate limit"));
        assert!(!summary.contains("LEAK"));
    }

    #[tokio::test]
    async fn teams_wait_stops_during_rate_limit_lockout_and_budget_exhaustion() {
        let mut locked = TeamsRuntimeState {
            locked_until: Some(Instant::now() + Duration::from_secs(60)),
            ..TeamsRuntimeState::default()
        };
        assert!(teams_wait(&mut locked, 1, &CancellationToken::new()).await.is_err());

        let mut exhausted = TeamsRuntimeState::default();
        exhausted.recent = (0..TEAMS_BUDGET).map(|_| Instant::now()).collect();
        assert!(teams_wait(&mut exhausted, 1, &CancellationToken::new()).await.is_err());
    }
}
