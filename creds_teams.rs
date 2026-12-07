use chrono::{DateTime, Duration as ChronoDuration, Local, Utc};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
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

fn log_teams(message: impl std::fmt::Display) {
    eprintln!("{} {message}", Local::now().format("%Y/%m/%d %H:%M:%S"));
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
    error.to_string()
}

async fn teams_wait(state: &mut TeamsRuntimeState, attempt: usize, cancelled: &AtomicBool) -> Result<(), String> {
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
        Duration::from_secs((attempt - 1) as u64)
    } else {
        state
            .last_fetch
            .and_then(|last| now.checked_duration_since(last))
            .map(|elapsed| TEAMS_MIN_INTERVAL.saturating_sub(elapsed))
            .unwrap_or_default()
    };
    if !wait.is_zero() {
        tokio::select! {
            _ = wait_for_teams_cancellation(cancelled) => return Err("context canceled".to_owned()),
            _ = tokio::time::sleep(wait) => {}
        }
    }
    if cancelled.load(Ordering::Relaxed) { return Err("context canceled".to_owned()); }
    Ok(())
}

async fn wait_for_teams_cancellation(cancelled: &AtomicBool) {
    while !cancelled.load(Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_millis(10)).await;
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
    url: &str,
    content_type: &str,
    body: &str,
    cancelled: &AtomicBool,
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

    let response = tokio::select! {
        _ = wait_for_teams_cancellation(cancelled) => return Err("context canceled".to_owned()),
        response = request.send() => response.map_err(teams_error)?,
    };
    let status = response.status().as_u16();
    let server_date = response
        .headers()
        .get("Date")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let raw = tokio::select! {
        _ = wait_for_teams_cancellation(cancelled) => return Err("context canceled".to_owned()),
        raw = response.bytes() => raw.map_err(teams_error)?,
    };
    let raw = &raw[..raw.len().min(1 << 20)];
    let value: Value = serde_json::from_slice(raw)
        .map_err(|_| format!("HTTP {status}, ответ не JSON"))?;
    if !value.is_object() {
        return Err(format!("HTTP {status}, ответ не JSON"));
    }
    Ok((value, server_date))
}

async fn teams_post_json(
    client: &Client,
    step: &str,
    path: &str,
    payload: &Value,
    cancelled: &AtomicBool,
) -> Result<(Value, String), String> {
    let body = serde_json::to_string(payload)
        .map_err(|error| format!("VK Teams {step}: {error}"))?;
    teams_post(
        client,
        &format!("{TEAMS_BASE_URL}{path}"),
        "application/json",
        &body,
        header,
        cancelled,
    )
    .await
    .map_err(|error| format!("VK Teams {step}: {error}"))
}

fn encode_form(values: BTreeMap<&str, String>) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in values {
        serializer.append_pair(key, &value);
    }
    serializer.finish()
}

async fn teams_post_form(
    client: &Client,
    step: &str,
    url: &str,
    cancelled: &AtomicBool,
) -> Result<(Value, String), String> {
    teams_post(
        client,
        url,
        "application/x-www-form-urlencoded",
        &encode_form(values),
        None,
        cancelled,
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
            object.values().find_map(|child| teams_find(child, key))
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
        return value.to_owned();
    }
    let mut end = limit;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &value[..end])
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

fn teams_expiry(username: &str, server_date: &str, now: DateTime<Utc>) -> DateTime<Utc> {
    let fallback = now + ChronoDuration::minutes(9);
    let head = username.split_once(':').map_or(username, |(head, _)| head);
    let Ok(unix) = head.parse::<i64>() else {
        return fallback;
    };
    let server_now = DateTime::parse_from_rfc2822(server_date)
        .map(|time| time.with_timezone(&Utc))
        .unwrap_or(now);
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
    cancelled: &AtomicBool,
) -> Result<TurnCredentials, String> {
    let device_id = uuid::Uuid::new_v4().to_string();
    let mut server_date: String;

    let (response, date) = teams_post_json(
        client,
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
        "startSession",
        &format!("{TEAMS_BASE_URL}/wim/aim/startSession"),
        session,
        cancelled,
    )
    .await?;
    server_date = date;
    let aimsid = teams_need("startSession", &response, "aimsid")?;

    let (response, date) = teams_post_json(
        client,
        "getAuthToken",
        "/rapi/okcalls/getAuthToken",
        &json!({
            "reqId": format!("10711-{}", Utc::now().timestamp()),
            "aimsid": aimsid
        }),
        Some(("X-Teams-Aimsid", &aimsid)),
        cancelled,
    )
    .await?;
    server_date = date;
    let auth_token = teams_need("getAuthToken", &response, "token")?;

    let session_data = serde_json::to_string(&json!({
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
        "anonymLogin",
        TEAMS_OK_URL,
        anonym_login,
        cancelled,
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
        "startConversation",
        TEAMS_OK_URL,
        conversation,
        cancelled,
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
    _link: &str,
    cancelled: &AtomicBool,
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
        teams_wait(&mut state, attempt, cancelled).await?;
        let client = new_teams_client()?;
        log_stream(
            stream_id,
            format_args!(
                "[VK Teams] Регистрирую гостя и создаю звонок (попытка {attempt}/{TEAMS_ATTEMPTS})..."
            ),
        );
        let result = mint_teams_credentials(&client, cancelled).await;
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
                if error.to_ascii_lowercase().contains("rate limit") {
                    state.locked_until = Some(Instant::now() + TEAMS_RATE_LIMIT_LOCKOUT);
                    break;
                }
            }
        }
    }

    Err(last_error.unwrap_or_else(|| "VK Teams: credential request failed".to_owned()))
}
