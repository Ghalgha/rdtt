use base64::Engine;
use crossbeam_channel::{bounded, Receiver, Sender};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

pub const ACCOUNT_CREDS_LIFETIME: Duration = Duration::from_secs(9 * 60);
pub const VK_AUTH_MODE_ANONYMOUS: &str = "anonymous";
pub const VK_AUTH_MODE_TEAMS: &str = "teams";
pub const VK_ANON_PATH_LEGACY: &str = "legacy";
pub const VK_ANON_PATH_VKCALLS: &str = "vkcalls";

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct TurnCredsPayload {
    #[serde(rename = "u", default, deserialize_with = "deserialize_null_default")]
    pub user: String,
    #[serde(rename = "p", default, deserialize_with = "deserialize_null_default")]
    pub pass: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub urls: Vec<String>,
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Clone, Debug)]
pub struct InjectedTurnCreds {
    pub username: String,
    pub password: String,
    pub urls: Vec<String>,
    expires_at: Instant,
}

#[derive(Deserialize)]
struct VkCredsFile {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    hashes: HashMap<String, TurnCredsPayload>,
}

static AUTH_MODE: OnceLock<RwLock<String>> = OnceLock::new();
static ANON_PATH: OnceLock<RwLock<String>> = OnceLock::new();
static INJECTED: OnceLock<RwLock<HashMap<String, InjectedTurnCreds>>> = OnceLock::new();
static RESULT_CHANNEL: OnceLock<(Sender<TurnCredsPayload>, Receiver<TurnCredsPayload>)> = OnceLock::new();
static RESULT_NOTIFY: OnceLock<Notify> = OnceLock::new();

fn auth_mode() -> &'static RwLock<String> {
    AUTH_MODE.get_or_init(|| RwLock::new(VK_AUTH_MODE_ANONYMOUS.to_owned()))
}
fn anon_path() -> &'static RwLock<String> {
    ANON_PATH.get_or_init(|| RwLock::new(VK_ANON_PATH_VKCALLS.to_owned()))
}
fn injected() -> &'static RwLock<HashMap<String, InjectedTurnCreds>> {
    INJECTED.get_or_init(|| RwLock::new(HashMap::new()))
}
fn result_channel() -> &'static (Sender<TurnCredsPayload>, Receiver<TurnCredsPayload>) {
    RESULT_CHANNEL.get_or_init(|| bounded(1))
}
fn result_notify() -> &'static Notify {
    RESULT_NOTIFY.get_or_init(Notify::new)
}

pub fn set_vk_auth_mode(mode: &str) -> String {
    let mode = mode.trim().to_ascii_lowercase();
    let value = if mode == VK_AUTH_MODE_ANONYMOUS || mode == VK_AUTH_MODE_TEAMS {
        mode
    } else {
        "account".to_owned()
    };
    *auth_mode().write().unwrap() = value.clone();
    value
}
pub fn get_vk_auth_mode() -> String {
    auth_mode().read().unwrap().clone()
}
pub fn set_vk_anon_path(path: &str) -> String {
    let value = if path.trim().eq_ignore_ascii_case(VK_ANON_PATH_LEGACY) {
        VK_ANON_PATH_LEGACY
    } else {
        VK_ANON_PATH_VKCALLS
    }.to_owned();
    *anon_path().write().unwrap() = value.clone();
    value
}
pub fn get_vk_anon_path() -> String {
    anon_path().read().unwrap().clone()
}

fn normalized_addresses(urls: &[String]) -> Vec<String> {
    crate::turn_endpoint::turn_urls_to_addresses(urls)
}
pub fn inject_turn_creds(link: &str, user: &str, pass: &str, urls: &[String]) {
    let link = link.trim();
    let addresses = normalized_addresses(urls);
    if link.is_empty() || user.is_empty() || pass.is_empty() || addresses.is_empty() {
        return;
    }
    injected().write().unwrap().insert(link.to_owned(), InjectedTurnCreds {
        username: user.to_owned(),
        password: pass.to_owned(),
        urls: addresses,
        expires_at: Instant::now() + ACCOUNT_CREDS_LIFETIME,
    });
}
pub fn get_injected_turn_creds(link: &str) -> Option<(String, String, Vec<String>)> {
    let link = link.trim();
    let mut entries = injected().write().unwrap();
    let expired = entries.get(link).is_some_and(|entry| Instant::now() > entry.expires_at);
    if expired { entries.remove(link); return None; }
    entries.get(link).map(|entry| (entry.username.clone(), entry.password.clone(), entry.urls.clone()))
}
pub fn invalidate_injected_turn_creds(link: &str) {
    injected().write().unwrap().remove(link.trim());
}
pub fn load_vk_creds_file(path: &str) -> Result<(), String> {
    let path = path.trim();
    if path.is_empty() { return Ok(()); }
    let raw = fs::read(path).map_err(|error| error.to_string())?;
    let value: serde_json::Value =
        serde_json::from_slice(&raw).map_err(|error| error.to_string())?;
    let file: VkCredsFile = if value.is_null() {
        VkCredsFile {
            hashes: HashMap::new(),
        }
    } else {
        serde_json::from_value(value).map_err(|error| error.to_string())?
    };
    let count = file.hashes.len();
    for (link, payload) in file.hashes {
        inject_turn_creds(&link, &payload.user, &payload.pass, &payload.urls);
    }
    eprintln!("[VK Auth] Loaded {count} account TURN credential set(s) from file");
    Ok(())
}
fn drain_result_channel() {
    let receiver = &result_channel().1;
    while receiver.try_recv().is_ok() {}
}
pub fn handle_turn_creds_stdin_line(line: &str) -> Result<bool, String> {
    let line = line.strip_prefix("TURN_CREDS|").unwrap_or(line);
    if line.starts_with("error:") {
        drain_result_channel();
        result_channel().0.send(TurnCredsPayload::default()).map_err(|e| e.to_string())?;
        result_notify().notify_one();
        return Ok(true);
    }
    let Some((link, encoded)) = line.split_once('|') else { return Ok(false); };
    let link = link.trim();
    let raw = base64::engine::general_purpose::STANDARD.decode(encoded)
        .map_err(|error| format!("[VK Auth] TURN_CREDS decode error: {error}"))?;
    let payload: TurnCredsPayload = serde_json::from_slice(&raw)
        .map_err(|error| format!("[VK Auth] TURN_CREDS JSON error: {error}"))?;
    if payload.user.is_empty() || payload.pass.is_empty() || payload.urls.is_empty() {
        return Err(format!("[VK Auth] TURN_CREDS rejected: empty fields for link {link}"));
    }
    inject_turn_creds(link, &payload.user, &payload.pass, &payload.urls);
    let mut normalized = payload;
    normalized.urls = normalized_addresses(&normalized.urls);
    drain_result_channel();
    result_channel().0.send(normalized.clone()).map_err(|e| e.to_string())?;
    result_notify().notify_one();
    eprintln!("[VK Auth] Account TURN creds received for link {link} (urls={})", normalized.urls.len());
    Ok(true)
}
pub fn short_link(link: &str) -> String {
    String::from_utf8_lossy(&link.as_bytes()[..link.len().min(8)]).into_owned()
}
pub async fn request_account_turn_creds(
    cancellation: &tokio_util::sync::CancellationToken,
    link: &str,
    stream_id: i64,
    timeout: Duration,
) -> Result<(String, String, Vec<String>), String> {
    let link = link.trim();
    if let Some(creds) = get_injected_turn_creds(link) { return Ok(creds); }
    drain_result_channel();
    println!("VK_AUTH_REQUIRED|{link}");
    eprintln!("[STREAM {stream_id}] [VK Auth] Waiting for account TURN creds (link={}...)", short_link(link));

    let deadline = tokio::time::Instant::now() + timeout;
    let receiver = &result_channel().1;
    let payload = loop {
        if cancellation.is_cancelled() {
            return Err("VK account auth timeout: context canceled".to_owned());
        }
        match receiver.try_recv() {
            Ok(payload) => break payload,
            Err(crossbeam_channel::TryRecvError::Disconnected) => {
                return Err("VK account auth channel closed".to_owned());
            }
            Err(crossbeam_channel::TryRecvError::Empty) => {}
        }
        tokio::select! {
            _ = cancellation.cancelled() => {
                return Err("VK account auth timeout: context canceled".to_owned());
            }
            _ = result_notify().notified() => {}
            _ = tokio::time::sleep_until(deadline) => {
                return Err("VK account auth timeout: context deadline exceeded".to_owned());
            }
        }
    };
    if payload.user.is_empty() { return Err("VK account auth cancelled".to_owned()); }
    inject_turn_creds(link, &payload.user, &payload.pass, &payload.urls);
    if let Some(creds) = get_injected_turn_creds(link) { return Ok(creds); }
    Ok((payload.user, payload.pass, normalized_addresses(&payload.urls)))
}
pub async fn fetch_account_vk_creds(
    cancellation: &tokio_util::sync::CancellationToken,
    link: &str,
    stream_id: i64,
) -> Result<(String, String, Vec<String>), String> {
    if let Some(creds) = get_injected_turn_creds(link) {
        eprintln!("[STREAM {stream_id}] [VK Auth] Using injected account creds (urls={})", creds.2.len());
        return Ok(creds);
    }
    request_account_turn_creds(cancellation, link, stream_id, Duration::from_secs(5 * 60)).await
}


#[cfg(test)]
mod settings_normalization_tests {
    use super::*;

    #[test]
    fn anonymous_path_normalization_matches_settings_store() {
        assert_eq!(set_vk_anon_path("legacy"), VK_ANON_PATH_LEGACY);
        assert_eq!(set_vk_anon_path("LEGACY"), VK_ANON_PATH_LEGACY);
        assert_eq!(set_vk_anon_path(" LEGACY "), VK_ANON_PATH_LEGACY);
        assert_eq!(set_vk_anon_path("unknown"), VK_ANON_PATH_VKCALLS);
    }
}
