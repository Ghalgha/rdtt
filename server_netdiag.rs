use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs;
use std::io;
use std::path::Path;

use crate::WRAP_KEY_LEN;

pub const DIAG_REQUEST_MAGIC: &str = "QWDTT-DIAG/1\n";
pub const DIAG_REPLY_MAGIC: &str = "QWDTT-DIAG-OK/1\n";
pub const DIAG_PROTO_VERSION: i32 = 1;
pub const DIAG_MAX_REPLY: usize = 1300;
pub const DIAG_CLOCK_SKEW_SECS: i64 = 15 * 60;
pub const DIAG_RATE_PER_SEC: f64 = 30.0;
pub const DIAG_RATE_BURST: f64 = 60.0;
pub const DIAG_JOURNAL_EVENTS: usize = 64;
pub const DIAG_JOURNAL_WINDOW_SECS: i64 = 15 * 60;
pub const DIAG_LOG_INTERVAL_SECS: i64 = 60;
pub const DIAG_KEY_FILE: &str = "diag.key";

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct DiagRequest {
    #[serde(rename = "n")]
    pub nonce: String,
    #[serde(rename = "t")]
    pub time: i64,
    #[serde(rename = "p", skip_serializing_if = "String::is_empty", default)]
    pub pass_id: String,
    #[serde(rename = "d", skip_serializing_if = "String::is_empty", default)]
    pub device: String,
    #[serde(rename = "rs", skip_serializing_if = "is_zero", default)]
    pub reply_size: i64,
    #[serde(rename = "pad", skip_serializing_if = "String::is_empty", default)]
    pub pad: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct DiagReply {
    #[serde(rename = "n")]
    pub nonce: String,
    #[serde(rename = "st")]
    pub status: String,
    #[serde(rename = "l")]
    pub listener: String,
    #[serde(rename = "v")]
    pub proto: i32,
    #[serde(rename = "ports", skip_serializing_if = "Option::is_none", default)]
    pub ports: Option<std::collections::BTreeMap<String, i32>>,
    #[serde(rename = "pad", skip_serializing_if = "String::is_empty", default)]
    pub pad: String,
}

fn is_zero(value: &i64) -> bool { *value == 0 }

pub const DIAG_STATUS_OK: &str = "ok";
pub const DIAG_STATUS_UNKNOWN: &str = "unknown";
pub const DIAG_STATUS_EXPIRED: &str = "expired";
pub const DIAG_STATUS_DEACTIVATED: &str = "deactivated";
pub const DIAG_STATUS_DEVICE_LIMIT: &str = "device_limit";
pub const DIAG_STATUS_NO_PASSWORD: &str = "no_password";

pub fn parse_diag_request(plain: &[u8]) -> Option<DiagRequest> {
    if plain.len() <= DIAG_REQUEST_MAGIC.len()
        || &plain[..DIAG_REQUEST_MAGIC.len()] != DIAG_REQUEST_MAGIC.as_bytes()
    {
        return None;
    }
    let json = String::from_utf8_lossy(&plain[DIAG_REQUEST_MAGIC.len()..]);
    let value: serde_json::Value = serde_json::from_str(&json).ok()?;
    let object = value.as_object()?;
    let mut request = DiagRequest::default();
    for (name, value) in object {
        let field = if name.eq_ignore_ascii_case("n") {
            0
        } else if name.eq_ignore_ascii_case("t") {
            1
        } else if name.eq_ignore_ascii_case("p") {
            2
        } else if name.eq_ignore_ascii_case("d") {
            3
        } else if name.eq_ignore_ascii_case("rs") {
            4
        } else if name.eq_ignore_ascii_case("pad") {
            5
        } else {
            continue;
        };
        if value.is_null() {
            continue;
        }
        match field {
            0 => request.nonce = value.as_str()?.to_owned(),
            1 => request.time = value.as_i64()?,
            2 => request.pass_id = value.as_str()?.to_owned(),
            3 => request.device = value.as_str()?.to_owned(),
            4 => request.reply_size = value.as_i64()?,
            5 => request.pad = value.as_str()?.to_owned(),
            _ => unreachable!(),
        }
    }
    if request.nonce.len() != 32 || hex::decode(&request.nonce).is_err() {
        return None;
    }
    Some(request)
}

pub fn build_diag_reply(mut reply: DiagReply, size: i64) -> Vec<u8> {
    let mut body = serde_json::to_vec(&reply).unwrap_or_default();
    let mut output = [DIAG_REPLY_MAGIC.as_bytes(), body.as_slice()].concat();
    let size = size.min(DIAG_MAX_REPLY as i64);
    let needed = size - output.len() as i64 - 9;
    if needed > 0 {
        reply.pad = "0".repeat(needed as usize);
        body = serde_json::to_vec(&reply).unwrap_or_default();
        output = [DIAG_REPLY_MAGIC.as_bytes(), body.as_slice()].concat();
    }
    output
}

pub fn load_or_create_diag_secret(dir: impl AsRef<Path>) -> io::Result<Vec<u8>> {
    let path = dir.as_ref().join(DIAG_KEY_FILE);
    if let Ok(data) = fs::read(&path) {
        if let Ok(secret) = hex::decode(String::from_utf8_lossy(&data).trim()) {
            if secret.len() == 32 {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
                }
                return Ok(secret);
            }
        }
        crate::server_log!("[DIAG] {} повреждён, создаю новый ключ диагностики", path.display());
    }
    let mut secret = vec![0u8; 32];
    rand::rngs::OsRng.try_fill_bytes(&mut secret)
        .map_err(|error| io::Error::other(error.to_string()))?;
    fs::create_dir_all(dir.as_ref())?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    use std::io::Write;
    writeln!(file, "{}", hex::encode(&secret))?;
    Ok(secret)
}

pub fn diag_token_from_secret(secret: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(secret)
}

pub fn derive_diag_key(secret: &[u8]) -> Result<[u8; WRAP_KEY_LEN], String> {
    if secret.len() != 32 {
        return Err("diag secret must be 32 bytes".into());
    }
    let hkdf = Hkdf::<Sha256>::new(Some(b"QWDTT-DIAG-v1"), secret);
    let mut key = [0u8; WRAP_KEY_LEN];
    hkdf.expand(b"rtp-obfs/chacha20poly1305", &mut key)
        .map_err(|error| error.to_string())?;
    Ok(key)
}

pub fn diag_status_text(status: &str) -> &str {
    match status {
        DIAG_STATUS_OK => "пароль в порядке",
        DIAG_STATUS_UNKNOWN => "пароль не найден",
        DIAG_STATUS_EXPIRED => "срок пароля истёк",
        DIAG_STATUS_DEACTIVATED => "пароль деактивирован",
        DIAG_STATUS_DEVICE_LIMIT => "лимит устройств",
        DIAG_STATUS_NO_PASSWORD => "без пароля",
        other => other,
    }
}

pub fn human_ago(seconds: i64) -> String {
    if seconds < 60 {
        format!("{seconds} с")
    } else if seconds < 3600 {
        format!("{} мин", seconds / 60)
    } else {
        format!("{} ч", seconds / 3600)
    }
}


use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use chrono::TimeZone;
use crate::obfs::{new_obfs_config, new_obfs_state, unwrap_packet, wrap_packet};
use crate::server_db::{self, Database, PasswordEntry};
use crate::server_runtime;
use crate::wrap_key_store::wrap_key_id;

#[derive(Clone)]
struct DiagEvent { at: SystemTime, elapsed: Instant, listener: String, source: String, text: String }
struct DiagAuthFail {
    listener: String,
    source: String,
    count: usize,
    logged: usize,
    last_elapsed: Instant,
    last_log: Option<Instant>,
}
struct DiagInner {
    key: Option<Vec<u8>>, token: String, ports: HashMap<String, i32>,
    seen: HashMap<String, Instant>, tokens: f64, last_refill: Option<Instant>,
    events: Vec<DiagEvent>, auth_fails: HashMap<String, DiagAuthFail>,
    probes: HashMap<String, usize>, probe_log: Vec<Instant>,
}
impl Default for DiagInner {
    fn default() -> Self {
        Self { key: None, token: String::new(), ports: HashMap::new(), seen: HashMap::new(),
            tokens: DIAG_RATE_BURST, last_refill: None, events: Vec::new(),
            auth_fails: HashMap::new(), probes: HashMap::new(), probe_log: Vec::new() }
    }
}
pub struct DiagState { inner: Mutex<DiagInner> }
impl Default for DiagState { fn default() -> Self { Self { inner: Mutex::new(DiagInner::default()) } } }
static SERVER_DIAG: OnceLock<DiagState> = OnceLock::new();
pub fn server_diag() -> &'static DiagState { SERVER_DIAG.get_or_init(DiagState::default) }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiagProbeReply {
    pub packet: Vec<u8>,
    pub key_kind: String,
    pub status: String,
    pub reply_len: usize,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DiagProbeResult { NotProbe, Consumed, Reply(DiagProbeReply) }

fn elapsed_seconds(later: SystemTime, earlier: SystemTime) -> f64 {
    match later.duration_since(earlier) { Ok(d) => d.as_secs_f64(), Err(e) => -e.duration().as_secs_f64() }
}
fn split_host_port(address: &str) -> Option<(&str, &str)> {
    if let Some(rest) = address.strip_prefix('[') {
        let end = rest.find("]:")?;
        Some((&rest[..end], &rest[end + 2..]))
    } else {
        let (host, port) = address.split_once(':')?;
        if host.contains(':') { return None; }
        Some((host, port))
    }
}
fn source_ip(address: &str) -> String {
    if address.is_empty() { return "?".to_owned(); }
    split_host_port(address).map(|(host, _)| host.to_owned()).unwrap_or_else(|| address.to_owned())
}

impl DiagState {
    pub fn configure(&self, secret: &[u8]) -> Result<(), String> {
        let key = derive_diag_key(secret)?.to_vec();
        let token = diag_token_from_secret(secret);
        let mut state = self.inner.lock().unwrap();
        state.key = Some(key); state.token = token; Ok(())
    }
    pub fn set_port(&self, listener: &str, address: &str) {
        let Some((_, port_text)) = split_host_port(address) else { return; };
        let text = port_text.trim_start();
        let bytes = text.as_bytes();
        let sign = usize::from(matches!(bytes.first(), Some(b'+') | Some(b'-')));
        let digits = bytes[sign..].iter().take_while(|byte| byte.is_ascii_digit()).count();
        if digits == 0 { return; }
        let Ok(port) = text[..sign + digits].parse::<i32>() else { return; };
        if port > 0 { self.inner.lock().unwrap().ports.insert(listener.to_owned(), port); }
    }
    pub fn token(&self) -> String { self.inner.lock().unwrap().token.clone() }
    pub fn port(&self, listener: &str) -> i32 { self.inner.lock().unwrap().ports.get(listener).copied().unwrap_or(0) }
    pub fn diag_key(&self) -> Option<Vec<u8>> { self.inner.lock().unwrap().key.clone() }
    fn ports_copy(&self) -> BTreeMap<String, i32> {
        self.inner.lock().unwrap().ports.iter().map(|(k,v)|(k.clone(),*v)).collect()
    }
    fn add_event_locked(state: &mut DiagInner, event: DiagEvent) {
        state.events.push(event);
        if state.events.len() > DIAG_JOURNAL_EVENTS {
            let remove = state.events.len() - DIAG_JOURNAL_EVENTS;
            state.events.drain(..remove);
        }
    }
    pub fn admit(&self, request: &DiagRequest, now: SystemTime) -> bool {
        let skew = elapsed_seconds(now, UNIX_EPOCH) - request.time as f64;
        if skew > DIAG_CLOCK_SKEW_SECS as f64 || skew < -(DIAG_CLOCK_SKEW_SECS as f64) { return false; }
        let monotonic_now = Instant::now();
        let mut state = self.inner.lock().unwrap();
        if let Some(last) = state.last_refill {
            state.tokens += monotonic_now.saturating_duration_since(last).as_secs_f64() * DIAG_RATE_PER_SEC;
            if state.tokens > DIAG_RATE_BURST { state.tokens = DIAG_RATE_BURST; }
        }
        state.last_refill = Some(monotonic_now);
        if state.tokens < 1.0 || state.seen.contains_key(&request.nonce) { return false; }
        if state.seen.len() >= 8192 {
            state.seen.retain(|_, at| monotonic_now.saturating_duration_since(*at).as_secs_f64() <= 2.0 * DIAG_CLOCK_SKEW_SECS as f64);
            if state.seen.len() >= 8192 { return false; }
        }
        state.seen.insert(request.nonce.clone(), monotonic_now); state.tokens -= 1.0; true
    }
    pub fn note_auth_failure(&self, listener: &str, address: &str) {
        let source = source_ip(address); let now = SystemTime::now(); let monotonic_now = Instant::now(); let key = format!("{listener}|{source}");
        let mut state = self.inner.lock().unwrap();
        let expired = state.auth_fails.get(&key).is_some_and(|f| monotonic_now.saturating_duration_since(f.last_elapsed).as_secs_f64() > DIAG_JOURNAL_WINDOW_SECS as f64);
        if !state.auth_fails.contains_key(&key) || expired {
            state.auth_fails.insert(key.clone(), DiagAuthFail { listener: listener.into(), source: source.clone(), count: 0, logged: 0, last_elapsed: monotonic_now, last_log: None });
        }
        let log_count = {
            let f = state.auth_fails.get_mut(&key).unwrap(); f.count += 1; f.last_elapsed = monotonic_now;
            if f.last_log.is_none_or(|last| monotonic_now.saturating_duration_since(last).as_secs_f64() >= DIAG_LOG_INTERVAL_SECS as f64) {
                let count = f.count - f.logged; f.logged = f.count; f.last_log = Some(monotonic_now); Some(count)
            } else { None }
        };
        let line = if let Some(count) = log_count {
            Self::add_event_locked(&mut state, DiagEvent { at: now, elapsed: monotonic_now, listener: listener.into(), source: source.clone(), text: format!("не расшифровано пакетов: {count}") });
            Some(format!("[DIAG] {} ← {}: {} пакетов не расшифровано ни одним паролем — у клиента неверный или удалённый пароль", listener.to_ascii_uppercase(), source, count))
        } else { None };
        if state.auth_fails.len() > 512 {
            state.auth_fails.retain(|_, f| monotonic_now.saturating_duration_since(f.last_elapsed).as_secs_f64() <= DIAG_JOURNAL_WINDOW_SECS as f64);
        }
        drop(state); if let Some(line) = line { crate::server_log!("{line}"); }
    }
    pub fn note_probe(&self, listener: &str, address: &str, key_kind: &str, status: &str, reply_len: usize) {
        let now = SystemTime::now(); let monotonic_now = Instant::now(); let source = source_ip(address); let mut state = self.inner.lock().unwrap();
        *state.probes.entry(status.into()).or_insert(0) += 1; state.probe_log.push(monotonic_now);
        Self::add_event_locked(&mut state, DiagEvent { at: now, elapsed: monotonic_now, listener: listener.into(), source: source.clone(), text: format!("проба ({key_kind}): {}", diag_status_text(status)) });
        drop(state);
        crate::server_log!("[DIAG] Проба через VK → {} от {} (ключ: {}): {}, ответ {} Б", listener.to_ascii_uppercase(), source, key_kind, diag_status_text(status), reply_len);
    }
    pub fn answer_diag_probe(&self, listener: &str, raw: &[u8], request: &DiagRequest, key: &[u8], password_key_id: &str, address: &str) -> Option<Vec<u8>> {
        self.answer_diag_probe_with_info(listener, raw, request, key, password_key_id, address)
            .map(|reply| reply.packet)
    }
    pub fn answer_diag_probe_with_info(
        &self, listener: &str, raw: &[u8], request: &DiagRequest, key: &[u8],
        password_key_id: &str, address: &str,
    ) -> Option<DiagProbeReply> {
        if !self.admit(request, SystemTime::now()) { return None; }
        let key_kind = if password_key_id.is_empty() { "сервера" } else { "пароля" };
        let pass_id = if password_key_id.is_empty() { request.pass_id.as_str() } else { password_key_id };
        let status = if pass_id.is_empty() { DIAG_STATUS_NO_PASSWORD.to_owned() } else {
            let db = server_runtime::runtime().db.lock().unwrap();
            let password = password_by_key_id_locked(&db, pass_id);
            diag_password_status_locked(&db, &password, &request.device)
        };
        let reply = DiagReply { nonce: request.nonce.clone(), status: status.clone(), listener: listener.into(), proto: DIAG_PROTO_VERSION, ports: Some(self.ports_copy()), pad: String::new() };
        let payload = build_diag_reply(reply, request.reply_size);
        let mut config = new_obfs_config("audio").ok()?;
        if raw.len() > 1 { config.payload_type = raw[1] & 0x7f; if config.payload_type == 96 { config.padding_max = 60; } }
        let mut state = new_obfs_state().ok()?;
        let wrapped = wrap_packet(key, &payload, &config, &mut state).ok()?;
        Some(DiagProbeReply { packet: wrapped, key_kind: key_kind.to_owned(), status, reply_len: payload.len() })
    }
    pub fn try_diag_key(&self, listener: &str, raw: &[u8], address: &str, scratch: &mut [u8]) -> DiagProbeResult {
        let Some(key) = self.diag_key() else { return DiagProbeResult::NotProbe; };
        let Ok(size) = unwrap_packet(&key, raw, scratch) else { return DiagProbeResult::NotProbe; };
        let Some(request) = parse_diag_request(&scratch[..size]) else { return DiagProbeResult::Consumed; };
        match self.answer_diag_probe_with_info(listener, raw, &request, &key, "", address) {
            Some(reply) => DiagProbeResult::Reply(reply), None => DiagProbeResult::Consumed
        }
    }
    pub fn report(&self) -> String {
        let monotonic_now = Instant::now(); let mut state = self.inner.lock().unwrap();
        let mut out = String::from("🩺 *Диагностика подключений* (за 15 мин)\n\n");
        let port = |name: &str| state.ports.get(name).filter(|p| **p > 0).map(|p| p.to_string()).unwrap_or_else(|| "—".into());
        out.push_str(&format!("Порты: DTLS {} · Direct {} · Raw {}\n", port("dtls"), port("direct"), port("raw")));
        out.push_str(if state.key.is_some() { "Ключ диагностики: ✅ (кладётся в новые ссылки)\n" } else { "Ключ диагностики: ❌ не загружен\n" });
        let recent = state.probe_log.iter().filter(|at| monotonic_now.saturating_duration_since(**at).as_secs_f64() <= DIAG_JOURNAL_WINDOW_SECS as f64).count();
        state.probe_log.retain(|at| monotonic_now.saturating_duration_since(*at).as_secs_f64() <= DIAG_JOURNAL_WINDOW_SECS as f64);
        out.push_str(&format!("\n*Пробы клиентов через VK:* {recent}\n"));
        if recent == 0 { out.push_str("_нет — значит, ни один клиент не дошёл до сервера с проверкой_\n"); }
        let mut failures: Vec<&DiagAuthFail> = state.auth_fails.values().filter(|f| monotonic_now.saturating_duration_since(f.last_elapsed).as_secs_f64() <= DIAG_JOURNAL_WINDOW_SECS as f64).collect();
        failures.sort_by(|a,b| b.last_elapsed.cmp(&a.last_elapsed));
        if !failures.is_empty() {
            out.push_str("\n*Не расшифровано (неверный пароль у клиента):*\n");
            for f in failures.iter().take(8) {
                let ago = monotonic_now.saturating_duration_since(f.last_elapsed).as_secs() as i64;
                out.push_str(&format!("• {} ← `{}`: {} шт., {} назад\n", f.listener.to_ascii_uppercase(), f.source, f.count, human_ago(ago)));
            }
        }
        let events: Vec<&DiagEvent> = state.events.iter().filter(|e| monotonic_now.saturating_duration_since(e.elapsed).as_secs_f64() <= DIAG_JOURNAL_WINDOW_SECS as f64).collect();
        if !events.is_empty() {
            out.push_str("\n*Последние события:*\n");
            for e in events.iter().skip(events.len().saturating_sub(10)) {
                let timestamp = e.at.duration_since(UNIX_EPOCH).ok().and_then(|d| chrono::Local.timestamp_opt(d.as_secs() as i64, 0).single()).map(|d| d.format("%H:%M:%S").to_string()).unwrap_or_else(|| "??:??:??".into());
                out.push_str(&format!("`{timestamp}` {} ← `{}`: {}\n", e.listener.to_ascii_uppercase(), e.source, e.text));
            }
        } else if failures.is_empty() {
            out.push_str("\nОт relay VK за это время ничего не приходило.\nЕсли клиент при этом не может подключиться — VK не доставляет трафик до сервера (IP или порт заблокирован), либо порт закрыт файрволом.\n");
        }
        out
    }
}

fn would_bind_device(entry: &PasswordEntry, device_id: &str) -> bool {
    let limit = if entry.max_devices <= 0 { 1 } else { entry.max_devices as usize };
    if entry.device_ids.as_ref().is_some_and(|ids| ids.iter().any(|id| id == device_id)) { return true; }
    let mut bound = entry.device_ids.as_ref().map_or(0, Vec::len);
    if bound == 0 && !entry.device_id.is_empty() {
        if entry.device_id == device_id { return true; }
        if limit == 1 { return false; }
        bound = 1;
    }
    bound < limit
}
fn diag_password_status_locked(db: &Database, password: &str, device_id: &str) -> String {
    if password.is_empty() { return DIAG_STATUS_UNKNOWN.into(); }
    if !db.main_password.is_empty() && password == db.main_password { return DIAG_STATUS_OK.into(); }
    let Some(Some(entry)) = db.passwords.get(password) else { return DIAG_STATUS_UNKNOWN.into(); };
    if entry.is_deactivated { return DIAG_STATUS_DEACTIVATED.into(); }
    if server_db::is_password_expired(Some(entry), server_db::unix_now()) { return DIAG_STATUS_EXPIRED.into(); }
    if !device_id.is_empty() && !would_bind_device(entry, device_id) { return DIAG_STATUS_DEVICE_LIMIT.into(); }
    DIAG_STATUS_OK.into()
}
fn password_by_key_id_locked(db: &Database, id: &str) -> String {
    let id = id.strip_prefix("pass:").unwrap_or(id);
    if id.is_empty() { return String::new(); }
    if !db.main_password.is_empty() && wrap_key_id(&db.main_password) == id { return db.main_password.clone(); }
    db.passwords.keys().find(|password| wrap_key_id(password) == id).cloned().unwrap_or_default()
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn vector_secret() -> Vec<u8> {
        (0u8..32).collect()
    }

    #[test]
    fn diagnostic_key_matches_shared_source_vector() {
        let secret = vector_secret();
        assert_eq!(
            diag_token_from_secret(&secret),
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        );
        assert_eq!(
            hex::encode(derive_diag_key(&secret).unwrap()),
            "0f2aecd3cd0a9fca825b30c36f38e91e2e81e5a8e4abafd8e758c76fb351702e"
        );
    }

    #[test]
    fn diagnostic_secret_persists_across_loads() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "rdtt-diag-secret-{}-{nonce}",
            std::process::id()
        ));
        let first = load_or_create_diag_secret(&directory).unwrap();
        let second = load_or_create_diag_secret(&directory).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.len(), 32);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn read_only_device_check_matches_mutating_bind_decisions() {
        let cases = [
            PasswordEntry { max_devices: 1, ..Default::default() },
            PasswordEntry {
                max_devices: 1,
                device_ids: Some(vec!["a".to_owned()]),
                ..Default::default()
            },
            PasswordEntry {
                max_devices: 2,
                device_ids: Some(vec!["a".to_owned()]),
                ..Default::default()
            },
            PasswordEntry {
                max_devices: 2,
                device_ids: Some(vec!["a".to_owned(), "b".to_owned()]),
                ..Default::default()
            },
            PasswordEntry { max_devices: 1, device_id: "a".to_owned(), ..Default::default() },
            PasswordEntry { max_devices: 2, device_id: "a".to_owned(), ..Default::default() },
            PasswordEntry { max_devices: 0, device_id: "x".to_owned(), ..Default::default() },
        ];

        for (index, entry) in cases.into_iter().enumerate() {
            for device in ["a", "b", "c"] {
                let read_only = entry.clone();
                let mut mutating = entry.clone();
                assert_eq!(
                    would_bind_device(&read_only, device),
                    mutating.can_connect_and_bind(device),
                    "case {index}, device {device}"
                );
                assert_eq!(read_only.device_ids, entry.device_ids);
                assert_eq!(read_only.device_id, entry.device_id);
            }
        }
    }
}


#[cfg(test)]
mod probe_tests {
    use super::*;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn request(nonce: &str, time: i64, reply_size: i64) -> DiagRequest {
        DiagRequest {
            nonce: nonce.to_owned(),
            time,
            reply_size,
            ..DiagRequest::default()
        }
    }

    #[test]
    fn diagnostic_reply_size_is_honored_and_capped() {
        let reply = DiagReply {
            nonce: "00000000000000000000000000000001".to_owned(),
            status: DIAG_STATUS_OK.to_owned(),
            listener: "dtls".to_owned(),
            proto: DIAG_PROTO_VERSION,
            ports: Some(BTreeMap::from([("raw".to_owned(), 56003)])),
            pad: String::new(),
        };
        assert_eq!(build_diag_reply(reply.clone(), 1100).len(), 1100);
        assert_eq!(build_diag_reply(reply, 60_000).len(), DIAG_MAX_REPLY);
    }

    #[test]
    fn diagnostic_admission_rejects_replayed_and_stale_nonces() {
        let state = DiagState::default();
        let now = SystemTime::now();
        let unix_now = now.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        let fresh = request("00000000000000000000000000000040", unix_now, 0);
        assert!(state.admit(&fresh, now));
        assert!(!state.admit(&fresh, now));

        let stale = request(
            "00000000000000000000000000000041",
            unix_now - Duration::from_secs(60 * 60).as_secs() as i64,
            0,
        );
        assert!(!state.admit(&stale, now));
    }
}


#[cfg(test)]
mod server_probe_compatibility_tests {
    use super::*;
    use crate::obfs::unwrap_packet;
    use crate::wrap::derive_wrap_key;
    use crate::wrap_key_store::wrap_key_id;
    use std::sync::Mutex;

    static DATABASE_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn install_test_database() -> Database {
        let now = server_db::unix_now();
        let mut passwords = crate::server_db::GoMap::default();
        passwords.insert(
            "good".to_owned(),
            Some(PasswordEntry {
                max_devices: 1,
                device_ids: Some(vec!["dev-1".to_owned()]),
                ..Default::default()
            }),
        );
        passwords.insert(
            "old".to_owned(),
            Some(PasswordEntry {
                max_devices: 1,
                expires_at: now - 3600,
                ..Default::default()
            }),
        );
        passwords.insert(
            "off".to_owned(),
            Some(PasswordEntry {
                max_devices: 1,
                is_deactivated: true,
                ..Default::default()
            }),
        );
        passwords.insert(
            "full".to_owned(),
            Some(PasswordEntry {
                max_devices: 1,
                device_ids: Some(vec!["someone-else".to_owned()]),
                ..Default::default()
            }),
        );
        passwords.insert(
            "roomy".to_owned(),
            Some(PasswordEntry {
                max_devices: 3,
                device_ids: Some(vec!["x".to_owned()]),
                ..Default::default()
            }),
        );
        let database = Database {
            main_password: "main-pass".to_owned(),
            passwords,
            ..Default::default()
        };
        let mut current = crate::server_runtime::runtime().db.lock().unwrap();
        std::mem::replace(&mut *current, database)
    }

    fn request(index: u8, pass_id: &str, device: &str) -> DiagRequest {
        DiagRequest {
            nonce: format!("{:032x}", index),
            time: server_db::unix_now(),
            pass_id: pass_id.to_owned(),
            device: device.to_owned(),
            ..DiagRequest::default()
        }
    }

    fn unwrap_reply(key: &[u8], wire: &[u8]) -> DiagReply {
        let mut plain = vec![0u8; 2048];
        let size = unwrap_packet(key, wire, &mut plain).unwrap();
        assert!(plain[..size].starts_with(DIAG_REPLY_MAGIC.as_bytes()));
        serde_json::from_slice(&plain[DIAG_REPLY_MAGIC.len()..size]).unwrap()
    }

    #[test]
    fn password_key_probe_returns_diagnostic_status_and_listener_ports() {
        let _guard = DATABASE_TEST_LOCK.lock().unwrap();
        let previous = install_test_database();
        let state = DiagState::default();
        state.configure(&(0u8..32).collect::<Vec<_>>()).unwrap();
        state.set_port("dtls", "0.0.0.0:56000");
        state.set_port("raw", "0.0.0.0:56003");

        let password_key = derive_wrap_key("good").unwrap();
        let key_id = format!("pass:{}", wrap_key_id("good"));
        let reply = state
            .answer_diag_probe(
                "dtls",
                &[0x80, 111],
                &request(1, "", "dev-1"),
                &password_key,
                &key_id,
                "127.0.0.1:40000",
            )
            .unwrap();
        let decoded = unwrap_reply(&password_key, &reply);
        assert_eq!(decoded.status, DIAG_STATUS_OK);
        assert_eq!(decoded.listener, "dtls");
        assert_eq!(decoded.ports.unwrap().get("raw"), Some(&56003));

        *crate::server_runtime::runtime().db.lock().unwrap() = previous;
    }

    #[test]
    fn server_key_probe_matches_all_password_statuses_without_binding_devices() {
        let _guard = DATABASE_TEST_LOCK.lock().unwrap();
        let previous = install_test_database();
        let secret: Vec<u8> = (0u8..32).collect();
        let key = derive_diag_key(&secret).unwrap();
        let state = DiagState::default();
        state.configure(&secret).unwrap();

        let cases = [
            ("good", "dev-1", DIAG_STATUS_OK),
            ("main-pass", "anything", DIAG_STATUS_OK),
            ("typo", "dev-1", DIAG_STATUS_UNKNOWN),
            ("old", "dev-1", DIAG_STATUS_EXPIRED),
            ("off", "dev-1", DIAG_STATUS_DEACTIVATED),
            ("full", "dev-1", DIAG_STATUS_DEVICE_LIMIT),
            ("roomy", "new-device", DIAG_STATUS_OK),
        ];
        for (index, (password, device, expected)) in cases.into_iter().enumerate() {
            let probe = request(index as u8 + 10, &wrap_key_id(password), device);
            let reply = state
                .answer_diag_probe(
                    "dtls",
                    &[0x80, 111],
                    &probe,
                    &key,
                    "",
                    "127.0.0.1:40000",
                )
                .unwrap();
            assert_eq!(unwrap_reply(&key, &reply).status, expected, "{password}");
        }

        let database = crate::server_runtime::runtime().db.lock().unwrap();
        assert_eq!(
            database.passwords["roomy"].as_ref().unwrap().device_ids.as_ref().unwrap().len(),
            1,
            "diagnostic checks must not bind a new device"
        );
        drop(database);
        *crate::server_runtime::runtime().db.lock().unwrap() = previous;
    }
}
