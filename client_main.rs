use crate::creds_teams_store::TurnCredentials;
use crate::vk_anon_disabled::is_vk_anon_disabled_error;
use std::io::BufRead;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Processes one line from the Go client's stdin control channel.
/// Returns true when the caller must stop reading stdin.
pub fn handle_stdin_line(
    raw_line: &str,
    pause_flag: &AtomicI32,
    cancellation: &CancellationToken,
) -> bool {
    let line = raw_line.trim();
    if !line.contains("error:tunnel stopped") {
        eprintln!("[STDIN] {line}");
    }
    match line {
        "PAUSE" => pause_flag.store(1, Ordering::SeqCst),
        "RESUME" => pause_flag.store(0, Ordering::SeqCst),
        "SCREEN_OFF" => crate::liveness::LOW_POWER_MODE.store(true, Ordering::SeqCst),
        "SCREEN_ON" => crate::liveness::LOW_POWER_MODE.store(false, Ordering::SeqCst),
        "STOP" => {
            cancellation.cancel();
            return true;
        }
        _ if line.starts_with("CAPTCHA_RESULT|") => {
            let result = &line["CAPTCHA_RESULT|".len()..];
            crate::captcha_mode::drain_captcha_result();
            crate::captcha_mode::send_captcha_result(result.to_owned());
            eprintln!("[КАПЧА] Ответ из приложения получен");
        }
        _ if line.starts_with("TURN_CREDS|") => {
            if let Err(error) = crate::vk_account::handle_turn_creds_stdin_line(line) {
                eprintln!("{error}");
            }
        }
        _ => {}
    }
    false
}

/// Starts the stdin scanner used by the Go client's main function.
pub fn spawn_stdin_handler(
    pause_flag: Arc<AtomicI32>,
    cancellation: CancellationToken,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            match line {
                Ok(line) => {
                    if handle_stdin_line(&line, pause_flag.as_ref(), &cancellation) {
                        return;
                    }
                }
                Err(error) => {
                    eprintln!("[STDIN] {error}");
                    return;
                }
            }
        }
    })
}

/// Classifies hash-check failures using the same precedence as go_client/main.go.
pub fn classify_hash_check_error(error: Option<&str>) -> (&'static str, String) {
    let Some(error) = error else {
        return ("ok", String::new());
    };
    let message = error.to_owned();
    let lower = message.to_lowercase();

    if is_vk_anon_disabled_error(Some(&message)) {
        return ("auth", "VK отключил анонимный вход: нужен вход через аккаунт VK".to_owned());
    }
    if lower.contains("captcha_required") || lower.contains("captcha_wait_required") {
        return ("captcha", "VK просит капчу".to_owned());
    }
    if lower.contains("call not found")
        || lower.contains("joinconversationbylink")
        || lower.contains("missing turn_server")
        || lower.contains("9000")
        || lower.contains("callunavailable")
    {
        return ("dead", "Звонок не найден или закрыт".to_owned());
    }
    if lower.contains("flood") || lower.contains("rate limit") || lower.contains("error_code:29") {
        return ("limited", "VK временно ограничил запросы".to_owned());
    }
    if lower.contains("timeout")
        || lower.contains("deadline")
        || lower.contains("lookup")
        || lower.contains("network")
    {
        return ("network", "Сетевая ошибка".to_owned());
    }
    ("error", message)
}


/// Executes the Go client's sequential 90-second hash checks.
pub async fn run_hash_checks<F, Fut>(cancellation: &CancellationToken, hashes: &[String], fetch: F)
where
    F: Fn(String, i64) -> Fut,
    Fut: std::future::Future<Output = Result<TurnCredentials, String>>,
{
    eprintln!("[CHECK] Проверка VK-хешей: {}", hashes.len());
    for (index, hash) in hashes.iter().enumerate() {
        if cancellation.is_cancelled() {
            return;
        }
        let number = index + 1;
        println!("HASH_CHECK_START|{number}|{hash}");
        let stream_id = 9000 + index as i64;
        let result = tokio::select! {
            _ = cancellation.cancelled() => return,
            result = tokio::time::timeout(Duration::from_secs(90), fetch(hash.clone(), stream_id)) => result,
        };
        let (status, message) = match result {
            Ok(Ok(credentials)) => ("ok", format!("TURN urls={}", credentials.server_addrs.len())),
            Ok(Err(error)) => classify_hash_check_error(Some(error.as_str())),
            Err(_) => classify_hash_check_error(Some("timeout")),
        };
        println!("HASH_CHECK|{number}|{hash}|{status}|{}", sanitize_hash_check_message(&message));
    }
}

/// Sanitizes the machine-readable HASH_CHECK output.
pub fn sanitize_hash_check_message(message: &str) -> String {
    let message = message.replace('\n', " ").replace('\r', " ").replace('|', "/");
    if message.len() <= 180 {
        return message;
    }
    let mut end = 180;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    message[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_check_classification_preserves_source_precedence() {
        assert_eq!(classify_hash_check_error(None), ("ok", String::new()));
        assert_eq!(
            classify_hash_check_error(Some("captcha_required timeout")),
            ("captcha", "VK просит капчу".to_owned())
        );
        assert_eq!(
            classify_hash_check_error(Some("error_code=29 flood")),
            ("limited", "VK временно ограничил запросы".to_owned())
        );
        assert_eq!(
            classify_hash_check_error(Some("dial network timeout")),
            ("network", "Сетевая ошибка".to_owned())
        );
        assert_eq!(
            classify_hash_check_error(Some("unclassified")),
            ("error", "unclassified".to_owned())
        );
    }

    #[test]
    fn hash_check_output_is_sanitized_and_truncated_on_utf8_boundary() {
        assert_eq!(sanitize_hash_check_message("a|b\nc\rd"), "a/b c d");
        let value = format!("{}я", "a".repeat(179));
        assert_eq!(sanitize_hash_check_message(&value).len(), 179);
    }
}


/// Fetches TURN credentials using the authentication mode selected by the
/// client command line. The returned structure is the shared cache value used
/// by WorkerGroup and RunSession.
pub async fn fetch_turn_credentials(
    cancellation: CancellationToken,
    link: String,
    stream_id: i64,
) -> Result<TurnCredentials, String> {
    use chrono::{Duration as ChronoDuration, Utc};

    let (username, password, server_addrs, expires_at) =
        match crate::vk_account::get_vk_auth_mode().as_str() {
            crate::vk_account::VK_AUTH_MODE_TEAMS => {
                return crate::creds_teams::fetch_teams_credentials(&link, stream_id).await;
            }
            "account" => {
                let account_link = link.clone();
                let result = tokio::task::spawn_blocking(move || {
                    crate::vk_account::fetch_account_vk_creds(&account_link, stream_id)
                })
                .await
                .map_err(|error| format!("VK account credential task: {error}"))??;
                (
                    result.0,
                    result.1,
                    result.2,
                    Utc::now() + ChronoDuration::from_std(crate::vk_account::ACCOUNT_CREDS_LIFETIME)
                        .unwrap_or_else(|_| ChronoDuration::minutes(9)),
                )
            }
            _ => {
                let (username, password, urls) = crate::credentials::fetch_serialized(
                    &cancellation,
                    || async {
                        crate::vk_calls::get_vk_creds_via_vk_calls_path(&link, stream_id)
                            .await
                            .map_err(|error| error.to_string())
                    },
                )
                .await?;
                (
                    username,
                    password,
                    urls,
                    Utc::now() + ChronoDuration::from_std(crate::credentials::CREDENTIAL_LIFETIME)
                        .unwrap_or_else(|_| ChronoDuration::minutes(10)),
                )
            }
        };

    let server_addrs = crate::turn_endpoint::turn_urls_to_addresses(&server_addrs);
    if username.is_empty() || password.is_empty() || server_addrs.is_empty() {
        return Err("VK returned incomplete TURN credentials".to_owned());
    }
    Ok(TurnCredentials {
        username,
        password,
        server_addrs,
        expires_at,
        link,
    })
}

/// Parses the comma/semicolon/whitespace separated VK hash list using the
/// same normalization and de-duplication rules as the Go client.
pub fn parse_hashes(raw: &str) -> Vec<String> {
    crate::group::parse_hashes(raw)
}

/// Returns cached TURN credentials or fetches and stores a fresh set.
pub async fn get_turn_credentials(
    cancellation: CancellationToken,
    link: &str,
    stream_id: i64,
) -> Result<TurnCredentials, String> {
    let fetch_cancellation = cancellation.clone();
    crate::credentials::get_or_refresh_credentials(
        &cancellation,
        stream_id,
        link,
        move |requested_link, requested_stream| {
            let cancellation = fetch_cancellation.clone();
            async move {
                fetch_turn_credentials(cancellation, requested_link, requested_stream).await
            }
        },
    )
    .await
}


/// Performs the same TURN allocation and DTLS handshake used by the Go
/// RunPing path. A completed handshake is the ping round trip.
pub async fn run_ping(
    cancellation: &CancellationToken,
    params: crate::turn_endpoint::TurnParams,
    peer: std::net::SocketAddr,
    link: &str,
    stream_id: i64,
) -> Result<i64, String> {
    use crate::dtls_transport::{DatagramIo, DtlsIo, RawTurnDatagram};
    use std::sync::Arc;
    use std::time::Instant;

    let started = Instant::now();
    let session = crate::turn_session::TurnSession::connect(
        cancellation,
        params.clone(),
        stream_id,
        link,
        0,
        peer,
        None,
        {
            let cancellation = cancellation.clone();
            move |requested_link, requested_stream| {
                let cancellation = cancellation.clone();
                async move {
                    fetch_turn_credentials(cancellation, requested_link, requested_stream).await
                }
            }
        },
    )
    .await
    .map_err(|error| error.to_string())?;

    let result = async {
        let binding_cancel = cancellation.child_token();
        let _binding = session.start_binding_keepalive(binding_cancel.clone());
        let transport = if params.wrap_key.len() == crate::WRAP_KEY_LEN {
            Arc::new(
                session
                    .obfs_direct_conn(params.wrap_key.clone(), &params.obfs_mode, peer)
                    .map_err(|error| error.to_string())?,
            ) as Arc<dyn DatagramIo>
        } else {
            Arc::new(RawTurnDatagram::new(session.relay_arc())) as Arc<dyn DatagramIo>
        };
        let dtls = DtlsIo::connect(
            transport,
            session.relay().local_addr(),
            peer,
            cancellation,
        )
        .await
        .map_err(|error| error.to_string())?;
        dtls.close();
        binding_cancel.cancel();
        Ok::<i64, String>(started.elapsed().as_millis() as i64)
    }
    .await;
    let _ = session.close();
    result
}


#[derive(Clone, Debug)]
pub struct ClientDiagReply {
    pub nonce: String,
    pub status: String,
    pub listener: String,
    pub proto: i32,
    pub ports: Option<std::collections::BTreeMap<String, i32>>,
}

pub const CLIENT_DIAG_LARGE_SIZE: usize = 1100;
pub const CLIENT_DIAG_PROBE_WINDOW: Duration = Duration::from_millis(3500);

/// Decodes the dk= diagnostic token from the server link.
pub fn parse_diag_token(token: &str) -> Result<Option<Vec<u8>>, String> {
    use base64::Engine as _;
    let token = token.trim().trim_end_matches('=');
    if token.is_empty() {
        return Ok(None);
    }
    let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|error| format!("ключ диагностики: {error}"))?;
    if secret.len() != 32 {
        return Err(format!("ключ диагностики: длина {} вместо 32", secret.len()));
    }
    Ok(Some(secret))
}

/// Derives the diagnostic packet key using the server's shared HKDF contract.
pub fn derive_client_diag_key(secret: &[u8]) -> Result<[u8; crate::WRAP_KEY_LEN], String> {
    crate::server_netdiag::derive_diag_key(secret)
}

/// Builds the QWDTT diagnostic request, padded to the requested packet size.
pub fn build_client_diag_request(
    nonce: &str,
    pass_id: &str,
    device: &str,
    size: usize,
    reply_size: usize,
) -> Vec<u8> {
    let request = crate::server_netdiag::DiagRequest {
        nonce: nonce.to_owned(),
        time: chrono::Utc::now().timestamp(),
        pass_id: pass_id.to_owned(),
        device: device.to_owned(),
        reply_size: reply_size as i64,
        pad: String::new(),
    };
    let mut body = serde_json::to_vec(&request).unwrap_or_default();
    let mut output = [crate::server_netdiag::DIAG_REQUEST_MAGIC.as_bytes(), body.as_slice()].concat();
    let needed = size.saturating_sub(output.len() + 9);
    if needed > 0 {
        let padded = crate::server_netdiag::DiagRequest {
            pad: "0".repeat(needed),
            ..request
        };
        body = serde_json::to_vec(&padded).unwrap_or_default();
        output = [crate::server_netdiag::DIAG_REQUEST_MAGIC.as_bytes(), body.as_slice()].concat();
    }
    output
}

/// Parses a diagnostic response and verifies its protocol magic.
pub fn parse_client_diag_reply(plain: &[u8]) -> Option<ClientDiagReply> {
    let magic = crate::server_netdiag::DIAG_REPLY_MAGIC.as_bytes();
    if plain.len() <= magic.len() || !plain.starts_with(magic) {
        return None;
    }
    let reply: crate::server_netdiag::DiagReply =
        serde_json::from_slice(&plain[magic.len()..]).ok()?;
    if reply.nonce.is_empty() {
        return None;
    }
    Some(ClientDiagReply {
        nonce: reply.nonce,
        status: reply.status,
        listener: reply.listener,
        proto: reply.proto,
        ports: reply.ports,
    })
}

/// Parses the supported dtls/direct/raw diagnostic listener ports.
pub fn parse_client_diag_ports(value: &str) -> std::collections::BTreeMap<String, u16> {
    let mut ports = std::collections::BTreeMap::new();
    for item in value.split(',') {
        let Some((name, raw_port)) = item.trim().split_once('=') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        if !matches!(name.as_str(), "dtls" | "direct" | "raw") {
            continue;
        }
        if let Ok(port) = raw_port.trim().parse::<u16>() {
            if port > 0 {
                ports.insert(name, port);
            }
        }
    }
    ports
}

/// Extracts a STUN Binding response transaction ID, including error responses.
pub fn client_stun_response_txid(packet: &[u8]) -> Option<[u8; 12]> {
    if packet.len() < 20 || packet[0] & 0xC0 != 0 {
        return None;
    }
    let kind = u16::from_be_bytes([packet[0], packet[1]]);
    if kind != 0x0101 && kind != 0x0111 {
        return None;
    }
    if u32::from_be_bytes(packet[4..8].try_into().ok()?) != crate::turn_stun::MAGIC_COOKIE {
        return None;
    }
    packet[8..20].try_into().ok()
}


use std::sync::atomic::{AtomicBool, AtomicI64};
use std::time::{SystemTime, UNIX_EPOCH};

static DIAG_CREDS_READY_AT: AtomicI64 = AtomicI64::new(0);
static DIAG_CREDS_FAILED_AT: AtomicI64 = AtomicI64::new(0);
static DIAG_LAST_DOWNLINK: AtomicI64 = AtomicI64::new(0);
static DIAG_RUN_SEQUENCE: AtomicI64 = AtomicI64::new(0);
static DIAG_OUTPUT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

const DIAG_AUTO_AFTER_CREDS: Duration = Duration::from_secs(15);
const DIAG_AUTO_AFTER_CREDS_FAIL: Duration = Duration::from_secs(3);
const DIAG_AUTO_AFTER_DROP: Duration = Duration::from_secs(25);
const DIAG_AUTO_COOLDOWN: Duration = Duration::from_secs(3 * 60);
const DIAG_DOWNLINK_FRESH: Duration = Duration::from_secs(20);

fn diag_unix_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

pub fn mark_diag_credentials_ready() {
    let _ = DIAG_CREDS_READY_AT.compare_exchange(
        0, diag_unix_millis(), Ordering::SeqCst, Ordering::SeqCst,
    );
}

pub fn mark_diag_credentials_failed() {
    let _ = DIAG_CREDS_FAILED_AT.compare_exchange(
        0, diag_unix_millis(), Ordering::SeqCst, Ordering::SeqCst,
    );
}

pub fn tunnel_receiving_recently() -> bool {
    let last = DIAG_LAST_DOWNLINK.load(Ordering::SeqCst);
    last > 0
        && diag_unix_millis().saturating_sub(last)
            < DIAG_DOWNLINK_FRESH.as_millis() as i64
}

fn auto_diag_at_startup(now_ms: i64, ready_ms: i64, failed_ms: i64) -> bool {
    if ready_ms > 0 {
        now_ms.saturating_sub(ready_ms) >= DIAG_AUTO_AFTER_CREDS.as_millis() as i64
    } else {
        failed_ms > 0
            && now_ms.saturating_sub(failed_ms)
                >= DIAG_AUTO_AFTER_CREDS_FAIL.as_millis() as i64
    }
}

#[derive(serde::Serialize)]
pub struct ClientDiagEvent<'a> {
    pub ev: &'a str,
    pub run: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trigger: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<&'a str>,
    #[serde(rename = "sev", skip_serializing_if = "Option::is_none")]
    pub severity: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actions: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub facts: Option<&'a std::collections::BTreeMap<String, String>>,
}

pub fn emit_client_diag(event: &ClientDiagEvent<'_>) {
    if let Ok(payload) = serde_json::to_string(event) {
        let _guard = DIAG_OUTPUT_LOCK.lock().unwrap();
        println!("DIAG|{payload}");
    }
}

pub struct ClientDiagReporter {
    pub run: i64,
}

impl ClientDiagReporter {
    pub fn new(mode: &str, trigger: &str) -> Self {
        let run = diag_unix_millis() * 10
            + DIAG_RUN_SEQUENCE.fetch_add(1, Ordering::SeqCst).rem_euclid(10);
        emit_client_diag(&ClientDiagEvent {
            ev: "start", run, trigger: Some(trigger), mode: Some(mode),
            step: None, title: None, state: None, text: None,
            code: None, severity: None, actions: None, facts: None,
        });
        Self { run }
    }

    pub fn step(&self, id: &str, title: &str, state: &str, message: &str) {
        emit_client_diag(&ClientDiagEvent {
            ev: "step", run: self.run, trigger: None, mode: None,
            step: Some(id), title: Some(title), state: Some(state), text: Some(message),
            code: None, severity: None, actions: None, facts: None,
        });
        if state != "run" {
            let mark = match state {
                "ok" => "✓",
                "fail" => "✗",
                "warn" => "!",
                "skip" => "–",
                _ => "",
            };
            eprintln!("[ДИАГ] {mark} {title}: {message}");
        }
    }

    pub fn finish(
        &self,
        code: &str,
        severity: &str,
        title: &str,
        message: &str,
        actions: &[String],
        facts: &std::collections::BTreeMap<String, String>,
    ) {
        emit_client_diag(&ClientDiagEvent {
            ev: "verdict", run: self.run, trigger: None, mode: None,
            step: None, title: Some(title), state: None, text: Some(message),
            code: Some(code), severity: Some(severity), actions: Some(actions), facts: Some(facts),
        });
        eprintln!("[ДИАГ] Итог: {title}. {message}");
        emit_client_diag(&ClientDiagEvent {
            ev: "end", run: self.run, trigger: None, mode: None,
            step: None, title: None, state: None, text: None,
            code: None, severity: None, actions: None, facts: None,
        });
    }
}

/// Mirrors the Go diagWatchdog scheduling rules. The supplied callback runs
/// one complete diagnostic pass for either the automatic or file trigger.
pub fn spawn_diag_watchdog<F>(
    cancellation: CancellationToken,
    stats: Arc<crate::stats::Stats>,
    pause_flag: Arc<AtomicI32>,
    auto: bool,
    trigger_file: String,
    run_diagnostics: F,
) -> JoinHandle<()>
where
    F: Fn(CancellationToken, String) + Send + Sync + 'static,
{
    let run_diagnostics = Arc::new(run_diagnostics);
    thread::Builder::new()
        .name("diag-watchdog".to_owned())
        .spawn(move || {
            let mut ever_up = false;
            let mut down_since: Option<std::time::Instant> = None;
            let mut last_auto: Option<std::time::Instant> = None;
            let mut startup_done = false;
            let running = Arc::new(AtomicBool::new(false));
            let mut last_down = stats.total_bytes_down.load(Ordering::SeqCst);

            let launch = |trigger: &str| {
                if running.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err() {
                    return;
                }
                let running = Arc::clone(&running);
                let callback = Arc::clone(&run_diagnostics);
                let token = cancellation.clone();
                let trigger = trigger.to_owned();
                let _ = thread::Builder::new()
                    .name("client-diagnostics".to_owned())
                    .spawn(move || {
                        callback(token, trigger);
                        running.store(false, Ordering::SeqCst);
                    });
            };

            while !cancellation.is_cancelled() {
                thread::sleep(Duration::from_secs(1));
                if cancellation.is_cancelled() {
                    return;
                }

                let down = stats.total_bytes_down.load(Ordering::SeqCst);
                if down != last_down {
                    last_down = down;
                    DIAG_LAST_DOWNLINK.store(diag_unix_millis(), Ordering::SeqCst);
                }

                if !trigger_file.is_empty() && std::path::Path::new(&trigger_file).exists() {
                    let _ = std::fs::remove_file(&trigger_file);
                    launch("manual");
                    continue;
                }

                if !auto || pause_flag.load(Ordering::SeqCst) != 0 {
                    down_since = None;
                    continue;
                }

                let now = std::time::Instant::now();
                if stats.active_connections.load(Ordering::SeqCst) > 0 {
                    ever_up = true;
                    startup_done = true;
                    down_since = None;
                    continue;
                }

                if !ever_up {
                    if !startup_done && auto_diag_at_startup(
                        diag_unix_millis(),
                        DIAG_CREDS_READY_AT.load(Ordering::SeqCst),
                        DIAG_CREDS_FAILED_AT.load(Ordering::SeqCst),
                    ) {
                        startup_done = true;
                        last_auto = Some(now);
                        launch("auto");
                    }
                    continue;
                }

                let since = down_since.get_or_insert(now);
                if now.duration_since(*since) >= DIAG_AUTO_AFTER_DROP
                    && last_auto.map_or(true, |last| now.duration_since(last) >= DIAG_AUTO_COOLDOWN)
                {
                    last_auto = Some(now);
                    launch("auto");
                }
            }
        })
        .expect("start diagnostic watchdog")
}


/// Stable password identifier used by the server's diagnostic password lookup.
pub fn client_wrap_key_id(password: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"WDTT-WRAP-ID-v1\0");
    hash.update(password.as_bytes());
    hex::encode(&hash.finalize()[..8])
}

/// Generates the 128-bit hexadecimal nonce used by diagnostic probes.
pub fn new_client_diag_nonce() -> String {
    let mut nonce = [0u8; 16];
    let _ = rand::rngs::OsRng.try_fill_bytes(&mut nonce);
    hex::encode(nonce)
}

/// Creates a STUN Binding request and returns its transaction ID.
pub fn build_client_stun_binding() -> (Vec<u8>, [u8; 12]) {
    let mut transaction_id = [0u8; 12];
    let _ = rand::rngs::OsRng.try_fill_bytes(&mut transaction_id);
    let mut packet = vec![0u8; 20];
    packet[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    packet[2..4].copy_from_slice(&0u16.to_be_bytes());
    packet[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes());
    packet[8..20].copy_from_slice(&transaction_id);
    (packet, transaction_id)
}


#[derive(Clone)]
pub struct ClientDiagKey {
    pub name: String,
    pub key: Vec<u8>,
}

struct ClientDiagProbeResult {
    reply: ClientDiagReply,
    rtt: Duration,
    key: String,
}

struct ClientDiagRelayState {
    waiters: std::collections::HashMap<String, std::sync::mpsc::SyncSender<ClientDiagProbeResult>>,
    stun: std::collections::HashMap<[u8; 12], std::sync::mpsc::SyncSender<()>>,
    sent_at: std::collections::HashMap<String, std::time::Instant>,
    key_of: std::collections::HashMap<String, String>,
}

pub struct ClientDiagRelay {
    client: Arc<crate::turn_client::TurnClient>,
    relay: Arc<crate::turn_client::TurnRelay>,
    state: Arc<std::sync::Mutex<ClientDiagRelayState>>,
    keys: Vec<ClientDiagKey>,
    obfs_mode: String,
}

impl ClientDiagRelay {
    /// Opens an independent TURN allocation for diagnostic traffic.
    pub fn open(
        params: &crate::turn_endpoint::TurnParams,
        credentials: &TurnCredentials,
        peer: std::net::SocketAddr,
        index: isize,
        transport: &str,
        keys: Vec<(String, Vec<u8>)>,
    ) -> Result<Self, String> {
        let mut params = params.clone();
        params.transport = transport.to_owned();
        let (client, relay) = crate::turn_endpoint::allocate_turn_relay(
            &params, credentials, index, peer,
        ).map_err(|error| error.to_string())?;
        let relay = Arc::new(relay);
        let state = Arc::new(std::sync::Mutex::new(ClientDiagRelayState {
            waiters: std::collections::HashMap::new(),
            stun: std::collections::HashMap::new(),
            sent_at: std::collections::HashMap::new(),
            key_of: std::collections::HashMap::new(),
        }));
        let reader_relay = Arc::clone(&relay);
        let reader_state = Arc::clone(&state);
        let reader_keys: Vec<ClientDiagKey> = keys.iter().map(|(name, key)| ClientDiagKey {
            name: name.clone(), key: key.clone(),
        }).collect();
        std::thread::Builder::new()
            .name("client-diag-relay-reader".to_owned())
            .spawn(move || {
                let mut wire = vec![0u8; 2048];
                let mut plain = vec![0u8; 2048];
                loop {
                    let (size, _) = match reader_relay.read_from(&mut wire, Some(Duration::from_millis(200))) {
                        Ok(value) => value,
                        Err(crate::turn_client::TurnError::ReadTimeout) => continue,
                        Err(_) => return,
                    };
                    let packet = &wire[..size];
                    if let Some(id) = client_stun_response_txid(packet) {
                        if let Ok(mut state) = reader_state.lock() {
                            if let Some(sender) = state.stun.remove(&id) {
                                let _ = sender.send(());
                            }
                        }
                        continue;
                    }
                    if !crate::obfs::is_rtp_packet(packet) {
                        continue;
                    }
                    for key in &reader_keys {
                        let Ok(plain_size) = crate::obfs::unwrap_packet(&key.key, packet, &mut plain) else {
                            continue;
                        };
                        let Some(reply) = parse_client_diag_reply(&plain[..plain_size]) else {
                            break;
                        };
                        let sender = {
                            let Ok(mut state) = reader_state.lock() else { break };
                            let sender = state.waiters.remove(&reply.nonce);
                            let sent_at = state.sent_at.remove(&reply.nonce);
                            let key_name = state.key_of.remove(&reply.nonce).unwrap_or_default();
                            sender.map(|sender| (sender, sent_at, key_name))
                        };
                        if let Some((sender, sent_at, key_name)) = sender {
                            let rtt = sent_at.map(|started| started.elapsed()).unwrap_or_default();
                            let _ = sender.send(ClientDiagProbeResult { reply, rtt, key: key_name });
                        }
                        break;
                    }
                }
            })
            .map_err(|error| {
                let _ = relay.close();
                client.close();
                error.to_string()
            })?;
        Ok(Self {
            client,
            relay,
            state,
            keys: reader_keys,
            obfs_mode: params.obfs_mode,
        })
    }

    pub fn close(&self) {
        let _ = self.relay.close();
        self.client.close();
    }

    pub fn probe(
        &self,
        peer: std::net::SocketAddr,
        key: &ClientDiagKey,
        pass_id: &str,
        device: &str,
        request_size: usize,
        reply_size: usize,
    ) -> Option<ClientDiagProbeResult> {
        let nonce = new_client_diag_nonce();
        let payload = build_client_diag_request(
            &nonce, pass_id, device, request_size, reply_size,
        );
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        {
            let mut state = self.state.lock().ok()?;
            state.waiters.insert(nonce.clone(), sender);
            state.sent_at.insert(nonce.clone(), std::time::Instant::now());
            state.key_of.insert(nonce.clone(), key.name.clone());
        }
        let cleanup_state = Arc::clone(&self.state);
        let cleanup_nonce = nonce.clone();
        let cleanup = move || {
            if let Ok(mut state) = cleanup_state.lock() {
                state.waiters.remove(&cleanup_nonce);
                state.sent_at.remove(&cleanup_nonce);
                state.key_of.remove(&cleanup_nonce);
            }
        };

        let config = match crate::obfs::new_obfs_config(&self.obfs_mode) {
            Ok(config) => config,
            Err(_) => { cleanup(); return None; }
        };
        let mut obfs_state = match crate::obfs::new_obfs_state() {
            Ok(state) => state,
            Err(_) => { cleanup(); return None; }
        };
        let started = std::time::Instant::now();
        let retransmits = [
            Duration::ZERO,
            Duration::from_millis(700),
            Duration::from_millis(1700),
        ];
        for offset in retransmits {
            if let Some(result) = receiver.try_iter().next() {
                cleanup();
                return Some(result);
            }
            let wait_until = started + offset;
            if let Some(wait) = wait_until.checked_duration_since(std::time::Instant::now()) {
                match receiver.recv_timeout(wait) {
                    Ok(result) => { cleanup(); return Some(result); }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => { cleanup(); return None; }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                }
            }
            let wrapped = match crate::obfs::wrap_packet(&key.key, &payload, &config, &mut obfs_state) {
                Ok(packet) => packet,
                Err(_) => { cleanup(); return None; }
            };
            let _ = self.relay.write_to(&wrapped, peer);
        }
        let result = receiver.recv_timeout(CLIENT_DIAG_PROBE_WINDOW.saturating_sub(started.elapsed())).ok();
        cleanup();
        result
    }

    pub fn probe_any_key(
        &self,
        peer: std::net::SocketAddr,
        pass_id: &str,
        device: &str,
        request_size: usize,
        reply_size: usize,
    ) -> Option<ClientDiagProbeResult> {
        for (index, key) in self.keys.iter().enumerate() {
            if index > 0 {
                std::thread::sleep(Duration::from_millis(220));
            }
            if let Some(result) = self.probe(peer, key, pass_id, device, request_size, reply_size) {
                return Some(result);
            }
        }
        None
    }

    pub fn stun_check(&self, addresses: &[std::net::SocketAddr]) -> Option<String> {
        let (sender, receiver) = std::sync::mpsc::channel();
        for address in addresses {
            let (packet, id) = build_client_stun_binding();
            let (stun_sender, stun_receiver) = std::sync::mpsc::sync_channel(1);
            if let Ok(mut state) = self.state.lock() {
                state.stun.insert(id, stun_sender);
            }
            let relay = Arc::clone(&self.relay);
            let sender = sender.clone();
            let address = *address;
            std::thread::spawn(move || {
                for _ in 0..3 {
                    let _ = relay.write_to(&packet, address);
                    match stun_receiver.recv_timeout(Duration::from_millis(800)) {
                        Ok(()) => { let _ = sender.send(address.to_string()); return; }
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    }
                }
            });
        }
        receiver.recv_timeout(Duration::from_secs(3)).ok()
    }
}
