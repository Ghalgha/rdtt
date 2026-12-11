use crate::creds_teams_store::TurnCredentials;
use crate::vk_anon_disabled::is_vk_anon_disabled_error;
use std::io::BufRead;
use rand::RngCore;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;
static LEGACY_CAPTCHA_RESULT_CHAN: std::sync::OnceLock<(std::sync::mpsc::SyncSender<String>, std::sync::Mutex<std::sync::mpsc::Receiver<String>>)> = std::sync::OnceLock::new();
fn legacy_captcha_result_channel() -> &'static (std::sync::mpsc::SyncSender<String>, std::sync::Mutex<std::sync::mpsc::Receiver<String>>) {
    LEGACY_CAPTCHA_RESULT_CHAN.get_or_init(|| { let (sender, receiver) = std::sync::mpsc::sync_channel(1); (sender, std::sync::Mutex::new(receiver)) })
}
fn drain_legacy_captcha_result() {
    let receiver = &legacy_captcha_result_channel().1;
    while receiver.lock().unwrap().try_recv().is_ok() {}
}
fn recv_legacy_captcha_result_timeout(timeout: Duration) -> Result<String, std::sync::mpsc::RecvTimeoutError> {
    legacy_captcha_result_channel().1.lock().unwrap().recv_timeout(timeout)
}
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
            drain_legacy_captcha_result();
            let _ = legacy_captcha_result_channel().0.send(result.to_owned());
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
        const MAX_SCAN_TOKEN_SIZE: usize = 64 * 1024;
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        let mut bytes = Vec::new();
        loop {
            bytes.clear();
            match reader.read_until(b'\n', &mut bytes) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            if bytes.last() == Some(&b'\n') {
                bytes.pop();
                if bytes.last() == Some(&b'\r') {
                    bytes.pop();
                }
            }
            if bytes.len() > MAX_SCAN_TOKEN_SIZE {
                return;
            }
            let Ok(line) = String::from_utf8(std::mem::take(&mut bytes)) else {
                return;
            };
            if handle_stdin_line(&line, pause_flag.as_ref(), &cancellation) {
                return;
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
        let number = index + 1;
        println!("HASH_CHECK_START|{number}|{hash}");
        let stream_id = 9000 + index as i64;
        let result = tokio::select! {
            _ = cancellation.cancelled() => Ok(Err("context canceled".to_owned())),
            result = tokio::time::timeout(Duration::from_secs(90), fetch(hash.clone(), stream_id)) => result,
        };
        let (status, message) = match result {
            Ok(Ok(credentials)) => ("ok", format!("TURN urls={}", credentials.server_addrs.len())),
            Ok(Err(error)) => classify_hash_check_error(Some(error.as_str())),
            Err(_) => classify_hash_check_error(Some("timeout")),
        };
        let prefix = format!("HASH_CHECK|{number}|{hash}|{status}|");
        let sanitized = sanitize_hash_check_message(&message);
        let mut stdout = std::io::stdout().lock();
        let _ = std::io::Write::write_all(&mut stdout, prefix.as_bytes());
        let _ = std::io::Write::write_all(&mut stdout, &sanitized);
        let _ = std::io::Write::write_all(&mut stdout, b"\n");
    }
}

/// Sanitizes the machine-readable HASH_CHECK output.
pub fn sanitize_hash_check_message(message: &str) -> Vec<u8> {
    let mut sanitized = message.replace('\n', " ").replace('\r', " ").replace('|', "/").into_bytes();
    sanitized.truncate(180);
    sanitized
}

#[cfg(test)]
mod tests {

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
                return crate::creds_teams::fetch_teams_credentials(
                    cancellation, &link, stream_id,
                ).await;
            }
            "account" => {
                let account_link = link.clone();
                let account_cancellation = cancellation.clone();
                let result = crate::credentials::fetch_serialized(
                    &cancellation,
                    || async move {
                        crate::vk_account::fetch_account_vk_creds(
                            &account_cancellation,
                            &account_link,
                            stream_id,
                        )
                        .await
                    },
                )
                .await?;
                (
                    result.0,
                    result.1,
                    result.2,
                    Utc::now() + ChronoDuration::from_std(crate::vk_account::ACCOUNT_CREDS_LIFETIME)
                        .unwrap_or_else(|_| ChronoDuration::minutes(9)),
                )
            }
            _ => {
                let fetched = crate::credentials::fetch_serialized(
                    &cancellation,
                    || async {
                        vk_legacy_auth::fetch_anonymous_credentials(
                            cancellation.clone(), &link, stream_id,
                        ).await
                    },
                )
                .await;
                if let Err(error) = &fetched {
                    if crate::vk_account::get_vk_auth_mode() != "account"
                        && is_vk_anon_disabled_error(Some(error))
                    {
                        crate::vk_anon_disabled::announce_vk_anon_disabled();
                    }
                }
                let (username, password, urls) = fetched?;
                (
                    username,
                    password,
                    urls,
                    Utc::now() + ChronoDuration::from_std(
                        crate::credentials::CREDENTIAL_LIFETIME - crate::credentials::CACHE_SAFETY_MARGIN,
                    )
                    .unwrap_or_else(|_| ChronoDuration::minutes(9)),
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
        let dtls = DtlsIo::connect_ping(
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
    turn_addr: String,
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
        Self::open_with_cancellation(
            params, credentials, peer, index, transport, keys, CancellationToken::new(),
        )
    }

    pub fn open_with_cancellation(
        params: &crate::turn_endpoint::TurnParams,
        credentials: &TurnCredentials,
        peer: std::net::SocketAddr,
        index: isize,
        transport: &str,
        keys: Vec<(String, Vec<u8>)>,
        cancellation: CancellationToken,
    ) -> Result<Self, String> {
        let mut params = params.clone();
        params.transport = transport.to_owned();
        let turn_target = crate::turn_endpoint::select_turn_target(&params, &credentials.server_addrs, index)
            .map_err(|error| error.to_string())?;
        let (client, relay) = crate::turn_endpoint::allocate_turn_relay_with_timeouts(
            &params, credentials, index, peer, &cancellation,
            Duration::from_secs(8), Duration::from_secs(10),
        ).map_err(|error| error.to_string())?;
        if cancellation.is_cancelled() {
            let _ = relay.close();
            client.close();
            return Err("context canceled".into());
        }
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
        let thread_keys = reader_keys.clone();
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
                    for key in &thread_keys {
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
            turn_addr: turn_target.addr,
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
        self.probe_inner(peer, key, pass_id, device, request_size, reply_size, None, &CancellationToken::new())
    }

    fn probe_inner(
        &self,
        peer: std::net::SocketAddr,
        key: &ClientDiagKey,
        pass_id: &str,
        device: &str,
        request_size: usize,
        reply_size: usize,
        cancelled: Option<&AtomicBool>,
        cancellation: &CancellationToken,
    ) -> Option<ClientDiagProbeResult> {
        let is_cancelled = || {
            cancellation.is_cancelled()
                || cancelled.is_some_and(|flag| flag.load(Ordering::Acquire))
        };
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
            let send_at = started + offset;
            while std::time::Instant::now() < send_at {
                if is_cancelled() {
                    cleanup();
                    return None;
                }
                let wait = send_at.saturating_duration_since(std::time::Instant::now())
                    .min(Duration::from_millis(50));
                match receiver.recv_timeout(wait) {
                    Ok(result) => { cleanup(); return Some(result); }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => { cleanup(); return None; }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                }
            }
            if is_cancelled() {
                cleanup();
                return None;
            }
            let wrapped = match crate::obfs::wrap_packet(&key.key, &payload, &config, &mut obfs_state) {
                Ok(packet) => packet,
                Err(_) => { cleanup(); return None; }
            };
            let _ = self.relay.write_to(&wrapped, peer);
        }

        let deadline = started + CLIENT_DIAG_PROBE_WINDOW;
        loop {
            if is_cancelled() {
                cleanup();
                return None;
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                cleanup();
                return None;
            }
            match receiver.recv_timeout(remaining.min(Duration::from_millis(50))) {
                Ok(result) => { cleanup(); return Some(result); }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => { cleanup(); return None; }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    }

    pub fn probe_any_key(
        self: &Arc<Self>,
        peer: std::net::SocketAddr,
        pass_id: &str,
        device: &str,
        request_size: usize,
        reply_size: usize,
        cancellation: CancellationToken,
    ) -> Option<ClientDiagProbeResult> {
        let (sender, receiver) = std::sync::mpsc::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        for (index, key) in self.keys.iter().cloned().enumerate() {
            let relay = Arc::clone(self);
            let sender = sender.clone();
            let cancelled = Arc::clone(&cancelled);
            let cancellation = cancellation.clone();
            let pass_id = pass_id.to_owned();
            let device = device.to_owned();
            std::thread::spawn(move || {
                let delay = Duration::from_millis(index as u64 * 220);
                let delay_started = std::time::Instant::now();
                while delay_started.elapsed() < delay {
                    if cancellation.is_cancelled() || cancelled.load(Ordering::Acquire) {
                        let _ = sender.send(None);
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(10).min(delay.saturating_sub(delay_started.elapsed())));
                }
                if cancellation.is_cancelled() || cancelled.load(Ordering::Acquire) {
                    let _ = sender.send(None);
                    return;
                }
                let result = relay.probe_inner(
                    peer, &key, &pass_id, &device, request_size, reply_size,
                    Some(cancelled.as_ref()), &cancellation,
                );
                if result.is_some() {
                    cancelled.store(true, Ordering::Release);
                }
                let _ = sender.send(result);
            });
        }
        drop(sender);
        for _ in 0..self.keys.len() {
            loop {
                if cancellation.is_cancelled() {
                    cancelled.store(true, Ordering::Release);
                    return None;
                }
                match receiver.recv_timeout(Duration::from_millis(50)) {
                    Ok(Some(result)) => {
                        cancelled.store(true, Ordering::Release);
                        return Some(result);
                    }
                    Ok(None) => break,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return None,
                }
            }
        }
        None
    }

    pub fn stun_check(&self, addresses: &[std::net::SocketAddr]) -> Option<String> {
        let cancellation = CancellationToken::new();
        self.stun_check_with_cancellation(
            addresses, &cancellation, std::time::Instant::now() + Duration::from_secs(3),
        )
    }

    pub fn stun_check_with_cancellation(
        &self,
        addresses: &[std::net::SocketAddr],
        cancellation: &CancellationToken,
        deadline: std::time::Instant,
    ) -> Option<String> {
        if addresses.is_empty() || cancellation.is_cancelled() || std::time::Instant::now() >= deadline {
            return None;
        }
        let (sender, receiver) = std::sync::mpsc::channel();
        let mut transaction_ids = Vec::with_capacity(addresses.len());
        for address in addresses {
            if cancellation.is_cancelled() || std::time::Instant::now() >= deadline {
                break;
            }
            let (packet, id) = build_client_stun_binding();
            let (stun_sender, stun_receiver) = std::sync::mpsc::sync_channel(1);
            if let Ok(mut state) = self.state.lock() {
                state.stun.insert(id, stun_sender);
            }
            transaction_ids.push(id);
            let relay = Arc::clone(&self.relay);
            let sender = sender.clone();
            let address = *address;
            let cancellation = cancellation.clone();
            std::thread::spawn(move || {
                for _ in 0..3 {
                    if cancellation.is_cancelled() || std::time::Instant::now() >= deadline {
                        return;
                    }
                    let _ = relay.write_to(&packet, address);
                    let retry_deadline = (std::time::Instant::now() + Duration::from_millis(800)).min(deadline);
                    loop {
                        if cancellation.is_cancelled() || std::time::Instant::now() >= retry_deadline {
                            break;
                        }
                        let remaining = retry_deadline.saturating_duration_since(std::time::Instant::now());
                        match stun_receiver.recv_timeout(remaining.min(Duration::from_millis(50))) {
                            Ok(()) => { let _ = sender.send(address.to_string()); return; }
                            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        }
                    }
                }
            });
        }
        drop(sender);
        let result = loop {
            if cancellation.is_cancelled() || std::time::Instant::now() >= deadline {
                break None;
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            match receiver.recv_timeout(remaining.min(Duration::from_millis(50))) {
                Ok(address) => break Some(address),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break None,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            }
        };
        if let Ok(mut state) = self.state.lock() {
            for id in transaction_ids {
                state.stun.remove(&id);
            }
        }
        result
    }
}


#[derive(Clone, Debug)]
pub struct ClientDiagVerdict {
    pub code: String,
    pub severity: String,
    pub title: String,
    pub text: String,
    pub actions: Vec<String>,
    pub facts: std::collections::BTreeMap<String, String>,
}

fn client_diag_with_fact(
    facts: &std::collections::BTreeMap<String, String>,
    key: &str,
    value: impl Into<String>,
) -> std::collections::BTreeMap<String, String> {
    let mut result = facts.clone();
    result.insert(key.to_owned(), value.into());
    result
}

fn client_diag_password_verdict(
    status: &str,
    facts: &std::collections::BTreeMap<String, String>,
) -> Option<ClientDiagVerdict> {
    let (code, title, text) = match status {
        "ok" | "" | "no_password" => return None,
        "unknown" => ("password_unknown", "Пароль не найден на сервере", "Сервер доступен, но такого пароля на нём нет: опечатка, пароль удалён или ссылка от другого сервера. Попросите у администратора новую ссылку."),
        "expired" => ("password_expired", "Срок действия пароля истёк", "Сервер доступен, но срок действия пароля закончился. Продлите доступ у администратора."),
        "deactivated" => ("password_deactivated", "Пароль отключён", "Сервер доступен, но администратор отключил этот пароль."),
        "device_limit" => ("device_limit", "Достигнут лимит устройств", "Пароль действует, но к нему уже привязано максимальное число устройств. Отвяжите старое устройство или попросите увеличить лимит."),
        _ => return None,
    };
    Some(ClientDiagVerdict {
        code: code.to_owned(), severity: "error".to_owned(), title: title.to_owned(),
        text: text.to_owned(), actions: Vec::new(), facts: facts.clone(),
    })
}

fn client_diag_short_error(error: &str) -> String {
    if error.len() > 140 {
        format!("{}…", String::from_utf8_lossy(&error.as_bytes()[..140]))
    } else {
        error.to_owned()
    }
}

fn client_diag_listener_title(name: &str) -> &str {
    match name {
        "dtls" => "WG (DTLS)",
        "direct" => "Direct",
        "raw" => "Raw",
        _ => name,
    }
}

fn client_diag_other_transport(transport: &str) -> &'static str {
    if crate::turn_endpoint::normalize_turn_transport(transport) == crate::turn_endpoint::TURN_TRANSPORT_TCP {
        crate::turn_endpoint::TURN_TRANSPORT_UDP
    } else {
        crate::turn_endpoint::TURN_TRANSPORT_TCP
    }
}

fn client_diag_is_quota(error: &str) -> bool {
    error.contains("Quota") || error.contains("486")
}

fn client_diag_raw_matches(
    reply: &ClientDiagReply,
    ports: &std::collections::BTreeMap<String, u16>,
) -> bool {
    reply.ports.as_ref()
        .and_then(|values| values.get("raw"))
        .is_some_and(|port| *port > 0 && ports.get("raw").is_some_and(|configured| i32::from(*configured) == *port))
}

fn client_diag_finish(
    reporter: &ClientDiagReporter,
    mut verdict: ClientDiagVerdict,
    trigger: &str,
) -> ClientDiagVerdict {
    if trigger == "auto" && verdict.code == "path_ok" {
        verdict.severity = "warn".to_owned();
        verdict.title = "Сервер доступен, туннель не поднялся".to_owned();
        verdict.text = "VK пропускает трафик, сервер отвечает, пароль действует. Скорее всего, сбой временный — переподключитесь. Если повторяется, попробуйте режим Raw.".to_owned();
    }
    reporter.finish(
        &verdict.code, &verdict.severity, &verdict.title, &verdict.text,
        &verdict.actions, &verdict.facts,
    );
    verdict
}

fn client_diag_verdict(
    code: &str, severity: &str, title: &str, text: &str,
    actions: Vec<String>, facts: std::collections::BTreeMap<String, String>,
) -> ClientDiagVerdict {
    ClientDiagVerdict {
        code: code.to_owned(), severity: severity.to_owned(), title: title.to_owned(),
        text: text.to_owned(), actions, facts,
    }
}

/// Runs the Go client's TURN, server-port, password, MTU, STUN and alternate
/// TURN diagnostics. The caller supplies the same connection parameters used
/// by the active client session.
async fn run_client_diagnostics_with_credentials(
    cancellation: &CancellationToken,
    params: crate::turn_endpoint::TurnParams,
    peer: std::net::SocketAddr,
    link: &str,
    stream_id: i64,
    password: &str,
    diag_secret: Option<Vec<u8>>,
    device_id: &str,
    ports: std::collections::BTreeMap<String, u16>,
    trigger: &str,
    tunnel_receiving: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    credentials_future: impl std::future::Future<Output = Result<TurnCredentials, String>>,
    stun_hosts: &[String],
    legacy_ping_override: Option<Arc<dyn Fn() -> Option<i64> + Send + Sync>>,
) -> ClientDiagVerdict {
    use std::collections::BTreeMap;
    use std::net::SocketAddr;
    use std::time::Instant;

    let listener = if params.raw_mode { "raw" } else if params.no_dtls { "direct" } else { "dtls" };
    let reporter = ClientDiagReporter::new(listener, trigger);
    let mut facts = BTreeMap::new();
    facts.insert("mode".to_owned(), listener.to_owned());
    facts.insert("server".to_owned(), peer.to_string());
    facts.insert("dk".to_owned(), (diag_secret.as_ref().is_some_and(|key| key.len() == 32)).to_string());

    let pass_key = match crate::wrap::derive_wrap_key(password) {
        Ok(key) => key.to_vec(),
        Err(_) => {
            let verdict = client_diag_verdict(
                "config", "error", "Не задан пароль подключения",
                "Без пароля проверить сервер нельзя. Укажите пароль в «Секретах».",
                Vec::new(), facts,
            );
            return client_diag_finish(&reporter, verdict, trigger);
        }
    };
    let mut keys = vec![ClientDiagKey { name: "pass".to_owned(), key: pass_key }];
    if let Some(secret) = diag_secret.as_deref().filter(|secret| secret.len() == 32) {
        match derive_client_diag_key(secret) {
            Ok(key) => keys.push(ClientDiagKey { name: "diag".to_owned(), key: key.to_vec() }),
            Err(error) => {
                let verdict = client_diag_verdict(
                    "config", "error", "Не удалось подготовить диагностику",
                    &error, Vec::new(), facts,
                );
                return client_diag_finish(&reporter, verdict, trigger);
            }
        }
    }

    reporter.step("turn", "TURN-сервер VK", "run", "Получаем relay…");
    let mut credentials = match credentials_future.await {
        Ok(credentials) => credentials,
        Err(error) => {
            let short = client_diag_short_error(&error);
            let (code, title, text) = if crate::vk_account::get_vk_auth_mode() == crate::vk_account::VK_AUTH_MODE_TEAMS {
                ("vk_creds", "VK Teams не выдал доступ к TURN",
                 "Приложение не смогло само создать звонок. Проверьте интернет и DNS и повторите через минуту. Если не проходит, в настройках туннеля переключитесь на «Ссылки VK».")
            } else if crate::vk_anon_disabled::is_vk_anon_disabled_error(Some(&error)) {
                ("vk_anon_disabled", "VK отключил анонимный вход",
                 "Ссылка рабочая, но VK больше не пускает в звонки без аккаунта. Включите «Вход через аккаунт VK» в настройках туннеля и войдите в VK.")
            } else if error.contains("kind=call_unavailable") || error.contains("CallUnavailableError") {
                ("vk_call_invalid", "Ссылка на звонок VK не работает",
                 "VK отвечает, что звонка нет или ссылка недействительна: звонок завершён или хеш устарел. Обновите VK-хеши или возьмите новую ссылку у администратора.")
            } else {
                ("vk_creds", "VK не выдал доступ к TURN",
                 "Не удалось получить TURN-креды по ссылке на звонок. Проверьте VK-хеши (вкладка «Хеши») или решите капчу и подключитесь снова.")
            };
            reporter.step("turn", "TURN-сервер VK", "fail", &format!("{title}: {short}"));
            let verdict = client_diag_verdict(
                code, "error", title, text, Vec::new(),
                client_diag_with_fact(&facts, "error", short),
            );
            return client_diag_finish(&reporter, verdict, trigger);
        }
    };

    let transport = crate::turn_endpoint::normalize_turn_transport(&params.transport).to_owned();
    let turn_started = Instant::now();
    let open = |credentials: TurnCredentials, params: crate::turn_endpoint::TurnParams,
                peer: SocketAddr, keys: Vec<ClientDiagKey>, transport: String,
                cancellation: CancellationToken| async move {
        match tokio::task::spawn_blocking(move || ClientDiagRelay::open_with_cancellation(
            &params, &credentials, peer, 0, &transport,
            keys.into_iter().map(|key| (key.name, key.key)).collect(),
            cancellation,
        )).await {
            Ok(result) => result,
            Err(error) => Err(error.to_string()),
        }
    };

    let mut relay_result = open(credentials.clone(), params.clone(), peer, keys.clone(), transport.clone(), cancellation.clone()).await;
    for _ in 0..2 {
        let Err(error) = &relay_result else { break };
        if !client_diag_is_quota(error) { break; }
        tokio::select! {
            _ = cancellation.cancelled() => {
                let verdict = client_diag_verdict("cancelled", "warn", "Проверка прервана", "", Vec::new(), facts);
                return client_diag_finish(&reporter, verdict, trigger);
            }
            _ = tokio::time::sleep(Duration::from_millis(1500)) => {}
        }
        crate::credentials::invalidate(990);
        if let Ok(fresh) = get_turn_credentials(cancellation.clone(), link, 990).await {
            credentials = fresh;
        }
        relay_result = open(credentials.clone(), params.clone(), peer, keys.clone(), transport.clone(), cancellation.clone()).await;
    }

    if cancellation.is_cancelled() {
        let verdict = client_diag_verdict("cancelled", "warn", "Проверка прервана", "", Vec::new(), facts);
        return client_diag_finish(&reporter, verdict, trigger);
    }
    let relay = match relay_result {
        Ok(relay) => relay,
        Err(first_error) => {
            let alternate = client_diag_other_transport(&transport).to_owned();
            reporter.step("turn", "TURN-сервер VK", "run", &format!("{} не прошёл, пробуем {}…", transport.to_uppercase(), alternate.to_uppercase()));
            match open(credentials.clone(), params.clone(), peer, keys.clone(), alternate.clone(), cancellation.clone()).await {
                Ok(alt_relay) => {
                    alt_relay.close();
                    reporter.step("turn", "TURN-сервер VK", "warn", &format!("{} до VK не проходит, {} работает", transport.to_uppercase(), alternate.to_uppercase()));
                    let verdict = client_diag_verdict(
                        "turn_transport", "warn",
                        &format!("{} до VK не проходит", transport.to_uppercase()),
                        &format!("Сеть не пропускает {} до TURN-серверов VK, а {} проходит. Переключите транспорт TURN на {}.", transport.to_uppercase(), alternate.to_uppercase(), alternate.to_uppercase()),
                        vec![format!("switch_{alternate}")],
                        client_diag_with_fact(&facts, "error", client_diag_short_error(&first_error)),
                    );
                    return client_diag_finish(&reporter, verdict, trigger);
                }
                Err(_) => {}
            }
            if cancellation.is_cancelled() {
                let verdict = client_diag_verdict("cancelled", "warn", "Проверка прервана", "", Vec::new(), facts);
                return client_diag_finish(&reporter, verdict, trigger);
            }
            reporter.step("turn", "TURN-сервер VK", "fail", &format!("relay не выдан: {}", client_diag_short_error(&first_error)));
            let quota = client_diag_is_quota(&first_error);
            let verdict = if quota {
                client_diag_verdict("turn_quota", "warn", "Квота TURN VK исчерпана",
                    "VK временно не выдаёт новые relay на эти креды. Уменьшите число потоков или подождите пару минут.",
                    Vec::new(), client_diag_with_fact(&facts, "error", client_diag_short_error(&first_error)))
            } else {
                client_diag_verdict("turn_unreachable", "error", "TURN-серверы VK недоступны",
                    "Ни по UDP, ни по TCP не удалось получить relay VK. Проверьте интернет или смените сеть (Wi-Fi ↔ мобильная).",
                    Vec::new(), client_diag_with_fact(&facts, "error", client_diag_short_error(&first_error)))
            };
            return client_diag_finish(&reporter, verdict, trigger);
        }
    };
    facts.insert("turn".to_owned(), relay.turn_addr.clone());
    facts.insert("transport".to_owned(), transport.clone());
    reporter.step("turn", "TURN-сервер VK", "ok", &format!("relay {} ({}), {} мс", relay.turn_addr, transport.to_uppercase(), turn_started.elapsed().as_millis()));

    let pass_id = client_wrap_key_id(password);
    let target_name = client_diag_listener_title(listener);
    reporter.step("server", "Ответ сервера через VK", "run", &format!("Проба на {target_name}, порт {}…", peer.port()));
    let relay = Arc::new(relay);
    let main_relay = Arc::clone(&relay);
    let main_peer = peer;
    let main_pass = pass_id.clone();
    let main_device = device_id.to_owned();
    let main_cancellation = cancellation.clone();
    let main_task = tokio::task::spawn_blocking(move || main_relay.probe_any_key(main_peer, &main_pass, &main_device, 0, 0, main_cancellation));

    let mut other_listeners: Vec<(String, u16)> = ports.iter()
        .filter(|(_, port)| **port != peer.port())
        .map(|(name, port)| (name.clone(), *port))
        .collect();
    other_listeners.sort_by_key(|(_, port)| *port);
    let mut other_tasks = Vec::new();
    for (name, port) in &other_listeners {
        let relay = Arc::clone(&relay);
        let port = *port;
        let target = SocketAddr::new(peer.ip(), port);
        let pass = pass_id.clone();
        let device = device_id.to_owned();
        let name = name.clone();
        let probe_cancellation = cancellation.clone();
        other_tasks.push(tokio::task::spawn_blocking(move || {
            (name, port, relay.probe_any_key(target, &pass, &device, 0, 0, probe_cancellation))
        }));
    }

    let main = main_task.await.ok().flatten();
    if let Some(main) = main {
        reporter.step("server", "Ответ сервера через VK", "ok", &format!("{target_name}, порт {} ответил за {} мс", peer.port(), main.rtt.as_millis()));
        facts.insert("rtt_ms".to_owned(), main.rtt.as_millis().to_string());
        facts.insert("reply_key".to_owned(), main.key.clone());
        if let Some(verdict) = client_diag_password_verdict(&main.reply.status, &facts) {
            reporter.step("password", "Пароль и устройство", "fail", &verdict.title);
            relay.close();
            return client_diag_finish(&reporter, verdict, trigger);
        }
        reporter.step("password", "Пароль и устройство", "ok",
            if main.key == "pass" { "пароль верный, сервер его принял" } else { "пароль действует" });

        reporter.step("mtu", "Крупные пакеты", "run", "Проверяем пакеты по 1100 байт…");
        let up_relay = Arc::clone(&relay);
        let up_peer = peer;
        let up_pass = pass_id.clone();
        let up_device = device_id.to_owned();
        let up_cancellation = cancellation.clone();
        let up_task = tokio::task::spawn_blocking(move || up_relay.probe_any_key(up_peer, &up_pass, &up_device, CLIENT_DIAG_LARGE_SIZE, 0, up_cancellation));
        tokio::time::sleep(Duration::from_millis((keys.len() as u64) * 220)).await;
        let down_relay = Arc::clone(&relay);
        let down_peer = peer;
        let down_pass = pass_id.clone();
        let down_device = device_id.to_owned();
        let down_cancellation = cancellation.clone();
        let down_task = tokio::task::spawn_blocking(move || down_relay.probe_any_key(down_peer, &down_pass, &down_device, 0, CLIENT_DIAG_LARGE_SIZE, down_cancellation));
        let up = up_task.await.ok().flatten().is_some();
        let down = down_task.await.ok().flatten().is_some();
        if up && down {
            reporter.step("mtu", "Крупные пакеты", "ok", "1100 байт проходят в обе стороны");
        } else {
            let direction = if up { "от сервера к вам" } else if down { "от вас к серверу" } else { "в обе стороны" };
            reporter.step("mtu", "Крупные пакеты", "fail", &format!("крупные пакеты не проходят {direction}"));
            let actions = if listener == "dtls" && client_diag_raw_matches(&main.reply, &ports) { vec!["switch_raw".to_owned()] } else { Vec::new() };
            let verdict = client_diag_verdict(
                "mtu", "error", "Крупные пакеты не проходят",
                &format!("Мелкие пакеты до сервера доходят, а пакеты около 1100 байт теряются {direction}. Из-за этого не завершается рукопожатие. Попробуйте режим Raw или другую сеть."),
                actions, client_diag_with_fact(&facts, "mtu_dir", direction),
            );
            relay.close();
            return client_diag_finish(&reporter, verdict, trigger);
        }
        let mut actions = vec!["reconnect".to_owned()];
        if listener == "dtls" && client_diag_raw_matches(&main.reply, &ports) { actions.push("switch_raw".to_owned()); }
        let verdict = client_diag_verdict("path_ok", "ok", "Путь до сервера в порядке",
            "VK пропускает трафик, сервер отвечает, пароль действует, крупные пакеты проходят.",
            actions, facts);
        relay.close();
        return client_diag_finish(&reporter, verdict, trigger);
    }

    reporter.step("server", "Ответ сервера через VK", "fail", &format!("{target_name}, порт {} не ответил", peer.port()));
    let mut alive = Vec::new();
    for task in other_tasks {
        if let Ok((name, port, Some(result))) = task.await {
            alive.push((name, port, result));
        }
    }
    if !other_listeners.is_empty() {
        if alive.is_empty() {
            let names = other_listeners.iter().map(|(name, port)| format!("{} {port}", client_diag_listener_title(name))).collect::<Vec<_>>().join(", ");
            reporter.step("ports", "Другие порты сервера", "fail", &format!("молчат: {names}"));
        } else {
            let names = alive.iter().map(|(name, port, _)| format!("{} {port}", client_diag_listener_title(name))).collect::<Vec<_>>().join(", ");
            reporter.step("ports", "Другие порты сервера", "ok", &format!("отвечает: {names}"));
        }
    }

    if alive.is_empty() && tunnel_receiving.as_ref().is_some_and(|check| check()) {
        reporter.step("server", "Ответ сервера через VK", "skip", "сервер не отвечает на пробы, но данные по туннелю идут");
        let verdict = client_diag_verdict("server_old", "warn", "Старая версия сервера — диагностика недоступна",
            "Туннель работает, но на сервере старая версия wdtt-server: она не отвечает на диагностические пробы. Обновите сервер, чтобы проверка могла называть причины сбоев.",
            Vec::new(), facts);
        relay.close();
        return client_diag_finish(&reporter, verdict, trigger);
    }

    if alive.is_empty() {
        let legacy_peer = if listener == "dtls" { Some(peer) } else { ports.get("dtls").map(|port| SocketAddr::new(peer.ip(), *port)) };
        if let Some(legacy_peer) = legacy_peer {
            reporter.step("legacy", "Обычное подключение", "run", &format!("Пробуем обычное подключение (WG, порт {})…", legacy_peer.port()));
            let mut legacy_params = params.clone();
            legacy_params.no_dtls = false;
            legacy_params.raw_mode = false;
            let legacy_result: Result<Result<i64, String>, tokio::time::error::Elapsed> = if let Some(check) = legacy_ping_override.as_ref() {
                Ok(check().ok_or_else(|| "fixture legacy handshake failed".to_owned()))
            } else {
                tokio::time::timeout(
                    Duration::from_secs(20),
                    run_ping(cancellation, legacy_params, legacy_peer, link, stream_id),
                ).await
            };
            match legacy_result {
                Ok(Ok(rtt)) => {
                    reporter.step("server", "Ответ сервера через VK", "skip", "на пробы не отвечает — старая версия сервера");
                    if !other_listeners.is_empty() {
                        reporter.step("ports", "Другие порты сервера", "skip", "старый сервер — проверить нельзя");
                    }
                    reporter.step("legacy", "Обычное подключение", "ok", &format!("подключение по WG работает, {rtt} мс"));
                    let mut text = format!("Сервер работает: подключение по WG проходит за {rtt} мс, пароль верный. Но на нём старая версия wdtt-server — она не отвечает на диагностические пробы, поэтому подробная проверка недоступна. Обновите сервер, чтобы проверка могла называть причины сбоев.");
                    if listener != "dtls" { text.push_str(&format!(" Если режим {} не подключается, переключитесь на WG.", client_diag_listener_title(listener))); }
                    let mut legacy_facts = client_diag_with_fact(&facts, "rtt_ms", rtt.to_string());
                    legacy_facts.insert("legacy".to_owned(), "true".to_owned());
                    let verdict = client_diag_verdict("server_old", "warn", "Старая версия сервера — диагностика недоступна", &text, Vec::new(), legacy_facts);
                    relay.close();
                    return client_diag_finish(&reporter, verdict, trigger);
                }
                _ => reporter.step("legacy", "Обычное подключение", "fail", "не подключилось"),
            }
        }
    }

    if let Some((name, port, result)) = alive.first() {
        if let Some(verdict) = client_diag_password_verdict(&result.reply.status, &facts) {
            reporter.step("password", "Пароль и устройство", "fail", &verdict.title);
            relay.close();
            return client_diag_finish(&reporter, verdict, trigger);
        }
        reporter.step("password", "Пароль и устройство", "ok", "пароль действует");
        let actions = match name.as_str() {
            "raw" if listener != "raw" => vec!["switch_raw".to_owned()],
            "dtls" if listener != "dtls" => vec!["switch_wg".to_owned()],
            _ => Vec::new(),
        };
        let verdict = client_diag_verdict(
            "port_closed", "error", &format!("Порт {} не отвечает", peer.port()),
            &format!("Сервер работает и отвечает на {} (порт {port}), но порт {} {} молчит: он закрыт файрволом, не включён на сервере или в настройках указан неверный порт.", client_diag_listener_title(name), target_name, peer.port()),
            actions, client_diag_with_fact(&facts, "alive_port", format!("{name}={port}")),
        );
        relay.close();
        return client_diag_finish(&reporter, verdict, trigger);
    }

    reporter.step("relay", "Выход VK в интернет", "run", "STUN-запрос через relay к публичным серверам…");
    let family4 = peer.is_ipv4();
    let stun_deadline = Instant::now() + Duration::from_secs(3);
    let stun_dns_cancellation = cancellation.child_token();
    let mut stun_dns_tasks = Vec::with_capacity(stun_hosts.len());
    for host in stun_hosts.iter().cloned() {
        let host = host.to_owned();
        let dns_cancellation = stun_dns_cancellation.clone();
        stun_dns_tasks.push(tokio::task::spawn_blocking(move || {
            let (hostname, port) = crate::turn_endpoint::split_host_port_default(&host, "3478")
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
            let port = port.parse::<u16>()
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
            crate::dns_chain::resolve_host_port(&dns_cancellation, &hostname, port)
        }));
    }
    let resolved_stun = tokio::select! {
        _ = cancellation.cancelled() => None,
        result = tokio::time::timeout_at(
            tokio::time::Instant::from_std(stun_deadline),
            futures_util::future::join_all(stun_dns_tasks),
        ) => Some(result),
    };
    stun_dns_cancellation.cancel();
    if cancellation.is_cancelled() {
        relay.close();
        let verdict = client_diag_verdict("cancelled", "warn", "Проверка прервана", "", Vec::new(), facts);
        return client_diag_finish(&reporter, verdict, trigger);
    }
    let mut stun_addresses = Vec::new();
    if let Some(Ok(results)) = resolved_stun {
        for result in results {
            if let Ok(Ok(addresses)) = result {
                if let Some(address) = addresses.into_iter().find(|address| address.is_ipv4() == family4) {
                    stun_addresses.push(address);
                }
            }
        }
    }
    let stun_relay = Arc::clone(&relay);
    let stun_addresses_for_check = stun_addresses.clone();
    let stun_cancellation = cancellation.clone();
    let stun = tokio::task::spawn_blocking(move || {
        stun_relay.stun_check_with_cancellation(
            &stun_addresses_for_check, &stun_cancellation, stun_deadline,
        )
    }).await.ok().flatten();
    if cancellation.is_cancelled() {
        relay.close();
        let verdict = client_diag_verdict("cancelled", "warn", "Проверка прервана", "", Vec::new(), facts);
        return client_diag_finish(&reporter, verdict, trigger);
    }
    let stun_ok = stun.is_some();
    if let Some(who) = stun.as_deref() {
        reporter.step("relay", "Выход VK в интернет", "ok", &format!("relay VK выпускает трафик (ответил {who})"));
    } else if stun_addresses.is_empty() {
        reporter.step("relay", "Выход VK в интернет", "skip", "не удалось найти адреса публичных STUN-серверов (DNS)");
    } else {
        reporter.step("relay", "Выход VK в интернет", "fail", "публичные STUN-серверы через relay не отвечают");
    }

    let mut alternate_index = None;
    let host_entries = if params.hosts.is_empty() { &credentials.server_addrs } else { &params.hosts };
    for index in 1..host_entries.len() {
        if let Ok(target) = crate::turn_endpoint::select_turn_target(&params, &credentials.server_addrs, index as isize) {
            let host = crate::turn_endpoint::split_host_port_default(&target.addr, "3478").ok().map(|v| v.0);
            let active_host = crate::turn_endpoint::split_host_port_default(&relay.turn_addr, "3478").ok().map(|v| v.0);
            if host.is_some() && host != active_host { alternate_index = Some(index as isize); break; }
        }
    }
    if let Some(index) = alternate_index {
        reporter.step("altrelay", "Другой TURN-сервер VK", "run", "Пробуем через другой TURN-сервер…");
        let alt_params = params.clone();
        let alt_creds = credentials.clone();
        let alt_peer = peer;
        let alt_keys = keys.clone();
        let alt_transport = transport.clone();
        let alt = tokio::task::spawn_blocking(move || {
            ClientDiagRelay::open(&alt_params, &alt_creds, alt_peer, index, &alt_transport,
                alt_keys.into_iter().map(|key| (key.name, key.key)).collect())
        }).await.ok().and_then(Result::ok);
        if let Some(alt) = alt {
            let alt_addr = alt.turn_addr.clone();
            let probe_relay = Arc::new(alt);
            let p = Arc::clone(&probe_relay);
            let pass = pass_id.clone();
            let device = device_id.to_owned();
            let probe_cancellation = cancellation.clone();
            let result = tokio::task::spawn_blocking(move || p.probe_any_key(peer, &pass, &device, 0, 0, probe_cancellation)).await.ok().flatten();
            probe_relay.close();
            if let Some(result) = result {
                reporter.step("altrelay", "Другой TURN-сервер VK", "ok", &format!("через {alt_addr} сервер ответил"));
                if let Some(verdict) = client_diag_password_verdict(&result.reply.status, &facts) {
                    relay.close();
                    return client_diag_finish(&reporter, verdict, trigger);
                }
                let good_host = crate::turn_endpoint::split_host_port_default(&alt_addr, "3478").ok().map(|v| v.0).unwrap_or(alt_addr);
                let bad_host = facts.get("turn").and_then(|value| crate::turn_endpoint::split_host_port_default(value, "3478").ok().map(|parts| parts.0)).unwrap_or_default();
                let verdict = client_diag_verdict("bad_relay", "warn", "Сбоит отдельный TURN-сервер VK",
                    &format!("Через {bad_host} сервер не отвечает, а через {good_host} отвечает. Обычно это временно: переподключитесь. Если повторяется — закрепите рабочий TURN-адрес."),
                    vec!["reconnect".to_owned(), format!("use_turn:{good_host}")],
                    client_diag_with_fact(&facts, "good_turn", good_host));
                relay.close();
                return client_diag_finish(&reporter, verdict, trigger);
            }
            reporter.step("altrelay", "Другой TURN-сервер VK", "fail", &format!("через {alt_addr} тоже нет ответа"));
        } else {
            reporter.step("altrelay", "Другой TURN-сервер VK", "skip", "второй relay не выдан");
        }
    }

    let verdict = if !stun_ok && !stun_addresses.is_empty() {
        client_diag_verdict("relay_blocked", "error", "VK не выпускает трафик",
            "Relay VK выдан, но не пропускает трафик даже к публичным серверам. Это ограничение VK или сети, а не вашего сервера. Попробуйте позже, другую сеть или TCP.",
            vec![format!("switch_{}", client_diag_other_transport(&transport))], facts)
    } else if diag_secret.as_ref().is_some_and(|key| key.len() == 32) {
        client_diag_verdict("server_unreachable", "error", "Сервер не отвечает",
            &format!("VK пропускает трафик, но сервер {} молчит на всех портах. Сервер выключен, порт закрыт файрволом или VK не пропускает трафик к этому IP. Пароль тут ни при чём — с ключом сервера он ответил бы и на неверный.", peer.ip()),
            Vec::new(), facts)
    } else {
        client_diag_verdict("no_reply", "error", "Сервер не отвечает",
            &format!("VK пропускает трафик, но сервер {} не ответил. Возможные причины: неверный пароль, сервер выключен или устарел, порт закрыт, VK блокирует этот IP. Попросите у администратора новую ссылку — с ней причину можно назвать точно.", peer.ip()),
            Vec::new(), facts)
    };
    relay.close();
    client_diag_finish(&reporter, verdict, trigger)
}



pub async fn run_client_diagnostics(
    cancellation: &CancellationToken,
    params: crate::turn_endpoint::TurnParams,
    peer: std::net::SocketAddr,
    link: &str,
    stream_id: i64,
    password: &str,
    diag_secret: Option<Vec<u8>>,
    device_id: &str,
    ports: std::collections::BTreeMap<String, u16>,
    trigger: &str,
    tunnel_receiving: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
) -> ClientDiagVerdict {
    let hosts = vec![
        "stun.l.google.com:19302".to_owned(),
        "stun.cloudflare.com:3478".to_owned(),
        "stun1.l.google.com:19302".to_owned(),
    ];
    run_client_diagnostics_with_credentials(
        cancellation, params, peer, link, stream_id, password, diag_secret,
        device_id, ports, trigger, tunnel_receiving,
        get_turn_credentials(cancellation.clone(), link, stream_id), &hosts, None,
    ).await
}


/// Connects the diagnostic watchdog to the complete client diagnostic run.
pub fn spawn_client_diag_watchdog(
    cancellation: CancellationToken,
    stats: Arc<crate::stats::Stats>,
    pause_flag: Arc<AtomicI32>,
    auto: bool,
    trigger_file: String,
    params: crate::turn_endpoint::TurnParams,
    peer: std::net::SocketAddr,
    link: String,
    stream_id: i64,
    password: String,
    diag_secret: Option<Vec<u8>>,
    device_id: String,
    ports: std::collections::BTreeMap<String, u16>,
    tunnel_receiving: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
) -> JoinHandle<()> {
    spawn_diag_watchdog(
        cancellation,
        stats,
        pause_flag,
        auto,
        trigger_file,
        move |token, trigger| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            match runtime {
                Ok(runtime) => {
                    let _ = runtime.block_on(run_client_diagnostics(
                        &token,
                        params.clone(),
                        peer,
                        &link,
                        stream_id,
                        &password,
                        diag_secret.clone(),
                        &device_id,
                        ports.clone(),
                        &trigger,
                        tunnel_receiving.clone(),
                    ));
                }
                Err(error) => eprintln!("[ДИАГ] Не удалось запустить runtime: {error}"),
            }
        },
    )
}


#[cfg(test)]
mod diagnostic_protocol_tests {
    use super::*;

    const DIAG_TOKEN: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    const DIAG_KEY: &str = "0f2aecd3cd0a9fca825b30c36f38e91e2e81e5a8e4abafd8e758c76fb351702e";

    #[test]
    fn diagnostic_token_and_key_match_shared_vector() {
        let secret = parse_diag_token(DIAG_TOKEN).unwrap().unwrap();
        for (index, byte) in secret.iter().enumerate() {
            assert_eq!(usize::from(*byte), index);
        }
        assert_eq!(hex::encode(derive_client_diag_key(&secret).unwrap()), DIAG_KEY);
        assert!(parse_diag_token("bad!").is_err());
        assert!(parse_diag_token("").unwrap().is_none());
    }

    #[test]
    fn wrap_key_id_has_the_server_defined_length() {
        assert_eq!(crate::wrap_key_store::wrap_key_id("secret").len(), 16);
    }

    #[test]
    fn diagnostic_requests_match_small_and_large_wire_sizes() {
        let nonce = "00000000000000000000000000000001";
        let small = build_client_diag_request(nonce, "p", "d", 0, 0);
        assert!(small.len() <= 200);

        let large = build_client_diag_request(nonce, "p", "d", CLIENT_DIAG_LARGE_SIZE, 0);
        assert_eq!(large.len(), CLIENT_DIAG_LARGE_SIZE);
        let request: crate::server_netdiag::DiagRequest =
            serde_json::from_slice(&large[crate::server_netdiag::DIAG_REQUEST_MAGIC.len()..])
                .unwrap();
        assert_eq!(request.nonce, nonce);
    }

    #[test]
    fn diagnostic_port_parser_keeps_only_supported_valid_ports() {
        let ports = parse_client_diag_ports(" dtls=56000, raw=56003,direct=x,junk=1,raw=70000");
        assert_eq!(ports.len(), 2);
        assert_eq!(ports.get("dtls"), Some(&56000));
        assert_eq!(ports.get("raw"), Some(&56003));
    }

    #[test]
    fn stun_response_transaction_id_requires_a_response() {
        let mut packet = vec![0u8; 20];
        packet[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
        packet[4..8].copy_from_slice(&crate::turn_stun::MAGIC_COOKIE.to_be_bytes());
        let id: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        packet[8..20].copy_from_slice(&id);
        assert!(client_stun_response_txid(&packet).is_none());

        packet[0..2].copy_from_slice(&0x0101u16.to_be_bytes());
        assert_eq!(client_stun_response_txid(&packet), Some(id));
    }
}


#[cfg(test)]
mod diagnostic_watchdog_tests {
    use super::*;

    #[test]
    fn startup_diagnostic_timing_matches_source_cases() {
        let now = 1_000_000i64;
        let millis_ago = |seconds: i64| now - seconds * 1000;
        let cases = [
            ("nothing yet", 0, 0, false),
            ("credentials recently obtained", millis_ago(5), 0, false),
            ("credentials obtained 16 seconds ago", millis_ago(16), 0, true),
            ("credentials failed just now", 0, millis_ago(1), false),
            ("credentials failed 4 seconds ago", 0, millis_ago(4), true),
            ("another group obtained credentials", millis_ago(5), millis_ago(6), false),
        ];
        for (name, ready, failed, expected) in cases {
            assert_eq!(
                auto_diag_at_startup(now, ready, failed),
                expected,
                "{name}"
            );
        }
    }
}


#[cfg(test)]
mod diagnostic_verdict_tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn password_statuses_match_diagnostic_verdicts() {
        let facts = BTreeMap::from([("turn".to_owned(), "turn.example:3478".to_owned())]);
        for (status, code) in [
            ("unknown", "password_unknown"),
            ("expired", "password_expired"),
            ("deactivated", "password_deactivated"),
            ("device_limit", "device_limit"),
        ] {
            let verdict = client_diag_password_verdict(status, &facts).unwrap();
            assert_eq!(verdict.code, code);
            assert_eq!(verdict.severity, "error");
            assert_eq!(verdict.facts, facts);
        }
        assert!(client_diag_password_verdict("ok", &facts).is_none());
        assert!(client_diag_password_verdict("no_password", &facts).is_none());
        assert!(client_diag_password_verdict("other", &facts).is_none());
    }
}

#[cfg(test)]
mod diagnostic_decision_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn reply(raw_port: Option<i32>) -> ClientDiagReply {
        ClientDiagReply {
            nonce: "test-nonce".to_owned(),
            status: "ok".to_owned(),
            listener: "dtls".to_owned(),
            proto: 1,
            ports: raw_port.map(|port| BTreeMap::from([("raw".to_owned(), port)])),
        }
    }

    #[test]
    fn raw_switch_is_offered_only_when_server_and_client_ports_match() {
        let configured = BTreeMap::from([("raw".to_owned(), 56003u16)]);
        assert!(client_diag_raw_matches(&reply(Some(56003)), &configured));
        assert!(!client_diag_raw_matches(&reply(Some(56004)), &configured));
        assert!(!client_diag_raw_matches(&reply(None), &configured));
        assert!(!client_diag_raw_matches(&reply(Some(0)), &configured));
        assert!(!client_diag_raw_matches(&reply(Some(56003)), &BTreeMap::new()));
    }

    #[test]
    fn quota_errors_match_turn_quota_responses() {
        for error in ["Quota exceeded", "TURN error 486", "allocation failed: 486"] {
            assert!(client_diag_is_quota(error), "{error}");
        }
        for error in ["timeout", "connection refused", "TURN error 500"] {
            assert!(!client_diag_is_quota(error), "{error}");
        }
    }

    #[test]
    fn alternate_transport_matches_source_fallback_rules() {
        use crate::turn_endpoint::{TURN_TRANSPORT_TCP, TURN_TRANSPORT_UDP};
        assert_eq!(client_diag_other_transport(TURN_TRANSPORT_UDP), TURN_TRANSPORT_TCP);
        assert_eq!(client_diag_other_transport(TURN_TRANSPORT_TCP), TURN_TRANSPORT_UDP);
        assert_eq!(client_diag_other_transport("unknown"), TURN_TRANSPORT_TCP);
    }

    #[test]
    fn listener_titles_match_source_names() {
        assert_eq!(client_diag_listener_title("dtls"), "WG (DTLS)");
        assert_eq!(client_diag_listener_title("direct"), "Direct");
        assert_eq!(client_diag_listener_title("raw"), "Raw");
        assert_eq!(client_diag_listener_title("other"), "other");
    }

    #[test]
    fn automatic_success_is_reported_as_warning_but_manual_success_stays_ok() {
        let reporter = ClientDiagReporter { run: 0 };
        let success = || client_diag_verdict(
            "path_ok", "ok", "Path is healthy", "All probes passed.",
            vec!["reconnect".to_owned()], BTreeMap::new(),
        );

        let automatic = client_diag_finish(&reporter, success(), "auto");
        assert_eq!(automatic.code, "path_ok");
        assert_eq!(automatic.severity, "warn");
        assert_eq!(automatic.title, "Сервер доступен, туннель не поднялся");

        let manual = client_diag_finish(&reporter, success(), "manual");
        assert_eq!(manual.code, "path_ok");
        assert_eq!(manual.severity, "ok");
        assert_eq!(manual.title, "Path is healthy");
    }
}



#[cfg(test)]
mod diagnostic_network_integration_tests {
    use super::*;
    use std::net::UdpSocket;
    use crate::client_diag_test_harness::FakeDiagServer;
    use crate::creds_teams_store::TurnCredentials;
    use crate::turn_endpoint::TurnParams;
    use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration};

    fn credentials(turn: SocketAddr) -> TurnCredentials {
        TurnCredentials {
            username: "u".into(),
            password: "p".into(),
            server_addrs: vec![turn.to_string()],
            expires_at: chrono::Utc::now() + chrono::Duration::minutes(5),
            link: String::new(),
        }
    }

    fn params() -> TurnParams {
        TurnParams {
            port: String::new(), hosts: Vec::new(), hashes: Vec::new(),
            wrap_key: Vec::new(), obfs_mode: "audio".into(), no_dtls: false,
            raw_mode: false, transport: "udp".into(),
        }
    }

    fn open_relay(turn: SocketAddr, peer: SocketAddr, pass: &str, diag: Option<Vec<u8>>) -> Arc<ClientDiagRelay> {
        let mut keys = vec![("pass".to_owned(), crate::wrap::derive_wrap_key(pass).unwrap().to_vec())];
        if let Some(secret) = diag {
            keys.push(("diag".to_owned(), derive_client_diag_key(&secret).unwrap().to_vec()));
        }
        Arc::new(ClientDiagRelay::open(&params(), &credentials(turn), peer, 0, "udp", keys).unwrap())
    }


    fn run_fixture_diagnostic(
        turn_addrs: Vec<String>,
        peer: SocketAddr,
        password: &str,
        diag_secret: Option<Vec<u8>>,
        ports: BTreeMap<String, u16>,
        raw_mode: bool,
        tunnel_receiving: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
        stun_hosts: Vec<String>,
    ) -> ClientDiagVerdict {
        run_fixture_diagnostic_with_legacy(
            turn_addrs, peer, password, diag_secret, ports, raw_mode,
            tunnel_receiving, stun_hosts, None,
        )
    }

    fn run_fixture_diagnostic_with_legacy(
        turn_addrs: Vec<String>,
        peer: SocketAddr,
        password: &str,
        diag_secret: Option<Vec<u8>>,
        ports: BTreeMap<String, u16>,
        raw_mode: bool,
        tunnel_receiving: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
        stun_hosts: Vec<String>,
        legacy_ping_override: Option<Arc<dyn Fn() -> Option<i64> + Send + Sync>>,
    ) -> ClientDiagVerdict {
        let credentials = TurnCredentials {
            username: "u".into(),
            password: "p".into(),
            server_addrs: turn_addrs,
            expires_at: chrono::Utc::now() + chrono::Duration::minutes(5),
            link: String::new(),
        };
        let params = TurnParams {
            port: String::new(), hosts: Vec::new(), hashes: Vec::new(),
            wrap_key: Vec::new(), obfs_mode: "audio".into(), no_dtls: false,
            raw_mode, transport: "udp".into(),
        };
        let cancellation = CancellationToken::new();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(run_client_diagnostics_with_credentials(
            &cancellation, params, peer, "fixture-link", 0, password, diag_secret,
            "dev-1", ports, "manual", tunnel_receiving,
            std::future::ready(Ok(credentials)), &stun_hosts, legacy_ping_override,
        ))
    }

    fn fake_turn(bind: &str, denied: Vec<std::net::IpAddr>) -> crate::client_diag_test_harness::FakeTurnServer {
        crate::client_diag_test_harness::FakeTurnServer::start(bind.parse().unwrap(), denied).unwrap()
    }

    fn fixture_stun() -> (crate::client_diag_test_harness::StunResponder, Vec<String>) {
        let stun = crate::client_diag_test_harness::StunResponder::start("127.0.0.2:0".parse().unwrap()).unwrap();
        let host = stun.addr().unwrap().to_string();
        (stun, vec![host])
    }

    #[test]
    fn go_diagnose_path_ok_and_raw_port_mismatch() {
        let turn = fake_turn("127.0.0.1:0", Vec::new());
        let server = FakeDiagServer::start(
            "127.0.0.1:0".parse().unwrap(),
            vec![crate::wrap::derive_wrap_key("good").unwrap().to_vec()],
            "ok", Some(BTreeMap::from([("raw".into(), 56003)])), 65536, 65536,
        ).unwrap();
        let peer = server.addr().unwrap();
        let ports = BTreeMap::from([("raw".into(), 56003)]);
        let result = run_fixture_diagnostic(
            vec![turn.addr().unwrap().to_string()], peer, "good", None,
            ports.clone(), false, None, Vec::new(),
        );
        assert_eq!(result.code, "path_ok");
        assert!(result.actions.iter().any(|action| action == "switch_raw"));

        let mismatch = run_fixture_diagnostic(
            vec![turn.addr().unwrap().to_string()], peer, "good", None,
            BTreeMap::from([("raw".into(), 56004)]), false, None, Vec::new(),
        );
        assert_eq!(mismatch.code, "path_ok");
        assert!(!mismatch.actions.iter().any(|action| action == "switch_raw"));
    }

    #[test]
    fn go_diagnose_wrong_password_with_server_key() {
        let turn = fake_turn("127.0.0.1:0", Vec::new());
        let secret: Vec<u8> = (0u8..32).collect();
        let diag_key = derive_client_diag_key(&secret).unwrap().to_vec();
        let server = FakeDiagServer::start(
            "127.0.0.1:0".parse().unwrap(), vec![diag_key], "unknown", None, 65536, 65536,
        ).unwrap();
        let result = run_fixture_diagnostic(
            vec![turn.addr().unwrap().to_string()], server.addr().unwrap(), "typo",
            Some(secret), BTreeMap::new(), false, None, Vec::new(),
        );
        assert_eq!(result.code, "password_unknown");
    }

    #[test]
    fn go_diagnose_device_limit() {
        let turn = fake_turn("127.0.0.1:0", Vec::new());
        let server = FakeDiagServer::start(
            "127.0.0.1:0".parse().unwrap(),
            vec![crate::wrap::derive_wrap_key("good").unwrap().to_vec()],
            "device_limit", None, 65536, 65536,
        ).unwrap();
        let result = run_fixture_diagnostic(
            vec![turn.addr().unwrap().to_string()], server.addr().unwrap(), "good",
            None, BTreeMap::new(), false, None, Vec::new(),
        );
        assert_eq!(result.code, "device_limit");
    }

    #[test]
    fn go_diagnose_closed_port_and_zombie_tunnel() {
        let turn = fake_turn("127.0.0.1:0", Vec::new());
        let alive = FakeDiagServer::start(
            "127.0.0.1:0".parse().unwrap(),
            vec![crate::wrap::derive_wrap_key("good").unwrap().to_vec()],
            "ok", None, 65536, 65536,
        ).unwrap();
        let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap();
        let ports = BTreeMap::from([
            ("dtls".into(), alive.addr().unwrap().port()),
            ("raw".into(), dead_addr.port()),
        ]);
        drop(dead);
        let closed_dtls = run_fixture_diagnostic(
            vec![turn.addr().unwrap().to_string()], dead_addr, "good", None,
            BTreeMap::from([
                ("dtls".into(), dead_addr.port()),
                ("raw".into(), alive.addr().unwrap().port()),
            ]), false, None, Vec::new(),
        );
        assert_eq!(closed_dtls.code, "port_closed");
        assert!(closed_dtls.actions.iter().any(|action| action == "switch_raw"));

        let no_tunnel = run_fixture_diagnostic(
            vec![turn.addr().unwrap().to_string()], dead_addr, "good", None,
            ports.clone(), true, Some(Arc::new(|| false)), Vec::new(),
        );
        assert_eq!(no_tunnel.code, "port_closed");
        assert!(no_tunnel.actions.iter().any(|action| action == "switch_wg"));
        let tunnel_up = run_fixture_diagnostic(
            vec![turn.addr().unwrap().to_string()], dead_addr, "good", None,
            ports, true, Some(Arc::new(|| true)), Vec::new(),
        );
        assert_eq!(tunnel_up.code, "port_closed");
    }


    #[test]
    fn go_diagnose_large_packet_loss_downlink() {
        let turn = fake_turn("127.0.0.1:0", Vec::new());
        let server = FakeDiagServer::start(
            "127.0.0.1:0".parse().unwrap(),
            vec![crate::wrap::derive_wrap_key("good").unwrap().to_vec()],
            "ok", None, 65536, 600,
        ).unwrap();
        let result = run_fixture_diagnostic(
            vec![turn.addr().unwrap().to_string()], server.addr().unwrap(), "good",
            None, BTreeMap::new(), false, None, Vec::new(),
        );
        assert_eq!(result.code, "mtu");
        assert_eq!(result.facts.get("mtu_dir").map(String::as_str), Some("от сервера к вам"));
    }

    #[test]
    fn diagnostic_large_packet_loss_uplink_direction() {
        let turn = fake_turn("127.0.0.1:0", Vec::new());
        let server = FakeDiagServer::start(
            "127.0.0.1:0".parse().unwrap(),
            vec![crate::wrap::derive_wrap_key("good").unwrap().to_vec()],
            "ok", None, 600, 65536,
        ).unwrap();
        let result = run_fixture_diagnostic(
            vec![turn.addr().unwrap().to_string()], server.addr().unwrap(), "good",
            None, BTreeMap::new(), false, None, Vec::new(),
        );
        assert_eq!(result.code, "mtu");
        assert_eq!(result.facts.get("mtu_dir").map(String::as_str), Some("от вас к серверу"));
    }

    #[test]
    fn go_diagnose_server_unreachable_and_no_reply() {
        let turn = fake_turn("127.0.0.1:0", Vec::new());
        let (stun, hosts) = fixture_stun();
        let dead = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = dead.local_addr().unwrap();
        drop(dead);
        let secret: Vec<u8> = (0u8..32).collect();
        let with_key = run_fixture_diagnostic_with_legacy(
            vec![turn.addr().unwrap().to_string()], peer, "good", Some(secret.clone()),
            BTreeMap::new(), false, None, hosts.clone(), Some(Arc::new(|| None)),
        );
        assert_eq!(with_key.code, "server_unreachable");
        let without_key = run_fixture_diagnostic_with_legacy(
            vec![turn.addr().unwrap().to_string()], peer, "good", None,
            BTreeMap::new(), false, None, hosts, Some(Arc::new(|| None)),
        );
        assert_eq!(without_key.code, "no_reply");
        drop(stun);
    }

    #[test]
    fn go_diagnose_old_server_while_tunnel_receives() {
        let turn = fake_turn("127.0.0.1:0", Vec::new());
        let dead = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = dead.local_addr().unwrap();
        drop(dead);
        let result = run_fixture_diagnostic(
            vec![turn.addr().unwrap().to_string()], peer, "good", None,
            BTreeMap::new(), false, Some(Arc::new(|| true)), Vec::new(),
        );
        assert_eq!(result.code, "server_old");
        assert_eq!(result.severity, "warn");
    }

    #[test]
    fn go_diagnose_relay_blocked() {
        let (stun, hosts) = fixture_stun();
        let turn = fake_turn("127.0.0.1:0", vec![stun.addr().unwrap().ip()]);
        let dead = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = dead.local_addr().unwrap();
        drop(dead);
        let result = run_fixture_diagnostic_with_legacy(
            vec![turn.addr().unwrap().to_string()], peer, "good", None,
            BTreeMap::new(), false, None, hosts, Some(Arc::new(|| None)),
        );
        assert_eq!(result.code, "relay_blocked");
    }

    #[test]
    fn go_diagnose_bad_relay_uses_alternate_turn() {
        let (stun, hosts) = fixture_stun();
        let server = FakeDiagServer::start(
            "127.0.0.1:0".parse().unwrap(),
            vec![crate::wrap::derive_wrap_key("good").unwrap().to_vec()],
            "ok", None, 65536, 65536,
        ).unwrap();
        let bad = fake_turn("127.0.0.1:0", vec![server.addr().unwrap().ip()]);
        let good = fake_turn("127.0.0.3:0", Vec::new());
        let result = run_fixture_diagnostic_with_legacy(
            vec![bad.addr().unwrap().to_string(), good.addr().unwrap().to_string()],
            server.addr().unwrap(), "good", None, BTreeMap::new(), false, None, hosts,
            Some(Arc::new(|| None)),
        );
        assert_eq!(result.code, "bad_relay");
        let good_host = good.addr().unwrap().ip().to_string();
        assert_eq!(result.facts.get("good_turn").map(String::as_str), Some(good_host.as_str()));
        assert!(result.actions.iter().any(|action| action == &format!("use_turn:{good_host}")));
        drop(stun);
    }

    #[test]
    fn go_diagnose_turn_unreachable() {
        let dead = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let server = FakeDiagServer::start(
            "127.0.0.1:0".parse().unwrap(),
            vec![crate::wrap::derive_wrap_key("good").unwrap().to_vec()],
            "ok", None, 65536, 65536,
        ).unwrap();
        let result = run_fixture_diagnostic(
            vec![dead_addr.to_string()], server.addr().unwrap(), "good", None,
            BTreeMap::new(), false, None, Vec::new(),
        );
        assert_eq!(result.code, "turn_unreachable");
    }

    #[test]
    fn diagnostic_probe_uses_password_key_and_returns_server_status() {
        let turn = crate::client_diag_test_harness::FakeTurnServer::start(
            "127.0.0.1:0".parse().unwrap(), Vec::new(),
        ).unwrap();
        let server = FakeDiagServer::start(
            "127.0.0.1:0".parse().unwrap(),
            vec![crate::wrap::derive_wrap_key("good").unwrap().to_vec()],
            "ok", Some(BTreeMap::from([("raw".into(), 56003)])), 65536, 65536,
        ).unwrap();
        let relay = open_relay(turn.addr().unwrap(), server.addr().unwrap(), "good", None);
        let result = relay.probe_any_key(
            server.addr().unwrap(), "pass", "dev-1", 0, 0, CancellationToken::new(),
        ).expect("diagnostic server should answer");
        assert_eq!(result.reply.status, "ok");
        assert_eq!(result.reply.ports.unwrap().get("raw"), Some(&56003));
        relay.close();
    }

    #[test]
    fn diagnostic_probe_reports_device_limit_status() {
        let turn = crate::client_diag_test_harness::FakeTurnServer::start(
            "127.0.0.1:0".parse().unwrap(), Vec::new(),
        ).unwrap();
        let server = FakeDiagServer::start(
            "127.0.0.1:0".parse().unwrap(),
            vec![crate::wrap::derive_wrap_key("good").unwrap().to_vec()],
            "device_limit", None, 65536, 65536,
        ).unwrap();
        let relay = open_relay(turn.addr().unwrap(), server.addr().unwrap(), "good", None);
        let result = relay.probe_any_key(
            server.addr().unwrap(), "pass", "dev-1", 0, 0, CancellationToken::new(),
        ).expect("diagnostic server should answer");
        assert_eq!(result.reply.status, "device_limit");
        relay.close();
    }

    #[test]
    fn diagnostic_probe_distinguishes_wrong_password_when_diag_key_is_known() {
        let turn = crate::client_diag_test_harness::FakeTurnServer::start(
            "127.0.0.1:0".parse().unwrap(), Vec::new(),
        ).unwrap();
        let secret: Vec<u8> = (0u8..32).collect();
        let diag_key = derive_client_diag_key(&secret).unwrap().to_vec();
        let server = FakeDiagServer::start(
            "127.0.0.1:0".parse().unwrap(), vec![diag_key], "unknown", None, 65536, 65536,
        ).unwrap();
        let relay = open_relay(turn.addr().unwrap(), server.addr().unwrap(), "typo", Some(secret));
        let result = relay.probe_any_key(
            server.addr().unwrap(), "diag", "dev-1", 0, 0, CancellationToken::new(),
        ).expect("diagnostic key should identify wrong password");
        assert_eq!(result.reply.status, "unknown");
        assert_eq!(result.key, "diag");
        relay.close();
    }


    #[test]
    fn diagnostic_probe_detects_downlink_packet_loss() {
        let turn = crate::client_diag_test_harness::FakeTurnServer::start(
            "127.0.0.1:0".parse().unwrap(), Vec::new(),
        ).unwrap();
        let server = FakeDiagServer::start(
            "127.0.0.1:0".parse().unwrap(),
            vec![crate::wrap::derive_wrap_key("good").unwrap().to_vec()],
            "ok", None, 65536, 600,
        ).unwrap();
        let relay = open_relay(turn.addr().unwrap(), server.addr().unwrap(), "good", None);
        let result = relay.probe_any_key(
            server.addr().unwrap(), "pass", "dev-1", 0, 1200, CancellationToken::new(),
        );
        assert!(result.is_none());
        relay.close();
    }

    #[test]
    fn stun_responder_is_reachable_through_turn_relay() {
        let turn = crate::client_diag_test_harness::FakeTurnServer::start(
            "127.0.0.1:0".parse().unwrap(), Vec::new(),
        ).unwrap();
        let stun = crate::client_diag_test_harness::StunResponder::start(
            "127.0.0.1:0".parse().unwrap(),
        ).unwrap();
        let relay = open_relay(turn.addr().unwrap(), stun.addr().unwrap(), "good", None);
        let result = relay.stun_check(&[stun.addr().unwrap()]);
        assert_eq!(result.as_deref(), Some(stun.addr().unwrap().to_string().as_str()));
        relay.close();
    }


    #[test]
    fn diagnostic_probe_reports_closed_server_port_as_no_reply() {
        let turn = crate::client_diag_test_harness::FakeTurnServer::start(
            "127.0.0.1:0".parse().unwrap(), Vec::new(),
        ).unwrap();
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = silent.local_addr().unwrap();
        let relay = open_relay(turn.addr().unwrap(), peer, "good", None);
        let result = relay.probe_any_key(
            peer, "pass", "dev-1", 0, 0, CancellationToken::new(),
        );
        assert!(result.is_none());
        relay.close();
    }

    #[test]
    fn stun_probe_stops_promptly_when_cancelled() {
        let turn = crate::client_diag_test_harness::FakeTurnServer::start(
            "127.0.0.1:0".parse().unwrap(), Vec::new(),
        ).unwrap();
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = silent.local_addr().unwrap();
        let relay = open_relay(turn.addr().unwrap(), peer, "good", None);
        let cancellation = CancellationToken::new();
        let worker_relay = Arc::clone(&relay);
        let worker_cancellation = cancellation.clone();
        let started = std::time::Instant::now();
        let worker = std::thread::spawn(move || {
            worker_relay.stun_check_with_cancellation(
                &[peer], &worker_cancellation, std::time::Instant::now() + Duration::from_secs(3),
            )
        });
        std::thread::sleep(Duration::from_millis(100));
        cancellation.cancel();
        assert!(worker.join().unwrap().is_none());
        assert!(started.elapsed() < Duration::from_millis(500));
        relay.close();
    }

    #[test]
    fn blocked_turn_peer_cannot_be_reached_by_stun_probe() {
        let stun = crate::client_diag_test_harness::StunResponder::start(
            "127.0.0.1:0".parse().unwrap(),
        ).unwrap();
        let turn = crate::client_diag_test_harness::FakeTurnServer::start(
            "127.0.0.1:0".parse().unwrap(), vec![stun.addr().unwrap().ip()],
        ).unwrap();
        let relay = open_relay(turn.addr().unwrap(), stun.addr().unwrap(), "good", None);
        assert!(relay.stun_check(&[stun.addr().unwrap()]).is_none());
        relay.close();
    }

    #[test]
    fn diagnostic_probe_times_out_when_large_requests_are_dropped() {
        let turn = crate::client_diag_test_harness::FakeTurnServer::start(
            "127.0.0.1:0".parse().unwrap(), Vec::new(),
        ).unwrap();
        let server = FakeDiagServer::start(
            "127.0.0.1:0".parse().unwrap(),
            vec![crate::wrap::derive_wrap_key("good").unwrap().to_vec()],
            "ok", None, 600, 65536,
        ).unwrap();
        let relay = open_relay(turn.addr().unwrap(), server.addr().unwrap(), "good", None);
        let started = std::time::Instant::now();
        let result = relay.probe_any_key(
            server.addr().unwrap(), "pass", "dev-1", 1200, 0, CancellationToken::new(),
        );
        assert!(result.is_none());
        assert!(started.elapsed() < Duration::from_secs(5));
        relay.close();
    }
}


mod vk_legacy_auth {
use rand::Rng;
use serde_json::Value;
use std::sync::atomic::{AtomicI64, AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use url::form_urlencoded;
use uuid::Uuid;
use wreq::Client;
use wreq::cookie::Jar;
use wreq_util::{Emulation, Profile as HttpProfile};

use crate::profiles::{self, Profile, SavedProfile};
use crate::turn_endpoint::turn_urls_to_addresses;
use crate::vk_calls::{VkCaptchaError, VkCallsFailureKind};

const VK_CREDENTIALS: [(&str, &str); 2] = [
    ("6287487", "MuAxFaKDYDOICzGnEOhp"),
    ("8202606", "lMRsTiMCyPnp5vfoldmn"),
];
const VK_CREDENTIAL_ATTEMPT_LIMIT: usize = 4;
const OK_APPLICATION_KEY: &str = "CGMMEJLGDIHBABABA";
const CAPTCHA_AUTO_WEBVIEW_TIMEOUT: Duration = Duration::from_secs(10);
const CAPTCHA_MANUAL_WEBVIEW_TIMEOUT: Duration = Duration::from_secs(60);
const CAPTCHA_SELECTED_WEBVIEW_TIMEOUT: Duration = Duration::from_secs(120);

static GLOBAL_CAPTCHA_LOCKOUT: AtomicI64 = AtomicI64::new(0);

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn query_escape(value: &str) -> String {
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

fn random_delay(min_ms: u64, max_ms: u64) -> Duration {
    Duration::from_millis(rand::thread_rng().gen_range(min_ms..=max_ms))
}

async fn cancellable_delay(
    cancellation: &CancellationToken,
    delay: Duration,
) -> Result<(), String> {
    tokio::select! {
        _ = cancellation.cancelled() => Err("context canceled".to_owned()),
        _ = tokio::time::sleep(delay) => Ok(()),
    }
}

fn new_client(cancellation: &CancellationToken, cookie_jar: Arc<Jar>) -> Result<Client, String> {
    let emulation = Emulation::builder()
        .profile(HttpProfile::Chrome146)
        .headers(false)
        .build();
    crate::dns_chain::configure_wreq_builder(
        Client::builder(),
        &["login.vk.ru", "api.vk.ru", "calls.okcdn.ru"],
        cancellation,
    )
    .timeout(Duration::from_secs(20))
    .emulation(emulation)
    .cookie_provider(cookie_jar)
    .build()
    .map_err(|error| format!("failed to initialize tls_client: {error}"))
}

async fn do_request(
    client: &Client,
    cancellation: &CancellationToken,
    data: &str,
    url: &str,
    profile: &Profile,
) -> Result<Value, String> {
    let domain = url::Url::parse(url)
        .map_err(|error| format!("parse request URL: {error}"))?
        .host_str()
        .ok_or_else(|| "parse request URL: missing host".to_owned())?
        .to_owned();

    let response = tokio::select! {
        _ = cancellation.cancelled() => return Err("context canceled".to_owned()),
        result = client.post(url)
            .header("Host", domain)
            .header("User-Agent", &profile.user_agent)
            .header("sec-ch-ua", &profile.sec_ch_ua)
            .header("sec-ch-ua-mobile", &profile.sec_ch_ua_mobile)
            .header("sec-ch-ua-platform", &profile.sec_ch_ua_platform)
            .header("Accept-Language", crate::captcha_v2::captcha_v2_accept_language(profile))
            .header("DNT", "1")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Accept", "*/*")
            .header("Origin", "https://vk.ru")
            .header("Referer", "https://vk.ru/")
            .header("Sec-Fetch-Site", "same-site")
            .header("Sec-Fetch-Mode", "cors")
            .header("Sec-Fetch-Dest", "empty")
            .header("Priority", "u=1, i")
            .body(data.to_owned())
            .send() => result.map_err(|error| error.to_string())?,
    };

    let body = tokio::select! {
        _ = cancellation.cancelled() => return Err("context canceled".to_owned()),
        result = response.bytes() => result.map_err(|error| error.to_string())?,
    };
    serde_json::from_slice(&body).map_err(|error| error.to_string())
}

fn error_code(error: &Value) -> i64 {
    error.get("error_code")
        .and_then(|value| value.as_f64().map(|number| number as i64)
            .or_else(|| value.as_str().and_then(|text| text.parse().ok())))
        .unwrap_or(0)
}

fn fatal_call_error(response: &Value) -> Option<String> {
    let error = response.get("error")?;
    let code = error_code(error);
    if code == 951 || code == 954 || (9000..=9999).contains(&code) {
        let message = error.get("error_msg").and_then(Value::as_str).unwrap_or_default();
        if message.is_empty() {
            Some(format!("VK call is unavailable (error_code={code})"))
        } else {
            Some(format!("VK returns error: {message} (error_code={code})"))
        }
    } else {
        None
    }
}

fn any_to_string(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(value)) => value.clone(),
        Some(Value::Number(value)) => value.as_f64().map(|number| format!("{number:.0}")).unwrap_or_default(),
        _ => String::new(),
    }
}

fn parse_captcha_error(error: &Value) -> VkCaptchaError {
    let redirect_uri = error.get("redirect_uri").and_then(Value::as_str).unwrap_or_default().to_owned();
    let session_token = url::Url::parse(&redirect_uri).ok()
        .and_then(|url| url.query_pairs().find(|(key, _)| key == "session_token")
            .map(|(_, value)| value.into_owned()))
        .unwrap_or_default();
    VkCaptchaError {
        error_code: error.get("error_code").and_then(Value::as_f64).unwrap_or_default() as i64,
        error_msg: error.get("error_msg").and_then(Value::as_str).unwrap_or_default().to_owned(),
        captcha_sid: any_to_string(error.get("captcha_sid")),
        captcha_img: error.get("captcha_img").and_then(Value::as_str).unwrap_or_default().to_owned(),
        redirect_uri,
        session_token,
        captcha_ts: any_to_string(error.get("captcha_ts")),
        captcha_attempt: any_to_string(error.get("captcha_attempt")),
    }
}

fn mark_captcha_session_expired(stream_id: i64) -> String {
    match profiles::rotate_captcha_browser_fp() {
        Ok(_) => eprintln!("[STREAM {stream_id}] [КАПЧА] browser_fp обновлён"),
        Err(error) => eprintln!("[STREAM {stream_id}] [КАПЧА] не удалось обновить browser_fp: {error}"),
    }
    crate::captcha_v2::ERR_CAPTCHA_SESSION_EXPIRED.to_owned()
}

async fn solve_v2(
    cancellation: &CancellationToken,
    captcha: &VkCaptchaError,
    client: Client,
    profile: Profile,
    saved_profile: Option<SavedProfile>,
    attempts: usize,
) -> Result<String, String> {
    let cancelled = Arc::new(AtomicBool::new(false));
    tokio::select! {
        _ = cancellation.cancelled() => {
            cancelled.store(true, Ordering::SeqCst);
            Err("context canceled".to_owned())
        }
        result = crate::captcha_v2::CaptchaV2Session::solve_vk_captcha_v2_attempts(
            captcha, profile, client, Arc::clone(&cancelled), saved_profile, attempts
        ) => result.map_err(|error| error.to_string()),
    }
}

async fn request_webview_captcha(
    _cancellation: &CancellationToken,
    stream_id: i64,
    captcha: &VkCaptchaError,
    mode: &str,
    timeout: Duration,
) -> Result<String, String> {
    if captcha.redirect_uri.is_empty() || captcha.session_token.is_empty() {
        return Err("webview captcha data is incomplete".to_owned());
    }
    let mode = match mode.trim().to_ascii_lowercase().as_str() {
        "manual" => "manual",
        "selected" => "selected",
        _ => "auto",
    };
    super::drain_legacy_captcha_result();
    println!("CAPTCHA_SOLVE|{mode}|{}|{}", captcha.redirect_uri, captcha.session_token);
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err("webview captcha timed out".to_owned());
        }
        match super::recv_legacy_captcha_result_timeout(remaining.min(Duration::from_millis(50))) {
            Ok(result) => {
                let result = result.trim().to_owned();
                if result.is_empty() {
                    return Err("webview captcha returned empty result".to_owned());
                }
                let lower = result.to_ascii_lowercase();
                if lower == "error:timeout" {
                    return Err("webview captcha timed out".to_owned());
                }
                if lower.starts_with("error:") {
                    return Err(format!("webview captcha failed: {result}"));
                }
                eprintln!("[STREAM {stream_id}] [КАПЧА] WBV: решена ({mode})");
                return Ok(result);
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err("webview captcha channel closed".to_owned());
            }
        }
    }
}

async fn solve_captcha_by_selected_mode(
    cancellation: &CancellationToken,
    stream_id: i64,
    attempt: usize,
    captcha: &VkCaptchaError,
    client: Client,
    profile: Profile,
    mut saved_profile: Option<SavedProfile>,
) -> Result<String, String> {
    match profiles::rotate_captcha_profile() {
        Ok(fresh) => saved_profile = Some(fresh),
        Err(error) => eprintln!("[STREAM {stream_id}] [КАПЧА] Ошибка смены профиля: {error}"),
    }

    match crate::captcha_mode::get_captcha_mode().as_str() {
        "wv" => {
            eprintln!("[STREAM {stream_id}] [КАПЧА] WBV: выбран в настройках (попытка {attempt})");
            return request_webview_captcha(cancellation, stream_id, captcha, "selected", CAPTCHA_SELECTED_WEBVIEW_TIMEOUT).await;
        }
        "rjs" => {
            eprintln!("[STREAM {stream_id}] [КАПЧА] RJS: Go v2 выбран в настройках (попытка {attempt})");
            let result = solve_v2(cancellation, captcha, client.clone(), profile.clone(), saved_profile.clone(), 2).await;
            if result.is_ok() || cancellation.is_cancelled() {
                return result;
            }
            let error = result.unwrap_err();
            if crate::captcha_v2::is_captcha_session_dead(&error) {
                eprintln!("[STREAM {stream_id}] [КАПЧА] RJS: сессия капчи истекла, запрашиваю новую у VK");
                return Err(mark_captcha_session_expired(stream_id));
            }
            if crate::captcha_v2::is_captcha_session_exhausted(&error) {
                eprintln!("[STREAM {stream_id}] [КАПЧА] RJS: rate limit, переключаюсь на WBV Auto");
            } else {
                eprintln!("[STREAM {stream_id}] [КАПЧА] RJS: ошибка, переключаюсь на WBV Auto: {error}");
            }
            return request_webview_captcha(cancellation, stream_id, captcha, "auto", CAPTCHA_AUTO_WEBVIEW_TIMEOUT).await;
        }
        _ => {}
    }

    eprintln!("[STREAM {stream_id}] [КАПЧА] AUTO: старт (попытка {attempt})");
    let mut last_error = match solve_v2(cancellation, captcha, client.clone(), profile.clone(), saved_profile.clone(), 2).await {
        Ok(token) => {
            eprintln!("[STREAM {stream_id}] [КАПЧА] AUTO: Go v2 решил капчу");
            return Ok(token);
        }
        Err(error) if cancellation.is_cancelled() => return Err(error),
        Err(error) => error,
    };
    if crate::captcha_v2::is_captcha_session_dead(&last_error) {
        eprintln!("[STREAM {stream_id}] [КАПЧА] AUTO: сессия капчи истекла, запрашиваю новую у VK");
        return Err(mark_captcha_session_expired(stream_id));
    }
    if last_error.to_ascii_lowercase().contains("rate limit") {
        eprintln!("[STREAM {stream_id}] [КАПЧА] AUTO: rate limit на Go v2, пробуем WBV");
    }
    eprintln!("[STREAM {stream_id}] [КАПЧА] AUTO: Go v2 не решил за 2 попытки: {last_error}");

    for wbv_attempt in 1..=2 {
        eprintln!("[STREAM {stream_id}] [КАПЧА] AUTO: WBV Auto попытка {wbv_attempt}/2 (timeout {:?})", CAPTCHA_AUTO_WEBVIEW_TIMEOUT);
        match request_webview_captcha(cancellation, stream_id, captcha, "auto", CAPTCHA_AUTO_WEBVIEW_TIMEOUT).await {
            Ok(token) => {
                eprintln!("[STREAM {stream_id}] [КАПЧА] AUTO: WBV Auto решил капчу");
                return Ok(token);
            }
            Err(error) if cancellation.is_cancelled() => return Err(error),
            Err(error) => {
                last_error = error.clone();
                if error.to_ascii_lowercase().contains("timed out") {
                    eprintln!("[STREAM {stream_id}] [КАПЧА] AUTO: WBV Auto таймаут {wbv_attempt}/2");
                } else {
                    eprintln!("[STREAM {stream_id}] [КАПЧА] AUTO: WBV Auto ошибка {wbv_attempt}/2: {error}");
                }
            }
        }
        cancellable_delay(cancellation, random_delay(250, 499)).await?;
    }

    eprintln!("[STREAM {stream_id}] [КАПЧА] AUTO: финальная Go v2 попытка после WBV");
    match solve_v2(cancellation, captcha, client, profile, saved_profile, 1).await {
        Ok(token) => {
            eprintln!("[STREAM {stream_id}] [КАПЧА] AUTO: финальная Go v2 решила капчу");
            return Ok(token);
        }
        Err(error) if cancellation.is_cancelled() => return Err(error),
        Err(error) => {
            last_error = error;
            eprintln!("[STREAM {stream_id}] [КАПЧА] AUTO: финальная Go v2 ошибка: {last_error}");
        }
    }

    eprintln!("[STREAM {stream_id}] [КАПЧА] AUTO: автоматически не решилась, открыт ручной WebView");
    match request_webview_captcha(cancellation, stream_id, captcha, "manual", CAPTCHA_MANUAL_WEBVIEW_TIMEOUT).await {
        Ok(token) => {
            eprintln!("[STREAM {stream_id}] [КАПЧА] AUTO: ручной WebView решил капчу");
            Ok(token)
        }
        Err(error) => Err(format!("automatic captcha chain failed: {last_error}; manual fallback failed: {error}")),
    }
}

async fn get_token_chain(
    cancellation: &CancellationToken,
    client: &Client,
    link: &str,
    stream_id: i64,
    client_id: &str,
    client_secret: &str,
) -> Result<(String, String, Vec<String>), String> {
    let mut profile = profiles::get_random_profile();
    if let Ok(saved) = profiles::load_profile_from_disk() {
        if !saved.profile.user_agent.trim().is_empty() {
            profile = saved.profile.clone();
            eprintln!("[STREAM {stream_id}] [VK Auth] Профиль устройства из vk_profile.json");
        }
    }
    let name = crate::namegen::generate_name();
    let escaped_name = query_escape(&name);
    eprintln!("[STREAM {stream_id}] [VK Auth] Имя: {name}, UA: {}", profile.user_agent);

    let data = format!("client_id={client_id}&token_type=messages&client_secret={client_secret}&version=1&app_id={client_id}");
    let response = do_request(client, cancellation, &data, "https://login.vk.ru/?act=get_anonym_token", &profile).await?;
    let token1 = response.pointer("/data/access_token").and_then(Value::as_str)
        .ok_or_else(|| format!("missing access_token in response: {response}"))?.to_owned();

    tokio::time::sleep(random_delay(100, 150)).await;

    let data = format!("vk_join_link=https://vk.com/call/join/{link}&fields=photo_200&access_token={token1}");
    let preview_url = format!("https://api.vk.ru/method/calls.getCallPreview?v=5.275&client_id={client_id}");
    match do_request(client, cancellation, &data, &preview_url, &profile).await {
        Ok(response) => {
            if let Some(error) = fatal_call_error(&response) {
                eprintln!("[STREAM {stream_id}] [VK Auth] getCallPreview: ошибка звонка, повтор бесполезен: {error}");
                return Err(error);
            }
        }
        Err(error) => eprintln!("[STREAM {stream_id}] [VK Auth] getCallPreview не ответил: {error}"),
    }

    tokio::time::sleep(random_delay(200, 400)).await;

    let original_data = format!("vk_join_link=https://vk.com/call/join/{link}&name={escaped_name}&access_token={token1}");
    let mut data = original_data.clone();
    let anonymous_url = format!("https://api.vk.ru/method/calls.getAnonymousToken?v=5.275&client_id={client_id}");
    let mut saved_profile = profiles::load_profile_from_disk().ok();
    let mut attempt = 0usize;
    let token2 = loop {
        let response = do_request(client, cancellation, &data, &anonymous_url, &profile).await?;
        if let Some(error) = response.get("error").filter(|value| value.is_object()) {
            if let Some(call_error) = fatal_call_error(&response) {
                eprintln!("[STREAM {stream_id}] [VK Auth] getAnonymousToken: ошибка звонка, повтор бесполезен: {call_error}");
                return Err(call_error);
            }
            let captcha = parse_captcha_error(error);
            if !captcha.redirect_uri.is_empty() && !captcha.session_token.is_empty() {
                if attempt >= 3 {
                    eprintln!("[STREAM {stream_id}] [КАПЧА] Попытки кончились");
                    GLOBAL_CAPTCHA_LOCKOUT.store(now_unix() + 60, Ordering::SeqCst);
                    return Err("CAPTCHA_WAIT_REQUIRED".to_owned());
                }
                let solved = solve_captcha_by_selected_mode(
                    cancellation, stream_id, attempt + 1, &captcha, client.clone(),
                    profile.clone(), saved_profile.clone()
                ).await;
                let success_token = match solved {
                    Ok(token) => token,
                    Err(error) if error == crate::captcha_v2::ERR_CAPTCHA_SESSION_EXPIRED => {
                        eprintln!("[STREAM {stream_id}] [КАПЧА] Сессия капчи кончилась, запрашиваю новую у VK");
                        saved_profile = profiles::load_profile_from_disk().ok();
                        data = original_data.clone();
                        tokio::time::sleep(random_delay(800, 1500)).await;
                        attempt += 1;
                        continue;
                    }
                    Err(error) => {
                        eprintln!("[STREAM {stream_id}] [КАПЧА] Ошибка решения: {error}");
                        GLOBAL_CAPTCHA_LOCKOUT.store(now_unix() + 60, Ordering::SeqCst);
                        return Err("CAPTCHA_WAIT_REQUIRED".to_owned());
                    }
                };
                let captcha_attempt = if captcha.captcha_attempt == "0" || captcha.captcha_attempt.is_empty() {
                    "1"
                } else {
                    &captcha.captcha_attempt
                };
                data = format!(
                    "vk_join_link=https://vk.com/call/join/{link}&name={escaped_name}&captcha_key=&captcha_sid={}&is_sound_captcha=0&success_token={}&captcha_ts={}&captcha_attempt={captcha_attempt}&access_token={token1}",
                    captcha.captcha_sid,
                    query_escape(&success_token),
                    captcha.captcha_ts
                );
                attempt += 1;
                continue;
            }
            return Err(format!("VK API error: {error}"));
        }
        break response.pointer("/response/token").and_then(Value::as_str)
            .ok_or_else(|| format!("missing token in response: {response}"))?.to_owned();
    };

    tokio::time::sleep(random_delay(100, 150)).await;

    let session_data = format!(
        r#"{{"version":2,"device_id":"{}","client_version":1.1,"client_type":"SDK_JS"}}"#,
        Uuid::new_v4()
    );
    let data = format!(
        "session_data={}&method=auth.anonymLogin&format=JSON&application_key={OK_APPLICATION_KEY}",
        query_escape(&session_data)
    );
    let response = do_request(client, cancellation, &data, "https://calls.okcdn.ru/fb.do", &profile).await?;
    let session_key = response.get("session_key").and_then(Value::as_str)
        .ok_or_else(|| format!("missing session_key in response: {response}"))?.to_owned();

    tokio::time::sleep(random_delay(100, 150)).await;

    let data = format!(
        "joinLink={link}&isVideo=false&protocolVersion=5&capabilities=2F7F&anonymToken={token2}&method=vchat.joinConversationByLink&format=JSON&application_key={OK_APPLICATION_KEY}&session_key={session_key}"
    );
    let response = do_request(client, cancellation, &data, "https://calls.okcdn.ru/fb.do", &profile).await?;
    let turn_server = response.get("turn_server").ok_or_else(|| format!("missing turn_server in response: {response}"))?;
    let username = turn_server.get("username").and_then(Value::as_str)
        .ok_or_else(|| "missing username in turn_server".to_owned())?.to_owned();
    let password = turn_server.get("credential").and_then(Value::as_str)
        .ok_or_else(|| "missing credential in turn_server".to_owned())?.to_owned();
    let urls = turn_server.get("urls").and_then(Value::as_array)
        .filter(|values| !values.is_empty())
        .ok_or_else(|| "missing or empty urls in turn_server".to_owned())?;
    eprintln!("[STREAM {stream_id}] [VK Auth] TURN-адресов: {}", urls.len());
    let mut addresses = Vec::new();
    for (index, value) in urls.iter().enumerate() {
        eprintln!("[STREAM {stream_id}] [VK Auth]   [{index}] {value}");
        if let Some(url) = value.as_str() {
            addresses.extend(turn_urls_to_addresses(&[url.to_owned()]));
        }
    }
    if addresses.is_empty() {
        return Err("no valid TURN addresses found".to_owned());
    }
    Ok((username, password, addresses))
}

pub async fn fetch_vk_creds(
    cancellation: CancellationToken,
    link: &str,
    stream_id: i64,
) -> Result<(String, String, Vec<String>), String> {
    if now_unix() < GLOBAL_CAPTCHA_LOCKOUT.load(Ordering::SeqCst) {
        return Err("CAPTCHA_WAIT_REQUIRED: global lockout active".to_owned());
    }
    let cookie_jar = Arc::new(Jar::default());
    let mut last_error = String::new();
    for attempt in 0..VK_CREDENTIAL_ATTEMPT_LIMIT {
        if cancellation.is_cancelled() {
            return Err("context canceled".to_owned());
        }
        let (client_id, client_secret) = VK_CREDENTIALS[attempt % VK_CREDENTIALS.len()];
        eprintln!(
            "[STREAM {stream_id}] [VK Auth] Вход с client_id={client_id} (попытка {}/{VK_CREDENTIAL_ATTEMPT_LIMIT})",
            attempt + 1
        );
        let client = new_client(&cancellation, Arc::clone(&cookie_jar))?;
        match get_token_chain(&cancellation, &client, link, stream_id, client_id, client_secret).await {
            Ok(credentials) => {
                eprintln!("[STREAM {stream_id}] [VK Auth] Вход с client_id={client_id} прошёл");
                return Ok(credentials);
            }
            Err(error) => {
                last_error = error.clone();
                eprintln!("[STREAM {stream_id}] [VK Auth] Ошибка входа с client_id={client_id}: {error}");
                if error.contains("VK call is unavailable") || error.contains("VK returns error:") && error.contains("error_code=") {
                    return Err(error);
                }
                if error.contains("CAPTCHA_WAIT_REQUIRED") || error.contains("FATAL_CAPTCHA") {
                    return Err(error);
                }
                if error.contains("error_code:29") || error.contains("error_code: 29") || error.contains("Rate limit") {
                    eprintln!("[STREAM {stream_id}] [VK Auth] VK включил rate limit, пробую другой client_id");
                }
                if attempt % VK_CREDENTIALS.len() == VK_CREDENTIALS.len() - 1
                    && attempt + 1 < VK_CREDENTIAL_ATTEMPT_LIMIT
                {
                    let wait = random_delay(900, 1799);
                    eprintln!("[STREAM {stream_id}] [VK Auth] Оба client_id не подошли, повтор через {wait:?}");
                    cancellable_delay(&cancellation, wait).await?;
                }
            }
        }
    }
    Err(format!("all VK credentials failed: {last_error}"))
}

pub async fn fetch_anonymous_credentials(
    cancellation: CancellationToken,
    link: &str,
    stream_id: i64,
) -> Result<(String, String, Vec<String>), String> {
    if crate::vk_account::get_vk_anon_path() == crate::vk_account::VK_ANON_PATH_LEGACY {
        eprintln!("[STREAM {stream_id}] [VK Auth] В настройках выбран старый способ, VK Calls пропускаю");
        return fetch_vk_creds(cancellation, link, stream_id).await;
    }

    match crate::vk_calls::get_vk_creds_via_vk_calls_path(cancellation.clone(), link, stream_id).await {
        Ok(credentials) => {
            eprintln!("[STREAM {stream_id}] [VK Auth] Вход через VK Calls выполнен");
            Ok(credentials)
        }
        Err(error) if error.kind == VkCallsFailureKind::CallUnavailable => {
            eprintln!("[STREAM {stream_id}] [VK Auth] VK Calls: ошибка звонка, повтор бесполезен: {error}");
            Err(error.to_string())
        }
        Err(error) if crate::vk_anon_disabled::is_vk_anon_disabled_error(Some(&error.to_string())) => {
            eprintln!("[STREAM {stream_id}] [VK Auth] VK Calls: анонимный вход отключён ({error})");
            Err(error.to_string())
        }
        Err(error) => {
            eprintln!("[STREAM {stream_id}] [VK Auth] VK Calls не сработал ({error}), пробую старый способ");
            fetch_vk_creds(cancellation, link, stream_id).await
        }
    }
}

}
