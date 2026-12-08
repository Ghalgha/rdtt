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
