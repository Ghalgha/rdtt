use rand::Rng;
use std::time::{Duration, Instant};

pub const WORKERS_PER_GROUP: usize = 9;
pub const ACCOUNT_DEFAULT_WORKERS_PER_HASH: usize = 8;
pub const ACCOUNT_MAX_WORKERS_PER_HASH: usize = 10;

pub const MAX_VK_HASHES: i32 = 10;
pub const MAX_TOTAL_WORKERS: i32 = 162;
pub const TEAMS_MAX_WORKERS: i32 = 54;
pub const TEAMS_LINK_PLACEHOLDER: &str = "vkteams";

pub fn max_anonymous_workers(hash_count: i32) -> i32 {
    (hash_count.clamp(1, MAX_VK_HASHES) * WORKERS_PER_GROUP as i32 * 3).min(MAX_TOTAL_WORKERS)
}

/// Port of SettingsStore.clampAccountWorkersPerHash.
pub fn clamp_account_workers_per_hash(value: i32) -> i32 {
    if value <= 0 {
        ACCOUNT_DEFAULT_WORKERS_PER_HASH as i32
    } else {
        value.min(ACCOUNT_MAX_WORKERS_PER_HASH as i32)
    }
}

/// Port of SettingsStore.accountWorkers.
pub fn account_workers(hash_count: i32, per_hash: i32) -> i32 {
    hash_count.clamp(1, MAX_VK_HASHES) * clamp_account_workers_per_hash(per_hash)
}

pub fn max_account_workers(hash_count: i32) -> i32 {
    hash_count.clamp(1, MAX_VK_HASHES) * ACCOUNT_MAX_WORKERS_PER_HASH as i32
}

pub fn teams_workers(requested: i32) -> i32 {
    requested.clamp(WORKERS_PER_GROUP as i32, TEAMS_MAX_WORKERS)
        / WORKERS_PER_GROUP as i32 * WORKERS_PER_GROUP as i32
}

pub fn max_workers(account_mode: bool, hash_count: i32, teams: bool) -> i32 {
    if teams {
        TEAMS_MAX_WORKERS
    } else if account_mode {
        max_account_workers(hash_count)
    } else {
        max_anonymous_workers(hash_count).min(MAX_TOTAL_WORKERS)
    }
}

pub fn min_workers(account_mode: bool) -> i32 {
    if account_mode { 1 } else { WORKERS_PER_GROUP as i32 }
}
pub const ALLOCATE_GATE_INTERVAL: Duration = Duration::from_millis(100);

pub fn clamp_account_per_hash(n: i32) -> usize {
    if n <= 0 {
        ACCOUNT_DEFAULT_WORKERS_PER_HASH
    } else {
        (n as usize).min(ACCOUNT_MAX_WORKERS_PER_HASH)
    }
}

pub fn account_worker_plan(requested: usize, per_hash: i32, hash_count: usize) -> (usize, usize) {
    let group_size = clamp_account_per_hash(per_hash);
    let hash_count = hash_count.max(1);
    (requested.min(group_size * hash_count).max(1), group_size)
}

pub fn quota_retry_delay(streak: u32) -> Duration {
    let streak = streak.max(1);
    let seconds = 2u64.saturating_mul(1u64.checked_shl(streak - 1).unwrap_or(u64::MAX)).min(30);
    Duration::from_secs(seconds) + Duration::from_millis(rand::thread_rng().gen_range(0..1000))
}

pub fn worker_retry_delay(attempt: u32) -> Duration {
    let attempt = attempt.max(1);
    let millis = 500u64.saturating_mul(1u64.checked_shl(attempt - 1).unwrap_or(u64::MAX)).min(8000);
    Duration::from_millis(millis) + Duration::from_millis(rand::thread_rng().gen_range(0..500))
}

pub fn parse_hashes(raw: &str) -> Vec<String> {
    let mut result = Vec::new();
    for hash in raw.split(|c: char| matches!(c, ',' | ';' | '\n' | '\r' | '\t' | ' ')) {
        let hash = normalize_vk_join_hash(hash);
        if !hash.is_empty() && !result.contains(&hash) {
            result.push(hash);
        }
    }
    result
}

pub fn normalize_vk_join_hash(input: &str) -> String {
    let mut value = input.trim().trim_matches(['<', '>', '"', '\'']).to_string();
    if value.is_empty() {
        return value;
    }
    let lower = value.to_ascii_lowercase();
    if let Some(index) = lower.find("/call/join/") {
        value = value[index + "/call/join/".len()..].to_string();
    } else if lower.starts_with("http://") || lower.starts_with("https://") {
        return String::new();
    }
    if let Some(index) = value.find(['?', '#', '/']) {
        value.truncate(index);
    }
    value.trim().trim_matches('/').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_worker_plan_matches_all_source_cases() {
        let cases = [
            ("default 8 workers across 5 hashes", 40, 8, 5, 40, 8),
            ("requested count exceeds quota", 162, 8, 5, 40, 8),
            ("maximum 10 per hash", 60, 10, 6, 60, 10),
            ("per-hash limit is capped at 10", 100, 15, 3, 30, 10),
            ("legacy application without flag", 4, 0, 2, 4, 8),
            ("one hash", 50, 8, 1, 8, 8),
            ("fewer workers than group size", 3, 3, 1, 3, 3),
            ("zero requested workers", 0, 8, 3, 1, 8),
            ("no hashes", 20, 8, 0, 8, 8),
            ("negative per-hash limit", 9, -1, 2, 9, 8),
        ];

        for (name, requested, per_hash, hashes, want_total, want_group_size) in cases {
            let (total, group_size) = account_worker_plan(requested, per_hash, hashes);
            assert_eq!((total, group_size), (want_total, want_group_size), "{name}");
            let group_count = (total + group_size - 1) / group_size;
            assert!(group_count <= hashes.max(1), "{name}: too many groups");
            assert!(group_size <= ACCOUNT_MAX_WORKERS_PER_HASH, "{name}: group too large");
        }
    }

    #[test]
    fn settings_worker_limits_match_source() {
        assert_eq!(max_anonymous_workers(0), 27);
        assert_eq!(max_anonymous_workers(6), 162);
        assert_eq!(max_anonymous_workers(10), 162);
        assert_eq!(clamp_account_workers_per_hash(0), 8);
        assert_eq!(clamp_account_workers_per_hash(15), 10);
        assert_eq!(account_workers(0, 0), 8);
        assert_eq!(account_workers(6, 8), 48);
        assert_eq!(account_workers(6, 15), 60);
        assert_eq!(max_account_workers(0), 10);
        assert_eq!(max_account_workers(6), 60);
        assert_eq!(teams_workers(1), 9);
        assert_eq!(teams_workers(17), 9);
        assert_eq!(teams_workers(20), 18);
        assert_eq!(teams_workers(100), 54);
        assert_eq!(max_workers(false, 2, false), 54);
        assert_eq!(max_workers(true, 2, false), 20);
        assert_eq!(max_workers(false, 1, true), 54);
        assert_eq!(min_workers(false), 9);
        assert_eq!(min_workers(true), 1);
        assert_eq!(TEAMS_LINK_PLACEHOLDER, "vkteams");
    }

    #[test]
    fn retry_delays_follow_exponential_caps() {
        for streak in [0, 1, 2, 3, 4, 5, 6, 20] {
            let delay = quota_retry_delay(streak);
            let base = match streak { 0 | 1 => 2, 2 => 4, 3 => 8, 4 => 16, _ => 30 };
            assert!(delay >= Duration::from_secs(base));
            assert!(delay < Duration::from_secs(base) + Duration::from_secs(1));
        }
        for attempt in [0, 1, 2, 3, 5, 50] {
            let delay = worker_retry_delay(attempt);
            let base = match attempt { 0 | 1 => 500, 2 => 1000, 3 => 2000, 4 => 4000, _ => 8000 };
            assert!(delay >= Duration::from_millis(base));
            assert!(delay < Duration::from_millis(base + 500));
        }
    }

}


use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::credentials;
use crate::creds_teams_store::TurnCredentials;
use crate::dispatcher::Dispatcher;
use crate::session::run_session;
use crate::stats::Stats;
use crate::turn_endpoint::TurnParams;

pub struct WorkerGroupArgs {
    pub cancellation: CancellationToken,
    pub group_id: i64,
    pub hash_index: usize,
    pub params: TurnParams,
    pub peer: SocketAddr,
    pub dispatcher: Arc<Dispatcher>,
    pub local_port: String,
    pub get_config: bool,
    pub config_channel: Option<mpsc::Sender<Vec<u8>>>,
    pub worker_ids: Vec<usize>,
    pub pause_flag: Arc<AtomicI32>,
    pub device_id: String,
    pub password: String,
    pub stats: Arc<Stats>,
    pub wait_ready: Option<oneshot::Receiver<()>>,
    pub signal_ready: Option<oneshot::Sender<()>>,
}

pub async fn run_worker_group<F, Fut>(
    args: WorkerGroupArgs,
    fetch_credentials: F,
) -> Result<(), String>
where
    F: Fn(String, i64) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<TurnCredentials, String>> + Send + 'static,
{
    if let Some(wait_ready) = args.wait_ready {
        tokio::select! {
            _ = args.cancellation.cancelled() => return Ok(()),
            result = wait_ready => {
                if result.is_err() {
                    return Ok(());
                }
            }
        }
    }

    while args.pause_flag.load(Ordering::SeqCst) != 0 {
        tokio::select! {
            _ = args.cancellation.cancelled() => return Ok(()),
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
    }

    if args.params.hashes.is_empty() {
        return Err("TURN params contain no VK hashes".to_owned());
    }
    let link = args.params.hashes[args.hash_index % args.params.hashes.len()].clone();
    let stream_id = args.group_id * 100;
    match credentials::get_or_refresh_credentials(
        &args.cancellation,
        stream_id,
        &link,
        fetch_credentials.clone(),
    )
    .await {
        Ok(_) => crate::client_main::mark_diag_credentials_ready(),
        Err(error) => {
            crate::client_main::mark_diag_credentials_failed();
            return Err(error);
        }
    }

    if let Some(signal_ready) = args.signal_ready {
        tokio::spawn(async move {
            let delay = 500 + rand::thread_rng().gen_range(0..250);
            tokio::time::sleep(Duration::from_millis(delay)).await;
            let _ = signal_ready.send(());
        });
    }

    let group_cancel = args.cancellation.child_token();
    let (allocate_tx, allocate_rx) = mpsc::channel(1);
    let allocate_gate = Arc::new(AsyncMutex::new(allocate_rx));
    let ticker_cancel = group_cancel.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(ALLOCATE_GATE_INTERVAL);
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = ticker_cancel.cancelled() => return,
                _ = ticker.tick() => {
                    let _ = allocate_tx.try_send(Instant::now());
                }
            }
        }
    });

    let config_sent = Arc::new(AtomicBool::new(!args.get_config));
    let config_request_in_flight = Arc::new(AtomicBool::new(false));
    let refresh_lock = Arc::new(AsyncMutex::new(()));
    let last_refresh = Arc::new(AtomicI64::new(0));
    let mut workers = JoinSet::new();
    let group_get_config = args.get_config;

    for (index, worker_id) in args.worker_ids.iter().copied().enumerate() {
        let delay = Duration::from_millis(index as u64 * 75);
        let cancellation = group_cancel.clone();
        let params = args.params.clone();
        let peer = args.peer;
        let dispatcher = Arc::clone(&args.dispatcher);
        let local_port = args.local_port.clone();
        let config_channel = args.config_channel.clone();
        let device_id = args.device_id.clone();
        let password = args.password.clone();
        let stats = Arc::clone(&args.stats);
        let gate = Arc::clone(&allocate_gate);
        let config_sent = Arc::clone(&config_sent);
        let config_request_in_flight = Arc::clone(&config_request_in_flight);
        let refresh_lock = Arc::clone(&refresh_lock);
        let last_refresh = Arc::clone(&last_refresh);
        let link = link.clone();
        let fetch = fetch_credentials.clone();

        workers.spawn(async move {
            tokio::select! {
                _ = cancellation.cancelled() => return,
                _ = tokio::time::sleep(delay) => {}
            }

            let mut should_get_config = group_get_config;
            let mut attempt = 0u32;
            let mut quota_streak = 0u32;

            loop {
                if cancellation.is_cancelled() {
                    return;
                }

                let get_config_now = should_get_config
                    && !config_sent.load(Ordering::SeqCst)
                    && config_request_in_flight
                        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok();
                let channel = if get_config_now { config_channel.clone() } else { None };
                let started = Instant::now();

                let result = run_session(
                    &cancellation,
                    params.clone(),
                    stream_id,
                    &link,
                    worker_id,
                    peer,
                    Arc::clone(&dispatcher),
                    &local_port,
                    get_config_now,
                    channel,
                    &device_id,
                    &password,
                    Arc::clone(&stats),
                    Some(Arc::clone(&gate)),
                    fetch.clone(),
                )
                .await;

                let mut config_delivered = false;
                let session_error = match result {
                    Ok(delivered) => {
                        config_delivered = delivered;
                        None
                    }
                    Err(error) => Some(error),
                };

                if get_config_now {
                    if config_delivered {
                        config_sent.store(true, Ordering::SeqCst);
                        should_get_config = false;
                    } else {
                        config_request_in_flight.store(false, Ordering::SeqCst);
                    }
                }

                let mut quota_retry = false;
                let mut fast_retry = false;
                if let Some(error) = session_error {
                    if cancellation.is_cancelled() {
                        return;
                    }
                    let lower = error.to_ascii_lowercase();
                    let mut error = error;
                    let hint = crate::errhint::worker_error_hint(Some(&error));
                    if !hint.is_empty() {
                        error.push_str(" | ");
                        error.push_str(hint);
                    } else if lower.contains("rate limit")
                        || lower.contains("flood control")
                        || lower.contains("ip mismatch")
                        || lower.contains("error 29")
                    {
                        error.push_str(" (ошибка со стороны ВК)");
                    }
                    fast_retry = lower.contains("broken pipe")
                        || lower.contains("connection reset by peer")
                        || lower.contains("unexpected eof");

                    let allocate_attribute_missing = lower.contains("turn allocate")
                        && lower.contains("attribute not found");
                    let is_quota = lower.contains("quota") || error.contains("486");
                    quota_retry = is_quota;
                    let refresh_needed = !is_quota
                        && (allocate_attribute_missing
                            || lower.contains("turn allocate auth")
                            || lower.contains("invalid credential")
                            || lower.contains("stale nonce")
                            || lower.contains("allocation mismatch")
                            || lower.contains("error 508"));

                    if error.contains("хеш мёртв") || error.contains("FATAL_AUTH") {
                        return;
                    }

                    attempt = attempt.saturating_add(1);
                    if is_quota {
                        quota_streak = quota_streak.saturating_add(1);
                        if quota_streak >= 2
                            && crate::vk_account::get_vk_auth_mode() != "account"
                        {
                            refresh_group_credentials(
                                &cancellation,
                                stream_id,
                                &link,
                                &fetch,
                                &refresh_lock,
                                &last_refresh,
                            )
                            .await;
                        }
                    } else if allocate_attribute_missing || refresh_needed {
                        refresh_group_credentials(
                            &cancellation,
                            stream_id,
                            &link,
                            &fetch,
                            &refresh_lock,
                            &last_refresh,
                        )
                        .await;
                    }

                    if lower.contains("error 29") || lower.contains("cannot create socket") {
                        return;
                    }
                    eprintln!("[ВОРКЕР #{worker_id}] Ошибка (попытка {attempt}): {error}");
                }

                if cancellation.is_cancelled() {
                    return;
                }
                if started.elapsed() > Duration::from_secs(60) {
                    attempt = 1;
                }
                if !quota_retry {
                    quota_streak = 0;
                }

                let retry_delay = if quota_retry {
                    quota_retry_delay(quota_streak)
                } else if fast_retry {
                    Duration::from_secs(1 + rand::thread_rng().gen_range(0..3))
                } else {
                    worker_retry_delay(attempt)
                };
                tokio::select! {
                    _ = cancellation.cancelled() => return,
                    _ = tokio::time::sleep(retry_delay) => {}
                }
            }
        });
    }

    while workers.join_next().await.is_some() {}
    group_cancel.cancel();
    Ok(())
}

async fn refresh_group_credentials<F, Fut>(
    cancellation: &CancellationToken,
    stream_id: i64,
    link: &str,
    fetch_credentials: &F,
    refresh_lock: &AsyncMutex<()>,
    last_refresh: &AtomicI64,
) where
    F: Fn(String, i64) -> Fut + Sync,
    Fut: std::future::Future<Output = Result<TurnCredentials, String>> + Send,
{
    let _guard = refresh_lock.lock().await;
    let now = unix_seconds();
    let previous = last_refresh.load(Ordering::SeqCst);
    if previous > 0 && now.saturating_sub(previous) < 15 {
        return;
    }

    credentials::invalidate(stream_id);
    if crate::vk_account::get_vk_auth_mode() == "account" {
        crate::vk_account::invalidate_injected_turn_creds(link);
    }
    let fetch_link = link.to_owned();
    if credentials::get_or_refresh_credentials(
        cancellation,
        stream_id,
        link,
        move |_, _| fetch_credentials(fetch_link, stream_id),
    )
    .await
    .is_ok()
    {
        last_refresh.store(unix_seconds(), Ordering::SeqCst);
    }
}

fn unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
