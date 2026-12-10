use crate::creds_teams_store::TurnCredentials;
use chrono::Utc;
use std::collections::HashMap;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use rand::Rng;
use tokio_util::sync::CancellationToken;
use tokio::sync::Mutex as AsyncMutex;

const STREAMS_PER_CACHE: i64 = 10;
const MAX_CACHE_ERRORS: i32 = 3;
const ERROR_WINDOW: Duration = Duration::from_secs(10);

pub const CREDENTIAL_LIFETIME: Duration = Duration::from_secs(10 * 60);
pub const CACHE_SAFETY_MARGIN: Duration = Duration::from_secs(60);

struct CacheEntry {
    credentials: Mutex<Option<TurnCredentials>>,
    refresh: AsyncMutex<()>,
    error_count: AtomicI32,
    last_error_time: Mutex<i64>,
}

impl Default for CacheEntry {
    fn default() -> Self {
        Self {
            credentials: Mutex::new(None),
            refresh: AsyncMutex::new(()),
            error_count: AtomicI32::new(0),
            last_error_time: Mutex::new(0),
        }
    }
}

static CREDENTIALS: OnceLock<Mutex<HashMap<i64, Arc<CacheEntry>>>> = OnceLock::new();

fn caches() -> &'static Mutex<HashMap<i64, Arc<CacheEntry>>> {
    CREDENTIALS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn cache_id(stream_id: i64) -> i64 {
    stream_id / STREAMS_PER_CACHE
}

pub fn get_stream_cache(stream_id: i64) -> Arc<CacheEntry> {
    let id = cache_id(stream_id);
    let mut entries = caches().lock().unwrap();
    entries.entry(id).or_insert_with(|| Arc::new(CacheEntry::default())).clone()
}

pub fn reset_error_count(stream_id: i64) {
    let cache = get_stream_cache(stream_id);
    cache.error_count.store(0, Ordering::SeqCst);
    *cache.last_error_time.lock().unwrap() = 0;
}

pub fn invalidate(stream_id: i64) {
    let cache = get_stream_cache(stream_id);
    *cache.credentials.lock().unwrap() = None;
    cache.error_count.store(0, Ordering::SeqCst);
    *cache.last_error_time.lock().unwrap() = 0;
    if crate::vk_account::get_vk_auth_mode() == crate::vk_account::VK_AUTH_MODE_TEAMS {
        crate::creds_teams_store::drop_teams_stored(cache_id(stream_id));
    }
    eprintln!("[STREAM {stream_id}] [VK Auth] Кэш кредов сброшен");
}

pub async fn get_or_refresh_credentials<F, Fut>(
    cancellation: &CancellationToken,
    stream_id: i64,
    link: &str,
    fetch: F,
) -> Result<TurnCredentials, String>
where
    F: FnOnce(String, i64) -> Fut,
    Fut: std::future::Future<Output = Result<TurnCredentials, String>>,
{
    let cache = get_stream_cache(stream_id);
    let id = cache_id(stream_id);

    if let Some(credentials) = cache.credentials.lock().unwrap().as_ref() {
        if credentials.link == link
            && Utc::now() < credentials.expires_at
            && !credentials.server_addrs.is_empty()
        {
            let expires = credentials.expires_at - Utc::now();
            let index = stream_id.rem_euclid(credentials.server_addrs.len() as i64) as usize;
            eprintln!(
                "[STREAM {stream_id}] [VK Auth] Креды из кэша {id}: TURN {} (всего {}), живут ещё {}",
                credentials.server_addrs[index],
                credentials.server_addrs.len(),
                expires.num_seconds()
            );
            return Ok(credentials.clone());
        }
    }

    let _refresh = cache.refresh.lock().await;
    if let Some(credentials) = cache.credentials.lock().unwrap().as_ref() {
        if credentials.link == link
            && Utc::now() < credentials.expires_at
            && !credentials.server_addrs.is_empty()
        {
            return Ok(credentials.clone());
        }
    }

    if cancellation.is_cancelled() {
        return Err("credential request cancelled".to_owned());
    }
    let mut fresh = tokio::select! {
        _ = cancellation.cancelled() => return Err("credential request cancelled".to_owned()),
        result = fetch(link.to_owned(), stream_id) => result?,
    };
    if Utc::now() >= fresh.expires_at
        || fresh.server_addrs.is_empty()
        || fresh.username.is_empty()
        || fresh.password.is_empty()
    {
        return Err("TURN source returned expired or incomplete credentials".to_owned());
    }
    fresh.link = link.to_owned();
    *cache.credentials.lock().unwrap() = Some(fresh.clone());
    Ok(fresh)
}

pub async fn get_or_refresh<F, Fut>(
    cancellation: &CancellationToken,
    stream_id: i64,
    link: &str,
    fetch: F,
) -> Result<(String, String, Vec<String>), String>
where
    F: FnOnce(String, i64) -> Fut,
    Fut: std::future::Future<Output = Result<TurnCredentials, String>>,
{
    let credentials = get_or_refresh_credentials(cancellation, stream_id, link, fetch).await?;
    Ok((
        credentials.username,
        credentials.password,
        credentials.server_addrs,
    ))
}

pub fn is_auth_error(error: &str) -> bool {
    error.contains("401")
        || error.contains("Unauthorized")
        || error.contains("authentication")
        || error.contains("invalid credential")
        || error.contains("stale nonce")
}

pub fn handle_auth_error(stream_id: i64) -> bool {
    let cache = get_stream_cache(stream_id);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    {
        let mut last = cache.last_error_time.lock().unwrap();
        if now - *last > ERROR_WINDOW.as_secs() as i64 {
            cache.error_count.store(0, Ordering::SeqCst);
        }
        *last = now;
    }
    let count = cache.error_count.fetch_add(1, Ordering::SeqCst) + 1;
    eprintln!(
        "[STREAM {stream_id}] [VK Auth] Ошибка авторизации TURN (кэш {}, {count}/{MAX_CACHE_ERRORS})",
        cache_id(stream_id)
    );
    if count >= MAX_CACHE_ERRORS {
        eprintln!(
            "[VK Auth] Ошибок авторизации подряд: {count}, сбрасываю кэш {}",
            cache_id(stream_id)
        );
        invalidate(stream_id);
        return true;
    }
    false
}

static VK_REQUEST_SERIALIZER: OnceLock<AsyncMutex<Option<Instant>>> = OnceLock::new();

fn vk_request_serializer() -> &'static AsyncMutex<Option<Instant>> {
    VK_REQUEST_SERIALIZER.get_or_init(|| AsyncMutex::new(None))
}

pub async fn fetch_serialized<F, Fut, T>(
    cancellation: &CancellationToken,
    fetch: F,
) -> Result<T, String>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<T, String>>,
{
    let mut last_fetch = vk_request_serializer().lock().await;
    let min_interval = {
        let mut rng = rand::thread_rng();
        Duration::from_millis(rng.gen_range(600..=999))
    };
    if let Some(previous) = *last_fetch {
        let elapsed = previous.elapsed();
        if elapsed < min_interval {
            tokio::select! {
                _ = cancellation.cancelled() => return Err("credential request cancelled".to_owned()),
                _ = tokio::time::sleep(min_interval - elapsed) => {}
            }
        }
    }

    let result = tokio::select! {
        _ = cancellation.cancelled() => Err("credential request cancelled".to_owned()),
        result = fetch() => result,
    };
    *last_fetch = Some(Instant::now());
    result
}


#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration as ChronoDuration, Utc};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::task::JoinSet;

    fn credentials(username: String, expires_at: chrono::DateTime<Utc>) -> TurnCredentials {
        TurnCredentials {
            username,
            password: "local".to_owned(),
            server_addrs: vec!["127.0.0.1:3478".to_owned()],
            expires_at,
            link: String::new(),
        }
    }

    #[tokio::test]
    async fn refresh_uses_source_expiry_and_serializes_concurrent_refreshes() {
        let stream_id = 9_100_001;
        let cancellation = CancellationToken::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let source_calls = Arc::clone(&calls);
        let first = get_or_refresh_credentials(
            &cancellation,
            stream_id,
            "local",
            move |_, _| async move {
                let number = source_calls.fetch_add(1, Ordering::SeqCst) + 1;
                Ok(credentials(
                    number.to_string(),
                    Utc::now() + ChronoDuration::hours(1),
                ))
            },
        )
        .await
        .unwrap();
        assert_eq!(first.username, "1");

        let cache = get_stream_cache(stream_id);
        cache.credentials.lock().unwrap().as_mut().unwrap().expires_at =
            Utc::now() - ChronoDuration::seconds(1);

        let mut tasks = JoinSet::new();
        for _ in 0..8 {
            let cancellation = cancellation.clone();
            let source_calls = Arc::clone(&calls);
            tasks.spawn(async move {
                get_or_refresh_credentials(
                    &cancellation,
                    stream_id,
                    "local",
                    move |_, _| async move {
                        let number = source_calls.fetch_add(1, Ordering::SeqCst) + 1;
                        Ok(credentials(
                            number.to_string(),
                            Utc::now() + ChronoDuration::hours(1),
                        ))
                    },
                )
                .await
            });
        }
        while let Some(result) = tasks.join_next().await {
            assert_eq!(result.unwrap().unwrap().username, "2");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn expired_source_credentials_are_rejected() {
        let stream_id = 9_200_001;
        let cancellation = CancellationToken::new();
        let result = get_or_refresh_credentials(
            &cancellation,
            stream_id,
            "local",
            |_, _| async move {
                Ok(credentials(
                    "expired".to_owned(),
                    Utc::now() - ChronoDuration::minutes(1),
                ))
            },
        )
        .await;

        assert!(result.is_err());
        assert!(get_stream_cache(stream_id)
            .credentials
            .lock()
            .unwrap()
            .is_none());
    }
}
