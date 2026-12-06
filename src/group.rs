use rand::Rng;
use std::time::Duration;

pub const WORKERS_PER_GROUP: usize = 9;
pub const ACCOUNT_DEFAULT_WORKERS_PER_HASH: usize = 8;
pub const ACCOUNT_MAX_WORKERS_PER_HASH: usize = 10;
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
    for hash in raw.split(|c: char| matches!(c, ',' | ';' | '\\n' | '\\r' | '\\t' | ' ')) {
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
    fn account_worker_limits_match_source() {
        assert_eq!(clamp_account_per_hash(0), 8);
        assert_eq!(clamp_account_per_hash(-1), 8);
        assert_eq!(clamp_account_per_hash(1), 1);
        assert_eq!(clamp_account_per_hash(99), 10);
        assert_eq!(account_worker_plan(30, 8, 2), (16, 8));
        assert_eq!(account_worker_plan(30, 8, 0), (8, 8));
        assert_eq!(account_worker_plan(0, 3, 2), (1, 3));
    }

    #[test]
    fn retry_delays_follow_exponential_caps() {
        for streak in [1, 2, 3, 4, 5, 6, 20] {
            let delay = quota_retry_delay(streak);
            let base = match streak { 1 => 2, 2 => 4, 3 => 8, 4 => 16, _ => 30 };
            assert!(delay >= Duration::from_secs(base));
            assert!(delay < Duration::from_secs(base) + Duration::from_secs(1));
        }
        for attempt in [1, 2, 3, 4, 5, 20] {
            let delay = worker_retry_delay(attempt);
            let base = match attempt { 1 => 500, 2 => 1000, 3 => 2000, 4 => 4000, _ => 8000 };
            assert!(delay >= Duration::from_millis(base));
            assert!(delay < Duration::from_millis(base + 500));
        }
    }

    #[test]
    fn hash_parser_normalizes_and_deduplicates() {
        assert_eq!(parse_hashes("abc, <https://vk.com/call/join/def?x=1>; abc\n ghi"), vec!["abc", "def", "ghi"]);
        assert_eq!(normalize_vk_join_hash("https://example.com/other"), "");
        assert_eq!(normalize_vk_join_hash("<xyz/>"), "xyz");
    }
}
