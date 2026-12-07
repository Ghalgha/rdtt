use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine;
use hmac::{Hmac, Mac};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256, Sha256 as HmacSha256};
use subtle::ConstantTimeEq;

use crate::server_db::{Database, PasswordEntry, is_password_expired, unix_now};

type HmacSha256Mac = Hmac<HmacSha256>;
const CHALLENGE_TTL: Duration = Duration::from_secs(60);
const RATE_WINDOW: Duration = Duration::from_secs(60);
const RATE_LIMIT: usize = 30;
const MAX_CHALLENGES: usize = 8192;

#[derive(Clone, Copy, Debug, Default)]
struct AuthAttempt { window_start: Option<Instant>, count: usize }

#[derive(Default)]
struct ChallengeState {
    items: HashMap<String, Instant>,
    attempts: HashMap<String, AuthAttempt>,
}

static CHALLENGES: OnceLock<Mutex<ChallengeState>> = OnceLock::new();
fn state() -> &'static Mutex<ChallengeState> { CHALLENGES.get_or_init(|| Mutex::new(ChallengeState::default())) }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileChallengeError(pub &'static str);

fn split_remote_host(remote_addr: &str) -> &str {
    let Some(colon) = remote_addr.rfind(':') else { return remote_addr; };
    let (host, bracket_start, bracket_end) = if remote_addr.starts_with('[') {
        let Some(end) = remote_addr.find(']') else { return remote_addr; };
        if end + 1 != colon { return remote_addr; }
        (&remote_addr[1..end], 1, end + 1)
    } else {
        let host = &remote_addr[..colon];
        if host.contains(':') { return remote_addr; }
        (host, 0, 0)
    };
    if remote_addr[bracket_start..].contains('[') || remote_addr[bracket_end..].contains(']') {
        return remote_addr;
    }
    host
}

pub fn create_profile_challenge(remote_addr: &str, now: Instant) -> Result<String, ProfileChallengeError> {
    let host = split_remote_host(remote_addr);
    let mut state = state().lock().unwrap();
    state.attempts.retain(|_, attempt| attempt.window_start.is_some_and(|start| now.duration_since(start) <= RATE_WINDOW));
    let attempt = state.attempts.entry(host.to_owned()).or_default();
    if attempt.window_start.is_none_or(|start| now.duration_since(start) > RATE_WINDOW) {
        *attempt = AuthAttempt { window_start: Some(now), count: 0 };
    }
    if attempt.count >= RATE_LIMIT { return Err(ProfileChallengeError("Too many requests")); }
    attempt.count += 1;
    state.items.retain(|_, expiry| *expiry > now);
    if state.items.len() >= MAX_CHALLENGES { return Err(ProfileChallengeError("Too many requests")); }
    let mut bytes = [0u8; 32];
    OsRng.try_fill_bytes(&mut bytes).map_err(|_| ProfileChallengeError("Internal error"))?;
    let nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    state.items.insert(nonce.clone(), now + CHALLENGE_TTL);
    Ok(nonce)
}

pub fn profile_key_id(password: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"WDTT-PROFILE-ID-v1\0");
    hash.update(password.as_bytes());
    hex::encode(hash.finalize())
}

pub fn profile_proof(password: &str, action: &str, device_id: &str, nonce: &str) -> Vec<u8> {
    let mut mac = HmacSha256Mac::new_from_slice(password.as_bytes()).expect("HMAC accepts keys of any length");
    mac.update(format!("{action}\n{device_id}\n{nonce}").as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// Validates and consumes a one-time challenge after the password proof succeeds.
pub fn authenticate_profile_request(
    db: &Database, action: &str, device_id: &str, nonce: &str, key_id: &str, proof_hex: &str, now: Instant,
) -> Option<(String, String)> {
    if device_id.is_empty() || nonce.is_empty() || key_id.is_empty() { return None; }
    let proof = hex::decode(proof_hex).ok()?;
    if proof.len() != 32 { return None; }
    let mut matched: Option<(String, String)> = None;
    for (password, entry) in &db.passwords {
        let candidate = profile_key_id(password);
        if candidate.as_bytes().ct_eq(key_id.as_bytes()).unwrap_u8() != 1
            || is_password_expired(Some(entry), unix_now()) || entry.is_deactivated { continue; }
        let expected = profile_proof(password, action, device_id, nonce);
        if expected.as_slice().ct_eq(proof.as_slice()).unwrap_u8() == 1 {
            matched = Some((password.clone(), device_id.to_owned()));
            break;
        }
        return None;
    }
    let matched = matched?;
    let mut state = state().lock().unwrap();
    let expiry = state.items.get(nonce).copied()?;
    if expiry <= now { state.items.remove(nonce); return None; }
    state.items.remove(nonce);
    Some(matched)
}

/// Removes a device binding from a password entry and returns the IDs removed
/// from the database so the caller can remove their active WireGuard peers.
pub fn unbind_devices(db: &mut Database, password: &str, target_device_id: &str) -> Vec<(String, String)> {
    let mut removed = Vec::new();
    let (passwords, devices) = (&mut db.passwords, &mut db.devices);
    let Some(entry) = passwords.get_mut(password) else { return removed; };
    if target_device_id.is_empty() {
        if !entry.device_id.is_empty() {
            if let Some(device) = devices.remove(&entry.device_id) {
                removed.push((entry.device_id.clone(), device.pub_key));
            }
            entry.device_id.clear();
        }
        if let Some(ids) = entry.device_ids.take() {
            for id in ids {
                if let Some(device) = devices.remove(&id) { removed.push((id, device.pub_key)); }
            }
        }
    } else {
        if entry.device_id == target_device_id { entry.device_id.clear(); }
        let ids = entry.device_ids.take().unwrap_or_default();
        let mut kept = Vec::new();
        for id in ids {
            if id == target_device_id {
                if let Some(device) = devices.remove(&id) { removed.push((id, device.pub_key)); }
            } else { kept.push(id); }
        }
        entry.device_ids = Some(kept.clone());
        if kept.len() == 1 {
            entry.device_id = kept[0].clone();
        } else if kept.len() > 1 {
            entry.device_id = "multi".to_owned();
        }
    }
    removed
}

fn remove_device(db: &mut Database, id: &str, removed: &mut Vec<(String, String)>) {
    if let Some(device) = db.devices.remove(id) {
        removed.push((id.to_owned(), device.pub_key));
    }
}

pub fn profile_status_counts(entry: &PasswordEntry, active_device_ids: &[String], current_device_id: &str) -> (i64, usize, usize, bool) {
    let max_devices = if entry.max_devices <= 0 { 1 } else { entry.max_devices };
    let bound: Vec<&str> = entry.device_ids.as_ref().map(|ids| ids.iter().map(String::as_str).collect())
        .unwrap_or_else(|| if entry.device_id.is_empty() { Vec::new() } else { vec![entry.device_id.as_str()] });
    let active = bound.iter().filter(|id| active_device_ids.iter().any(|active| active == **id)).count();
    let current_bound = bound.iter().any(|id| *id == current_device_id);
    (max_devices, bound.len(), active, current_bound)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server_db::{ClientDevice, PasswordEntry};

    #[test]
    fn remote_host_matches_net_split_host_port_behavior() {
        assert_eq!(split_remote_host("127.0.0.1:1234"), "127.0.0.1");
        assert_eq!(split_remote_host("[2001:db8::1]:1234"), "2001:db8::1");
        assert_eq!(split_remote_host("2001:db8::1"), "2001:db8::1");
        assert_eq!(split_remote_host("127.0.0.1:not-a-number"), "127.0.0.1");
        assert_eq!(split_remote_host(":1234"), "");
        assert_eq!(split_remote_host("127.0.0.1:"), "127.0.0.1");
        assert_eq!(split_remote_host("[2001:db8::1]:not-a-number"), "2001:db8::1");
        assert_eq!(split_remote_host("[2001:db8::1]:12:34"), "[2001:db8::1]:12:34");
        assert_eq!(split_remote_host("[2001:db8::1]x:1234"), "[2001:db8::1]x:1234");
        assert_eq!(split_remote_host("127.0.0.1:12]34"), "127.0.0.1:12]34");
        assert_eq!(split_remote_host("malformed"), "malformed");
    }

    #[test]
    fn challenge_is_rate_limited_and_one_time() {
        let now = Instant::now();
        let nonce = create_profile_challenge("127.0.0.1:1234", now).unwrap();
        let mut db = Database::default();
        db.passwords.insert("secret".into(), PasswordEntry::default());
        let proof = hex::encode(profile_proof("secret", "status", "device", &nonce));
        assert!(authenticate_profile_request(&db, "status", "device", &nonce, &profile_key_id("secret"), &proof, now).is_some());
        assert!(authenticate_profile_request(&db, "status", "device", &nonce, &profile_key_id("secret"), &proof, now).is_none());
        for _ in 0..RATE_LIMIT { create_profile_challenge("127.0.0.2:1", now).unwrap(); }
        assert_eq!(create_profile_challenge("127.0.0.2:1", now).unwrap_err().0, "Too many requests");
    }

    #[test]
    fn unbind_removes_database_devices_and_returns_public_keys() {
        let mut db = Database::default();
        db.devices.insert("d1".into(), ClientDevice { device_id: "d1".into(), pub_key: "AQID".into(), ..Default::default() });
        let entry = PasswordEntry { device_id: "d1".into(), ..Default::default() };
        db.passwords.insert("pass".into(), entry);
        let removed = unbind_devices(&mut db, "pass", "");
        assert_eq!(removed, vec![("d1".into(), "AQID".into())]);
        assert!(db.devices.is_empty());
        assert!(db.passwords["pass"].device_id.is_empty());
    }

    #[test]
    fn unbind_removes_legacy_single_device_when_device_ids_is_absent() {
        let mut db = Database::default();
        db.devices.insert("legacy".into(), ClientDevice { device_id: "legacy".into(), pub_key: "AQID".into(), ..Default::default() });
        db.passwords.insert("pass".into(), PasswordEntry { device_id: "legacy".into(), device_ids: None, ..Default::default() });
        let removed = unbind_devices(&mut db, "pass", "");
        assert_eq!(removed, vec![("legacy".into(), "AQID".into())]);
        assert!(!db.devices.contains_key("legacy"));
    }

    #[test]
    fn profile_key_id_matches_domain_separation() {
        assert_eq!(profile_key_id("password").len(), 64);
    }
}
