use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs;
use std::io::{self, Read};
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
    pub reply_size: usize,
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
    pub ports: Option<std::collections::HashMap<String, i32>>,
    #[serde(rename = "pad", skip_serializing_if = "String::is_empty", default)]
    pub pad: String,
}

fn is_zero(value: &usize) -> bool { *value == 0 }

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
    let request: DiagRequest = serde_json::from_slice(&plain[DIAG_REQUEST_MAGIC.len()..]).ok()?;
    if request.nonce.len() != 32 || hex::decode(&request.nonce).is_err() {
        return None;
    }
    Some(request)
}

pub fn build_diag_reply(mut reply: DiagReply, size: usize) -> Vec<u8> {
    let mut body = serde_json::to_vec(&reply).unwrap_or_default();
    let mut output = [DIAG_REPLY_MAGIC.as_bytes(), body.as_slice()].concat();
    let size = size.min(DIAG_MAX_REPLY);
    let needed = size.saturating_sub(output.len() + 9);
    if needed > 0 {
        reply.pad = "0".repeat(needed);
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
        eprintln!("[DIAG] {} повреждён, создаю новый ключ диагностики", path.display());
    }
    let mut secret = vec![0u8; 32];
    rand::rngs::OsRng.try_fill_bytes(&mut secret)
        .map_err(|error| io::Error::other(error.to_string()))?;
    fs::create_dir_all(dir.as_ref())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.as_ref(), fs::Permissions::from_mode(0o700))?;
    }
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
