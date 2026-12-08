use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};

const PASS_CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789";
pub const GENERATED_PASSWORD_LEN: usize = 16;
pub const MAX_GENERATED_PASSWORDS: usize = 10;

fn is_false(value: &bool) -> bool { !*value }

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientDevice {
    pub device_id: String,
    pub ip: String,
    pub priv_key: String,
    pub pub_key: String,
    pub down_bytes: i64,
    pub up_bytes: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub raw_ip: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub raw_owner_id: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PasswordEntry {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    pub device_id: String,
    pub device_ids: Option<Vec<String>>,
    pub max_devices: i64,
    pub expires_at: i64,
    pub down_bytes: i64,
    pub up_bytes: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vk_hash: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ports: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_deactivated: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Database {
    #[serde(skip)]
    pub main_password: String,
    #[serde(skip)]
    pub admin_id: String,
    #[serde(skip)]
    pub bot_token: String,
    #[serde(default)]
    pub passwords: HashMap<String, PasswordEntry>,
    #[serde(default)]
    pub devices: HashMap<String, ClientDevice>,
}

pub fn password_entry_has_device(entry: Option<&PasswordEntry>, device_id: &str) -> bool {
    let Some(entry) = entry else { return false; };
    if entry.device_id == device_id { return true; }
    entry.device_ids.as_ref().is_some_and(|ids| ids.iter().any(|id| id == device_id))
}

impl PasswordEntry {
    pub fn can_connect_and_bind(&mut self, device_id: &str) -> bool {
        let limit = if self.max_devices <= 0 { 1 } else { self.max_devices as usize };
        if let Some(ids) = self.device_ids.as_ref() {
            if ids.iter().any(|id| id == device_id) { return true; }
        }
        let current_len = self.device_ids.as_ref().map_or(0, Vec::len);
        if current_len == 0 && !self.device_id.is_empty() {
            if self.device_id == device_id {
                self.device_ids = Some(vec![device_id.to_string()]);
                return true;
            }
            if limit == 1 { return false; }
            self.device_ids = Some(vec![self.device_id.clone()]);
        }
        let ids = self.device_ids.get_or_insert_with(Vec::new);
        if ids.len() < limit {
            ids.push(device_id.to_string());
            self.device_id = if ids.len() == 1 { device_id.to_string() } else { "multi".into() };
            return true;
        }
        false
    }
}

pub fn is_password_expired(entry: Option<&PasswordEntry>, now_unix: i64) -> bool {
    let Some(entry) = entry else { return true; };
    entry.expires_at != 0 && now_unix > entry.expires_at
}

pub fn generate_password() -> Result<String, String> {
    let mut random = [0u8; GENERATED_PASSWORD_LEN];
    OsRng.try_fill_bytes(&mut random).map_err(|e| e.to_string())?;
    let output: Vec<u8> = random.iter()
        .map(|raw| PASS_CHARS[*raw as usize % PASS_CHARS.len()])
        .collect();
    String::from_utf8(output).map_err(|e| e.to_string())
}

pub fn password_entry_label(entry: Option<&PasswordEntry>, password: &str, index: usize) -> String {
    if let Some(entry) = entry {
        let label = entry.label.trim();
        if !label.is_empty() { return label.to_string(); }
    }
    if password.len() >= 4 {
        format!("Доступ …{}", &password[password.len()-4..])
    } else {
        format!("Доступ #{index}")
    }
}

pub fn next_password_label(db: &Database) -> String {
    format!("Доступ {}", db.passwords.len()+1)
}

pub fn get_next_ip(db: &Database) -> String {
    let used: std::collections::HashSet<&str> = db.devices.values().map(|dev| dev.ip.as_str()).collect();
    for b3 in 0..=255 {
        for b4 in 1..=254 {
            let ip = format!("10.66.{b3}.{b4}");
            if ip != "10.66.66.1" && !used.contains(ip.as_str()) { return ip; }
        }
    }
    String::new()
}

pub fn get_next_raw_ip(db: &Database) -> String {
    let used: std::collections::HashSet<&str> = db.devices.values()
        .filter(|dev| !dev.raw_ip.is_empty()).map(|dev| dev.raw_ip.as_str()).collect();
    for b3 in 0..=255 {
        for b4 in 1..=254 {
            let ip = format!("10.70.{b3}.{b4}");
            if ip != "10.70.66.1" && !used.contains(ip.as_str()) { return ip; }
        }
    }
    String::new()
}

pub fn load_database(path: impl AsRef<Path>) -> Result<Database, String> {
    match fs::read(path) {
        Ok(data) => serde_json::from_slice(&data).map_err(|e| format!("parse db json: {e}")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Database::default()),
        Err(error) => Err(format!("read db file: {error}")),
    }
}

pub fn save_database(path: impl AsRef<Path>, db: &Database) -> Result<(), String> {
    let path = path.as_ref();
    let data = serde_json::to_vec_pretty(db).map_err(|e| format!("serialize db: {e}"))?;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let mut random = [0u8; 8];
    OsRng.try_fill_bytes(&mut random).map_err(|e| e.to_string())?;
    let suffix = hex::encode(random);
    let temp_path: PathBuf = parent.join(format!(".passwords-{suffix}.tmp"));
    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp_path).map_err(|e| format!("temporary db file: {e}"))?;
        file.write_all(&data).map_err(|e| format!("write db: {e}"))?;
        file.sync_all().map_err(|e| format!("sync db: {e}"))?;
        drop(file);
        fs::rename(&temp_path, path).map_err(|e| format!("rename db: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("protect db: {e}"))?;
            let dir = fs::File::open(parent).map_err(|e| format!("open db directory: {e}"))?;
            dir.sync_all().map_err(|e| format!("sync db directory: {e}"))?;
        }
        Ok(())
    })();
    if result.is_err() { let _ = fs::remove_file(&temp_path); }
    result
}

pub fn unix_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_single_device_binding_is_preserved() {
        let mut entry = PasswordEntry { device_id: "old-device".into(), max_devices: 1, ..Default::default() };
        assert!(entry.can_connect_and_bind("old-device"));
        assert!(!entry.can_connect_and_bind("new-device"));
    }
    #[test]
    fn next_ip_skips_server_and_allocates_first_available() {
        let db = Database::default();
        assert_eq!(get_next_ip(&db), "10.66.0.1");
        assert_eq!(get_next_raw_ip(&db), "10.70.0.1");
    }
}
