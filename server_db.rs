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

struct GoJsonString<'a>(&'a str);

impl Serialize for GoJsonString<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&go_json_string(self.0))
    }
}

fn serialize_go_string<S>(value: &String, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(&go_json_string(value))
}

fn serialize_go_string_vec<S>(
    value: &Option<Vec<String>>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    value.as_ref()
        .map(|items| items.iter().map(|item| go_json_string(item)).collect::<Vec<_>>())
        .serialize(serializer)
}

fn serialize_go_string_map<V, S>(
    value: &HashMap<String, V>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    V: Serialize,
    S: serde::Serializer,
{
    let mut entries: Vec<_> = value.iter().collect();
    entries.sort_by(|(left, _), (right, _)| {
        decode_go_string_bytes(left).cmp(&decode_go_string_bytes(right))
    });
    let mut map = serde::Serializer::serialize_map(serializer, Some(entries.len()))?;
    for (key, value) in entries {
        serde::ser::SerializeMap::serialize_entry(&mut map, &GoJsonString(key), value)?;
    }
    serde::ser::SerializeMap::end(map)
}

const GO_STRING_MARKER: char = '\u{f0000}';
const GO_STRING_BYTE_TAG: char = '\u{f0001}';
const GO_STRING_LITERAL_TAG: char = '\u{f0002}';

fn push_go_string_char(output: &mut String, ch: char) {
    if ch == GO_STRING_MARKER {
        output.push(GO_STRING_MARKER);
        output.push(GO_STRING_MARKER);
    } else if ch == GO_STRING_BYTE_TAG || ch == GO_STRING_LITERAL_TAG {
        output.push(GO_STRING_MARKER);
        output.push(GO_STRING_LITERAL_TAG);
        output.push(ch);
    } else {
        output.push(ch);
    }
}

/// Encode Go string bytes in a Rust String without losing invalid UTF-8.
pub fn encode_go_string_bytes(bytes: &[u8]) -> String {
    let mut output = String::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                for ch in valid.chars() { push_go_string_char(&mut output, ch); }
                break;
            }
            Err(error) => {
                let valid_len = error.valid_up_to();
                if valid_len > 0 {
                    for ch in std::str::from_utf8(&rest[..valid_len]).unwrap().chars() {
                        push_go_string_char(&mut output, ch);
                    }
                    rest = &rest[valid_len..];
                }
                output.push(GO_STRING_MARKER);
                output.push(GO_STRING_BYTE_TAG);
                output.push(char::from(rest[0]));
                rest = &rest[1..];
            }
        }
    }
    output
}

/// Recover the original Go string bytes from the internal representation.
pub fn decode_go_string_bytes(value: &str) -> Vec<u8> {
    let mut output = Vec::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != GO_STRING_MARKER {
            let mut buffer = [0u8; 4];
            output.extend_from_slice(ch.encode_utf8(&mut buffer).as_bytes());
            continue;
        }
        match chars.next() {
            Some(next) if next == GO_STRING_MARKER => {
                let mut buffer = [0u8; 4];
                output.extend_from_slice(GO_STRING_MARKER.encode_utf8(&mut buffer).as_bytes());
            }
            Some(next) if next == GO_STRING_BYTE_TAG => {
                if let Some(byte) = chars.next().filter(|byte| (*byte as u32) <= 255) {
                    output.push(byte as u8);
                } else {
                    let mut buffer = [0u8; 4];
                    output.extend_from_slice(GO_STRING_MARKER.encode_utf8(&mut buffer).as_bytes());
                    let mut next_buffer = [0u8; 4];
                    output.extend_from_slice(next.encode_utf8(&mut next_buffer).as_bytes());
                }
            }
            Some(next) if next == GO_STRING_LITERAL_TAG => {
                if let Some(literal) = chars.next() {
                    let mut buffer = [0u8; 4];
                    output.extend_from_slice(literal.encode_utf8(&mut buffer).as_bytes());
                } else {
                    let mut buffer = [0u8; 4];
                    output.extend_from_slice(GO_STRING_MARKER.encode_utf8(&mut buffer).as_bytes());
                    let mut next_buffer = [0u8; 4];
                    output.extend_from_slice(next.encode_utf8(&mut next_buffer).as_bytes());
                }
            }
            Some(next) => {
                let mut buffer = [0u8; 4];
                output.extend_from_slice(GO_STRING_MARKER.encode_utf8(&mut buffer).as_bytes());
                let mut next_buffer = [0u8; 4];
                output.extend_from_slice(next.encode_utf8(&mut next_buffer).as_bytes());
            }
            None => {
                let mut buffer = [0u8; 4];
                output.extend_from_slice(GO_STRING_MARKER.encode_utf8(&mut buffer).as_bytes());
            }
        }
    }
    output
}

fn go_json_string(value: &str) -> String {
    let bytes = decode_go_string_bytes(value);
    let mut output = String::new();
    let mut rest = bytes.as_slice();
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                output.push_str(valid);
                break;
            }
            Err(error) => {
                let valid_len = error.valid_up_to();
                if valid_len > 0 {
                    output.push_str(std::str::from_utf8(&rest[..valid_len]).unwrap());
                    rest = &rest[valid_len..];
                }
                // Go's utf8.DecodeRuneInString consumes one byte for each
                // invalid encoding byte, including an incomplete final sequence.
                output.push('\u{fffd}');
                rest = &rest[1..];
            }
        }
    }
    output
}

fn normalize_database_go_strings(db: &mut Database) {
    db.passwords = std::mem::take(&mut db.passwords).into_iter()
        .map(|(key, value)| (encode_go_string_bytes(key.as_bytes()), value)).collect();
    db.devices = std::mem::take(&mut db.devices).into_iter()
        .map(|(key, mut device)| {
            device.device_id = encode_go_string_bytes(device.device_id.as_bytes());
            (encode_go_string_bytes(key.as_bytes()), device)
        }).collect();
    for entry in db.passwords.values_mut().flatten() {
        entry.device_id = encode_go_string_bytes(entry.device_id.as_bytes());
        if let Some(ids) = entry.device_ids.as_mut() {
            for id in ids { *id = encode_go_string_bytes(id.as_bytes()); }
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientDevice {
    #[serde(serialize_with = "serialize_go_string")]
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
    #[serde(serialize_with = "serialize_go_string")]
    pub device_id: String,
    #[serde(serialize_with = "serialize_go_string_vec")]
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
    #[serde(default, serialize_with = "serialize_go_string_map")]
    pub passwords: HashMap<String, Option<PasswordEntry>>,
    #[serde(default, serialize_with = "serialize_go_string_map")]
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
        Ok(data) => {
            let mut db: Database = serde_json::from_slice(&data)
                .map_err(|e| format!("parse db json: {e}"))?;
            normalize_database_go_strings(&mut db);
            Ok(db)
        }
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
mod go_string_compatibility_tests {
    use super::*;

    #[test]
    fn invalid_utf8_go_strings_do_not_collide_with_replacement_character() {
        let invalid = encode_go_string_bytes(&[0xff]);
        let replacement = encode_go_string_bytes("\u{fffd}".as_bytes());
        assert_ne!(invalid, replacement);
        assert_eq!(decode_go_string_bytes(&invalid), vec![0xff]);
        assert_eq!(decode_go_string_bytes(&replacement), "\u{fffd}".as_bytes());
    }

    #[test]
    fn valid_private_use_characters_round_trip_without_colliding_with_escape_tags() {
        let value = "\u{f0000}\u{f0001}\u{f0002}\u{f0003}\u{f0100}";
        let encoded = encode_go_string_bytes(value.as_bytes());
        assert_eq!(decode_go_string_bytes(&encoded), value.as_bytes());
        let invalid = encode_go_string_bytes(&[0xff]);
        assert_ne!(invalid, encode_go_string_bytes("\u{f0001}".as_bytes()));
    }

    #[test]
    fn incomplete_utf8_is_replaced_one_byte_at_a_time_like_go() {
        let value = encode_go_string_bytes(&[0xe2, 0x82]);
        assert_eq!(go_json_string(&value), "\u{fffd}\u{fffd}");
    }

    #[test]
    fn database_json_uses_go_invalid_utf8_replacement_semantics() {
        let path = std::env::temp_dir().join(format!("rdtt-go-string-{}.json", uuid::Uuid::new_v4()));
        let mut db = Database::default();
        let invalid_id = encode_go_string_bytes(&[0xff]);
        let replacement_id = encode_go_string_bytes("\u{fffd}".as_bytes());
        db.devices.insert(invalid_id.clone(), ClientDevice {
            device_id: invalid_id.clone(),
            ..ClientDevice::default()
        });
        db.devices.insert(replacement_id.clone(), ClientDevice {
            device_id: replacement_id,
            ..ClientDevice::default()
        });
        save_database(&path, &db).unwrap();
        let json = fs::read_to_string(&path).unwrap();
        assert_eq!(json.matches("\u{fffd}\":").count(), 2);
        assert_eq!(json.matches("\"device_id\": \"\u{fffd}\"").count(), 2);
        let _ = fs::remove_file(path);
    }
}
