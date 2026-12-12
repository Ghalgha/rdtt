use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rand::{RngCore, rngs::OsRng};
use serde::ser::SerializeMap;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use std::fmt;

#[derive(Debug)]
enum OrderedJson {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<OrderedJson>),
    Object(Vec<(String, OrderedJson)>),
}

impl<'de> Deserialize<'de> for OrderedJson {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where D: serde::Deserializer<'de> {
        struct OrderedVisitor;
        impl<'de> Visitor<'de> for OrderedVisitor {
            type Value = OrderedJson;
            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a JSON value")
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> where E: de::Error {
                Ok(OrderedJson::Null)
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> where E: de::Error {
                Ok(OrderedJson::Null)
            }
            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> where E: de::Error {
                Ok(OrderedJson::Bool(value))
            }
            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> where E: de::Error {
                Ok(OrderedJson::Number(value.into()))
            }
            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> where E: de::Error {
                Ok(OrderedJson::Number(value.into()))
            }
            fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E> where E: de::Error {
                serde_json::Number::from_f64(value).map(OrderedJson::Number)
                    .ok_or_else(|| E::custom("invalid JSON number"))
            }
            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> where E: de::Error {
                Ok(OrderedJson::String(value.to_owned()))
            }
            fn visit_string<E>(self, value: String) -> Result<Self::Value, E> where E: de::Error {
                Ok(OrderedJson::String(value))
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where A: SeqAccess<'de> {
                let mut values = Vec::new();
                while let Some(value) = seq.next_element()? { values.push(value); }
                Ok(OrderedJson::Array(values))
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where A: MapAccess<'de> {
                let mut entries = Vec::new();
                while let Some(entry) = map.next_entry()? { entries.push(entry); }
                Ok(OrderedJson::Object(entries))
            }
        }
        deserializer.deserialize_any(OrderedVisitor)
    }
}

const DATABASE_FIELDS: &[&str] = &["passwords", "devices"];
const PASSWORD_FIELDS: &[&str] = &[
    "label", "device_id", "device_ids", "max_devices", "expires_at",
    "down_bytes", "up_bytes", "vk_hash", "ports", "is_deactivated",
];
const DEVICE_FIELDS: &[&str] = &[
    "device_id", "ip", "priv_key", "pub_key", "down_bytes", "up_bytes",
    "owner_id", "raw_ip", "raw_owner_id",
];

fn merge_json_values(previous: &mut serde_json::Value, next: serde_json::Value) {
    if let (Some(previous), Some(next)) = (previous.as_object_mut(), next.as_object()) {
        for (key, value) in next {
            if let Some(existing) = previous.get_mut(key) {
                merge_json_values(existing, value.clone());
            } else {
                previous.insert(key.clone(), value.clone());
            }
        }
    } else {
        *previous = next;
    }
}

fn ordered_json_to_value(
    value: OrderedJson,
    fields: Option<&[&str]>,
    value_fields: Option<&[&str]>,
) -> serde_json::Value {
    match value {
        OrderedJson::Null => serde_json::Value::Null,
        OrderedJson::Bool(value) => serde_json::Value::Bool(value),
        OrderedJson::Number(value) => serde_json::Value::Number(value),
        OrderedJson::String(value) => serde_json::Value::String(value),
        OrderedJson::Array(values) => serde_json::Value::Array(
            values.into_iter().map(|value| ordered_json_to_value(value, None, None)).collect()
        ),
        OrderedJson::Object(entries) => {
            let mut object = serde_json::Map::new();
            for (key, value) in entries {
                let canonical = fields.and_then(|fields| {
                    fields.iter().find(|field| field.eq_ignore_ascii_case(&key)).copied()
                }).unwrap_or(&key);
                let child_value_fields = if fields == Some(DATABASE_FIELDS) {
                    match canonical {
                        "passwords" => Some(PASSWORD_FIELDS),
                        "devices" => Some(DEVICE_FIELDS),
                        _ => None,
                    }
                } else {
                    None
                };
                let child = ordered_json_to_value(value, value_fields, child_value_fields);
                if let Some(existing) = object.get_mut(canonical) {
                    merge_json_values(existing, child);
                } else {
                    object.insert(canonical.to_string(), child);
                }
            }
            serde_json::Value::Object(object)
        }
    }
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

use serde::{Deserialize, Serialize, Serializer};

const PASS_CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789";
pub const GENERATED_PASSWORD_LEN: usize = 16;
pub const MAX_GENERATED_PASSWORDS: usize = 10;

fn is_false(value: &bool) -> bool { !*value }

struct GoJsonString<'a>(&'a str);

impl Serialize for GoJsonString<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&go_json_string(self.0))
    }
}

pub(crate) fn serialize_go_string<S>(value: &String, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(&go_json_string(value))
}

pub(crate) fn serialize_go_string_vec<S>(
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

pub(crate) fn serialize_go_string_list<S>(
    value: &Vec<String>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    value.iter().map(|item| go_json_string(item)).collect::<Vec<_>>().serialize(serializer)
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

pub(crate) fn go_json_string(value: &str) -> String {
    let bytes = decode_go_string_bytes(value);
    let mut output = String::new();
    let mut rest = bytes.as_slice();
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                output.push_str(valid);
                break;            }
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
    let passwords_nil = db.passwords.is_nil;
    db.passwords.map = std::mem::take(&mut db.passwords.map).into_iter()
        .map(|(key, value)| (encode_go_string_bytes(key.as_bytes()), value)).collect();
    db.passwords.is_nil = passwords_nil;
    let devices_nil = db.devices.is_nil;
    db.devices.map = std::mem::take(&mut db.devices.map).into_iter()
        .map(|(key, device)| {
            let device = device.map(|mut device| {
                device.device_id = encode_go_string_bytes(device.device_id.as_bytes());
                device
            });
            (encode_go_string_bytes(key.as_bytes()), device)
        }).collect();
    db.devices.is_nil = devices_nil;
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
    #[serde(serialize_with = "serialize_go_string", deserialize_with = "deserialize_null_default")]
    pub device_id: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub ip: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub priv_key: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub pub_key: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub down_bytes: i64,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub up_bytes: i64,
    #[serde(default, deserialize_with = "deserialize_null_default", skip_serializing_if = "String::is_empty")]
    pub owner_id: String,
    #[serde(default, deserialize_with = "deserialize_null_default", skip_serializing_if = "String::is_empty")]
    pub raw_ip: String,
    #[serde(default, deserialize_with = "deserialize_null_default", skip_serializing_if = "String::is_empty")]
    pub raw_owner_id: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PasswordEntry {
    #[serde(default, deserialize_with = "deserialize_null_default", skip_serializing_if = "String::is_empty")]
    pub label: String,
    #[serde(serialize_with = "serialize_go_string", deserialize_with = "deserialize_null_default")]
    pub device_id: String,
    #[serde(serialize_with = "serialize_go_string_vec")]
    pub device_ids: Option<Vec<String>>,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub max_devices: i64,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub expires_at: i64,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub down_bytes: i64,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub up_bytes: i64,
    #[serde(default, deserialize_with = "deserialize_null_default", skip_serializing_if = "String::is_empty")]
    pub vk_hash: String,
    #[serde(default, deserialize_with = "deserialize_null_default", skip_serializing_if = "String::is_empty")]
    pub ports: String,
    #[serde(default, deserialize_with = "deserialize_null_default", skip_serializing_if = "is_false")]
    pub is_deactivated: bool,
}

#[derive(Clone, Debug)]
pub struct GoMap<T> {
    map: HashMap<String, T>,
    is_nil: bool,
}

impl<T> Default for GoMap<T> {
    fn default() -> Self {
        Self { map: HashMap::new(), is_nil: false }
    }
}

impl<T> GoMap<T> {
    pub fn is_nil(&self) -> bool { self.is_nil }

    pub fn normalize_nil(&mut self) { self.is_nil = false; }

    pub fn insert(&mut self, key: String, value: T) -> Option<T> {
        if self.is_nil { panic!("assignment to entry in nil map"); }
        self.map.insert(key, value)
    }
}

impl<T> std::ops::Deref for GoMap<T> {
    type Target = HashMap<String, T>;
    fn deref(&self) -> &Self::Target { &self.map }
}

impl<T> std::ops::DerefMut for GoMap<T> {
    fn deref_mut(&mut self) -> &mut Self::Target { &mut self.map }
}

impl<'a, T> IntoIterator for &'a GoMap<T> {
    type Item = (&'a String, &'a T);
    type IntoIter = std::collections::hash_map::Iter<'a, String, T>;
    fn into_iter(self) -> Self::IntoIter { self.map.iter() }
}

impl<'a, T> IntoIterator for &'a mut GoMap<T> {
    type Item = (&'a String, &'a mut T);
    type IntoIter = std::collections::hash_map::IterMut<'a, String, T>;
    fn into_iter(self) -> Self::IntoIter { self.map.iter_mut() }
}

impl<T: Serialize> Serialize for GoMap<T> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where S: Serializer {
        if self.is_nil {
            serializer.serialize_none()
        } else {
            let mut entries: Vec<_> = self.map.iter().collect();
            entries.sort_by(|(left, _), (right, _)| {
                decode_go_string_bytes(left).cmp(&decode_go_string_bytes(right))
            });
            let mut map = serializer.serialize_map(Some(entries.len()))?;
            for (key, value) in entries {
                map.serialize_entry(&GoJsonString(key), value)?;
            }
            map.end()
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for GoMap<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where D: serde::Deserializer<'de> {
        let map = Option::<HashMap<String, T>>::deserialize(deserializer)?;
        Ok(match map {
            Some(map) => Self { map, is_nil: false },
            None => Self { map: HashMap::new(), is_nil: true },
        })
    }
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
    pub passwords: GoMap<Option<PasswordEntry>>,
    #[serde(default)]
    pub devices: GoMap<Option<ClientDevice>>,
}

impl Database {
    pub fn normalize_nil_maps(&mut self) {
        self.passwords.normalize_nil();
        self.devices.normalize_nil();
    }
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
    let password_bytes = decode_go_string_bytes(password);
    if password_bytes.len() >= 4 {
        let suffix = encode_go_string_bytes(&password_bytes[password_bytes.len() - 4..]);
        format!("Доступ …{suffix}")
    } else {
        format!("Доступ #{index}")
    }
}

pub fn next_password_label(db: &Database) -> String {
    format!("Доступ {}", db.passwords.len()+1)
}

pub fn get_next_ip(db: &Database) -> String {
    let used: std::collections::HashSet<&str> = db.devices.values().filter_map(Option::as_ref).map(|dev| dev.ip.as_str()).collect();
    for b3 in 0..=255 {
        for b4 in 1..=254 {
            let ip = format!("10.66.{b3}.{b4}");
            if ip != "10.66.66.1" && !used.contains(ip.as_str()) { return ip; }
        }
    }
    String::new()
}

pub fn get_next_raw_ip(db: &Database) -> String {
    let used: std::collections::HashSet<&str> = db.devices.values().filter_map(Option::as_ref)
        .filter(|dev| !dev.raw_ip.is_empty()).map(|dev| dev.raw_ip.as_str()).collect();
    for b3 in 0..=255 {
        for b4 in 1..=254 {
            let ip = format!("10.70.{b3}.{b4}");
            if ip != "10.70.66.1" && !used.contains(ip.as_str()) { return ip; }
        }
    }
    String::new()
}

fn normalize_go_json_utf8(data: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(data.len());
    let mut in_string = false;
    let mut escaped = false;
    let mut index = 0;

    while index < data.len() {        let byte = data[index];
        if !in_string {
            output.push(byte);
            if byte == b'"' { in_string = true; }
            index += 1;
            continue;
        }
        if escaped {
            output.push(byte);
            escaped = false;
            index += 1;
            continue;
        }
        if byte == b'\\' {
            if index + 5 < data.len() && data[index + 1] == b'u' {
                let hex = |slice: &[u8]| -> Option<u16> {
                    let text = std::str::from_utf8(slice).ok()?;
                    u16::from_str_radix(text, 16).ok()
                };
                if let Some(first) = hex(&data[index + 2..index + 6]) {
                    if (0xD800..=0xDBFF).contains(&first) {
                        if index + 11 < data.len()
                            && data[index + 6] == b'\\'
                            && data[index + 7] == b'u'
                        {
                            if let Some(second) = hex(&data[index + 8..index + 12]) {
                                if (0xDC00..=0xDFFF).contains(&second) {
                                    output.extend_from_slice(&data[index..index + 12]);
                                    index += 12;
                                    continue;
                                }
                            }
                        }
                        output.extend_from_slice(br"\uFFFD");
                        index += 6;
                        continue;
                    }
                    if (0xDC00..=0xDFFF).contains(&first) {
                        output.extend_from_slice(br"\uFFFD");
                        index += 6;
                        continue;
                    }
                }
            }
            output.push(byte);
            escaped = true;
            index += 1;
            continue;
        }
        if byte == b'"' {
            output.push(byte);
            in_string = false;
            index += 1;
            continue;
        }
        if byte < 0x80 {
            output.push(byte);
            index += 1;
            continue;
        }

        let sequence_len = if (0xC2..=0xDF).contains(&byte) {
            2
        } else if (0xE0..=0xEF).contains(&byte) {
            3
        } else if (0xF0..=0xF4).contains(&byte) {
            4
        } else { 0 };

        if sequence_len != 0
            && index + sequence_len <= data.len()
            && std::str::from_utf8(&data[index..index + sequence_len]).is_ok()
        {
            output.extend_from_slice(&data[index..index + sequence_len]);
            index += sequence_len;
        } else {
            output.extend_from_slice("\u{fffd}".as_bytes());
            index += 1;
        }
    }
    output
}

pub fn load_database(path: impl AsRef<Path>) -> Result<Database, String> {
    match fs::read(path) {
        Ok(data) => {
            let normalized = normalize_go_json_utf8(&data);
            let trimmed = normalized.iter().copied()
                .skip_while(u8::is_ascii_whitespace)
                .collect::<Vec<_>>();
            let ordered: OrderedJson = serde_json::from_slice(&normalized)
                .map_err(|e| format!("parse db json: {e}"))?;
            let value = match ordered {
                OrderedJson::Null => serde_json::json!({}),
                other => ordered_json_to_value(other, Some(DATABASE_FIELDS), None),
            };
            let mut db: Database = serde_json::from_value(value)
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