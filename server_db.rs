use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rand::{RngCore, rngs::OsRng};
use serde::ser::SerializeMap;
use serde::de::{MapAccess, SeqAccess, Visitor};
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
                let child = ordered_json_to_value(
                    value,
                    value_fields,
                    child_value_fields,
                );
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

