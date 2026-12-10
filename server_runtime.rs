use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, AtomicI64, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::server_db::{self, ClientDevice, Database, PasswordEntry};
use crate::wrap_key_store::{wrap_key_id, WrapKeyStore};

pub struct ServerRuntime {
    pub db: Mutex<Database>,
    db_file: Mutex<Option<PathBuf>>,
    pub active_devices: Mutex<HashMap<String, i32>>,
}

impl Default for ServerRuntime {
    fn default() -> Self {
        Self {
            db: Mutex::new(Database::default()),
            db_file: Mutex::new(None),
            active_devices: Mutex::new(HashMap::new()),
        }
    }
}

#[derive(Clone, Copy, Default)]
struct RawTrafficCounter {
    up: i64,
    down: i64,
}

static RUNTIME: OnceLock<ServerRuntime> = OnceLock::new();
static WRAP_KEYS: OnceLock<WrapKeyStore> = OnceLock::new();
static RAW_DEVICE_TRAFFIC: OnceLock<Mutex<HashMap<String, RawTrafficCounter>>> = OnceLock::new();

pub static TOTAL_CONNS: AtomicI64 = AtomicI64::new(0);
pub static ACTIVE_CONNS: AtomicI32 = AtomicI32::new(0);
pub static TOTAL_BYTES_FROM_CLIENT: AtomicI64 = AtomicI64::new(0);
pub static TOTAL_BYTES_TO_CLIENT: AtomicI64 = AtomicI64::new(0);
pub static MAIN_PASS_DOWN: AtomicI64 = AtomicI64::new(0);
pub static MAIN_PASS_UP: AtomicI64 = AtomicI64::new(0);

pub fn runtime() -> &'static ServerRuntime {
    RUNTIME.get_or_init(ServerRuntime::default)
}

pub fn server_wrap_keys() -> &'static WrapKeyStore {
    WRAP_KEYS.get_or_init(WrapKeyStore::new)
}

fn raw_device_traffic() -> &'static Mutex<HashMap<String, RawTrafficCounter>> {
    RAW_DEVICE_TRAFFIC.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn init_db(
    directory: impl AsRef<Path>,
    main_password: &str,
    admin_id: &str,
    bot_token: &str,
) -> Result<(), String> {
    let directory = directory.as_ref();
    std::fs::create_dir_all(directory).map_err(|e| format!("create db directory: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("protect db directory: {e}"))?;
    }

    let path = directory.join("passwords.json");
    let mut db = server_db::load_database(&path)?;
    db.normalize_nil_maps();
    db.main_password = server_db::encode_go_string_bytes(main_password.as_bytes());
    db.admin_id = admin_id.to_owned();
    db.bot_token = bot_token.to_owned();
    server_db::save_database(&path, &db)?;
    *runtime().db.lock().unwrap() = db;
    *runtime().db_file.lock().unwrap() = Some(path);
    refresh_wrap_keys_from_db()
}

pub fn save_db() -> Result<(), String> {
    let db = runtime().db.lock().unwrap();
    let path = runtime()
        .db_file
        .lock()
        .unwrap()
        .clone()
        .ok_or_else(|| "database is not initialized".to_string())?;
    server_db::save_database(path, &db)
}

pub fn save_db_locked(db: &Database) -> Result<(), String> {
    let path = runtime()
        .db_file
        .lock()
        .unwrap()
        .clone()
        .ok_or_else(|| "database is not initialized".to_string())?;
    server_db::save_database(path, db)
}

pub fn refresh_wrap_keys_from_db() -> Result<(), String> {
    let db = runtime().db.lock().unwrap();
    let now = server_db::unix_now();
    let passwords: Vec<String> = db
        .passwords
        .iter()
        .filter(|(_, entry)| {
            entry.as_ref().is_some_and(|entry| !server_db::is_password_expired(Some(entry), now) && !entry.is_deactivated)
        })
        .map(|(password, _)| password.clone())
        .collect();
    server_wrap_keys().set_passwords(&db.main_password, &passwords)
}

pub fn is_password_expired(entry: Option<&PasswordEntry>) -> bool {
    server_db::is_password_expired(entry, server_db::unix_now())
}

pub fn get_next_ip(db: &Database) -> String {
    server_db::get_next_ip(db)
}

pub fn get_next_raw_ip(db: &Database) -> String {
    server_db::get_next_raw_ip(db)
}

pub fn set_device_owner(device: &mut ClientDevice, password: &str) {
    device.owner_id = wrap_key_id(password);
}

pub fn set_raw_device_owner(device: &mut ClientDevice, password: &str) {
    device.raw_owner_id = wrap_key_id(password);
}

pub fn password_entry_has_device(entry: Option<&PasswordEntry>, device_id: &str) -> bool {
    server_db::password_entry_has_device(entry, device_id)
}

pub fn generated_owner_entry<'a>(
    db: &'a Database,
    device: &mut ClientDevice,
    device_id: &str,
) -> Option<&'a PasswordEntry> {
    if !device.owner_id.is_empty() {
        return db.passwords.iter().find_map(|(password, entry)| {
            (wrap_key_id(password) == device.owner_id
                && password_entry_has_device(entry.as_ref(), device_id))
            .then_some(entry.as_ref()).flatten()
        });
    }

    let mut owner: Option<(&str, &PasswordEntry)> = None;
    for (password, entry) in &db.passwords {
        let Some(entry) = entry.as_ref() else { continue; };
        if !password_entry_has_device(Some(entry), device_id) {
            continue;
        }
        if owner.is_some_and(|(owner_password, _)| owner_password != password) {
            return None;
        }
        owner = Some((password, entry));
    }
    if let Some((password, entry)) = owner {
        device.owner_id = wrap_key_id(password);
        Some(entry)
    } else {
        None
    }
}

pub fn track_active_device(device_id: &str) {
    let mut devices = runtime().active_devices.lock().unwrap();
    *devices.entry(device_id.to_owned()).or_insert(0) += 1;
}

pub fn untrack_active_device(device_id: &str) {
    let mut devices = runtime().active_devices.lock().unwrap();
    if let Some(count) = devices.get_mut(device_id) {
        *count -= 1;
        if *count <= 0 {
            devices.remove(device_id);
        }
    }
}

pub fn active_device_count(device_id: &str) -> i32 {
    runtime()
        .active_devices
        .lock()
        .unwrap()
        .get(device_id)
        .copied()
        .unwrap_or(0)
}

pub fn add_raw_uplink_bytes(device_id: &str, count: i64) {
    if device_id.is_empty() || device_id == "unknown" {
        return;
    }
    let mut traffic = raw_device_traffic().lock().unwrap();
    traffic.entry(device_id.to_owned()).or_default().up += count;
}

pub fn add_raw_downlink_bytes(device_id: &str, count: i64) {
    if device_id.is_empty() || device_id == "unknown" {
        return;
    }
    let mut traffic = raw_device_traffic().lock().unwrap();
    traffic.entry(device_id.to_owned()).or_default().down += count;
}

pub fn flush_raw_device_traffic_locked() {
    let snapshot = {
        let mut traffic = raw_device_traffic().lock().unwrap();
        if traffic.is_empty() {
            return;
        }
        std::mem::take(&mut *traffic)
    };

    let mut db = runtime().db.lock().unwrap();
    for (device_id, counter) in snapshot {
        if counter.up == 0 && counter.down == 0 {
            continue;
        }

        let mut device = match db.devices.get(&device_id) {
            None => continue,
            Some(Some(device)) => device.clone(),
            Some(None) => panic!("nil device"),
        };
        device.up_bytes += counter.up;
        device.down_bytes += counter.down;

        let owner_password = if !device.owner_id.is_empty() {
            db.passwords.iter().find_map(|(password, entry)| {
                (wrap_key_id(password) == device.owner_id
                    && password_entry_has_device(entry.as_ref(), &device_id))
                .then_some(password.clone())
            })
        } else {
            let mut owner: Option<String> = None;
            let mut ambiguous = false;
            for (password, entry) in &db.passwords {
                let Some(entry) = entry.as_ref() else { continue; };
                if !password_entry_has_device(Some(entry), &device_id) {
                    continue;
                }
                if owner.as_ref().is_some_and(|previous| previous != password) {
                    ambiguous = true;
                    break;
                }
                owner = Some(password.clone());
            }
            if ambiguous { None } else { owner }
        };

        if let Some(password) = owner_password {
            device.owner_id = wrap_key_id(&password);
            if let Some(Some(entry)) = db.passwords.get_mut(&password) {
                entry.up_bytes += counter.up;
                entry.down_bytes += counter.down;
            }
        }
        db.devices.insert(device_id, Some(device));
    }
}


pub fn reload_db_with_wg(running: &crate::wireguard::RunningWireGuard) -> Result<(), String> {
    let path = runtime().db_file.lock().unwrap()
        .clone()
        .ok_or_else(|| "database is not initialized".to_string())?;
    let mut db = runtime().db.lock().unwrap();
    let old_devices = db.devices.clone();
    let main_password = db.main_password.clone();
    let admin_id = db.admin_id.clone();
    let bot_token = db.bot_token.clone();

    let mut next = server_db::load_database(&path)?;
    next.main_password = main_password;
    next.admin_id = admin_id;
    next.bot_token = bot_token;

    let expired: Vec<String> = next.passwords.iter()
         .filter(|(_, entry)| entry.as_ref().is_none_or(|entry| server_db::is_password_expired(Some(entry), server_db::unix_now())))
        .map(|(password, _)| password.clone())
        .collect();
    for password in expired {
        crate::credential_connections::disconnect_credential_connections(&password);
        let mut ids = next.passwords.get(&password)
            .and_then(|entry| entry.as_ref()).and_then(|entry| entry.device_ids.clone()).unwrap_or_default();
        if ids.is_empty() {
            if let Some(Some(entry)) = next.passwords.get(&password) {
                if !entry.device_id.is_empty() && entry.device_id != "multi" {
                    ids.push(entry.device_id.clone());
                }
            }
        }
        for id in ids {
            if let Some(Some(device)) = next.devices.remove(&id) {
                let _ = crate::wireguard::remove_peer_by_public_key_uapi(&device.pub_key);
            }
        }
        next.passwords.remove(&password);
        server_wrap_keys().remove_password(&password);
    }

    for (device_id, device) in &old_devices {
        if !next.devices.get(device_id).is_some_and(Option::is_some) {
            if let Some(device) = device {
                let _ = crate::wireguard::remove_peer_by_public_key_uapi(&device.pub_key);
            }
        }
    }
    for device in next.devices.values().filter_map(Option::as_ref) {
        crate::wireguard::upsert_peer(running, device)?;
    }

    let now = server_db::unix_now();
    let passwords: Vec<String> = next.passwords.iter()
        .filter(|(_, entry)| entry.as_ref().is_some_and(|entry| !server_db::is_password_expired(Some(entry), now) && !entry.is_deactivated))
        .map(|(password, _)| password.clone())
        .collect();
    server_wrap_keys().set_passwords(&next.main_password, &passwords)?;
    *db = next;
    Ok(())
}
