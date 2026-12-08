use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::sync::atomic::{AtomicI32, AtomicI64};
use std::time::Duration;
use crate::server_db::{Database, ClientDevice, PasswordEntry, password_entry_has_device};
use crate::wrap_key_store::wrap_key_id;

pub static TOTAL_BYTES_FROM_CLIENT: AtomicI64 = AtomicI64::new(0);
pub static TOTAL_BYTES_TO_CLIENT: AtomicI64 = AtomicI64::new(0);
pub static ACTIVE_CONNECTIONS: AtomicI32 = AtomicI32::new(0);
pub static TOTAL_CONNECTIONS: AtomicI64 = AtomicI64::new(0);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawTrafficCounter { pub up: i64, pub down: i64 }
static RAW_DEVICE_TRAFFIC: Mutex<Option<HashMap<String, RawTrafficCounter>>> = Mutex::new(None);

pub fn add_raw_uplink_bytes(id: &str, n: i64) { add_raw(id, n, true); }
pub fn add_raw_downlink_bytes(id: &str, n: i64) { add_raw(id, n, false); }
fn add_raw(id: &str, n: i64, up: bool) {
    if id.is_empty() || id == "unknown" { return; }
    let mut guard = RAW_DEVICE_TRAFFIC.lock().unwrap();
    let map = guard.get_or_insert_with(HashMap::new);
    let entry = map.entry(id.to_owned()).or_default();
    if up { entry.up += n; } else { entry.down += n; }
}

pub fn flush_raw_device_traffic_locked(db: &mut Database) {
    let snapshot = {
        let mut guard = RAW_DEVICE_TRAFFIC.lock().unwrap();
        std::mem::take(guard.get_or_insert_with(HashMap::new))
    };
    for (id, traffic) in snapshot {
        if traffic.up == 0 && traffic.down == 0 { continue; }
        let Some(mut device) = db.devices.remove(&id) else { continue; };
        device.up_bytes += traffic.up;
        device.down_bytes += traffic.down;
        let owner = generated_owner(db, &id, &mut device);
        if let Some(entry) = owner { entry.up_bytes += traffic.up; entry.down_bytes += traffic.down; }
        db.devices.insert(id, device);
    }
}

fn generated_owner<'a>(db: &'a mut Database, id: &str, device: &mut ClientDevice) -> Option<&'a mut PasswordEntry> {
    let owner = if !device.owner_id.is_empty() {
        device.owner_id.clone()
    } else {
        let mut matches = db.passwords.iter().filter(|(_, e)| password_entry_has_device(Some(e), id)).map(|(p, _)| wrap_key_id(p));
        let first = matches.next()?;
        if matches.next().is_some() { return None; }
        device.owner_id = first.clone();
        first
    };
    db.passwords.iter_mut().find(|(p, e)| wrap_key_id(p) == owner && password_entry_has_device(Some(e), id)).map(|(_, e)| e)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerTraffic { pub rx: i64, pub tx: i64 }
#[derive(Default)]
pub struct WireGuardTrafficTracker { last: HashMap<String, PeerTraffic> }
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrafficDelta { pub up: i64, pub down: i64, pub main_password_up: i64, pub main_password_down: i64 }

impl WireGuardTrafficTracker {
    pub fn update_from_ipc(&mut self, ipc: &str, db: &mut Database) -> TrafficDelta {
        let mut result = TrafficDelta::default();
        let mut key = String::new();
        let mut traffic = PeerTraffic::default();
        for line in ipc.lines().map(str::trim) {
            if let Some(v) = line.strip_prefix("public_key=") {
                self.process(&key, traffic, db, &mut result);
                key = v.to_owned();
                traffic = PeerTraffic::default();
            } else if let Some(v) = line.strip_prefix("rx_bytes=") { traffic.rx = v.parse().unwrap_or(0); }
            else if let Some(v) = line.strip_prefix("tx_bytes=") { traffic.tx = v.parse().unwrap_or(0); }
        }
        self.process(&key, traffic, db, &mut result);
        result
    }
    fn process(&mut self, key: &str, current: PeerTraffic, db: &mut Database, result: &mut TrafficDelta) {
        if key.is_empty() { return; }
        let previous = self.last.get(key).copied().unwrap_or_default();
        let mut up = current.rx - previous.rx;
        let mut down = current.tx - previous.tx;
        if up < 0 || down < 0 { up = current.rx; down = current.tx; }
        self.last.insert(key.to_owned(), current);
        if up == 0 && down == 0 { return; }
        let id = db.devices.iter().find_map(|(id, d)| (base64_to_hex(&d.pub_key) == key).then(|| id.clone()));
        let Some(id) = id else { return; };
        let Some(mut device) = db.devices.remove(&id) else { return; };
        device.up_bytes += up;
        device.down_bytes += down;
        result.up += up;
        result.down += down;
        if let Some(entry) = generated_owner(db, &id, &mut device) {
            entry.up_bytes += up;
            entry.down_bytes += down;
        } else {
            result.main_password_up += up;
            result.main_password_down += down;
        }
        db.devices.insert(id, device);
    }
}

fn base64_to_hex(value: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(value).map(hex::encode).unwrap_or_default()
}

static WG_TRAFFIC_TRACKER: OnceLock<Mutex<WireGuardTrafficTracker>> = OnceLock::new();

pub fn update_traffic_from_wg(
    running: &crate::wireguard::RunningWireGuard,
) -> Result<(), String> {
    let ipc = crate::wireguard::get_uapi()?;
    let delta = {
        let mut db = crate::server_runtime::runtime().db.lock().unwrap();
        let tracker = WG_TRAFFIC_TRACKER.get_or_init(|| Mutex::new(WireGuardTrafficTracker::default()));
        tracker.lock().unwrap().update_from_ipc(&ipc, &mut db)
    };
    crate::server_runtime::MAIN_PASS_UP.fetch_add(delta.main_password_up, std::sync::atomic::Ordering::Relaxed);
    crate::server_runtime::MAIN_PASS_DOWN.fetch_add(delta.main_password_down, std::sync::atomic::Ordering::Relaxed);
    let _ = running;
    Ok(())
}

pub fn format_uptime(d: Duration) -> String {
    let m = d.as_secs() / 60;
    let days = m / 1440;
    let hours = (m / 60) % 24;
    let mins = m % 60;
    if days > 0 { format!("{days}д {hours}ч {mins}м") }
    else if hours > 0 { format!("{hours}ч {mins}м") }
    else { format!("{mins}м") }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server_db::{ClientDevice, PasswordEntry};

    #[test]
    fn raw_traffic_updates_device_and_generated_password() {
        let mut db = Database::default();
        db.devices.insert("d".into(), ClientDevice { device_id: "d".into(), ..Default::default() });
        db.passwords.insert("pass".into(), PasswordEntry { device_id: "d".into(), ..Default::default() });
        add_raw_uplink_bytes("d", 120);
        add_raw_downlink_bytes("d", 80);
        flush_raw_device_traffic_locked(&mut db);
        assert_eq!((db.devices["d"].up_bytes, db.devices["d"].down_bytes), (120, 80));
        assert_eq!((db.passwords["pass"].up_bytes, db.passwords["pass"].down_bytes), (120, 80));
    }

    #[test]
    fn wireguard_ipc_tracks_deltas_and_counter_resets() {
        let mut db = Database::default();
        db.devices.insert("d".into(), ClientDevice { device_id: "d".into(), pub_key: "AQID".into(), ..Default::default() });
        let mut tracker = WireGuardTrafficTracker::default();
        let a = tracker.update_from_ipc("public_key=010203\nrx_bytes=100\ntx_bytes=200\n", &mut db);
        let b = tracker.update_from_ipc("public_key=010203\nrx_bytes=150\ntx_bytes=260\n", &mut db);
        let c = tracker.update_from_ipc("public_key=010203\nrx_bytes=10\ntx_bytes=20\n", &mut db);
        assert_eq!((a.up, a.down), (100, 200));
        assert_eq!((b.up, b.down), (50, 60));
        assert_eq!((c.up, c.down), (10, 20));
    }

    #[test]
    fn uptime_format_is_source_compatible() {
        assert_eq!(format_uptime(Duration::from_secs(60)), "1м");
        assert_eq!(format_uptime(Duration::from_secs(3660)), "1ч 1м");
        assert_eq!(format_uptime(Duration::from_secs(90061)), "1д 1ч 1м");
    }
}
