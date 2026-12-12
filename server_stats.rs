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
        let mut device = match db.devices.remove(&id) {
            None => continue,
            Some(Some(device)) => device,
            Some(None) => panic!("nil device"),
        };
        device.up_bytes += traffic.up;
        device.down_bytes += traffic.down;
        let owner = generated_owner(db, &id, &mut device);
        if let Some(entry) = owner { entry.up_bytes += traffic.up; entry.down_bytes += traffic.down; }
        db.devices.insert(id, Some(device));
    }
}

fn generated_owner<'a>(db: &'a mut Database, id: &str, device: &mut ClientDevice) -> Option<&'a mut PasswordEntry> {
    let owner = if !device.owner_id.is_empty() {
        device.owner_id.clone()
    } else {
        let mut matches = db.passwords.iter().filter(|(_, e)| e.as_ref().is_some_and(|entry| password_entry_has_device(Some(entry), id))).map(|(p, _)| wrap_key_id(p));
        let first = matches.next()?;
        if matches.next().is_some() { return None; }
        device.owner_id = first.clone();
        first
    };
    db.passwords.iter_mut().find(|(p, e)| wrap_key_id(p) == owner && e.as_ref().is_some_and(|entry| password_entry_has_device(Some(entry), id))).and_then(|(_, e)| e.as_mut())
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
            } else if let Some(v) = line.strip_prefix("rx_bytes=") {
                if let Some(value) = scan_decimal_i64(v) { traffic.rx = value; }
            } else if let Some(v) = line.strip_prefix("tx_bytes=") {
                if let Some(value) = scan_decimal_i64(v) { traffic.tx = value; }
            }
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
        let id = db.devices.iter().find_map(|(id, d)| {
            let device = d.as_ref().expect("nil device");
            (base64_to_hex(&device.pub_key) == key).then(|| id.clone())
        });
        let Some(id) = id else { return; };
        let Some(Some(mut device)) = db.devices.remove(&id) else { return; };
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
        db.devices.insert(id, Some(device));
    }
}

fn scan_decimal_i64(value: &str) -> Option<i64> {
    let value = value.trim_start();
    let bytes = value.as_bytes();
    let mut end = 0;
    if bytes.first().is_some_and(|byte| *byte == b'+' || *byte == b'-') {
        end = 1;
    }
    let digits_start = end;
    while bytes.get(end).is_some_and(u8::is_ascii_digit) {
        end += 1;
    }
    if end == digits_start { return None; }
    value[..end].parse().ok()
}

fn base64_to_hex(value: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(value).map(hex::encode).unwrap_or_default()
}

static WG_TRAFFIC_TRACKER: OnceLock<Mutex<WireGuardTrafficTracker>> = OnceLock::new();

pub fn update_traffic_from_wg(
    _running: &crate::wireguard::RunningWireGuard,
) -> Result<(), String> {
    let ipc = crate::wireguard::get_uapi()?;
    let delta = {
        let mut db = crate::server_runtime::runtime().db.lock().unwrap();
        let tracker = WG_TRAFFIC_TRACKER.get_or_init(|| Mutex::new(WireGuardTrafficTracker::default()));
        tracker.lock().unwrap().update_from_ipc(&ipc, &mut db)
    };
    crate::server_runtime::MAIN_PASS_UP.fetch_add(delta.main_password_up, std::sync::atomic::Ordering::Relaxed);
    crate::server_runtime::MAIN_PASS_DOWN.fetch_add(delta.main_password_down, std::sync::atomic::Ordering::Relaxed);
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



pub async fn stats_loop(
    cancellation: tokio_util::sync::CancellationToken,
    config_dir: std::path::PathBuf,
    running: std::sync::Arc<crate::wireguard::RunningWireGuard>,
) {
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    let server_start_time = Instant::now();
    let stats_file = config_dir.join("server.log");
    let mut ticker = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(10),
        Duration::from_secs(10),
    );
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut save_ticks = 0usize;

    loop {
        tokio::select! {
            _ = cancellation.cancelled() => return,
            _ = ticker.tick() => {}
        }

        let _ = update_traffic_from_wg(&running);
        let from_client = crate::server_runtime::TOTAL_BYTES_FROM_CLIENT.load(Ordering::Relaxed);
        let to_client = crate::server_runtime::TOTAL_BYTES_TO_CLIENT.load(Ordering::Relaxed);
        let active = crate::server_runtime::ACTIVE_CONNS.load(Ordering::Relaxed);
        let total = crate::server_runtime::TOTAL_CONNS.load(Ordering::Relaxed);
        let uptime = server_start_time.elapsed();

        crate::server_log!(
            "[СТАТ] Активных: {active} | Всего: {total} | NAT: {} | ↑{:.2} МБ | ↓{:.2} МБ",
            crate::nat::nat_type(),
            from_client as f64 / 1024.0 / 1024.0,
            to_client as f64 / 1024.0 / 1024.0,
        );

        let (passwords, devices) = {
            let mut db = crate::server_runtime::runtime().db.lock().unwrap();
            crate::server_runtime::flush_raw_device_traffic_locked(&mut db);
            save_ticks += 1;
            if save_ticks >= 6 {
                save_ticks = 0;
                let _ = crate::server_runtime::save_db_locked(&db);
            }
            (db.passwords.len(), db.devices.len())
        };

        let down_gb = to_client as f64 / (1024.0 * 1024.0 * 1024.0);
        let up_gb = from_client as f64 / (1024.0 * 1024.0 * 1024.0);
        let stats = serde_json::json!({
            "active": active,
            "total": total,
            "nat": crate::nat::nat_type(),
            "uptime": format_uptime(uptime),
            "down_gb": format!("{down_gb:.2}"),
            "up_gb": format!("{up_gb:.2}"),
            "passwords": passwords,
            "devices": devices,
            "timestamp": crate::server_db::unix_now()
        });
        if let Ok(data) = serde_json::to_vec(&stats) {
            let write_result = (|| -> std::io::Result<()> {
                let mut options = std::fs::OpenOptions::new();
                options.create(true).write(true).truncate(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o644);
                }
                use std::io::Write;
                options.open(&stats_file)?.write_all(&data)
            })();
            let _ = write_result;
        }
    }
}
