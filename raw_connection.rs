use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::credential_connections::{CredentialConnection, track_credential_connection};
use crate::raw_downlink::RawRouter;
use crate::server_connections::BidirectionalConnection;
use crate::server_core::RAW_MTU;
use crate::server_db::{self, ClientDevice};
use crate::server_runtime::{self, ACTIVE_CONNS, TOTAL_BYTES_FROM_CLIENT, TOTAL_CONNS};
use crate::wrap_key_store::wrap_key_id;

const KEEPALIVE_PONG: &[u8] = &[0xFF];
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);

struct ConnectionWriter(Arc<dyn BidirectionalConnection>);

impl Write for ConnectionWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.write_packet_stream(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn answer_keepalive(connection: &dyn BidirectionalConnection, received: usize) {
    if received >= 2 {
        let _ = connection.write_packet_stream(KEEPALIVE_PONG);
    }
}

/// Handles one raw-IP client connection, including GETCONF_RAW/AUTH,
/// credential binding, raw-IP assignment and packet forwarding.
pub fn handle_conn_raw(
    client_conn: Arc<dyn BidirectionalConnection>,
    router: Arc<RawRouter>,
    dns: &str,
    cancelled: &AtomicBool,
) {
    TOTAL_CONNS.fetch_add(1, Ordering::Relaxed);
    ACTIVE_CONNS.fetch_add(1, Ordering::Relaxed);
    struct ActiveConnection;
    impl Drop for ActiveConnection {
        fn drop(&mut self) {
            ACTIVE_CONNS.fetch_sub(1, Ordering::Relaxed);
        }
    }
    let _active = ActiveConnection;

    let mut handshake = [0u8; 1600];
    if client_conn
        .set_read_deadline(Some(Instant::now() + Duration::from_secs(30)))
        .is_err()
    {
        return;
    }
    let received = match client_conn.read_packet_stream(&mut handshake) {
        Ok(count) => count,
        Err(_) => return,
    };
    let _ = client_conn.set_read_deadline(None);

    let Some((is_get_conf, device_id, password)) =
        crate::server_connections::parse_raw_initial_request(&handshake[..received])
    else {
        return;
    };

    let device_id = device_id.as_str();
    let password = password.as_str();

    let local = client_conn.local_addr_string().ok();
    let remote = Some(client_conn.remote_addr_string());
    if !crate::server_obfs::connection_credential_matches(
        local.as_deref(),
        remote.as_deref(),
        password,
    ) {
        let _ = client_conn.write_packet_stream(b"DENIED:wrong_password");
        return;
    }

    let assigned_ip = if is_get_conf {
        let mut db = server_runtime::runtime().db.lock().unwrap();
        let is_main_password = !password.is_empty() && password == db.main_password.as_str();
        let is_generated_password = db.passwords.contains_key(password);
        let valid = is_main_password
            || db.passwords.get(password).is_some_and(|entry| {
                !server_db::is_password_expired(entry.as_ref(), server_db::unix_now())
            });

        if valid && is_generated_password
            && db.passwords.get(password).is_some_and(|entry| {
                entry.as_ref().expect("nil password entry").is_deactivated
            })
        {
            let _ = client_conn.write_packet_stream(b"DENIED:deactivated");
            return;
        }
        if valid && is_generated_password
            && !db.passwords.get_mut(password).is_some_and(|entry| {
                entry.as_mut().expect("nil password entry").can_connect_and_bind(device_id)
            })
        {
            let _ = client_conn.write_packet_stream(b"DENIED:device_mismatch");
            return;
        }
        if !valid {
            let expired = db.passwords.get(password).is_some_and(|entry| {
                server_db::is_password_expired(entry.as_ref(), server_db::unix_now())
            });
            let _ = if expired {
                client_conn.write_packet_stream(b"DENIED:expired")
            } else {
                client_conn.write_packet_stream(b"DENIED:wrong_password")
            };
            return;
        }
        if is_generated_password {
            let _ = server_runtime::save_db_locked(&db);
        }

        if !db.devices.contains_key(device_id) {
            let mut device = ClientDevice {
                device_id: device_id.to_owned(),
                ip: server_db::get_next_ip(&db),
                raw_ip: server_db::get_next_raw_ip(&db),
                ..ClientDevice::default()
            };
            device.owner_id = wrap_key_id(password);
            device.raw_owner_id = wrap_key_id(password);
            db.devices.insert(device_id.to_owned(), Some(device));
            let _ = server_runtime::save_db_locked(&db);
        } else {
            let needs_raw_ip = db.devices.get(device_id).is_some_and(|device| {
                device.as_ref().expect("nil device").raw_ip.is_empty()
            });
            let next_raw_ip = if needs_raw_ip {
                Some(server_db::get_next_raw_ip(&db))
            } else {
                None
            };
            if let Some(device) = db.devices.get_mut(device_id) {
                let device = device.as_mut().expect("nil device");
                device.owner_id = wrap_key_id(password);
                device.raw_owner_id = wrap_key_id(password);
                if let Some(next_ip) = next_raw_ip {
                    device.raw_ip = next_ip;
                }
            }
            let _ = server_runtime::save_db_locked(&db);
        }

        db.devices
            .get(device_id)
            .map(|device| device.as_ref().expect("nil device").raw_ip.clone())
            .unwrap_or_default()
    } else {
        let mut db = server_runtime::runtime().db.lock().unwrap();
        let is_main_password = !password.is_empty() && password == db.main_password.as_str();
        let generated = db.passwords.get(password);
        let valid = is_main_password
            || generated.and_then(Option::as_ref).is_some_and(|entry| {
                !server_db::is_password_expired(Some(entry), server_db::unix_now())
                    && !entry.is_deactivated
            });
        let mut bound = is_main_password;
        if valid && db.passwords.contains_key(password) {
            let entry = db.passwords.get(password)
                .and_then(Option::as_ref)
                .expect("nil password entry");
            bound = entry.device_id == device_id
                || entry.device_ids.as_ref().is_some_and(|ids| {
                    ids.iter().any(|id| id == device_id)
                });
        }
        if !valid || !bound {
            let _ = client_conn.write_packet_stream(b"DENIED:device_mismatch");
            return;
        }

        let needs_raw_ip = db.devices.get(device_id).is_some_and(|device| {
                device.as_ref().expect("nil device").raw_ip.is_empty()
            });
        if needs_raw_ip {
            let next_ip = server_db::get_next_raw_ip(&db);
            if let Some(device) = db.devices.get_mut(device_id) {
                let device = device.as_mut().expect("nil device");
                device.owner_id = wrap_key_id(password);
                device.raw_owner_id = wrap_key_id(password);
                device.raw_ip = next_ip;
            }
            let _ = server_runtime::save_db_locked(&db);
        } else if let Some(device) = db.devices.get_mut(device_id) {
            let device = device.as_mut().expect("nil device");
            device.owner_id = wrap_key_id(password);
            device.raw_owner_id = wrap_key_id(password);
        }
        db.devices
            .get(device_id)
            .map(|device| device.as_ref().expect("nil device").raw_ip.clone())
            .unwrap_or_default()
    };

    if is_get_conf {
        if assigned_ip.is_empty() {
            let _ = client_conn.write_packet_stream(b"NOCONF");
            return;
        }
        let response = format!("RAWCONF:{assigned_ip}|{dns}|{RAW_MTU}");
        if client_conn.write_packet_stream(response.as_bytes()).is_err() {
            return;
        }
    } else if assigned_ip.is_empty() {
        return;
    }

    let credential_connection: Arc<dyn CredentialConnection> = client_conn.clone();
    let _credential_registration =
        track_credential_connection(password, device_id, credential_connection);

    let writer = Box::new(ConnectionWriter(Arc::clone(&client_conn)));
    let worker = router.register(&assigned_ip, writer, device_id.to_owned());
    struct WorkerRegistration {
        router: Arc<RawRouter>,
        ip: String,
        worker: Arc<std::sync::Mutex<crate::raw_downlink::DownlinkWorker>>,
    }
    impl Drop for WorkerRegistration {
        fn drop(&mut self) {
            self.router.unregister(&self.ip, &self.worker);
        }
    }
    let _worker_registration = WorkerRegistration {
        router: Arc::clone(&router),
        ip: assigned_ip.clone(),
        worker,
    };

    crate::server_log!(
        "[RAW] Сессия {device_id} зарегистрирована (ip={assigned_ip}, getConf={is_get_conf})"
    );
    server_runtime::track_active_device(device_id);
    struct DeviceRegistration(String);
    impl Drop for DeviceRegistration {
        fn drop(&mut self) {
            server_runtime::untrack_active_device(&self.0);
        }
    }
    let _device_registration = DeviceRegistration(device_id.to_owned());

    let assigned_address = assigned_ip
        .parse::<std::net::Ipv4Addr>()
        .ok()
        .map(|address| address.octets());
    let mut buffer = crate::buffers::get_buf();
    let mut last_activity = Instant::now();

    loop {
        if cancelled.load(Ordering::Relaxed) {
            return;
        }
        let _ = client_conn
            .set_read_deadline(Some(Instant::now() + Duration::from_secs(20)));
        let count = match client_conn.read_packet_stream(buffer.as_mut_slice()) {
            Ok(count) => count,
            Err(error) if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {
                if cancelled.load(Ordering::Relaxed) || last_activity.elapsed() > IDLE_TIMEOUT {
                    return;
                }
                continue;
            }
            Err(_) => return,
        };
        last_activity = Instant::now();

        if count > 0 && buffer[0] == 0xFF {
            answer_keepalive(client_conn.as_ref(), count);
            continue;
        }
        if buffer[..count].starts_with(b"DISCONNECT_RAW:") {
            return;
        }
        if count < 20
            || buffer[0] >> 4 != 4
            || assigned_address.is_none_or(|address| buffer[12..16] != address)
        {
            continue;
        }

        TOTAL_BYTES_FROM_CLIENT.fetch_add(count as i64, Ordering::Relaxed);
        server_runtime::add_raw_uplink_bytes(device_id, count as i64);
        if router.write_uplink(&buffer[..count]).is_err() {
            if router
                .uplink_error_logged
                .compare_exchange(0, 1, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                crate::server_log!("[RAW] Ошибка записи в TUN (ip={assigned_ip})");
            }
        } else if router
            .first_uplink
            .compare_exchange(0, 1, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            crate::server_log!(
                "[RAW] Первый uplink-пакет от {assigned_ip} записан в TUN ({count} байт)"
            );
        }
    }
}
