use crate::server_db::{self, ClientDevice, Database};
use crate::server_runtime;
use crate::wireguard_config::build_client_config;

#[derive(Clone, Debug)]
pub enum GetConfigResult {
    Config {
        text: String,
        device: ClientDevice,
    },
    Denied(&'static str),
    NoConfig,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthResult {
    Authorized,
    Denied(&'static str),
}

pub fn handle_get_config(
    db: &mut Database,
    device_id: &str,
    password: &str,
    client_port: &str,
    dns: &str,
    server_public: &str,
) -> GetConfigResult {
    let is_main_password = !password.is_empty() && password == db.main_password;
    let is_generated_password = db.passwords.contains_key(password);
    let valid = is_main_password
        || db.passwords.get(password).and_then(Option::as_ref).is_some_and(|entry| {
            !server_db::is_password_expired(Some(entry), server_db::unix_now())
        });

    if valid
        && is_generated_password
        && db.passwords.get(password).and_then(Option::as_ref).is_some_and(|entry| entry.is_deactivated)
    {
        return GetConfigResult::Denied("DENIED:deactivated");
    }

    if valid
        && is_generated_password
        && !db.passwords.get_mut(password).and_then(Option::as_mut).is_some_and(|entry| {
            entry.can_connect_and_bind(device_id)
        })
    {
        return GetConfigResult::Denied("DENIED:device_mismatch");
    }

    if !valid {
        let expired = db.passwords.get(password).is_none_or(|entry| entry.as_ref().is_none_or(|entry| server_db::is_password_expired(Some(entry), server_db::unix_now())));
        return GetConfigResult::Denied(if expired {
            "DENIED:expired"
        } else {
            "DENIED:wrong_password"
        });
    }

    let _ = server_runtime::save_db_locked(db);

    let mut device = db.devices.get(device_id).and_then(Option::as_ref).cloned().unwrap_or_else(|| {
        ClientDevice {
            device_id: device_id.to_owned(),
            ip: server_db::get_next_ip(db),
            ..ClientDevice::default()
        }
    });
    server_runtime::set_device_owner(&mut device, password);

    if device.priv_key.is_empty() || device.pub_key.is_empty() {
        if device.ip.is_empty() {
            device.ip = server_db::get_next_ip(db);
        }
        match crate::server_keys::generate_key_pair() {
            Ok((private_key, public_key)) if !device.ip.is_empty() => {
                device.priv_key = private_key;
                device.pub_key = public_key;
                db.devices.insert(device_id.to_owned(), Some(device.clone()));
                let _ = server_runtime::save_db_locked(db);
                crate::server_log!("[WG] Сгенерированы ключи для устройства {device_id} (IP: {})", device.ip);
            }
            _ => return GetConfigResult::NoConfig,
        }
    }

    db.devices.insert(device_id.to_owned(), Some(device.clone()));

    let text = build_client_config(
        server_public,
        &device.priv_key,
        &device.ip,
        client_port,
        dns,
        crate::server_core::WG_MTU,
        crate::server_core::KEEPALIVE,
    );
    GetConfigResult::Config { text, device }
}

pub fn handle_auth(
    db: &mut Database,
    device_id: &str,
    password: &str,
) -> AuthResult {
    let is_main_password = !password.is_empty() && password == db.main_password;
    let entry = db.passwords.get(password).and_then(Option::as_ref);
    let valid = is_main_password
        || entry.is_some_and(|entry| {
            !server_db::is_password_expired(Some(entry), server_db::unix_now())
                && !entry.is_deactivated
        });
    let bound = if is_main_password {
        true
    } else {
        server_db::password_entry_has_device(entry, device_id)
    };

    if !valid || !bound {
        return AuthResult::Denied("DENIED:device_mismatch");
    }

    let _ = server_runtime::save_db_locked(db);
    AuthResult::Authorized
}

pub fn handle_get_config_with_wg_and_reply<F>(
    running: &crate::wireguard::RunningWireGuard,
    device_id: &str,
    password: &str,
    client_port: &str,
    dns: &str,
    send_reply: F,
) -> GetConfigResult
where
    F: FnOnce(&[u8]),
{
    let mut db = server_runtime::runtime().db.lock().unwrap();
    let result = handle_get_config(
        &mut db,
        device_id,
        password,
        client_port,
        dns,
        &running.keys.server_public,
    );

    if let GetConfigResult::Config { text, device } = &result {
        let _ = crate::wireguard::upsert_peer(running, device);
        send_reply(text.as_bytes());
    } else if let GetConfigResult::Denied(reason) = &result {
        send_reply(reason.as_bytes());
    } else {
        send_reply(b"NOCONF");
    }

    result
}

pub fn handle_get_config_with_wg(
    running: &crate::wireguard::RunningWireGuard,
    device_id: &str,
    password: &str,
    client_port: &str,
    dns: &str,
) -> GetConfigResult {
    let mut db = server_runtime::runtime().db.lock().unwrap();
    let result = handle_get_config(
        &mut db,
        device_id,
        password,
        client_port,
        dns,
        &running.keys.server_public,
    );

    if let GetConfigResult::Config { device, .. } = &result {
        let _ = crate::wireguard::upsert_peer(running, device);
    }

    result
}

pub fn unbind_devices_with_wg(
    running: &crate::wireguard::RunningWireGuard,
    db: &mut Database,
    password: &str,
    target_device_id: &str,
) -> Vec<(String, String)> {
    let removed = crate::profile_api::unbind_devices(db, password, target_device_id);
    for (_, public_key) in &removed {
        let _ = crate::wireguard::remove_peer_by_public_key_uapi(public_key);
    }
    removed
}

pub fn cleanup_expired_passwords_with_wg(
    running: &crate::wireguard::RunningWireGuard,
) -> Result<usize, String> {
    use crate::server_db;
    use crate::server_runtime;

    let mut db = server_runtime::runtime().db.lock().unwrap();
    let expired: Vec<String> = db.passwords.iter()
        .filter(|(_, entry)| entry.as_ref().is_none_or(|entry| server_db::is_password_expired(Some(entry), server_db::unix_now())))
        .map(|(password, _)| password.clone())
        .collect();

    let mut removed = 0;
    for password in expired {
        crate::credential_connections::disconnect_credential_connections(&password);
        let device_ids = db.passwords.get(&password).and_then(|entry| entry.as_ref()).map(|entry| {
            let ids = entry.device_ids.clone().unwrap_or_default();
            if ids.is_empty() && !entry.device_id.is_empty() && entry.device_id != "multi" {
                vec![entry.device_id.clone()]
            } else {
                ids
            }
        }).unwrap_or_default();

        for device_id in device_ids {
            if let Some(Some(device)) = db.devices.remove(&device_id) {
                let _ = crate::wireguard::remove_peer_by_public_key_uapi(&device.pub_key);
            }
        }

        db.passwords.remove(&password);
        server_runtime::server_wrap_keys().remove_password(&password);
        removed += 1;
    }

    if removed > 0 {
        server_runtime::save_db_locked(&db)?;
    }
    Ok(removed)
}

pub async fn expired_password_janitor(running: &crate::wireguard::RunningWireGuard) {
    let period = std::time::Duration::from_secs(3600);
    let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    loop {
        ticker.tick().await;
        match cleanup_expired_passwords_with_wg(running) {
            Ok(removed) if removed > 0 => {
                crate::server_log!("[DB] Удалено истёкших паролей: {removed}");
            }
            Ok(_) => {}
            Err(error) => crate::server_log!("[DB] Ошибка очистки истёкших паролей: {error}"),
        }
    }
}
