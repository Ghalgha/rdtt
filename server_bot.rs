use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use wreq::Client;
use futures_util::StreamExt;
use serde_json::{Value, json};

static PUBLIC_IP: OnceLock<Mutex<String>> = OnceLock::new();
static TELEGRAM_CLIENT: OnceLock<Client> = OnceLock::new();

fn telegram_client() -> &'static Client {
    TELEGRAM_CLIENT.get_or_init(|| Client::builder().build().expect("Telegram HTTP client"))
}

fn telegram_file_client() -> Client {
    Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("Telegram file HTTP client")
}

pub async fn get_public_ip() -> String {
    let cache = PUBLIC_IP.get_or_init(|| Mutex::new(String::new()));
    let cached = cache.lock().unwrap().clone();
    if !cached.is_empty() {
        return cached;
    }

    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build();
    let Ok(client) = client else {
        return "YOUR_SERVER_IP".to_owned();
    };
    let Ok(response) = client.get("https://api.ipify.org").send().await else {
        return "YOUR_SERVER_IP".to_owned();
    };
    let mut stream = response.bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let Ok(chunk) = chunk else {
            return "YOUR_SERVER_IP".to_owned();
        };
        bytes.extend_from_slice(&chunk);
    }
    let value = String::from_utf8_lossy(&bytes).trim().to_owned();
    *cache.lock().unwrap() = value.clone();
    value
}

pub async fn answer_callback(token: &str, callback_id: &str) {
    let url = format!("https://api.telegram.org/bot{token}/answerCallbackQuery");
    let payload = json!({"callback_query_id": callback_id});
    let _ = telegram_client()
        .post(url)
        .header("Content-Type", "application/json")
        .body(payload.to_string())
        .send()
        .await;
}

fn normalize_go_json_strings(value: &mut Value) {
    match value {
        Value::String(text) => {
            *text = crate::server_db::go_json_string(text);
        }
        Value::Array(values) => {
            for value in values {
                normalize_go_json_strings(value);
            }
        }
        Value::Object(values) => {
            for value in values.values_mut() {
                normalize_go_json_strings(value);
            }
        }
        _ => {}
    }
}

pub async fn send_telegram(
    token: &str,
    chat_id: i64,
    text: &str,
    reply_markup: Option<Value>,
) {
    let url = format!("https://api.telegram.org/bot{token}/sendMessage");
    let mut payload = json!({
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "Markdown"
    });
    if let Some(markup) = reply_markup {
        payload["reply_markup"] = markup;
    }
    normalize_go_json_strings(&mut payload);
    let _ = telegram_client()
        .post(url)
        .header("Content-Type", "application/json")
        .body(payload.to_string())
        .send()
        .await;
}

pub fn mask_password(password: &str) -> String {
    let bytes = crate::server_db::decode_go_string_bytes(password);
    if bytes.len() <= 3 {
        return password.to_owned();
    }
    let prefix = crate::server_db::encode_go_string_bytes(&bytes[..3]);
    format!("{prefix}****")
}

pub async fn send_telegram_file(
    token: &str,
    chat_id: i64,
    file_name: &str,
    file_content: &[u8],
) {
    let boundary = format!("----qwdtt{}", uuid::Uuid::new_v4().simple());
    let escaped_file_name = file_name.replace('\\', "\\\\").replace('"', "\\\"");
    let mut body = Vec::new();
    body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; filename=\"{escaped_file_name}\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes());
    body.extend_from_slice(file_content);
    body.extend_from_slice(format!("\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"chat_id\"\r\n\r\n{chat_id}\r\n--{boundary}--\r\n").as_bytes());

    let url = format!("https://api.telegram.org/bot{token}/sendDocument");
    match telegram_file_client()
        .post(url)
        .header("Content-Type", format!("multipart/form-data; boundary={boundary}"))
        .body(body)
        .send()
        .await
    {
        Ok(response) if response.status().as_u16() != 200 => {
            let status = response.status().as_u16();
            let mut stream = response.bytes_stream();
            let mut response_body = Vec::new();
            while let Some(Ok(chunk)) = stream.next().await {
                response_body.extend_from_slice(&chunk);
            }
            eprintln!(
                "[BOT] sendTelegramFile failed with status {}: {}",
                status,
                String::from_utf8_lossy(&response_body)
            );
        }
        Ok(_) => {}
        Err(error) => eprintln!("[BOT] Error sending file to Telegram: {error}"),
    }
}


struct Diagnostics;

impl crate::bot_links::ServerDiagnostics for Diagnostics {
    fn port(&self, listener: &str) -> i32 {
        crate::server_netdiag::server_diag().port(listener)
    }

    fn token(&self) -> String {
        crate::server_netdiag::server_diag().token()
    }
}

pub async fn send_password_list(
    token: &str,
    admin_id: i64,
    running: &crate::wireguard::RunningWireGuard,
) {
    let _ = crate::wireguard_auth::cleanup_expired_passwords_with_wg(running);
    tokio::task::block_in_place(|| {
        let db = crate::server_runtime::runtime().db.lock().unwrap();

        let mut text = "🔐 *Пароли:*\n\n".to_owned();
        text += &format!("🔒 Главный: `{}` (владелец)\n\n", db.main_password);

        let mut inline_keyboard: Vec<Vec<Value>> = vec![vec![json!({
            "text": "🔗 Ссылка на главный пароль",
            "callback_data": "mainlink"
        })]];

        if db.passwords.is_empty() {
            text += "_Нет сгенерированных паролей._\n";
        } else {
            text += &format!(
                "_Активно: {}/{}_\n\n",
                db.passwords.len(),
                crate::server_db::MAX_GENERATED_PASSWORDS
            );
            let mut index = 0;
            for (password, entry) in &db.passwords {
                index += 1;
                let entry = entry.as_ref().expect("nil password entry");
                let label = crate::server_db::password_entry_label(Some(entry), password, index);
                let status = if !entry.device_id.is_empty()
                    || entry.device_ids.as_ref().is_some_and(|ids| !ids.is_empty())
                {
                    "🔗"
                } else {
                    "🟢"
                };
                let expiry = if entry.expires_at > 0 {
                    let now_nanos = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos();
                    let expires_nanos = entry.expires_at as u128 * 1_000_000_000;
                    if expires_nanos > now_nanos {
                        let remaining_nanos = expires_nanos - now_nanos;
                        format!("{}d", remaining_nanos / 86_400_000_000_000 + 1)
                    } else {
                        "❌".to_owned()
                    }
                } else {
                    "♾".to_owned()
                };
                text += &format!("{status} *{label}* ({expiry})\n");
                inline_keyboard.push(vec![json!({
                    "text": format!("🔍 {label}"),
                    "callback_data": format!("viewpass_{password}")
                })]);
            }
        }

        text += "\n🟢 = свободен | 🔗 = привязан";
        tokio::runtime::Handle::current().block_on(send_telegram(
            token,
            admin_id,
            &text,
            Some(json!({"inline_keyboard": inline_keyboard})),
        ));
    });
}

async fn handle_callback(
    token: &str,
    admin_id: i64,
    data: &str,
    running: &crate::wireguard::RunningWireGuard,
) {
    if let Some(password) = data.strip_prefix("viewpass_") {
        let snapshot = {
            let db = crate::server_runtime::runtime().db.lock().unwrap();
            db.passwords.get(password).cloned().flatten()
                .map(|entry| (entry, db.devices.clone()))
        };
        let Some((entry, devices)) = snapshot else {
            send_telegram(token, admin_id, "❌ Пароль не найден", None).await;
            return;
        };
        let server_ip = get_public_ip().await;
        let label = crate::server_db::password_entry_label(Some(&entry), password, 0);
        let diagnostics = Diagnostics;
        let qwdtt_link = crate::bot_links::build_qwdtt_link(
            &label, &server_ip, &entry.vk_hash, password, &diagnostics,
        );
        let mut text = format!("👤 *Имя:* {label}\n🔑 *Пароль:* `{password}`\n");
        text += &format!("🔗 *Ссылка qWDTT:* `{qwdtt_link}`\n");
        let legacy = crate::bot_links::legacy_wdtt_link(
            &server_ip, &entry.ports, password, &entry.vk_hash,
        );
        if !legacy.is_empty() {
            text += &format!("🔗 *Legacy ссылка:* `{legacy}`\n");
        }
        if entry.is_deactivated {
            text += "🔴 Статус: *ДЕАКТИВИРОВАН*\n";
        } else {
            text += "🟢 Статус: *АКТИВЕН*\n";
        }
        if entry.expires_at > 0 {
            let remaining = entry.expires_at - crate::server_db::unix_now();
            if remaining > 0 {
                let date = chrono::DateTime::from_timestamp(entry.expires_at, 0)
                    .map(|value| value.format("%d.%m.%Y").to_string())
                    .unwrap_or_default();
                text += &format!("⏰ Истекает: {date} (через {}d)\n", remaining / 86400);
            } else {
                text += "⏰ *ИСТЁК* ❌\n";
            }
        } else {
            text += "⏰ Бессрочный ♾\n";
        }
        text += &format!(
            "\n📊 *Трафик:*\n• Скачано: {:.2} MB\n• Отдано: {:.2} MB\n",
            entry.down_bytes as f64 / (1024.0 * 1024.0),
            entry.up_bytes as f64 / (1024.0 * 1024.0)
        );
        let limit = if entry.max_devices <= 0 { 1 } else { entry.max_devices };
        let ids = entry.device_ids.clone().unwrap_or_default();
        let bound_count = if ids.is_empty() && !entry.device_id.is_empty() { 1 } else { ids.len() };
        text += &format!("\n📱 *Привязанные устройства* ({bound_count}/{limit}):\n");
        let mut has_devices = false;
        if !entry.device_id.is_empty() && ids.is_empty() {
            has_devices = true;
            if let Some(Some(device)) = devices.get(&entry.device_id) {
                text += &format!(
                    "• ID: `{}`\n  IP: `{}`\n  📊 ↑{:.1} MB / ↓{:.1} MB\n",
                    entry.device_id, device.ip,
                    device.up_bytes as f64 / (1024.0 * 1024.0),
                    device.down_bytes as f64 / (1024.0 * 1024.0)
                );
            } else {
                text += &format!("• ID: `{}` (удалено)\n", entry.device_id);
            }
        }
        for (index, id) in ids.iter().enumerate() {
            has_devices = true;
            if let Some(Some(device)) = devices.get(id) {
                text += &format!(
                    "• [{}] ID: `{}`\n  IP: `{}`\n  📊 ↑{:.1} MB / ↓{:.1} MB\n",
                    index + 1, id, device.ip,
                    device.up_bytes as f64 / (1024.0 * 1024.0),
                    device.down_bytes as f64 / (1024.0 * 1024.0)
                );
            } else {
                text += &format!("• [{}] ID: `{}` (удалено)\n", index + 1, id);
            }
        }
        if !has_devices {
            text += "_Ожидает первого подключения..._\n";
        }
        let mut keyboard = vec![vec![json!({
            "text":"📂 Получить .conf файл","callback_data":format!("getfile_{password}")
        })]];
        if has_devices {
            keyboard.push(vec![json!({
                "text":"🗑 Отвязать ВСЕ устройства","callback_data":format!("unbind_{password}")
            })]);
        }
        if entry.is_deactivated {
            keyboard.push(vec![json!({"text":"✅ Активировать","callback_data":format!("react_{password}")})]);
        } else {
            keyboard.push(vec![json!({"text":"⏸ Деактивировать","callback_data":format!("deact_{password}")})]);
        }
        keyboard.push(vec![json!({"text":"❌ Удалить пароль","callback_data":format!("delpass_{password}")})]);
        keyboard.push(vec![json!({"text":"◀️ Назад к списку","callback_data":"backlist"})]);
        send_telegram(token, admin_id, &text, Some(json!({"inline_keyboard":keyboard}))).await;
        return;
    }

    if let Some(password) = data.strip_prefix("deact_") {
        let entry = {
            let mut db = crate::server_runtime::runtime().db.lock().unwrap();
            if let Some(Some(entry)) = db.passwords.get_mut(password) {
                entry.is_deactivated = true;
                Some(entry.clone())
            } else {
                None
            }
        };
        if let Some(entry) = entry {
            crate::credential_connections::disconnect_credential_connections(password);
            let mut ids = Vec::new();
            if !entry.device_id.is_empty() { ids.push(entry.device_id); }
            ids.extend(entry.device_ids.unwrap_or_default());
            let db = crate::server_runtime::runtime().db.lock().unwrap();
            for id in ids {
                if let Some(Some(device)) = db.devices.get(&id) {
                    let _ = crate::wireguard::remove_peer_by_public_key_uapi(&device.pub_key);
                }
            }
            crate::server_runtime::server_wrap_keys().remove_password(password);
            let _ = crate::server_runtime::save_db_locked(&db);
            drop(db);
        }
        send_telegram(token, admin_id, &format!("⏸ Пароль `{password}` деактивирован"), None).await;
    } else if let Some(password) = data.strip_prefix("react_") {
        {
            let mut db = crate::server_runtime::runtime().db.lock().unwrap();
            if let Some(Some(entry)) = db.passwords.get_mut(password) {
                if crate::server_runtime::server_wrap_keys().add_password(password).is_ok() {
                    entry.is_deactivated = false;
                    let _ = crate::server_runtime::save_db_locked(&db);
                }
            }
        }
        send_telegram(token, admin_id, &format!("✅ Пароль `{password}` активирован"), None).await;
    } else if let Some(password) = data.strip_prefix("getfile_") {
        let entry = crate::server_runtime::runtime().db.lock().unwrap()
            .passwords.get(password).cloned().flatten();
        if let Some(entry) = entry {
            let server_ip = get_public_ip().await;
            let label = crate::server_db::password_entry_label(Some(&entry), password, 0);
            let conf = crate::bot_links::build_qwdtt_conf(
                &label, &server_ip, &entry.vk_hash, password, &Diagnostics,
            );
            send_telegram_file(token, admin_id, &format!("qwdtt_{password}.conf"), &conf).await;
        } else {
            send_telegram(token, admin_id, "❌ Пароль не найден", None).await;
        }
    } else if let Some(password) = data.strip_prefix("unbind_") {
        {
            let mut db = crate::server_runtime::runtime().db.lock().unwrap();
            let entry = db.passwords.get(password).and_then(|entry| entry.as_ref()).cloned();
            if let Some(entry) = entry {
                crate::credential_connections::disconnect_credential_connections(password);
                if !entry.device_id.is_empty() {
                    if let Some(Some(device)) = db.devices.remove(&entry.device_id) {
                        let _ = crate::wireguard::remove_peer_by_public_key_uapi(&device.pub_key);
                    }
                }
                for id in entry.device_ids.unwrap_or_default() {
                    if let Some(Some(device)) = db.devices.remove(&id) {
                        let _ = crate::wireguard::remove_peer_by_public_key_uapi(&device.pub_key);
                    }
                }
                if let Some(Some(entry)) = db.passwords.get_mut(password) {
                    entry.device_id.clear();
                    entry.device_ids = None;
                }
                let _ = crate::server_runtime::save_db_locked(&db);
            }
        }
        send_telegram(token, admin_id, &format!("✅ Все устройства отвязаны от пароля `{password}`"), None).await;
    } else if let Some(password) = data.strip_prefix("delpass_") {
        {
            let mut db = crate::server_runtime::runtime().db.lock().unwrap();
            if let Some(Some(entry)) = db.passwords.get(password).cloned() {
                if !entry.device_id.is_empty() {
                    if let Some(Some(device)) = db.devices.remove(&entry.device_id) {
                        let _ = crate::wireguard::remove_peer_by_public_key_uapi(&device.pub_key);
                    }
                }
                for id in entry.device_ids.unwrap_or_default() {
                    if let Some(Some(device)) = db.devices.remove(&id) {
                        let _ = crate::wireguard::remove_peer_by_public_key_uapi(&device.pub_key);
                    }
                }
            }
            db.passwords.remove(password);
            crate::credential_connections::disconnect_credential_connections(password);
            crate::server_runtime::server_wrap_keys().remove_password(password);
            let _ = crate::server_runtime::save_db_locked(&db);
        }
        send_telegram(token, admin_id, &format!("✅ Пароль `{password}` и его устройства удалены"), None).await;
    } else if let Some(device_id) = data.strip_prefix("deldev_") {
        {
            let mut db = crate::server_runtime::runtime().db.lock().unwrap();
            if let Some(Some(device)) = db.devices.remove(device_id) {
                let _ = crate::wireguard::remove_peer_by_public_key_uapi(&device.pub_key);
                for entry in db.passwords.values_mut() {
                    let Some(entry) = entry.as_mut() else { continue; };
                    if entry.device_id == device_id { entry.device_id.clear(); }
                    if let Some(ids) = entry.device_ids.as_mut() {
                        ids.retain(|id| id != device_id);
                    }
                }
                let _ = crate::server_runtime::save_db_locked(&db);
            }
        }
        send_telegram(token, admin_id, &format!("✅ Устройство `{device_id}` удалено"), None).await;
    } else if data == "backlist" {
        send_password_list(token, admin_id, running).await;
    }
}


#[derive(Default)]
struct BotInputState {
    waiting_for_days: bool,
    waiting_for_ports: bool,
    waiting_for_hash: bool,
    target_password: String,
    temp_days: i64,
    temp_max_devices: i64,
    temp_ports: String,
}

async fn telegram_updates(
    client: &Client,
    token: &str,
    offset: i64,
) -> Result<Value, String> {
    let url = format!("https://api.telegram.org/bot{token}/getUpdates?timeout=60&offset={offset}");
    let response = client.get(url).send().await.map_err(|error| error.to_string())?;
    let mut stream = response.bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        bytes.extend_from_slice(&chunk.map_err(|error| error.to_string())?);
    }
    serde_json::from_slice(&bytes).map_err(|error| error.to_string())
}

async fn handle_new_password(
    token: &str,
    admin_id: i64,
    state: &mut BotInputState,
    hash: String,
    running: &crate::wireguard::RunningWireGuard,
) {
    if state.target_password == "main" {
        state.target_password.clear();
        let server_ip = get_public_ip().await;
        let name = format!("qWDTT - Main ({server_ip})");
        let diagnostics = Diagnostics;
        let link = crate::bot_links::build_qwdtt_link(
            &name, &server_ip, &hash,
            &crate::server_runtime::runtime().db.lock().unwrap().main_password,
            &diagnostics,
        );
        let main_password = crate::server_runtime::runtime().db.lock().unwrap().main_password.clone();
        let mut message = format!("🔗 *Быстрая ссылка qWDTT для главного пароля:* `{link}`");
        let legacy = crate::bot_links::legacy_wdtt_link(
            &server_ip, &state.temp_ports, &main_password, &hash,
        );
        if !legacy.is_empty() {
            message += &format!("\n\n🔗 *Legacy ссылка:*\n`{legacy}`");
        }
        send_telegram(token, admin_id, &message, None).await;
        let conf = crate::bot_links::build_qwdtt_conf(
            &name, &server_ip, &hash, &main_password, &diagnostics,
        );
        send_telegram_file(
            token, admin_id, &format!("qwdtt_main_{server_ip}.conf"), &conf,
        ).await;
        return;
    }

    if let Err(_) = crate::wireguard_auth::cleanup_expired_passwords_with_wg(running) {}
    let new_password = {
        let mut db = crate::server_runtime::runtime().db.lock().unwrap();
        if db.passwords.len() >= crate::server_db::MAX_GENERATED_PASSWORDS {
            Err(0)
        } else {
            let mut generated = String::new();
            for _ in 0..10 {
                let Ok(candidate) = crate::server_db::generate_password() else { break; };
                if !db.passwords.contains_key(&candidate) {
                    generated = candidate;
                    break;
                }
            }
            if generated.is_empty() {
                Err(1)
            } else if crate::server_runtime::server_wrap_keys().add_password(&generated).is_err() {
                Err(2)
            } else {
                let expires_at = crate::server_db::unix_now() + state.temp_days * 24 * 60 * 60;
                let label = crate::server_db::next_password_label(&db);
                db.passwords.insert(generated.clone(), Some(crate::server_db::PasswordEntry {
                    label: label.clone(),
                    expires_at,
                    max_devices: state.temp_max_devices,
                    vk_hash: hash.clone(),
                    ports: state.temp_ports.clone(),
                    ..Default::default()
                }));
                let _ = crate::server_runtime::save_db_locked(&db);
                Ok((generated, label, expires_at))
            }
        }
    };
    let (password, label, expires_at) = match new_password {
        Ok(value) => value,
        Err(0) => {
            send_telegram(
                token, admin_id,
                &format!("❌ Лимит паролей: максимум {} активных. Удалите ненужный пароль через /list.", crate::server_db::MAX_GENERATED_PASSWORDS),
                None,
            ).await;
            return;
        }
        Err(1) => {
            send_telegram(token, admin_id, "❌ Не удалось создать уникальный пароль. Повторите /new.", None).await;
            return;
        }
        Err(_) => {
            send_telegram(token, admin_id, "❌ Не удалось создать WRAP-ключ для пароля. Повторите /new.", None).await;
            return;
        }
    };
    let date = chrono::DateTime::from_timestamp(expires_at, 0)
        .map(|value| value.format("%d.%m.%Y").to_string()).unwrap_or_default();
    let server_ip = get_public_ip().await;
    let diagnostics = Diagnostics;
    let link = crate::bot_links::build_qwdtt_link(
        &label, &server_ip, &hash, &password, &diagnostics,
    );
    let mut message = format!(
        "👤 Имя: *{label}*\n🔑 Новый пароль:\n`{password}`\n\n⏰ Действует {} дн. (до {date})\n📱 Лимит: {} устройств\nОжидает первого подключения\n\n🔗 *Быстрая ссылка qWDTT:* `{link}`",
        state.temp_days, state.temp_max_devices,
    );
    let legacy = crate::bot_links::legacy_wdtt_link(
        &server_ip, &state.temp_ports, &password, &hash,
    );
    if !legacy.is_empty() {
        message += &format!("\n\n🔗 *Legacy ссылка:* `{legacy}`");
    }
    send_telegram(token, admin_id, &message, None).await;
    let conf = crate::bot_links::build_qwdtt_conf(
        &label, &server_ip, &hash, &password, &diagnostics,
    );
    send_telegram_file(token, admin_id, &format!("qwdtt_{password}.conf"), &conf).await;
}

pub async fn bot_loop(
    token: String,
    admin_id_text: String,
    running: std::sync::Arc<crate::wireguard::RunningWireGuard>,
) {
    if token.is_empty() || admin_id_text.is_empty() {
        return;
    }
    let admin_id = admin_id_text.parse::<i64>().unwrap_or(0);
    if admin_id == 0 {
        return;
    }

    let commands_token = token.clone();
    tokio::spawn(async move {
        let commands = json!({"commands":[
            {"command":"new","description":"Создать временный пароль"},
            {"command":"list","description":"Управление доступами"}
        ]});
        let _ = telegram_client()
            .post(format!("https://api.telegram.org/bot{commands_token}/setMyCommands"))
            .header("Content-Type", "application/json")
            .body(commands.to_string())
            .send()
            .await;
    });

    let updates_client = Client::builder()
        .timeout(Duration::from_secs(65))
        .build()
        .expect("Telegram updates HTTP client");
    let mut offset = 0i64;
    let mut state = BotInputState::default();
    loop {
        let updates = match telegram_updates(&updates_client, &token, offset).await {
            Ok(value) => value,
            Err(_) => {
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        let Some(results) = updates.get("result").and_then(Value::as_array) else {
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        };
        for update in results {
            offset = update.get("update_id").and_then(Value::as_i64).unwrap_or(offset) + 1;
            if let Some(callback) = update.get("callback_query") {
                let callback_chat = callback.pointer("/message/chat/id").and_then(Value::as_i64).unwrap_or(0);
                if callback_chat == admin_id {
                    let callback_id = callback.get("id").and_then(Value::as_str).unwrap_or("");
                    let data = callback.get("data").and_then(Value::as_str).unwrap_or("");
                    answer_callback(&token, callback_id).await;
                    match data {
                        "mainlink" => {
                            state.target_password = "main".to_owned();
                            let keyboard = json!({"inline_keyboard":[[
                                {"text":"Да","callback_data":"ports_def"},
                                {"text":"Нет","callback_data":"ports_custom"}
                            ]]});
                            send_telegram(&token, admin_id, "⚙️ Использовать стандартные порты для главного пароля (56000, 56001, 9000)?", Some(keyboard)).await;
                        }
                        "ports_def" => {
                            state.temp_ports = "56000,56001,9000".to_owned();
                            state.waiting_for_hash = true;
                            send_telegram(&token, admin_id, crate::bot_links::VK_HASH_PROMPT, None).await;
                        }
                        "ports_custom" => {
                            state.waiting_for_ports = true;
                            send_telegram(&token, admin_id, "⚙️ Укажите через запятую 3 порта (DTLS,WG,TUN):\nНапример: 56000,56001,9000", None).await;
                        }
                        _ => handle_callback(&token, admin_id, data, &running).await,
                    }
                }
            }

            let Some(message) = update.get("message") else { continue; };
            if message.pointer("/chat/id").and_then(Value::as_i64) != Some(admin_id) {
                continue;
            }
            let command = message.get("text").and_then(Value::as_str).unwrap_or("").trim();

            if state.waiting_for_days {
                state.waiting_for_days = false;
                let parts: Vec<&str> = command.split_whitespace().collect();
                let Some(days) = parts.first().and_then(|value| value.parse::<i64>().ok()).filter(|days| (1..=365).contains(days)) else {
                    send_telegram(&token, admin_id, "❌ Неверное значение. Укажите число от 1 до 365, или отправьте /new заново.", None).await;
                    continue;
                };
                let max_devices = parts.get(1).and_then(|value| value.parse::<i64>().ok()).filter(|value| *value >= 1).unwrap_or(1);
                state.temp_days = days;
                state.temp_max_devices = max_devices;
                let keyboard = json!({"inline_keyboard":[[
                    {"text":"Да","callback_data":"ports_def"},
                    {"text":"Нет","callback_data":"ports_custom"}
                ]]});
                send_telegram(&token, admin_id, "⚙️ Использовать стандартные порты (56000, 56001, 9000)?", Some(keyboard)).await;
                continue;
            }

            if state.waiting_for_ports {
                let parts: Vec<&str> = command.split(',').collect();
                if parts.len() != 3 {
                    send_telegram(&token, admin_id, "❌ Неверный формат. Укажите 3 порта через запятую (например: 56000,56001,9000):", None).await;
                    continue;
                }
                let values: Vec<String> = parts.iter().map(|value| value.trim().to_owned()).collect();
                if values.iter().any(|value| value.parse::<i64>().is_err()) {
                    send_telegram(&token, admin_id, "❌ Неверный порт. Повторите ввод:", None).await;
                    continue;
                }
                state.waiting_for_ports = false;
                state.temp_ports = values.join(",");
                state.waiting_for_hash = true;
                send_telegram(&token, admin_id, crate::bot_links::VK_HASH_PROMPT, None).await;
                continue;
            }

            if state.waiting_for_hash {
                let hash = command.replace(' ', "");
                if hash.contains("http") || hash.contains('/') {
                    send_telegram(&token, admin_id, "❌ Пожалуйста, отправьте только хеш (или несколько хешей через запятую). Ссылки не поддерживаются.", None).await;
                    continue;
                }
                state.waiting_for_hash = false;
                handle_new_password(&token, admin_id, &mut state, if hash == "-" { String::new() } else { hash }, &running).await;
                continue;
            }

            if command == "/start" || command == "/help" {
                send_telegram(&token, admin_id, "🤖 *qWDTT VPN Manager*\n\n/new — Создать пароль\n/list — Список паролей\n/diag — Что приходило от клиентов через VK", None).await;
            } else if command.starts_with("/new ") || command == "/new" {
                let args: Vec<&str> = command.strip_prefix("/new").unwrap_or("").split_whitespace().collect();
                if let Some(days) = args.first().and_then(|value| value.parse::<i64>().ok()).filter(|days| (1..=365).contains(days)) {
                    state.temp_days = days;
                    state.temp_max_devices = args.get(1).and_then(|value| value.parse::<i64>().ok()).filter(|value| *value >= 1).unwrap_or(1);
                    let keyboard = json!({"inline_keyboard":[[
                        {"text":"Да","callback_data":"ports_def"},
                        {"text":"Нет","callback_data":"ports_custom"}
                    ]]});
                    send_telegram(&token, admin_id, "⚙️ Использовать стандартные порты (56000, 56001, 9000)?", Some(keyboard)).await;
                    continue;
                }
                let _ = crate::wireguard_auth::cleanup_expired_passwords_with_wg(&running);
                let full = crate::server_runtime::runtime().db.lock().unwrap().passwords.len();
                if full >= crate::server_db::MAX_GENERATED_PASSWORDS {
                    send_telegram(&token, admin_id, &format!("❌ Лимит паролей: максимум {} активных. Удалите ненужный пароль через /list.", crate::server_db::MAX_GENERATED_PASSWORDS), None).await;
                    continue;
                }
                state.waiting_for_days = true;
                send_telegram(&token, admin_id, "📅 Введите срок действия пароля в днях (1–365) и (опционально) лимит устройств через пробел:\n\n_Примеры:_\n`30` — месяц, 1 устройство\n`30 3` — месяц, до 3 устройств", None).await;
            } else if command == "/list" {
                send_password_list(&token, admin_id, &running).await;
            } else if command == "/diag" {
                send_telegram(&token, admin_id, &crate::server_netdiag::server_diag().report(), None).await;
            }
        }
    }
}
