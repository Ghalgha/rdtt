use axum::body::Body;
use bytes::BytesMut;
use http_body::Body as HttpBody;
use axum::http::{HeaderMap, Method, Request, Response, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::any;
use axum::{Json, Router};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

use crate::server_db::{self, Database, PasswordEntry, MAX_GENERATED_PASSWORDS};
use crate::{credential_connections, profile_api, profile_http, server_runtime, wireguard};

#[derive(Clone, Copy, Default)]
struct AdminAuthAttempt {
    count: usize,
    window_start: Option<Instant>,
    blocked_till: Option<Instant>,
}

#[derive(Default)]
struct AdminAuthState {
    attempts: HashMap<String, AdminAuthAttempt>,
}

static ADMIN_TOKEN: OnceLock<RwLock<([u8; 32], bool)>> = OnceLock::new();
static ADMIN_AUTH: OnceLock<Mutex<AdminAuthState>> = OnceLock::new();

fn admin_token() -> &'static RwLock<([u8; 32], bool)> {
    ADMIN_TOKEN.get_or_init(|| RwLock::new(([0; 32], false)))
}

fn admin_auth() -> &'static Mutex<AdminAuthState> {
    ADMIN_AUTH.get_or_init(|| Mutex::new(AdminAuthState::default()))
}

pub fn set_admin_api_token(token: &str) {
    let mut state = admin_token().write().unwrap();
    *state = (Sha256::digest(token.as_bytes()).into(), !token.is_empty());
}

fn record_admin_auth_failure(host: &str, now: Instant) {
    let mut state = admin_auth().lock().unwrap();
    state.attempts.retain(|_, attempt| {
        attempt.window_start.is_some_and(|start| now.duration_since(start) <= Duration::from_secs(600))
            || attempt.blocked_till.is_some_and(|until| now < until)
    });
    let attempt = state.attempts.entry(host.to_owned()).or_default();
    if attempt.window_start.is_none_or(|start| now.duration_since(start) > Duration::from_secs(60)) {
        *attempt = AdminAuthAttempt { window_start: Some(now), ..Default::default() };
    }
    attempt.count += 1;
    if attempt.count >= 5 {
        attempt.blocked_till = Some(now + Duration::from_secs(300));
    }
}

fn admin_authorized(headers: &HeaderMap, remote: &str) -> bool {
    let host = remote.parse::<SocketAddr>().map(|address| address.ip().to_string()).unwrap_or_else(|_| remote.to_owned());
    let now = Instant::now();
    if admin_auth().lock().unwrap().attempts.get(&host)
        .and_then(|attempt| attempt.blocked_till).is_some_and(|until| now < until) {
        return false;
    }

    let supplied = headers.get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim);
    let Some(supplied) = supplied else {
        record_admin_auth_failure(&host, now);
        return false;
    };
    let actual: [u8; 32] = Sha256::digest(supplied.as_bytes()).into();
    let (expected, ready) = *admin_token().read().unwrap();
    if !ready || actual.ct_eq(&expected).unwrap_u8() != 1 {
        record_admin_auth_failure(&host, now);
        return false;
    }
    admin_auth().lock().unwrap().attempts.remove(&host);
    true
}

#[derive(Serialize)]
struct AdminPasswordView {
    #[serde(serialize_with = "server_db::serialize_go_string")]
    password: String,
    label: String,
    vk_hash: String,
    ports: String,
    max_devices: i64,
    #[serde(serialize_with = "server_db::serialize_go_string_vec")]
    device_ids: Option<Vec<String>>,
    expires_at: i64,
    is_deactivated: bool,
    down_bytes: i64,
    up_bytes: i64,
    active_devices: usize,
    #[serde(skip_serializing_if = "String::is_empty")]
    diag_key: String,
    #[serde(skip_serializing_if = "is_zero")]
    raw_port: i32,
    #[serde(skip_serializing_if = "is_zero")]
    direct_port: i32,
}

fn is_zero(value: &i32) -> bool { *value == 0 }

fn to_admin_password_view(password: &str, entry: &PasswordEntry) -> AdminPasswordView {
    let mut device_ids = entry.device_ids.clone();
    if device_ids.as_ref().is_none_or(Vec::is_empty) && !entry.device_id.is_empty() {
        device_ids = Some(vec![entry.device_id.clone()]);
    }
    let max_devices = if entry.max_devices <= 0 { 1 } else { entry.max_devices };
    let active_devices = {
        let active = server_runtime::runtime().active_devices.lock().unwrap();
        device_ids.as_ref().into_iter().flatten()
            .filter(|id| active.get(*id).copied().unwrap_or(0) > 0).count()
    };
    let diagnostics = crate::server_netdiag::server_diag();
    AdminPasswordView {
        password: password.to_owned(),
        label: entry.label.clone(),
        vk_hash: entry.vk_hash.clone(),
        ports: entry.ports.clone(),
        max_devices,
        device_ids,
        expires_at: entry.expires_at,
        is_deactivated: entry.is_deactivated,
        down_bytes: entry.down_bytes,
        up_bytes: entry.up_bytes,
        active_devices,
        diag_key: diagnostics.token(),
        raw_port: diagnostics.port("raw"),
        direct_port: diagnostics.port("direct"),
    }
}

fn json_response(status: StatusCode, methods: &str, value: Value) -> Response<Body> {
    let mut response = (status, Json(value)).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, header::HeaderValue::from_static("application/json"));
    headers.insert("access-control-allow-methods", header::HeaderValue::from_str(&format!("{methods}, OPTIONS")).unwrap());
    headers.insert("access-control-allow-headers", header::HeaderValue::from_static("Content-Type, Authorization"));
    headers.insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    response
}

fn admin_error(status: StatusCode, methods: &str, message: &str) -> Response<Body> {
    json_response(status, methods, json!({"error": message}))
}

fn admin_options_response(methods: &str) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert("access-control-allow-methods", header::HeaderValue::from_str(&format!("{methods}, OPTIONS")).unwrap());
    headers.insert("access-control-allow-headers", header::HeaderValue::from_static("Content-Type, Authorization"));
    headers.insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    response
}

fn split_request(request: Request<Body>) -> (Method, HeaderMap, String, Option<String>, Option<String>, Body) {
    let (parts, body) = request.into_parts();
    let remote = parts.extensions.get::<axum::extract::ConnectInfo<SocketAddr>>().map(|info| info.0.to_string()).unwrap_or_default();
    let content_type = parts.headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).map(str::to_owned);
    (parts.method, parts.headers, remote, parts.uri.query().map(str::to_owned), content_type, body)
}
struct ParsedAdminForm {
    values: HashMap<String, String>,
    had_error: bool,
}

fn form_encoding_has_error(encoded: &[u8]) -> bool {
    encoded.split(|byte| *byte == b'&').any(|pair| {
        if pair.contains(&b';') {
            return true;
        }
        let mut index = 0;
        while index < pair.len() {
            if pair[index] == b'%' {
                if index + 2 >= pair.len()
                    || !pair[index + 1].is_ascii_hexdigit()
                    || !pair[index + 2].is_ascii_hexdigit()
                {
                    return true;
                }
                index += 3;
            } else {
                index += 1;
            }
        }
        false
    })
}

async fn parse_form(
    body: Body,
    query: Option<String>,
    content_type: Option<String>,
    parse_multipart: bool,
) -> ParsedAdminForm {
    let mut values = HashMap::new();
    let mut had_error = false;
    let media_type = content_type.as_deref()
        .and_then(|value| value.split(';').next()).unwrap_or("").trim();

    if media_type.eq_ignore_ascii_case("multipart/form-data") && parse_multipart {
        // net/http.ParseMultipartForm adds multipart values after the URL query,
        // so query values take precedence for duplicate keys.
        if let Some(query) = query.as_deref() {
            had_error |= form_encoding_has_error(query.as_bytes());
            profile_http::insert_form_pairs(&mut values, query.as_bytes());
        }
        let multipart_result = async {
            let content_type = content_type.as_deref().ok_or(())?;
            let boundary = multer::parse_boundary(content_type).map_err(|_| ())?;
            let mut multipart = multer::Multipart::new(body.into_data_stream(), boundary);
            let mut body_values = HashMap::new();
            while let Some(field) = multipart.next_field().await.map_err(|_| ())? {
                if field.file_name().is_some() {
                    continue;
                }
                let name = field.name().map(str::to_owned);
                let value = field.bytes().await.map_err(|_| ())?;
                if let Some(name) = name {
                    let value = if name == "device_id" {
                        server_db::encode_go_string_bytes(&value)
                    } else {
                        String::from_utf8_lossy(&value).into_owned()
                    };
                    body_values.entry(name).or_insert(value);
                }
            }
            Ok::<_, ()>(body_values)
        }.await;
        match multipart_result {
            Ok(body_values) => {
                for (name, value) in body_values {
                    values.entry(name).or_insert(value);
                }
            }
            Err(()) => had_error = true,
        }
    } else if media_type.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
        let mut body = Box::pin(body);
        let mut bytes = BytesMut::new();
        let mut read_error = false;
        loop {
            let frame = match std::future::poll_fn(|cx| body.as_mut().poll_frame(cx)).await {
                Some(Ok(frame)) => frame,
                Some(Err(_)) => {
                    read_error = true;
                    break;
                }
                None => break,
            };
            if let Ok(data) = frame.into_data() {
                if bytes.len() + data.len() > 10 * 1024 * 1024 {
                    read_error = true;
                    break;
                }
                bytes.extend_from_slice(&data);
            }
        }
        if read_error {
            had_error = true;
        } else {
            had_error |= form_encoding_has_error(&bytes);
            profile_http::insert_form_pairs(&mut values, &bytes);
        }
        // For URL-encoded POST forms, Go places body values before query values.
        if let Some(query) = query.as_deref() {
            had_error |= form_encoding_has_error(query.as_bytes());
            profile_http::insert_form_pairs(&mut values, query.as_bytes());
        }
    } else if let Some(query) = query.as_deref() {
        had_error |= form_encoding_has_error(query.as_bytes());
        profile_http::insert_form_pairs(&mut values, query.as_bytes());
    }

    ParsedAdminForm { values, had_error }
}

fn remove_device_peer(device: &server_db::ClientDevice) {
    if !device.pub_key.is_empty() {
        let _ = wireguard::remove_peer_by_public_key_uapi(&device.pub_key);
    }
}

fn cleanup_expired_passwords_locked(db: &mut Database) -> usize {
    let now = server_db::unix_now();
    let expired: Vec<String> = db.passwords.iter()
        .filter(|(_, entry)| entry.as_ref().is_none_or(|entry| server_db::is_password_expired(Some(entry), now)))
        .map(|(password, _)| password.clone())
        .collect();
    let mut removed = 0;
    for password in expired {
        credential_connections::disconnect_credential_connections(&password);
        let mut ids = db.passwords.get(&password).and_then(|entry| entry.as_ref()).and_then(|entry| entry.device_ids.clone()).unwrap_or_default();
        if ids.is_empty() {
            if let Some(Some(entry)) = db.passwords.get(&password) {
                if !entry.device_id.is_empty() && entry.device_id != "multi" {
                    ids.push(entry.device_id.clone());
                }
            }
        }
        for id in ids {
            if let Some(Some(device)) = db.devices.remove(&id) {
                remove_device_peer(&device);
            }
        }
        db.passwords.remove(&password);
        server_runtime::server_wrap_keys().remove_password(&password);
        removed += 1;
    }
    removed
}

fn remove_password_devices_from_wg(db: &Database, entry: &PasswordEntry) {
    let mut ids = entry.device_ids.clone().unwrap_or_default();
    if ids.is_empty() && !entry.device_id.is_empty() {
        ids.push(entry.device_id.clone());
    }
    for id in ids {
        if let Some(Some(device)) = db.devices.get(&id) {
            remove_device_peer(device);
        }
    }
}

async fn handle_passwords(request: Request<Body>) -> Response<Body> {
    let (method, headers, remote, query, content_type, body) = split_request(request);
    if method == Method::OPTIONS {
        return admin_options_response("GET, POST");
    }
    if method != Method::GET && method != Method::POST {
        let mut response = admin_error(StatusCode::METHOD_NOT_ALLOWED, "GET, POST", "method not allowed");
        response.headers_mut().remove("access-control-allow-methods");
        response.headers_mut().remove("access-control-allow-headers");
        response.headers_mut().remove(header::CACHE_CONTROL);
        return response;
    }
    if !admin_authorized(&headers, &remote) {
        return admin_error(StatusCode::UNAUTHORIZED, "GET, POST", "unauthorized");
    }

    match method {
        Method::GET => {
            let mut db = server_runtime::runtime().db.lock().unwrap();
            cleanup_expired_passwords_locked(&mut db);
            let _ = server_runtime::save_db_locked(&db);
            let views: Vec<AdminPasswordView> = db.passwords.iter()
                .filter_map(|(password, entry)| entry.as_ref().map(|entry| to_admin_password_view(password, entry))).collect();
            json_response(StatusCode::OK, "GET, POST", json!({"passwords": views}))
        }
        Method::POST => {
            let form = parse_form(body, query, content_type, true).await.values;
            let vk_hash = form.get("vk_hash").cloned().unwrap_or_default();
            let days = match form.get("days").filter(|value| !value.is_empty()) {
                Some(value) => match value.parse::<i64>() {
                    Ok(value) if (1..=365).contains(&value) => value,
                    _ => return admin_error(StatusCode::BAD_REQUEST, "GET, POST", "days must be between 1 and 365"),
                },
                None => 30,
            };
            let max_devices = match form.get("max_devices").filter(|value| !value.is_empty()) {
                Some(value) => match value.parse::<i64>() {
                    Ok(value) if value >= 1 => value,
                    _ => return admin_error(StatusCode::BAD_REQUEST, "GET, POST", "max_devices must be a positive number"),
                },
                None => 1,
            };
            let ports = form.get("ports").cloned().unwrap_or_default();
            let mut label = form.get("label").cloned().unwrap_or_default();
            let mut db = server_runtime::runtime().db.lock().unwrap();
            if cleanup_expired_passwords_locked(&mut db) > 0 {
                let _ = server_runtime::save_db_locked(&db);
            }
            if db.passwords.len() >= MAX_GENERATED_PASSWORDS {
                return admin_error(StatusCode::CONFLICT, "GET, POST", &format!("password limit reached (max {MAX_GENERATED_PASSWORDS})"));
            }
            let mut new_password = String::new();
            for _ in 0..10 {
                let candidate = match server_db::generate_password() {
                    Ok(candidate) => candidate,
                    Err(_) => break,
                };
                if !db.passwords.contains_key(&candidate) {
                    new_password = candidate;
                    break;
                }
            }
            if new_password.is_empty() {
                return admin_error(StatusCode::INTERNAL_SERVER_ERROR, "GET, POST", "failed to generate a unique password");
            }
            if server_runtime::server_wrap_keys().add_password(&new_password).is_err() {
                return admin_error(StatusCode::INTERNAL_SERVER_ERROR, "GET, POST", "failed to create WRAP key");
            }
            if label.is_empty() {
                label = server_db::next_password_label(&db);
            }
            let entry = PasswordEntry {
                label,
                expires_at: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64 + days * 24 * 60 * 60,
                max_devices,
                vk_hash,
                ports,
                ..PasswordEntry::default()
            };
            db.passwords.insert(new_password.clone(), Some(entry));
            let _ = server_runtime::save_db_locked(&db);
            let view = to_admin_password_view(&new_password, db.passwords.get(&new_password).and_then(Option::as_ref).unwrap());
            json_response(StatusCode::OK, "GET, POST", serde_json::to_value(view).unwrap_or(Value::Null))
        }
        _ => admin_error(StatusCode::METHOD_NOT_ALLOWED, "GET, POST", "method not allowed"),
    }
}

async fn handle_password_action(request: Request<Body>, action: &'static str) -> Response<Body> {
    let (method, headers, remote, query, content_type, body) = split_request(request);
    if method == Method::OPTIONS {
        return admin_options_response("POST");
    }
    if !admin_authorized(&headers, &remote) {
        return admin_error(StatusCode::UNAUTHORIZED, "POST", "unauthorized");
    }
    if method != Method::POST {
        return admin_error(StatusCode::METHOD_NOT_ALLOWED, "POST", "method not allowed");
    }
    let form = parse_form(body, query, content_type, true).await.values;
    let password = form.get("password").cloned().unwrap_or_default();
    if password.is_empty() {
        return admin_error(StatusCode::BAD_REQUEST, "POST", "password is required");
    }

    let mut db = server_runtime::runtime().db.lock().unwrap();
    let Some(Some(entry)) = db.passwords.get(&password).cloned() else {
        return admin_error(StatusCode::NOT_FOUND, "POST", "password not found");
    };
    match action {
        "deactivate" => {
            if let Some(Some(entry_mut)) = db.passwords.get_mut(&password) {
                entry_mut.is_deactivated = true;
            }
            credential_connections::disconnect_credential_connections(&password);
            remove_password_devices_from_wg(&db, &entry);
            server_runtime::server_wrap_keys().remove_password(&password);
            let _ = server_runtime::save_db_locked(&db);
            let view = to_admin_password_view(&password, db.passwords.get(&password).and_then(Option::as_ref).unwrap());
            json_response(StatusCode::OK, "POST", serde_json::to_value(view).unwrap_or(Value::Null))
        }
        "activate" => {
            if server_runtime::server_wrap_keys().add_password(&password).is_err() {
                return admin_error(StatusCode::INTERNAL_SERVER_ERROR, "POST", "failed to activate password");
            }
            if let Some(Some(entry_mut)) = db.passwords.get_mut(&password) {
                entry_mut.is_deactivated = false;
            }
            let _ = server_runtime::save_db_locked(&db);
            let view = to_admin_password_view(&password, db.passwords.get(&password).and_then(Option::as_ref).unwrap());
            json_response(StatusCode::OK, "POST", serde_json::to_value(view).unwrap_or(Value::Null))
        }
        "delete" => {
            let mut ids = entry.device_ids.clone().unwrap_or_default();
            if ids.is_empty() && !entry.device_id.is_empty() {
                ids.push(entry.device_id.clone());
            }
            for id in ids {
                if let Some(Some(device)) = db.devices.remove(&id) {
                    remove_device_peer(&device);
                }
            }
            db.passwords.remove(&password);
            credential_connections::disconnect_credential_connections(&password);
            server_runtime::server_wrap_keys().remove_password(&password);
            let _ = server_runtime::save_db_locked(&db);
            json_response(StatusCode::OK, "POST", json!({"success": true}))
        }
        _ => admin_error(StatusCode::METHOD_NOT_ALLOWED, "POST", "method not allowed"),
    }
}

async fn handle_update_password(request: Request<Body>) -> Response<Body> {
    let (method, headers, remote, query, content_type, body) = split_request(request);
    if method == Method::OPTIONS {
        return admin_options_response("POST");
    }
    if !admin_authorized(&headers, &remote) {
        return admin_error(StatusCode::UNAUTHORIZED, "POST", "unauthorized");
    }
    if method != Method::POST {
        return admin_error(StatusCode::METHOD_NOT_ALLOWED, "POST", "method not allowed");
    }
    let parsed_form = parse_form(body, query, content_type, false).await;
    if parsed_form.had_error {
        return admin_error(StatusCode::BAD_REQUEST, "POST", "invalid form data");
    }
    let form = parsed_form.values;
    let password = form.get("password").cloned().unwrap_or_default();
    if password.is_empty() {
        return admin_error(StatusCode::BAD_REQUEST, "POST", "password is required");
    }
    let mut db = server_runtime::runtime().db.lock().unwrap();
    let Some(Some(entry)) = db.passwords.get_mut(&password) else {
        return admin_error(StatusCode::NOT_FOUND, "POST", "password not found");
    };
    if let Some(label) = form.get("label") { entry.label = label.clone(); }
    if let Some(vk_hash) = form.get("vk_hash") { entry.vk_hash = vk_hash.clone(); }
    if let Some(value) = form.get("max_devices") {
        let parsed = match value.parse::<i64>() {
            Ok(value) if value >= 1 => value,
            _ => return admin_error(StatusCode::BAD_REQUEST, "POST", "max_devices must be a positive number"),
        };
        entry.max_devices = parsed;
    }
    if let Some(value) = form.get("days") {
        let parsed = match value.parse::<i64>() {
            Ok(value) if (1..=365).contains(&value) => value,
            _ => return admin_error(StatusCode::BAD_REQUEST, "POST", "days must be between 1 and 365"),
        };
        entry.expires_at = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64 + parsed * 24 * 60 * 60;
    }
    let _ = server_runtime::save_db_locked(&db);
    let view = to_admin_password_view(&password, db.passwords.get(&password).and_then(Option::as_ref).unwrap());
    json_response(StatusCode::OK, "POST", serde_json::to_value(view).unwrap_or(Value::Null))
}

async fn handle_unbind_device(request: Request<Body>) -> Response<Body> {
    let (method, headers, remote, query, content_type, body) = split_request(request);
    if method == Method::OPTIONS {
        return admin_options_response("POST");
    }
    if !admin_authorized(&headers, &remote) {
        return admin_error(StatusCode::UNAUTHORIZED, "POST", "unauthorized");
    }
    if method != Method::POST {
        return admin_error(StatusCode::METHOD_NOT_ALLOWED, "POST", "method not allowed");
    }
    let form = parse_form(body, query, content_type, true).await.values;
    let password = form.get("password").cloned().unwrap_or_default();
    if password.is_empty() {
        return admin_error(StatusCode::BAD_REQUEST, "POST", "password is required");
    }
    let device_id = form.get("device_id").cloned().unwrap_or_default();
    if device_id.is_empty() {
        return admin_error(StatusCode::BAD_REQUEST, "POST", "device_id is required");
    }
    let mut db = server_runtime::runtime().db.lock().unwrap();
    let Some(Some(_entry)) = db.passwords.get(&password) else {
        return admin_error(StatusCode::NOT_FOUND, "POST", "password not found");
    };
    credential_connections::disconnect_credential_device_connections(&password, &device_id);
    let removed = profile_api::unbind_devices(&mut db, &password, &device_id);
    for (_, public_key) in removed {
        if !public_key.is_empty() {
            let _ = wireguard::remove_peer_by_public_key_uapi(&public_key);
        }
    }
    let _ = server_runtime::save_db_locked(&db);
    let view = to_admin_password_view(&password, db.passwords.get(&password).and_then(Option::as_ref).unwrap());
    json_response(StatusCode::OK, "POST", serde_json::to_value(view).unwrap_or(Value::Null))
}

pub fn register_admin_api_routes() -> Router {
    Router::new()
        .route("/admin/passwords", any(handle_passwords))
        .route("/admin/passwords/deactivate", any(|request: Request<Body>| handle_password_action(request, "deactivate")))
        .route("/admin/passwords/activate", any(|request: Request<Body>| handle_password_action(request, "activate")))
        .route("/admin/passwords/delete", any(|request: Request<Body>| handle_password_action(request, "delete")))
        .route("/admin/passwords/update", any(handle_update_password))
        .route("/admin/passwords/unbind-device", any(handle_unbind_device))
        .layer(tower_http::limit::RequestBodyLimitLayer::new(64 * 1024))
}
