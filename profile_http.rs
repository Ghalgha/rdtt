use axum::body::Body;
use bytes::BytesMut;
use http_body::Body as HttpBody;
use axum::http::{Method, Request, Response, StatusCode, header};
use axum::extract::ConnectInfo;
use std::net::SocketAddr;
use axum::response::IntoResponse;
use axum::routing::any;
use axum::{Json, Router};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tower_http::timeout::TimeoutLayer;

use crate::{credential_connections, profile_api, server_db, server_runtime, wireguard};

fn error_response(status: StatusCode, message: &str) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header("x-content-type-options", "nosniff")
        .body(Body::from(format!("{{\"error\":\"{message}\"}}\\n")))
        .unwrap()
}

fn json_response(status: StatusCode, value: Value) -> Response<Body> {
    let mut response = (status, Json(value)).into_response();
    response.headers_mut().insert(header::CONTENT_TYPE, header::HeaderValue::from_static("application/json"));
    response
}

async fn parse_request(request: Request<Body>) -> Result<(Method, HashMap<String, String>, String), Response<Body>> {
    let (parts, body) = request.into_parts();
    let remote = parts.extensions.get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.to_string()).unwrap_or_default();
    let mut form = HashMap::new();
    if let Some(query) = parts.uri.query() {
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            form.insert(key.into_owned(), value.into_owned());
        }
    }
    let mut body = Box::pin(body);
    let mut bytes = BytesMut::new();
    loop {
        let frame = match std::future::poll_fn(|cx| body.as_mut().poll_frame(cx)).await {
            Some(Ok(frame)) => frame,
            Some(Err(_)) => return Err(error_response(StatusCode::BAD_REQUEST, "invalid form data")),
            None => break,
        };
        if let Ok(data) = frame.into_data() {
            if bytes.len() + data.len() > 64 * 1024 {
                return Err(error_response(StatusCode::PAYLOAD_TOO_LARGE, "request body too large"));
            }
            bytes.extend_from_slice(&data);
        }
    }
    let bytes = bytes.freeze();
    if !bytes.is_empty() {
        for (key, value) in url::form_urlencoded::parse(&bytes) {
            form.insert(key.into_owned(), value.into_owned());
        }
    }
    Ok((parts.method, form, remote))
}

async fn handle_challenge(request: Request<Body>) -> Response<Body> {
    let (method, _, remote) = match parse_request(request).await {
        Ok(parsed) => parsed,
        Err(response) => return response,
    };
    if method != Method::POST {
        return error_response(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed");
    }
    match profile_api::create_profile_challenge(&remote, Instant::now()) {
        Ok(nonce) => json_response(StatusCode::OK, json!({"nonce": nonce})),
        Err(error) if error.0 == "Too many requests" => {
            error_response(StatusCode::TOO_MANY_REQUESTS, "Too many requests")
        }
        Err(_) => error_response(StatusCode::INTERNAL_SERVER_ERROR, "Internal error"),
    }
}

fn authenticate(form: &HashMap<String, String>, action: &str) -> Option<(String, String)> {
    let device_id = form.get("device_id")?;
    let nonce = form.get("nonce")?;
    let key_id = form.get("key_id")?;
    let proof = form.get("proof")?;
    let db = server_runtime::runtime().db.lock().unwrap();
    profile_api::authenticate_profile_request(
        &db, action, device_id, nonce, key_id, proof, Instant::now(),
    )
}

async fn handle_status(request: Request<Body>) -> Response<Body> {
    let (method, form, _) = match parse_request(request).await {
        Ok(parsed) => parsed,
        Err(response) => return response,
    };
    if method != Method::POST {
        return json_response(StatusCode::METHOD_NOT_ALLOWED, json!({"error":"Method not allowed"}));
    }
    let Some((password, device_id)) = authenticate(&form, "status") else {
        return error_response(StatusCode::UNAUTHORIZED, "Unauthorized");
    };
    let db = server_runtime::runtime().db.lock().unwrap();
    let Some(entry) = db.passwords.get(&password) else {
        return json_response(StatusCode::UNAUTHORIZED, json!({"error":"Unauthorized"}));
    };
    if server_db::is_password_expired(Some(entry), server_db::unix_now()) || entry.is_deactivated {
        return json_response(StatusCode::UNAUTHORIZED, json!({"error":"Unauthorized"}));
    }
    let active_ids: Vec<String> = server_runtime::runtime().active_devices.lock().unwrap()
        .iter().filter(|(_, count)| **count > 0).map(|(id, _)| id.clone()).collect();
    let (max_devices, bound_devices, active_devices, is_current_bound) =
        profile_api::profile_status_counts(entry, &active_ids, &device_id);
    json_response(StatusCode::OK, json!({
        "max_devices": max_devices,
        "bound_devices": bound_devices,
        "active_devices": active_devices,
        "is_current_bound": is_current_bound,
        "expires_at": entry.expires_at
    }))
}

async fn handle_unbind(request: Request<Body>) -> Response<Body> {
    let (method, form) = match parse_request(request).await {
        Ok(parsed) => parsed,
        Err(response) => return response,
    };
    if method != Method::POST {
        return json_response(StatusCode::METHOD_NOT_ALLOWED, json!({"error":"Method not allowed"}));
    }
    let Some((password, device_id)) = authenticate(&form, "unbind") else {
        return json_response(StatusCode::UNAUTHORIZED, json!({"error":"Unauthorized"}));
    };
    let mut db = server_runtime::runtime().db.lock().unwrap();
    let Some(entry) = db.passwords.get(&password) else {
        return json_response(StatusCode::UNAUTHORIZED, json!({"error":"Unauthorized"}));
    };
    if server_db::is_password_expired(Some(entry), server_db::unix_now()) || entry.is_deactivated {
        return json_response(StatusCode::UNAUTHORIZED, json!({"error":"Unauthorized"}));
    }
    credential_connections::disconnect_credential_device_connections(&password, &device_id);
    let removed = profile_api::unbind_devices(&mut db, &password, &device_id);
    for (_, public_key) in removed {
        if !public_key.is_empty() {
            let _ = wireguard::remove_peer_by_public_key_uapi(&public_key);
        }
    }
    let _ = server_runtime::save_db_locked(&db);
    json_response(StatusCode::OK, json!({"success":true}))
}

pub fn register_profile_api_routes() -> Router {
    Router::new()
        .route("/api/profile/challenge", any(handle_challenge))
        .route("/api/profile/status", any(handle_status))
        .route("/api/profile/unbind", any(handle_unbind))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(10),
        ))
}
