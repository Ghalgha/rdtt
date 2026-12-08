use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use wreq::Client;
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
    let Ok(mut response) = client.get("https://api.ipify.org").send().await else {
        return "YOUR_SERVER_IP".to_owned();
    };
    let mut bytes = Vec::new();
    while bytes.len() < 4096 {
        match response.chunk().await {
            Ok(Some(chunk)) => bytes.extend_from_slice(&chunk),
            Ok(None) => break,
            Err(_) => return "YOUR_SERVER_IP".to_owned(),
        }
    }
    let value = String::from_utf8_lossy(&bytes).trim().to_owned();
    if value.is_empty() {
        return "YOUR_SERVER_IP".to_owned();
    }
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
    let _ = telegram_client()
        .post(url)
        .header("Content-Type", "application/json")
        .body(payload.to_string())
        .send()
        .await;
}

pub fn mask_password(password: &str) -> String {
    if password.len() <= 3 {
        return password.to_owned();
    }
    format!("{}****", &password[..3])
}

pub async fn send_telegram_file(
    token: &str,
    chat_id: i64,
    file_name: &str,
    file_content: &[u8],
) {
    let boundary = format!("----qwdtt{}", uuid::Uuid::new_v4().simple());
    let mut body = Vec::new();
    body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; filename=\"{file_name}\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes());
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
        Ok(mut response) if response.status().as_u16() != 200 => {
            let mut response_body = Vec::new();
            while response_body.len() < 64 * 1024 {
                match response.chunk().await {
                    Ok(Some(chunk)) => response_body.extend_from_slice(&chunk),
                    _ => break,
                }
            }
            eprintln!(
                "[BOT] sendTelegramFile failed with status {}: {}",
                response.status().as_u16(),
                String::from_utf8_lossy(&response_body)
            );
        }
        Ok(_) => {}
        Err(error) => eprintln!("[BOT] Error sending file to Telegram: {error}"),
    }
}
