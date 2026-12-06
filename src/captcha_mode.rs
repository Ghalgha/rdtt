use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};
use std::sync::{Mutex, OnceLock, RwLock};

static CAPTCHA_RESULT_CHAN: OnceLock<(SyncSender<String>, Mutex<Receiver<String>>)> =
    OnceLock::new();

static CAPTCHA_MODE_VALUE: OnceLock<RwLock<String>> = OnceLock::new();

fn captcha_result_channel() -> &'static (SyncSender<String>, Mutex<Receiver<String>>) {
    CAPTCHA_RESULT_CHAN.get_or_init(|| {
        let (sender, receiver) = mpsc::sync_channel(1);
        (sender, Mutex::new(receiver))
    })
}

fn captcha_mode_value() -> &'static RwLock<String> {
    CAPTCHA_MODE_VALUE.get_or_init(|| RwLock::new(String::from("auto")))
}

pub fn send_captcha_result(result: String) {
    let (sender, _) = captcha_result_channel();
    let _ = sender.send(result);
}

pub fn recv_captcha_result() -> Option<String> {
    let (_, receiver) = captcha_result_channel();
    receiver.lock().unwrap().recv().ok()
}

pub fn normalize_captcha_mode(mode: &str) -> String {
    match mode.trim().to_lowercase().as_str() {
        "auto" | "rjs" | "wv" => mode.trim().to_lowercase(),
        _ => String::from("auto"),
    }
}

pub fn set_captcha_mode(mode: &str) -> String {
    let normalized = normalize_captcha_mode(mode);
    *captcha_mode_value().write().unwrap() = normalized.clone();
    normalized
}

pub fn get_captcha_mode() -> String {
    let mode = captcha_mode_value().read().unwrap().clone();
    if mode.is_empty() {
        String::from("auto")
    } else {
        mode
    }
}

pub fn drain_captcha_result() {
    let (_, receiver) = captcha_result_channel();
    match receiver.lock().unwrap().try_recv() {
        Ok(_) | Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => {}
    }
}
