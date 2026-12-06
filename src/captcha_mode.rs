use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TryRecvError};
use std::sync::{Mutex, OnceLock, RwLock};

static CAPTCHA_RESULT_CHAN: OnceLock<(SyncSender<String>, Mutex<Receiver<String>>)> =
    OnceLock::new();
static CAPTCHA_MODE_VALUE: OnceLock<RwLock<String>> = OnceLock::new();

fn captcha_result_channel() -> &'static (SyncSender<String>, Mutex<Receiver<String>>) {
    CAPTCHA_RESULT_CHAN.get_or_init(|| {
        let (sender, receiver) = sync_channel(1);
        (sender, Mutex::new(receiver))
    })
}

fn captcha_mode_value() -> &'static RwLock<String> {
    CAPTCHA_MODE_VALUE.get_or_init(|| RwLock::new("auto".to_owned()))
}

pub fn captcha_result_sender() -> SyncSender<String> {
    captcha_result_channel().0.clone()
}

pub fn try_recv_captcha_result() -> Result<String, TryRecvError> {
    captcha_result_channel().1.lock().unwrap().try_recv()
}

pub fn normalize_captcha_mode(mode: &str) -> String {
    match mode.trim().to_lowercase().as_str() {
        "auto" | "rjs" | "wv" => mode.trim().to_lowercase(),
        _ => "auto".to_owned(),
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
        "auto".to_owned()
    } else {
        mode
    }
}

pub fn drain_captcha_result() {
    match captcha_result_channel().1.lock().unwrap().try_recv() {
        Ok(_) | Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captcha_mode_normalization_matches_source() {
        assert_eq!(normalize_captcha_mode(" RJS "), "rjs");
        assert_eq!(normalize_captcha_mode("WV"), "wv");
        assert_eq!(normalize_captcha_mode("unknown"), "auto");
    }

    #[test]
    fn captcha_mode_defaults_to_auto() {
        assert_eq!(get_captcha_mode(), "auto");
    }
}
