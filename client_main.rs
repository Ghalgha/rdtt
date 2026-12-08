use std::fmt;

use crate::vk_anon_disabled::is_vk_anon_disabled_error;

/// Classifies hash-check failures using the same precedence as go_client/main.go.
pub fn classify_hash_check_error(error: Option<&dyn fmt::Display>) -> (&'static str, String) {
    let Some(error) = error else {
        return ("ok", String::new());
    };
    let message = error.to_string();
    let lower = message.to_lowercase();

    if is_vk_anon_disabled_error(Some(&message)) {
        return ("auth", "VK отключил анонимный вход: нужен вход через аккаунт VK".to_owned());
    }
    if lower.contains("captcha_required") || lower.contains("captcha_wait_required") {
        return ("captcha", "VK просит капчу".to_owned());
    }
    if lower.contains("call not found")
        || lower.contains("joinconversationbylink")
        || lower.contains("missing turn_server")
        || lower.contains("9000")
        || lower.contains("callunavailable")
    {
        return ("dead", "Звонок не найден или закрыт".to_owned());
    }
    if lower.contains("flood") || lower.contains("rate limit") || lower.contains("error_code:29") {
        return ("limited", "VK временно ограничил запросы".to_owned());
    }
    if lower.contains("timeout")
        || lower.contains("deadline")
        || lower.contains("lookup")
        || lower.contains("network")
    {
        return ("network", "Сетевая ошибка".to_owned());
    }
    ("error", message)
}

/// Sanitizes the machine-readable HASH_CHECK output.
pub fn sanitize_hash_check_message(message: &str) -> String {
    let message = message.replace('\n', " ").replace('\r', " ").replace('|', "/");
    if message.len() <= 180 {
        return message;
    }
    let mut end = 180;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    message[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_check_classification_preserves_source_precedence() {
        assert_eq!(classify_hash_check_error(None), ("ok", String::new()));
        assert_eq!(
            classify_hash_check_error(Some(&"captcha_required timeout".to_owned())),
            ("captcha", "VK просит капчу".to_owned())
        );
        assert_eq!(
            classify_hash_check_error(Some(&"error_code=29 flood".to_owned())),
            ("limited", "VK временно ограничил запросы".to_owned())
        );
        assert_eq!(
            classify_hash_check_error(Some(&"dial network timeout".to_owned())),
            ("network", "Сетевая ошибка".to_owned())
        );
        assert_eq!(
            classify_hash_check_error(Some(&"unclassified".to_owned())),
            ("error", "unclassified".to_owned())
        );
    }

    #[test]
    fn hash_check_output_is_sanitized_and_truncated_on_utf8_boundary() {
        assert_eq!(sanitize_hash_check_message("a|b\nc\rd"), "a/b c d");
        let value = format!("{}я", "a".repeat(179));
        assert_eq!(sanitize_hash_check_message(&value).len(), 179);
    }
}
