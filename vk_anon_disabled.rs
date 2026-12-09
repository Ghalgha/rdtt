use std::sync::Once;

static VK_ANON_DISABLED_ONCE: Once = Once::new();

pub fn is_vk_anon_disabled_error(error: Option<&str>) -> bool {
    let Some(error) = error else { return false; };
    let text = error.to_lowercase();
    if text.contains("anonymous calls are disabled") { return true; }
    let bytes = text.as_bytes();
    let mut offset = 0;
    while let Some(relative) = text[offset..].find("error_code") {
        let start = offset + relative + "error_code".len();
        let mut i = start;
        if i >= bytes.len() || (bytes[i] != b':' && bytes[i] != b'=') { offset = start; if offset >= text.len() { break; } continue; }
        i += 1;
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\\t' | b'\\n' | b'\\r' | 0x0c) { i += 1; }
        let code_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() { i += 1; }
        if code_start < i {
            let code = &text[code_start..i];
            let boundary = i == bytes.len() || !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_');
            if boundary && (code == "960" || code == "9005") { return true; }
        }
        offset = start;
        if offset >= text.len() { break; }
    }
    false
}

pub fn announce_vk_anon_disabled() {
    VK_ANON_DISABLED_ONCE.call_once(|| {
        eprintln!("[VK Auth] VK отключил анонимный вход в звонки — нужен вход через аккаунт VK");
        println!("VK_ANON_DISABLED|");
    });
}


pub const VK_ANON_DISABLED_DIALOG_TITLE: &str = "VK отключил анонимный вход";
pub const VK_ANON_DISABLED_DIALOG_MESSAGE: &str = "Теперь VK пускает в звонки только с аккаунтом. Войдите в VK, и мы подключимся снова.\n\nЛучше отдельный аккаунт, не основной: за ограничения VK, например заморозку, мы не отвечаем.";
pub const VK_ANON_DISABLED_LOGIN_LABEL: &str = "Войти в VK";
pub const VK_ANON_DISABLED_WAITING_LABEL: &str = "Ожидание входа…";
pub const VK_ANON_DISABLED_DISMISS_LABEL: &str = "Позже";

pub fn vk_anon_disabled_login_label(busy: bool) -> &'static str {
    if busy { VK_ANON_DISABLED_WAITING_LABEL } else { VK_ANON_DISABLED_LOGIN_LABEL }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dialog_text_matches_android_source() {
        assert_eq!(VK_ANON_DISABLED_DIALOG_TITLE, "VK отключил анонимный вход");
        assert!(VK_ANON_DISABLED_DIALOG_MESSAGE.contains("за ограничения VK"));
        assert_eq!(vk_anon_disabled_login_label(true), "Ожидание входа…");
        assert_eq!(vk_anon_disabled_login_label(false), "Войти в VK");
        assert_eq!(VK_ANON_DISABLED_DISMISS_LABEL, "Позже");
    }

    #[test]
    fn matches_both_vk_error_codes_and_message() {
        assert!(is_vk_anon_disabled_error(Some("error_code=960")));
        assert!(is_vk_anon_disabled_error(Some("error_code: 9005")));
        assert!(is_vk_anon_disabled_error(Some("Anonymous calls are disabled")));
        assert!(!is_vk_anon_disabled_error(Some("error_code=96")));
        assert!(!is_vk_anon_disabled_error(Some("error_code=\\x0B960")));
        assert!(is_vk_anon_disabled_error(Some("error_code=\\t960")));
    }
}
