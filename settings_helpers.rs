pub const CONNECTION_MODE_VPN: &str = "vpn";
pub const CONNECTION_MODE_SOCKS: &str = "socks";
pub const CONNECTION_MODE_RAWTUN: &str = "rawtun";

/// Port of SettingsStore.normalizeConnectionMode.
pub fn normalize_connection_mode(mode: &str) -> &'static str {
    if mode.eq_ignore_ascii_case(CONNECTION_MODE_SOCKS) {
        CONNECTION_MODE_SOCKS
    } else if mode.eq_ignore_ascii_case(CONNECTION_MODE_RAWTUN) {
        CONNECTION_MODE_RAWTUN
    } else {
        CONNECTION_MODE_VPN
    }
}

/// Port of SettingsStore.normalizeSocksPort.
pub fn normalize_socks_port(port: i32) -> i32 {
    port.clamp(1, 65_535)
}

/// Port of SettingsStore.socksListenAddress.
pub fn socks_listen_address(port: i32) -> String {
    format!("127.0.0.1:{}", normalize_socks_port(port))
}

/// Port of SettingsStore.sanitizeTurnHosts. The 512-character limit is
/// measured in UTF-16 code units, as Kotlin String.take(512) does.
pub fn sanitize_turn_hosts(input: &str) -> String {
    let mut output = String::new();
    let mut units = 0usize;
    for character in input.chars() {
        let allowed = (character.len_utf16() == 1 && character.is_alphanumeric())
            || matches!(character, '.' | ':' | '-' | '[' | ']' | ',' | ';' | ' ');
        if !allowed {
            continue;
        }
        let character_units = character.len_utf16();
        if units + character_units > 512 {
            break;
        }
        output.push(character);
        units += character_units;
    }
    output
}

/// Port of SettingsStore.obfsModeDisplay.
pub fn obfs_mode_display(mode: &str) -> &'static str {
    if mode.eq_ignore_ascii_case("video") {
        "Видеозвонок (H.264)"
    } else if mode.eq_ignore_ascii_case("unified") {
        "Голос + видео (OPUS + H.264)"
    } else {
        "Аудиозвонок (OPUS)"
    }
}

/// Port of SettingsStore.teamsCacheFile. The Android files directory is
/// supplied by the platform layer.
pub fn teams_cache_file(files_dir: &std::path::Path) -> std::path::PathBuf {
    files_dir.join("teams_creds.json")
    #[test]
    fn obfs_mode_display_matches_source() {
        assert_eq!(obfs_mode_display("VIDEO"), "Видеозвонок (H.264)");
        assert_eq!(obfs_mode_display("unified"), "Голос + видео (OPUS + H.264)");
        assert_eq!(obfs_mode_display(" video "), "Аудиозвонок (OPUS)");
        assert_eq!(obfs_mode_display("unknown"), "Аудиозвонок (OPUS)");
    }

    #[test]
    fn teams_cache_file_matches_source_name() {
        assert_eq!(
            teams_cache_file(std::path::Path::new("/data/files")),
            std::path::Path::new("/data/files/teams_creds.json")
        );
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_mode_normalization_matches_source() {
        assert_eq!(normalize_connection_mode("SOCKS"), CONNECTION_MODE_SOCKS);
        assert_eq!(normalize_connection_mode("RawTun"), CONNECTION_MODE_RAWTUN);
        assert_eq!(normalize_connection_mode(" socks "), CONNECTION_MODE_VPN);
        assert_eq!(normalize_connection_mode("unknown"), CONNECTION_MODE_VPN);
    }

    #[test]
    fn socks_port_normalization_matches_source() {
        assert_eq!(normalize_socks_port(0), 1);
        assert_eq!(normalize_socks_port(1080), 1080);
        assert_eq!(normalize_socks_port(65_536), 65_535);
        assert_eq!(socks_listen_address(1080), "127.0.0.1:1080");
    }

    #[test]
    fn turn_host_sanitization_filters_and_truncates() {
        assert_eq!(
            sanitize_turn_hosts("turn.example.com:3478;[2001:db8::1]:443/\n"),
            "turn.example.com:3478;[2001:db8::1]:443"
        );
        assert_eq!(sanitize_turn_hosts(&"a".repeat(513)).len(), 512);
    }
}
