use std::path::{Path, PathBuf};

pub const CONNECTION_MODE_VPN: &str = "vpn";
pub const CONNECTION_MODE_SOCKS: &str = "socks";
pub const CONNECTION_MODE_RAWTUN: &str = "rawtun";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoDnsDisplay {
    pub preset: String,
    pub title: String,
    pub servers: Vec<String>,
}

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

/// Port of SettingsStore.normalizeObfsMode.
pub fn normalize_obfs_mode(mode: Option<&str>) -> &'static str {
    match mode {
        Some(value) if value.eq_ignore_ascii_case("video") => "video",
        Some(value) if value.eq_ignore_ascii_case("unified") => "unified",
        _ => "audio",
    }
}

/// Port of SettingsStore.obfsModeDisplay.
pub fn obfs_mode_display(mode: &str) -> &'static str {
    match normalize_obfs_mode(Some(mode)) {
        "video" => "Видеозвонок (H.264)",
        "unified" => "Голос + видео (OPUS + H.264)",
        _ => "Аудиозвонок (OPUS)",
    }
}

/// Port of SettingsStore.teamsCacheFile. The Android files directory is
/// supplied by the platform layer.
pub fn teams_cache_file(files_dir: &Path) -> PathBuf {
    files_dir.join("teams_creds.json")
}

/// Port of SettingsStore.normalizeGoDnsPreset.
pub fn normalize_go_dns_preset(preset: Option<&str>) -> String {
    match preset.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        Some("cloudflare" | "google" | "custom" | "operator"
            | "doh-yandex" | "doh-cloudflare" | "doh-google" | "doh-custom") => {
            preset.unwrap().trim().to_ascii_lowercase()
        }
        _ => "yandex".to_owned(),
    }
}

/// Port of SettingsStore.isDohGoDnsPreset.
pub fn is_doh_go_dns_preset(preset: Option<&str>) -> bool {
    normalize_go_dns_preset(preset).starts_with("doh")
}

/// Port of SettingsStore.normalizeGoDnsServers.
pub fn normalize_go_dns_servers(raw: Option<&str>) -> String {
    let Some(raw) = raw.filter(|value| !value.trim().is_empty()) else {
        return String::new();
    };
    let mut servers = Vec::new();
    for item in raw.split(|character| matches!(character, ',' | ' ' | '\\n' | ';')) {
        let value = item.trim();
        let parts: Vec<&str> = value.split('.').collect();
        if parts.len() == 4
            && parts.iter().all(|part| {
                !part.is_empty()
                    && part.len() <= 3
                    && part.bytes().all(|byte| byte.is_ascii_digit())
            })
            && !servers.iter().any(|server| server == value)
        {
            servers.push(value.to_owned());
        }
    }
    servers.join(",")
}

fn normalize_go_dns_doh_url_single(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if !trimmed.to_ascii_lowercase().starts_with("https://") {
        return None;
    }
    let url = url::Url::parse(trimmed).ok()?;
    if url.host_str().is_none_or(str::is_empty) {
        return None;
    }
    let path = url.path().trim_matches('/');
    if path.is_empty() {
        Some(format!("{}/dns-query", trimmed.trim_end_matches('/')))
    } else {
        Some(trimmed.to_owned())
    }
}

/// Port of SettingsStore.normalizeGoDnsDohUrls.
pub fn normalize_go_dns_doh_urls(raw: Option<&str>) -> String {
    let Some(raw) = raw.filter(|value| !value.trim().is_empty()) else {
        return String::new();
    };
    let mut urls = Vec::new();
    for item in raw.split(|character| matches!(character, ',' | '\\n' | ';')) {
        if let Some(value) = normalize_go_dns_doh_url_single(item) {
            if !urls.contains(&value) {
                urls.push(value);
            }
        }
    }
    urls.join(",")
}

/// Port of SettingsStore.goDnsDisplay.
pub fn go_dns_display(preset: &str, custom_raw: &str) -> GoDnsDisplay {
    let preset = normalize_go_dns_preset(Some(preset));
    let (title, servers) = match preset.as_str() {
        "cloudflare" => ("Cloudflare", vec!["1.1.1.1", "1.0.0.1"]),
        "google" => ("Google DNS", vec!["8.8.8.8", "8.8.4.4"]),
        "doh-yandex" => ("Яндекс DoH", vec!["common.dot.dns.yandex.net"]),
        "doh-cloudflare" => ("Cloudflare DoH", vec!["cloudflare-dns.com"]),
        "doh-google" => ("Google DoH", vec!["dns.google"]),
        "doh-custom" => {
            let servers = normalize_go_dns_doh_urls(Some(custom_raw))
                .split(',')
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .collect();
            return GoDnsDisplay { preset, title: "Свой DoH".to_owned(), servers };
        }
        "custom" => {
            let servers = normalize_go_dns_servers(Some(custom_raw))
                .split(',')
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .collect();
            return GoDnsDisplay { preset, title: "Свой DNS".to_owned(), servers };
        }
        "operator" => ("Операторский DNS", Vec::new()),
        _ => ("Яндекс DNS", vec!["77.88.8.8", "77.88.8.1"]),
    };
    GoDnsDisplay {
        preset,
        title: title.to_owned(),
        servers: servers.into_iter().map(str::to_owned).collect(),
    }
}

/// Port of SettingsStore.goDnsDisplayFromArg, including its exact prefix removal.
pub fn go_dns_display_from_arg(arg: &str) -> GoDnsDisplay {
    let trimmed = arg.trim();
    if trimmed.to_ascii_lowercase().starts_with("custom:") {
        let raw = trimmed.strip_prefix("custom:")
            .or_else(|| trimmed.strip_prefix("CUSTOM:"))
            .unwrap_or(trimmed);
        go_dns_display("custom", raw)
    } else if trimmed.to_ascii_lowercase().starts_with("doh:") {
        let raw = trimmed.strip_prefix("doh:")
            .or_else(|| trimmed.strip_prefix("DOH:"))
            .unwrap_or(trimmed);
        go_dns_display("doh-custom", raw)
    } else {
        go_dns_display(trimmed, "")
    }
}

/// Port of SettingsStore.resolveGoDnsArg.
pub fn resolve_go_dns_arg(preset: &str, custom: &str, doh_custom: &str) -> String {
    match normalize_go_dns_preset(Some(preset)).as_str() {
        "custom" => {
            let servers = normalize_go_dns_servers(Some(custom));
            if servers.is_empty() { "yandex".to_owned() } else { format!("custom:{servers}") }
        }
        "doh-custom" => {
            let urls = normalize_go_dns_doh_urls(Some(doh_custom));
            if urls.is_empty() { "doh-yandex".to_owned() } else { format!("doh:{urls}") }
        }
        normalized => normalized.to_owned(),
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
            sanitize_turn_hosts("turn.example.com:3478;[2001:db8::1]:443/\\n"),
            "turn.example.com:3478;[2001:db8::1]:443"
        );
        assert_eq!(sanitize_turn_hosts(&"a".repeat(513)).len(), 512);
    }

    #[test]
    fn obfs_mode_normalization_matches_source() {
        assert_eq!(normalize_obfs_mode(Some("VIDEO")), "video");
        assert_eq!(normalize_obfs_mode(Some("unified")), "unified");
        assert_eq!(normalize_obfs_mode(Some(" video ")), "audio");
        assert_eq!(normalize_obfs_mode(None), "audio");
    }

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
            teams_cache_file(Path::new("/data/files")),
            Path::new("/data/files/teams_creds.json")
        );
    }

    #[test]
    fn go_dns_preset_normalization_matches_source() {
        assert_eq!(normalize_go_dns_preset(Some(" CloudFlare ")), "cloudflare");
        assert_eq!(normalize_go_dns_preset(Some("auto")), "yandex");
        assert_eq!(normalize_go_dns_preset(None), "yandex");
        assert!(is_doh_go_dns_preset(Some("DOH-CUSTOM")));
        assert!(!is_doh_go_dns_preset(Some("custom")));
    }

    #[test]
    fn go_dns_server_normalization_matches_source_pattern() {
        assert_eq!(
            normalize_go_dns_servers(Some("1.1.1.1, 8.8.8.8;1.1.1.1\\n999.999.999.999")),
            "1.1.1.1,8.8.8.8,999.999.999.999"
        );
        assert_eq!(normalize_go_dns_servers(Some("not dns")), "");
    }

    #[test]
    fn go_dns_doh_url_normalization_matches_source() {
        assert_eq!(
            normalize_go_dns_doh_urls(Some("https://dns.google, https://cloudflare-dns.com/;http://bad")),
            "https://dns.google/dns-query,https://cloudflare-dns.com/dns-query"
        );
        assert_eq!(normalize_go_dns_doh_urls(Some("")), "");
    }

    #[test]
    fn go_dns_display_and_argument_parsing_match_source() {
        assert_eq!(
            go_dns_display("doh-google", "").servers,
            vec!["dns.google".to_owned()]
        );
        assert_eq!(
            go_dns_display_from_arg("custom:1.1.1.1").servers,
            vec!["1.1.1.1".to_owned()]
        );
        assert_eq!(
            go_dns_display_from_arg("Custom:1.1.1.1").servers,
            Vec::<String>::new()
        );
    }

    #[test]
    fn resolve_go_dns_arg_matches_source() {
        assert_eq!(resolve_go_dns_arg("custom", "1.1.1.1", ""), "custom:1.1.1.1");
        assert_eq!(resolve_go_dns_arg("custom", "bad", ""), "yandex");
        assert_eq!(resolve_go_dns_arg("doh-custom", "", "https://dns.google"), "doh:https://dns.google/dns-query");
        assert_eq!(resolve_go_dns_arg("doh-custom", "", ""), "doh-yandex");
    }
}
