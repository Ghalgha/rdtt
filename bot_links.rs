use serde::Serialize;

/// Diagnostic listener information used when generating client links.
pub trait ServerDiagnostics {
    fn port(&self, listener: &str) -> i32;
    fn token(&self) -> String;
}

pub fn server_peer_address<D: ServerDiagnostics>(server_ip: &str, diagnostics: &D) -> String {
    let port = match diagnostics.port("dtls") {
        port if port > 0 => port,
        _ => 56000,
    };
    // Go net.JoinHostPort brackets IPv6 literals and leaves hostnames/IPv4 intact.
    if server_ip.contains(':') {
        format!("[{server_ip}]:{port}")
    } else {
        format!("{server_ip}:{port}")
    }
}

fn go_query_escape(value: &str) -> String {
    let bytes = crate::server_db::decode_go_string_bytes(value);
    let mut escaped = String::with_capacity(bytes.len());
    for byte in bytes {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                escaped.push(byte as char);
            }
            b' ' => escaped.push('+'),
            _ => {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                escaped.push('%');
                escaped.push(HEX[(byte >> 4) as usize] as char);
                escaped.push(HEX[(byte & 0x0f) as usize] as char);
            }
        }
    }
    escaped
}

pub fn build_qwdtt_link<D: ServerDiagnostics>(
    name: &str,
    server_ip: &str,
    hashes: &str,
    password: &str,
    diagnostics: &D,
) -> String {
    let mut fields = vec![
        ("name", name.to_string()),
        ("peer", server_peer_address(server_ip, diagnostics)),
        ("hashes", hashes.to_string()),
        ("workers", "9".to_string()),
        ("port", "9000".to_string()),
        ("pass", password.to_string()),
    ];
    let token = diagnostics.token();
    if !token.is_empty() {
        fields.push(("dk", token));
    }
    let raw = diagnostics.port("raw");
    if raw > 0 {
        fields.push(("raw", raw.to_string()));
    }
    let direct = diagnostics.port("direct");
    if direct > 0 {
        fields.push(("direct", direct.to_string()));
    }

    let mut query = String::new();
    for (key, value) in fields {
        if value.is_empty() && key != "hashes" {
            continue;
        }
        if !query.is_empty() {
            query.push('&');
        }
        query.push_str(key);
        query.push('=');
        query.push_str(&go_query_escape(&value));
    }
    format!("qwdtt://config?{query}")
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QwdttConfFile {
    pub name: String,
    pub peer: String,
    pub vk_hashes: String,
    pub workers_per_hash: i32,
    pub listen_port: i32,
    pub password: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub diag_key: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub raw_port: i32,
    #[serde(skip_serializing_if = "is_zero")]
    pub direct_port: i32,
}

fn is_zero(value: &i32) -> bool {
    *value == 0
}

pub const VK_HASH_PROMPT: &str = "🔑 Укажите VK хеш (или несколько через запятую). Если хеш не нужен, отправьте «-».";

pub fn legacy_wdtt_link(server_ip: &str, ports: &str, password: &str, hash: &str) -> String {
    if hash.is_empty() {
        return String::new();
    }
    let ports = if ports.is_empty() { "56000,56001,9000" } else { ports };
    let parts: Vec<&str> = ports.split(',').collect();
    if parts.len() < 3 {
        return String::new();
    }
    format!("wdtt://{}:{}:{}:{}:{}:{}", server_ip, parts[0], parts[1], parts[2], password, hash)
}

pub fn build_qwdtt_conf<D: ServerDiagnostics>(
    name: &str,
    server_ip: &str,
    hashes: &str,
    password: &str,
    diagnostics: &D,
) -> Vec<u8> {
    let conf = QwdttConfFile {
        name: crate::server_db::go_json_string(name),
        peer: server_peer_address(server_ip, diagnostics),
        vk_hashes: crate::server_db::go_json_string(hashes),
        workers_per_hash: 9,
        listen_port: 9000,
        password: crate::server_db::go_json_string(password),
        diag_key: diagnostics.token(),
        raw_port: diagnostics.port("raw"),
        direct_port: diagnostics.port("direct"),
    };
    serde_json::to_string_pretty(&conf)
        .unwrap_or_default()
        .replace('&', r"\u0026")
        .replace('<', r"\u003c")
        .replace('>', r"\u003e")
        .replace('\u{2028}', r"\u2028")
        .replace('\u{2029}', r"\u2029")
        .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Diagnostics;
    impl ServerDiagnostics for Diagnostics {
        fn port(&self, listener: &str) -> i32 {
            match listener {
                "dtls" => 56001,
                "raw" => 56002,
                "direct" => 56003,
                _ => 0,
            }
        }
        fn token(&self) -> String { "diag-token".into() }
    }

}


#[cfg(test)]
mod source_link_compatibility_tests {
    use super::*;

    struct TestDiagnostics;
    impl ServerDiagnostics for TestDiagnostics {
        fn port(&self, listener: &str) -> i32 {
            match listener {
                "dtls" => 56010,
                "raw" => 56003,
                _ => 0,
            }
        }
        fn token(&self) -> String {
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8".to_owned()
        }
    }

    #[test]
    fn query_escape_matches_go_query_escape() {
        assert_eq!(
            go_query_escape("a~b*c !'()+/&"),
            "a~b%2Ac+%21%27%28%29%2B%2F%26"
        );
        assert_eq!(go_query_escape("Привет"), "%D0%9F%D1%80%D0%B8%D0%B2%D0%B5%D1%82");
    }

    #[test]
    fn diagnostic_link_carries_server_port_key_and_escaped_values() {
        let link = build_qwdtt_link(
            "Имя & co",
            "203.0.113.5",
            "hash1,hash2",
            "p@ss word",
            &TestDiagnostics,
        );
        let url = url::Url::parse(&link).unwrap();
        assert_eq!(url.scheme(), "qwdtt");
        assert_eq!(url.host_str(), Some("config"));
        let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(query.get("peer").map(String::as_str), Some("203.0.113.5:56010"));
        assert_eq!(
            query.get("dk").map(String::as_str),
            Some("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
        );
        assert_eq!(query.get("pass").map(String::as_str), Some("p@ss word"));
        assert_eq!(query.get("name").map(String::as_str), Some("Имя & co"));
        assert_eq!(query.get("raw").map(String::as_str), Some("56003"));

        let conf = build_qwdtt_conf("My \"srv\"", "203.0.113.5", "h", "p", &TestDiagnostics);
        let value: serde_json::Value = serde_json::from_slice(&conf).unwrap();
        assert_eq!(value["peer"], "203.0.113.5:56010");
        assert_eq!(value["diagKey"], TestDiagnostics.token());

        let escaped = build_qwdtt_conf("<&>", "203.0.113.5", "h<&>", "p<&>", &TestDiagnostics);
        let escaped_text = String::from_utf8(escaped).unwrap();
        assert!(escaped_text.contains(r"\u003c\u0026\u003e"));
        assert!(!escaped_text.contains("<&>"));
        let separators = build_qwdtt_conf("\u{2028}\u{2029}", "203.0.113.5", "h", "p", &TestDiagnostics);
        let separators_text = String::from_utf8(separators).unwrap();
        assert!(separators_text.contains(r"\u2028\u2029"));
        assert_eq!(value["name"], "My \"srv\"");
    }

    #[test]
    fn conf_replaces_invalid_go_string_bytes_like_encoding_json() {
        let invalid = crate::server_db::encode_go_string_bytes(&[0xff, b'A']);
        let conf = build_qwdtt_conf(&invalid, "203.0.113.5", &invalid, &invalid, &TestDiagnostics);
        let text = String::from_utf8(conf).unwrap();
        assert!(text.contains("\\u{fffd}A"));
        assert!(!text.contains("\\u{f0000}"));
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["name"], "�A");
        assert_eq!(value["vkHashes"], "�A");
        assert_eq!(value["password"], "�A");
    }
}
