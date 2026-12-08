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

    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in fields {
        if value.is_empty() && key != "hashes" {
            continue;
        }
        serializer.append_pair(key, &value);
    }
    format!("qwdtt://config?{}", serializer.finish())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QwdttConfFile<'a> {
    pub name: &'a str,
    pub peer: String,
    pub vk_hashes: &'a str,
    pub workers_per_hash: i32,
    pub listen_port: i32,
    pub password: &'a str,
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
        name,
        peer: server_peer_address(server_ip, diagnostics),
        vk_hashes: hashes,
        workers_per_hash: 9,
        listen_port: 9000,
        password,
        diag_key: diagnostics.token(),
        raw_port: diagnostics.port("raw"),
        direct_port: diagnostics.port("direct"),
    };
    serde_json::to_vec_pretty(&conf).unwrap_or_default()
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

    #[test]
    fn peer_address_uses_configured_dtls_port_and_ipv6_brackets() {
        assert_eq!(server_peer_address("127.0.0.1", &Diagnostics), "127.0.0.1:56001");
        assert_eq!(server_peer_address("::1", &Diagnostics), "[::1]:56001");
    }

    #[test]
    fn link_keeps_original_field_order_and_values() {
        let link = build_qwdtt_link("test", "127.0.0.1", "hash", "pass", &Diagnostics);
        assert!(link.starts_with("qwdtt://config?name=test&peer=127.0.0.1%3A56001&hashes=hash&workers=9&port=9000&pass=pass&dk=diag-token&raw=56002&direct=56003"));
    }

    #[test]
    fn conf_contains_expected_client_settings() {
        let conf = build_qwdtt_conf("test", "127.0.0.1", "hash", "pass", &Diagnostics);
        let value: serde_json::Value = serde_json::from_slice(&conf).unwrap();
        assert_eq!(value["workersPerHash"], 9);
        assert_eq!(value["listenPort"], 9000);
        assert_eq!(value["diagKey"], "diag-token");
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
        assert_eq!(value["name"], "My \"srv\"");
    }
}
