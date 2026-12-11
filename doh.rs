use url::Url;

pub fn go_dns_is_doh(argument: &str) -> bool {
    let value = argument.trim().to_ascii_lowercase();
    value.starts_with("doh:") || value.starts_with("doh-")
}

pub fn go_doh_endpoints_for_preset(preset: &str) -> Vec<String> {
    match preset.trim().to_ascii_lowercase().as_str() {
        "doh-cloudflare" => vec![
            "https://1.1.1.1/dns-query".into(),
            "https://cloudflare-dns.com/dns-query".into(),
        ],
        "doh-google" => vec![
            "https://8.8.8.8/dns-query".into(),
            "https://dns.google/dns-query".into(),
        ],
        _ => vec![
            "https://77.88.8.8/dns-query".into(),
            "https://common.dot.dns.yandex.net/dns-query".into(),
        ],
    }
}

fn decode_doh_path(path: &str) -> Option<Vec<u8>> {
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return None;
            }
            let high = (bytes[index + 1] as char).to_digit(16)?;
            let low = (bytes[index + 2] as char).to_digit(16)?;
            decoded.push(((high << 4) | low) as u8);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    Some(decoded)
}

fn trim_go_space_bytes(mut bytes: &[u8]) -> &[u8] {
    loop {
        let valid = match std::str::from_utf8(bytes) {
            Ok(value) => value,
            Err(error) if error.valid_up_to() > 0 => {
                std::str::from_utf8(&bytes[..error.valid_up_to()]).unwrap()
            }
            Err(_) => break,
        };
        let Some(character) = valid.chars().next() else { break };
        if !character.is_whitespace() {
            break;
        }
        bytes = &bytes[character.len_utf8()..];
    }

    loop {
        let mut trailing = None;
        for start in (bytes.len().saturating_sub(4)..bytes.len()).rev() {
            if let Ok(value) = std::str::from_utf8(&bytes[start..]) {
                let mut characters = value.chars();
                if let Some(character) = characters.next() {
                    if characters.next().is_none() {
                        trailing = Some((start, character));
                        break;
                    }
                }
            }
        }
        let Some((start, character)) = trailing else { break };
        if !character.is_whitespace() {
            break;
        }
        bytes = &bytes[..start];
    }
    bytes
}

fn path_bytes_for_url(bytes: &[u8]) -> String {
    let mut output = String::new();
    let mut remaining = bytes;
    while !remaining.is_empty() {
        match std::str::from_utf8(remaining) {
            Ok(valid) => {
                output.push_str(valid);
                break;
            }
            Err(error) => {
                let valid_length = error.valid_up_to();
                if valid_length > 0 {
                    output.push_str(std::str::from_utf8(&remaining[..valid_length]).unwrap());
                }
                let invalid_length = error.error_len().unwrap_or(1);
                for byte in &remaining[valid_length..valid_length + invalid_length] {
                    output.push_str(&format!("%{byte:02X}"));
                }
                remaining = &remaining[valid_length + invalid_length..];
            }
        }
    }
    output
}

pub fn normalize_doh_endpoint(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || !raw.to_ascii_lowercase().starts_with("https://") { return None; }
    let mut url = Url::parse(raw).ok()?;
    if url.scheme() != "https" || url.host_str().is_none() { return None; }
    if let Some(decoded_path) = decode_doh_path(url.path()) {
        let path = trim_go_space_bytes(&decoded_path);
        if path.is_empty() || path == b"/" {
            url.set_path("/dns-query");
        } else if path != decoded_path {
            url.set_path(&path_bytes_for_url(path));
        }
    }
    let force_query = url.query() == Some("");
    url.set_query(None);
    url.set_fragment(None);
    let mut normalized = url.to_string();
    if force_query {
        normalized.push('?');
    }
    Some(normalized)
}

pub fn go_doh_endpoints_for_arg(argument: &str) -> Vec<String> {
    let argument = argument.trim();
    if let Some(raw) = argument.strip_prefix("doh:") {
        let endpoints: Vec<String> = raw.split(',')
            .filter_map(normalize_doh_endpoint).collect();
        if !endpoints.is_empty() { return endpoints; }
        return go_doh_endpoints_for_preset("doh-yandex");
    }
    go_doh_endpoints_for_preset(argument)
}

pub fn doh_host_header(endpoint: &str) -> String {
    let Ok(url) = Url::parse(endpoint) else { return String::new(); };
    let Some(host) = url.host_str() else { return String::new(); };
    if host.parse::<std::net::IpAddr>().is_err() { return String::new(); }
    match host {
        "1.1.1.1" | "1.0.0.1" => "cloudflare-dns.com".into(),
        "8.8.8.8" | "8.8.4.4" => "dns.google".into(),
        "77.88.8.8" | "77.88.8.1" => "common.dot.dns.yandex.net".into(),
        _ => String::new(),
    }
}

pub fn doh_endpoint_label(endpoint: &str) -> String {
    if let Some(host) = {
        let value = doh_host_header(endpoint);
        if value.is_empty() { None } else { Some(value) }
    } { return host; }
    let Ok(url) = Url::parse(endpoint) else { return endpoint.to_string(); };
    let host = url.host_str().unwrap_or("");
    let decoded_path = decode_doh_path(url.path())
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_else(|| url.path().to_owned());
    let path = decoded_path.trim_matches('/');
    if !path.is_empty() && path != "dns-query" { format!("{host}/{path}") } else { host.to_string() }
}

pub fn strip_dns_wire_frame(payload: &[u8]) -> &[u8] {
    if payload.len() < 4 { return payload; }
    let length = ((payload[0] as usize) << 8) | payload[1] as usize;
    if length > 0 && length + 2 == payload.len() { &payload[2..] } else { payload }
}

pub fn frame_dns_for_tcp(payload: &[u8]) -> Vec<u8> {
    let mut output = vec![0u8; 2 + payload.len()];
    output[0] = (payload.len() >> 8) as u8;
    output[1] = payload.len() as u8;
    output[2..].copy_from_slice(payload);
    output
}

pub fn go_dns_servers_for_preset(preset: &str) -> Vec<String> {
    match preset.trim().to_ascii_lowercase().as_str() {
        "cloudflare" => vec!["1.1.1.1:53".into(), "1.0.0.1:53".into()],
        "google" => vec!["8.8.8.8:53".into(), "8.8.4.4:53".into()],
        _ => vec!["77.88.8.8:53".into(), "77.88.8.1:53".into()],
    }
}

pub fn go_dns_servers_for_arg(argument: &str) -> Vec<String> {
    let argument = argument.trim();
    if let Some(raw) = argument.strip_prefix("custom:") {
        let servers: Vec<String> = raw
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(|part| {
                if part.contains(':') {
                    part.to_owned()
                } else {
                    format!("{part}:53")
                }
            })
            .collect();
        if !servers.is_empty() {
            return servers;
        }
        return go_dns_servers_for_preset("yandex");
    }
    go_dns_servers_for_preset(argument)
}

pub fn go_dns_label(argument: &str) -> &'static str {
    let argument = argument.trim();
    if argument.starts_with("custom:") {
        return "Свой DNS";
    }
    if argument.starts_with("doh:") {
        return "Свой DoH";
    }
    match argument.to_ascii_lowercase().as_str() {
        "cloudflare" => "Cloudflare",
        "google" => "Google DNS",
        "doh-cloudflare" => "Cloudflare DoH",
        "doh-google" => "Google DoH",
        "doh-yandex" => "Яндекс DoH",
        _ => "Яндекс DNS",
    }
}
