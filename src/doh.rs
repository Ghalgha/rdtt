use std::collections::HashSet;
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

pub fn normalize_doh_endpoint(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || !raw.to_ascii_lowercase().starts_with("https://") { return None; }
    let mut url = Url::parse(raw).ok()?;
    if url.scheme() != "https" || url.host_str().is_none() { return None; }
    if url.path().is_empty() || url.path() == "/" {
        url.set_path("/dns-query");
    }
    url.set_query(None);
    url.set_fragment(None);
    Some(url.to_string())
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
    let path = url.path().trim_matches('/');
    if !path.is_empty() && path != "dns-query" { format!("{host}/{path}") } else { host.to_string() }
}

pub fn format_doh_endpoints(endpoints: &[String]) -> String {
    let mut seen = HashSet::new();
    let mut labels = Vec::new();
    for endpoint in endpoints {
        let label = doh_endpoint_label(endpoint);
        if !label.is_empty() && seen.insert(label.clone()) { labels.push(label); }
    }
    labels.join(", ")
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn endpoint_presets_and_custom_fallback_match_source() {
        assert_eq!(go_doh_endpoints_for_preset("doh-google")[0], "https://8.8.8.8/dns-query");
        assert_eq!(go_doh_endpoints_for_arg("doh:bad-url"), go_doh_endpoints_for_preset("doh-yandex"));
        assert_eq!(normalize_doh_endpoint("https://dns.example/"), Some("https://dns.example/dns-query".into()));
    }
    #[test]
    fn dns_tcp_framing_round_trips() {
        let wire = frame_dns_for_tcp(&[1, 2, 3]);
        assert_eq!(wire, vec![0, 3, 1, 2, 3]);
        assert_eq!(strip_dns_wire_frame(&wire), &[1, 2, 3]);
    }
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
