use rand::Rng;
use std::net::{IpAddr, SocketAddr};
use tokio::net::{lookup_host, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::{timeout, Duration};
use url::Url;

const PROBE_HOST: &str = "login.vk.ru";
const DNS_PORT: u16 = 53;
const DNS_MESSAGE_TYPE: &str = "application/dns-message";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoDnsProbeResult {
    pub reachable: bool,
    pub title: String,
    pub ok_hosts: Vec<String>,
    pub failed_hosts: Vec<String>,
    pub detail: String,
}

impl GoDnsProbeResult {
    pub fn status_text(&self) -> String {
        let mut output = format!("{} [", self.title);
        if !self.ok_hosts.is_empty() {
            output.push_str("OK: ");
            output.push_str(&self.ok_hosts.join(", "));
        }
        if !self.failed_hosts.is_empty() {
            if !self.ok_hosts.is_empty() { output.push_str(" | "); }
            output.push_str("FAIL: ");
            output.push_str(&self.failed_hosts.join(", "));
        }
        if self.ok_hosts.is_empty() && self.failed_hosts.is_empty() {
            output.push_str("список DNS пуст");
        }
        output.push(']');
        if !self.detail.trim().is_empty() {
            output.push_str(" — ");
            output.push_str(&self.detail);
        }
        output
    }
}

struct GoDnsDisplay {
    preset: String,
    title: String,
    servers: Vec<String>,
}

fn normalize_preset(preset: &str) -> String {
    match preset.trim().to_ascii_lowercase().as_str() {
        "cloudflare" | "google" | "custom" | "operator" |
        "doh-yandex" | "doh-cloudflare" | "doh-google" | "doh-custom" =>
            preset.trim().to_ascii_lowercase(),
        _ => "yandex".into(),
    }
}

fn normalize_ipv4_servers(raw: &str) -> Vec<String> {
    let mut result = Vec::new();
    for item in raw.split(|c| c == ',' || c == ' ' || c == '\n' || c == ';') {
        let value = item.trim();
        let parts: Vec<&str> = value.split('.').collect();
        if parts.len() == 4 && parts.iter().all(|part| {
            !part.is_empty() && part.len() <= 3 && part.bytes().all(|byte| byte.is_ascii_digit())
        }) && !result.iter().any(|entry| entry == value) {
            result.push(value.to_owned());
        }
    }
    result
}

fn normalize_doh_urls(raw: &str) -> Vec<String> {
    let mut result = Vec::new();
    for item in raw.split(|c| c == ',' || c == '\n' || c == ';') {
        let value = item.trim();
        if !value.to_ascii_lowercase().starts_with("https://") { continue; }
        let Ok(url) = Url::parse(value) else { continue; };
        if url.host_str().is_none_or(str::is_empty) { continue; }
        let normalized = if url.path().trim_matches('/').is_empty() {
            format!("{}/dns-query", value.trim_end_matches('/'))
        } else { value.to_owned() };
        if !result.contains(&normalized) { result.push(normalized); }
    }
    result
}

fn dns_display(preset: &str, custom_raw: &str) -> GoDnsDisplay {
    match normalize_preset(preset).as_str() {
        "cloudflare" => GoDnsDisplay { preset: "cloudflare".into(), title: "Cloudflare".into(), servers: vec!["1.1.1.1".into(), "1.0.0.1".into()] },
        "google" => GoDnsDisplay { preset: "google".into(), title: "Google DNS".into(), servers: vec!["8.8.8.8".into(), "8.8.4.4".into()] },
        "doh-yandex" => GoDnsDisplay { preset: "doh-yandex".into(), title: "Яндекс DoH".into(), servers: vec!["common.dot.dns.yandex.net".into()] },
        "doh-cloudflare" => GoDnsDisplay { preset: "doh-cloudflare".into(), title: "Cloudflare DoH".into(), servers: vec!["cloudflare-dns.com".into()] },
        "doh-google" => GoDnsDisplay { preset: "doh-google".into(), title: "Google DoH".into(), servers: vec!["dns.google".into()] },
        "doh-custom" => GoDnsDisplay { preset: "doh-custom".into(), title: "Свой DoH".into(), servers: normalize_doh_urls(custom_raw) },
        "custom" => GoDnsDisplay { preset: "custom".into(), title: "Свой DNS".into(), servers: normalize_ipv4_servers(custom_raw) },
        "operator" => GoDnsDisplay { preset: "operator".into(), title: "Операторский DNS".into(), servers: Vec::new() },
        _ => GoDnsDisplay { preset: "yandex".into(), title: "Яндекс DNS".into(), servers: vec!["77.88.8.8".into(), "77.88.8.1".into()] },
    }
}

fn dns_display_from_arg(arg: &str) -> GoDnsDisplay {
    let trimmed = arg.trim();
    if trimmed.to_ascii_lowercase().starts_with("custom:") {
        let raw = trimmed.strip_prefix("custom:")
            .or_else(|| trimmed.strip_prefix("CUSTOM:"))
            .unwrap_or(trimmed);
        dns_display("custom", raw)
    } else if trimmed.to_ascii_lowercase().starts_with("doh:") {
        let raw = trimmed.strip_prefix("doh:")
            .or_else(|| trimmed.strip_prefix("DOH:"))
            .unwrap_or(trimmed);
        dns_display("doh-custom", raw)
    } else {
        dns_display(trimmed, "")
    }
}

fn is_doh_preset(preset: &str) -> bool {
    normalize_preset(preset).starts_with("doh")
}

fn doh_endpoint(target: &str) -> String {
    let trimmed = target.trim();
    if trimmed.to_ascii_lowercase().starts_with("https://") {
        trimmed.to_owned()
    } else {
        format!("https://{trimmed}/dns-query")
    }
}

fn doh_host_header(endpoint: &str) -> Option<&'static str> {
    let host = Url::parse(endpoint).ok()?.host_str()?.to_owned();
    match host.as_str() {
        "1.1.1.1" | "1.0.0.1" => Some("cloudflare-dns.com"),
        "8.8.8.8" | "8.8.4.4" => Some("dns.google"),
        "77.88.8.8" | "77.88.8.1" => Some("common.dot.dns.yandex.net"),
        _ => None,
    }
}

fn build_dns_query(tx_id: u16, hostname: &str) -> Vec<u8> {
    let labels: Vec<&str> = hostname.trim_end_matches('.').split('.').collect();
    let qname_size: usize = labels.iter().map(|label| 1 + label.len()).sum::<usize>() + 1;
    let mut packet = vec![0u8; 12 + qname_size + 4];
    packet[0..2].copy_from_slice(&tx_id.to_be_bytes());
    packet[2] = 0x01;
    packet[5] = 0x01;
    let mut offset = 12;
    for label in labels {
        packet[offset] = label.len() as u8;
        offset += 1;
        packet[offset..offset + label.len()].copy_from_slice(label.as_bytes());
        offset += label.len();
    }
    packet[offset] = 0;
    offset += 1;
    packet[offset..offset + 2].copy_from_slice(&1u16.to_be_bytes());
    offset += 2;
    packet[offset..offset + 2].copy_from_slice(&1u16.to_be_bytes());
    packet
}

fn validate_dns_response(data: &[u8], tx_id: u16) -> bool {
    if data.len() < 12 || u16::from_be_bytes([data[0], data[1]]) != tx_id { return false; }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    if flags & 0x8000 == 0 { return false; }
    matches!(flags & 0x000f, 0 | 3)
}

async fn resolve_server(server: &str) -> Option<SocketAddr> {
    if let Ok(ip) = server.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, DNS_PORT));
    }
    lookup_host((server, DNS_PORT)).await.ok()?.next()
}

async fn probe_dns_server(server: &str, timeout_ms: u64) -> bool {
    let tx_id: u16 = rand::thread_rng().r#gen();
    let query = build_dns_query(tx_id, PROBE_HOST);
    let Some(address) = resolve_server(server).await else { return false; };
    let bind = if address.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let Ok(socket) = UdpSocket::bind(bind).await else { return false; };
    if socket.send_to(&query, address).await.is_err() { return false; }
    let mut buffer = [0u8; 512];
    let received = timeout(Duration::from_millis(timeout_ms.clamp(500, 5000)), socket.recv_from(&mut buffer)).await;
    match received {
        Ok(Ok((length, _))) => validate_dns_response(&buffer[..length], tx_id),
        _ => false,
    }
}

async fn probe_doh_endpoint(endpoint: &str, timeout_ms: u64) -> bool {
    let tx_id: u16 = rand::thread_rng().r#gen();
    let query = build_dns_query(tx_id, PROBE_HOST);
    let timeout_ms = timeout_ms.clamp(500, 5000);
    let Ok(client) = wreq::Client::builder()
        .connect_timeout(Duration::from_millis(timeout_ms))
        .read_timeout(Duration::from_millis(timeout_ms))
        .timeout(Duration::from_millis(timeout_ms + 500))
        .build() else { return false; };
    let mut request = client.post(endpoint)
        .header("Accept", DNS_MESSAGE_TYPE)
        .header("Content-Type", DNS_MESSAGE_TYPE)
        .body(query);
    if let Some(host) = doh_host_header(endpoint) {
        request = request.header("Host", host);
    }
    let Ok(response) = request.send().await else { return false; };
    if !response.status().is_success() { return false; }
    let Ok(data) = response.bytes().await else { return false; };
    validate_dns_response(&data, tx_id)
}

async fn check_targets(title: String, targets: Vec<String>, timeout_ms: u64, is_doh: bool) -> GoDnsProbeResult {
    if targets.is_empty() {
        return GoDnsProbeResult { reachable: false, title, ok_hosts: Vec::new(), failed_hosts: Vec::new(), detail: "нет адресов".into() };
    }
    let mut tasks = JoinSet::new();
    for (index, target) in targets.into_iter().enumerate() {
        tasks.spawn(async move {
            let ok = if is_doh {
                probe_doh_endpoint(&doh_endpoint(&target), timeout_ms).await
            } else {
                probe_dns_server(&target, timeout_ms).await
            };
            (index, target, ok)
        });
    }
    let mut checks = Vec::new();
    while let Some(result) = tasks.join_next().await {
        if let Ok(check) = result { checks.push(check); }
    }
    checks.sort_by_key(|(index, _, _)| *index);
    let ok_hosts: Vec<String> = checks.iter().filter(|(_, _, ok)| *ok).map(|(_, host, _)| host.clone()).collect();
    let failed_hosts: Vec<String> = checks.iter().filter(|(_, _, ok)| !*ok).map(|(_, host, _)| host.clone()).collect();
    GoDnsProbeResult {
        reachable: !ok_hosts.is_empty(),
        title,
        ok_hosts,
        failed_hosts,
        detail: if is_doh { format!("DoH {PROBE_HOST}") } else { format!("UDP DNS {PROBE_HOST}") },
    }
}

pub async fn check_servers(title: &str, servers: &[String], timeout_ms: u64) -> GoDnsProbeResult {
    if servers.is_empty() {
        return GoDnsProbeResult { reachable: false, title: title.into(), ok_hosts: Vec::new(), failed_hosts: Vec::new(), detail: "сеть не сообщила адреса DNS".into() };
    }
    let mut tasks = JoinSet::new();
    for (index, server) in servers.iter().cloned().enumerate() {
        tasks.spawn(async move { let ok = probe_dns_server(&server, timeout_ms).await; (index, server, ok) });
    }
    let mut checks = Vec::new();
    while let Some(result) = tasks.join_next().await {
        if let Ok(check) = result { checks.push(check); }
    }
    checks.sort_by_key(|(index, _, _)| *index);
    let ok_hosts: Vec<String> = checks.iter().filter(|(_, _, ok)| *ok).map(|(_, host, _)| host.clone()).collect();
    let failed_hosts: Vec<String> = checks.iter().filter(|(_, _, ok)| !*ok).map(|(_, host, _)| host.clone()).collect();
    GoDnsProbeResult {
        reachable: checks.iter().any(|(_, _, ok)| *ok),
        title: title.into(),
        ok_hosts,
        failed_hosts,
        detail: format!("UDP DNS {PROBE_HOST}"),
    }
}

pub async fn check(go_dns_arg: &str, timeout_ms: u64, network_dns: &[String]) -> GoDnsProbeResult {
    if go_dns_arg.trim().eq_ignore_ascii_case("operator") {
        return check_servers("Операторский DNS", network_dns, timeout_ms).await;
    }
    let display = dns_display_from_arg(go_dns_arg);
    let targets = if !display.servers.is_empty() {
        display.servers
    } else if is_doh_preset(&display.preset) {
        dns_display("doh-yandex", "").servers
    } else {
        dns_display("yandex", "").servers
    };
    let is_doh = is_doh_preset(&display.preset) || go_dns_arg.trim().to_ascii_lowercase().starts_with("doh:");
    check_targets(display.title, targets, timeout_ms, is_doh).await
}

pub async fn check_preset(
    preset: &str,
    custom_raw: &str,
    doh_custom_raw: &str,
    timeout_ms: u64,
    network_dns: &[String],
) -> GoDnsProbeResult {
    let normalized = normalize_preset(preset);
    let argument = match normalized.as_str() {
        "custom" => {
            let servers = normalize_ipv4_servers(custom_raw);
            if servers.is_empty() { "yandex".to_owned() } else { format!("custom:{}", servers.join(",")) }
        }
        "doh-custom" => {
            let urls = normalize_doh_urls(doh_custom_raw);
            if urls.is_empty() { "doh-yandex".to_owned() } else { format!("doh:{}", urls.join(",")) }
        }
        _ => normalized,
    };
    check(&argument, timeout_ms, network_dns).await
}

#[cfg(test)]
mod settings_store_argument_parity_tests {
    use super::*;

    #[test]
    fn mixed_case_custom_prefix_is_not_removed_by_android_remove_prefix_sequence() {
        let display = dns_display_from_arg("Custom:1.1.1.1");
        assert_eq!(display.servers, Vec::<String>::new());
    }

    #[test]
    fn mixed_case_doh_prefix_is_not_removed_by_android_remove_prefix_sequence() {
        let display = dns_display_from_arg("Doh:https://dns.google");
        assert!(display.servers.is_empty());
    }
}
