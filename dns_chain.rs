use crate::doh::{
    doh_endpoint_label, doh_host_header, frame_dns_for_tcp, go_dns_is_doh,
    go_dns_label, go_dns_servers_for_arg, go_dns_servers_for_preset,
    go_doh_endpoints_for_arg,
};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, Mutex, OnceLock};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

pub const DNS_UDP_TIMEOUT: Duration = Duration::from_millis(1500);
pub const DNS_TCP_TIMEOUT: Duration = Duration::from_millis(2500);
pub const DNS_DOH_TIMEOUT: Duration = Duration::from_secs(4);
pub const DNS_FAIL_COOLDOWN: Duration = Duration::from_secs(30);

#[derive(Clone, Debug)]
pub struct DnsUpstream {
    pub kind: String,
    pub addr: String,
    pub network: bool,
    pub backup: bool,
}

impl DnsUpstream {
    pub fn label(&self) -> String {
        if self.kind == "doh" { doh_endpoint_label(&self.addr) } else { self.addr.clone() }
    }
}

struct ChainState {
    failed_until: Vec<Option<Instant>>,
    announced: Vec<bool>,
}

pub struct DnsChain {
    pub label: String,
    pub upstreams: Vec<DnsUpstream>,
    state: Mutex<ChainState>,
}

impl DnsChain {
    pub fn new(label: impl Into<String>, upstreams: Vec<DnsUpstream>) -> Self {
        let n = upstreams.len();
        Self { label: label.into(), upstreams, state: Mutex::new(ChainState {
            failed_until: vec![None; n], announced: vec![false; n],
        }) }
    }

    pub fn order(&self, now: Instant) -> Vec<usize> {
        let state = self.state.lock().unwrap();
        let mut alive = Vec::new();
        let mut cooling = Vec::new();
        for i in 0..self.upstreams.len() {
            if state.failed_until[i].is_some_and(|until| now < until) {
                cooling.push(i);
            } else {
                alive.push(i);
            }
        }
        alive.extend(cooling);
        alive
    }

    fn mark_failed(&self, i: usize, err: &str) {
        let mut state = self.state.lock().unwrap();
        let first = state.failed_until[i].is_none_or(|until| Instant::now() >= until);
        state.failed_until[i] = Some(Instant::now() + DNS_FAIL_COOLDOWN);
        state.announced[i] = false;
        drop(state);
        if first { eprintln!("[DNS] {} не отвечает ({}) — пробуем следующий", self.upstreams[i].label(), short_dns_err(err)); }
    }

    fn mark_ok(&self, i: usize) {
        let mut state = self.state.lock().unwrap();
        state.failed_until[i] = None;
        let upstream = &self.upstreams[i];
        let announce = upstream.backup && !state.announced[i];
        state.announced[i] = true;
        let network = upstream.network;
        let label = upstream.label();
        drop(state);
        if announce {
            let via = if network { "DNS сети" } else { "Яндекс" };
            eprintln!("[DNS] Выбранный DNS не отвечает — запросы идут через {} ({})", via, label);
        }
    }

    pub fn resolve(&self, cancellation: &CancellationToken, query: &[u8]) -> io::Result<Vec<u8>> {
        if self.upstreams.is_empty() {
            return Err(io::Error::new(io::ErrorKind::Other, "dns: нет серверов"));
        }
        let mut last_error = None;
        for i in self.order(Instant::now()) {
            if cancellation.is_cancelled() {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "context canceled"));
            }
            let result = exchange(&self.upstreams[i], cancellation, query).and_then(|reply| {
                validate_dns_reply(query, &reply)?;
                Ok(reply)
            });
            match result {
                Ok(reply) => { self.mark_ok(i); return Ok(reply); }
                Err(err) => { self.mark_failed(i, &err.to_string()); last_error = Some(err); }
            }
        }
        Err(io::Error::new(io::ErrorKind::Other,
            format!("dns: ни один сервер не ответил: {}", last_error.map(|e| e.to_string()).unwrap_or_default())))
    }
}

pub fn validate_dns_reply(query: &[u8], reply: &[u8]) -> io::Result<()> {
    if reply.len() < 12 || query.len() < 2 { return Err(io::Error::new(io::ErrorKind::InvalidData, "короткий ответ")); }
    if reply[0] != query[0] || reply[1] != query[1] { return Err(io::Error::new(io::ErrorKind::InvalidData, "чужой ответ")); }
    if reply[2] & 0x80 == 0 { return Err(io::Error::new(io::ErrorKind::InvalidData, "не ответ")); }
    match reply[3] & 0x0f {
        2 => Err(io::Error::new(io::ErrorKind::InvalidData, "SERVFAIL")),
        5 => Err(io::Error::new(io::ErrorKind::InvalidData, "REFUSED")),
        _ => Ok(()),
    }
}

fn resolve_socket(addr: &str, cancellation: &CancellationToken) -> io::Result<SocketAddr> {
    if let Ok(address) = addr.parse::<SocketAddr>() {
        return Ok(address);
    }
    let (host, port) = addr.rsplit_once(':')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid socket address"))?;
    let host = host.strip_prefix('[').and_then(|value| value.strip_suffix(']')).unwrap_or(host);
    let port = port.parse::<u16>()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    resolve_host(cancellation, host)?
        .into_iter()
        .next()
        .map(|address| SocketAddr::new(address, port))
        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no address resolved"))
}

fn udp_exchange(addr: &str, cancellation: &CancellationToken, query: &[u8]) -> io::Result<Vec<u8>> {
    if cancellation.is_cancelled() { return Err(io::Error::new(io::ErrorKind::Interrupted, "context canceled")); }
    let target = resolve_socket(addr, cancellation)?;
    if cancellation.is_cancelled() { return Err(io::Error::new(io::ErrorKind::Interrupted, "context canceled")); }
    let bind = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = UdpSocket::bind(bind)?;
    socket.connect(target)?;
    socket.set_read_timeout(Some(DNS_UDP_TIMEOUT))?;
    socket.set_write_timeout(Some(DNS_UDP_TIMEOUT))?;
    socket.send(query)?;
    let deadline = Instant::now() + DNS_UDP_TIMEOUT;
    let mut buffer = [0u8; 4096];
    loop {
        let n = socket.recv(&mut buffer)?;
        if n >= 2 && buffer[0] == query[0] && buffer[1] == query[1] { return Ok(buffer[..n].to_vec()); }
        if Instant::now() >= deadline { return Err(io::Error::new(io::ErrorKind::TimedOut, "DNS UDP timeout")); }
    }
}

fn tcp_connect_cancellable(target: SocketAddr, cancellation: &CancellationToken) -> io::Result<TcpStream> {
    let cancellation = cancellation.clone();
    std::thread::Builder::new()
        .name("dns-tcp-connect".to_owned())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()
                .map_err(|error| io::Error::new(io::ErrorKind::Other, error.to_string()))?;
            runtime.block_on(async move {
                tokio::select! {
                    _ = cancellation.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "context canceled")),
                    result = tokio::time::timeout(DNS_TCP_TIMEOUT, tokio::net::TcpStream::connect(target)) => {
                        let stream = result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS TCP connect timeout"))??;
                        stream.into_std()
                    }
                }
            })
        })
        .map_err(|error| io::Error::new(io::ErrorKind::Other, error.to_string()))?
        .join()
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "DNS TCP connect worker panicked"))?
}

fn tcp_exchange(addr: &str, cancellation: &CancellationToken, query: &[u8]) -> io::Result<Vec<u8>> {
    if cancellation.is_cancelled() { return Err(io::Error::new(io::ErrorKind::Interrupted, "context canceled")); }
    let target = resolve_socket(addr, cancellation)?;
    if cancellation.is_cancelled() { return Err(io::Error::new(io::ErrorKind::Interrupted, "context canceled")); }
    let mut stream = tcp_connect_cancellable(target, cancellation)?;
    stream.set_read_timeout(Some(DNS_TCP_TIMEOUT))?;
    stream.set_write_timeout(Some(DNS_TCP_TIMEOUT))?;
    stream.write_all(&frame_dns_for_tcp(query))?;
    let mut length = [0u8; 2];
    stream.read_exact(&mut length)?;
    let mut response = vec![0u8; u16::from_be_bytes(length) as usize];
    stream.read_exact(&mut response)?;
    Ok(response)
}

fn exchange(upstream: &DnsUpstream, cancellation: &CancellationToken, query: &[u8]) -> io::Result<Vec<u8>> {
    if cancellation.is_cancelled() { return Err(io::Error::new(io::ErrorKind::Interrupted, "context canceled")); }
    if upstream.kind == "doh" { return doh_exchange(&upstream.addr, cancellation, query); }
    let reply = udp_exchange(&upstream.addr, cancellation, query)?;
    if reply.len() > 2 && reply[2] & 0x02 != 0 { return tcp_exchange(&upstream.addr, cancellation, query); }
    Ok(reply)
}

fn doh_exchange(endpoint: &str, cancellation: &CancellationToken, query: &[u8]) -> io::Result<Vec<u8>> {
    let endpoint = endpoint.to_owned();
    let query = query.to_vec();
    let cancellation = cancellation.clone();
    std::thread::Builder::new()
        .name("dns-doh".to_owned())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
            runtime.block_on(async move {
                let mut request_url = url::Url::parse(&endpoint)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
                let mut builder = wreq::Client::builder()
                    .timeout(DNS_DOH_TIMEOUT)
                    .no_proxy();
                if let Some(host) = request_url.host_str().map(str::to_owned) {
                    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                        let sni = doh_host_header(&format!("https://{}/", ip));
                        if !sni.is_empty() {
                            let port = request_url.port_or_known_default().unwrap_or(443);
                            builder = builder.resolve(
                                sni.clone(),
                                SocketAddr::new(ip, port),
                            );
                            request_url.set_host(Some(&sni))
                                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
                        }
                    }
                }
                let client = builder.build()
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
                let request = client.post(request_url.as_str())
                    .header("Accept", "application/dns-message")
                    .header("Content-Type", "application/dns-message")
                    .body(query);
                tokio::select! {
                    _ = cancellation.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "context canceled")),
                    result = async {
                        let response = request.send().await.map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
                        if !response.status().is_success() {
                            return Err(io::Error::new(io::ErrorKind::Other, format!("HTTP {}", response.status().as_u16())));
                        }
                        response.bytes().await.map(|b| b.to_vec()).map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))
                    } => result,
                }
            })
        })
        .map_err(|error| io::Error::new(io::ErrorKind::Other, error.to_string()))?
        .join()
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "DoH worker panicked"))?
}

pub fn short_dns_err(error: &str) -> String {
    if error.to_ascii_lowercase().contains("timed out") || error.to_ascii_lowercase().contains("timeout") { return "таймаут".into(); }
    if error.len() > 80 { format!("{}…", &error[..80]) } else { error.to_owned() }
}

pub fn parse_dns_fallback(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() { continue; }
        let addr = if let Ok(ip) = part.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
            let link_local = match ip {
                std::net::IpAddr::V4(ipv4) => ipv4.is_link_local(),
                std::net::IpAddr::V6(ipv6) => ipv6.segments()[0] & 0xffc0 == 0xfe80,
            };
            if ip.is_loopback() || ip.is_unspecified() || link_local { continue; }
            SocketAddr::new(ip, 53).to_string()
        } else {
            if !go_split_host_port_succeeds(part) { continue; }
            part.to_owned()
        };
        if !out.contains(&addr) { out.push(addr); }
    }
    out
}

fn go_split_host_port_succeeds(address: &str) -> bool {
    if let Some(bracketed) = address.strip_prefix('[') {
        return bracketed.rfind(']').is_some_and(|end| {
            bracketed[end + 1..].starts_with(':')
        });
    }
    let Some((host, _port)) = address.rsplit_once(':') else {
        return false;
    };
    !host.contains(':')
}

pub fn build_dns_upstreams(argument: &str, network: &[String]) -> Vec<DnsUpstream> {
    let mut upstreams = Vec::new();
    let mut add = |kind: &str, addrs: Vec<String>, is_network: bool, backup: bool| {
        for addr in addrs { upstreams.push(DnsUpstream { kind: kind.into(), addr, network: is_network, backup }); }
    };
    let argument = argument.trim();
    if argument.eq_ignore_ascii_case("operator") {
        add("udp", network.to_vec(), true, false);
        add("udp", go_dns_servers_for_preset("yandex"), false, !network.is_empty());
        return upstreams;
    }
    if go_dns_is_doh(argument) {
        add("doh", go_doh_endpoints_for_arg(argument), false, false);
    } else {
        add("udp", go_dns_servers_for_arg(argument), false, false);
    }
    add("udp", network.to_vec(), true, true);
    upstreams
}

pub fn setup_global_resolver(argument: &str, network_dns: &[String]) -> Arc<DnsChain> {
    let upstreams = build_dns_upstreams(argument, network_dns);
    let label = go_dns_label(argument);
    let mut primary = Vec::new();
    let mut fallback = Vec::new();
    let mut network = Vec::new();
    for upstream in &upstreams {
        if upstream.backup { fallback.push(upstream.label()); } else { primary.push(upstream.label()); }
        if upstream.network { network.push(upstream.label()); }
    }
    if argument.trim().eq_ignore_ascii_case("operator") {
        eprintln!("[КЛИЕНТ] DNS для VK: операторский — DNS сети ({}), запасной — Яндекс", if network.is_empty() { "нет данных о DNS сети".into() } else { network.join(", ") });
    } else if !fallback.is_empty() {
        eprintln!("[КЛИЕНТ] DNS для VK: {} ({}), запасной — DNS сети ({})", label, primary.join(", "), fallback.join(", "));
    } else {
        eprintln!("[КЛИЕНТ] DNS для VK: {} ({})", label, primary.join(", "));
    }
    let chain = Arc::new(DnsChain::new(label, upstreams));
    let _ = GLOBAL_DNS_CHAIN.set(Arc::clone(&chain));
    chain
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_parsing_filters_and_deduplicates() {
        assert_eq!(
            parse_dns_fallback(" 10.0.0.1, 2a00:1fa0::1,127.0.0.1, fe80::1, 10.0.0.1, [2a00::2]:53, 8.8.8.8:5353, junk"),
            vec![
                "10.0.0.1:53",
                "[2a00:1fa0::1]:53",
                "[2a00::2]:53",
                "8.8.8.8:5353",
            ]
        );
    }

    #[test]
    fn upstream_order_matches_all_source_presets() {
        let network = vec!["10.0.0.1:53".to_owned()];

        let upstreams = build_dns_upstreams("operator", &network);
        assert!(upstreams.len() >= 2);
        assert_eq!(upstreams[0].addr, "10.0.0.1:53");
        assert!(upstreams[0].network);
        assert!(!upstreams[0].backup);
        assert!(upstreams[1].backup);

        let upstreams = build_dns_upstreams("operator", &[]);
        assert!(!upstreams.is_empty());
        assert!(!upstreams[0].backup);

        let upstreams = build_dns_upstreams("cloudflare", &network);
        assert_eq!(upstreams[0].addr, "1.1.1.1:53");
        assert!(!upstreams[0].backup);
        let last = upstreams.last().unwrap();
        assert!(last.backup && last.network);
        assert_eq!(last.addr, "10.0.0.1:53");

        let upstreams = build_dns_upstreams("doh-yandex", &network);
        assert_eq!(upstreams[0].kind, "doh");
        let last = upstreams.last().unwrap();
        assert_eq!(last.kind, "udp");
        assert!(last.backup);

        let upstreams = build_dns_upstreams("yandex", &[]);
        assert_eq!(upstreams.len(), 2);
    }

    #[test]
    fn reply_validation_rejects_another_query_and_accepts_nxdomain() {
        let query = [0xAB, 0xCD, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        let mut reply = query;
        reply[2] = 0x81;

        assert!(validate_dns_reply(&query, &reply).is_ok());

        let mut wrong_id = reply;
        wrong_id[1] ^= 0xFF;
        assert!(validate_dns_reply(&query, &wrong_id).is_err());

        let mut nxdomain = reply;
        nxdomain[3] = 0x83;
        assert!(validate_dns_reply(&query, &nxdomain).is_ok());
    }
}

static GLOBAL_DNS_CHAIN: OnceLock<Arc<DnsChain>> = OnceLock::new();
static DNS_QUERY_ID: AtomicU16 = AtomicU16::new(1);

pub fn global_resolver() -> Option<Arc<DnsChain>> {
    GLOBAL_DNS_CHAIN.get().cloned()
}

fn build_dns_query(host: &str, query_type: u16) -> io::Result<Vec<u8>> {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty DNS host"));
    }
    let mut query = Vec::with_capacity(host.len() + 18);
    query.extend_from_slice(&DNS_QUERY_ID.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS label"));
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&query_type.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    Ok(query)
}

fn skip_dns_name(packet: &[u8], offset: usize) -> io::Result<usize> {
    let mut position = offset;
    loop {
        let length = *packet.get(position)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated DNS name"))?;
        if length & 0xc0 == 0xc0 {
            if packet.get(position + 1).is_none() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated DNS pointer"));
            }
            return Ok(position + 2);
        }
        if length & 0xc0 != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid DNS label"));
        }
        position += 1;
        if length == 0 {
            return Ok(position);
        }
        position = position.checked_add(length as usize)
            .filter(|end| *end <= packet.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated DNS label"))?;
    }
}

fn parse_dns_addresses(packet: &[u8], query_type: u16) -> io::Result<Vec<std::net::IpAddr>> {
    if packet.len() < 12 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "short DNS response"));
    }
    let questions = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let answers = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut position = 12usize;
    for _ in 0..questions {
        position = skip_dns_name(packet, position)?;
        position = position.checked_add(4)
            .filter(|end| *end <= packet.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated DNS question"))?;
    }

    let mut addresses = Vec::new();
    for _ in 0..answers {
        position = skip_dns_name(packet, position)?;
        if position + 10 > packet.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated DNS answer"));
        }
        let record_type = u16::from_be_bytes([packet[position], packet[position + 1]]);
        let class = u16::from_be_bytes([packet[position + 2], packet[position + 3]]);
        let data_length = u16::from_be_bytes([packet[position + 8], packet[position + 9]]) as usize;
        position += 10;
        let end = position.checked_add(data_length)
            .filter(|end| *end <= packet.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated DNS record data"))?;
        if class == 1 && record_type == query_type {
            match (record_type, data_length) {
                (1, 4) => addresses.push(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    packet[position], packet[position + 1], packet[position + 2], packet[position + 3],
                ))),
                (28, 16) => {
                    let bytes: [u8; 16] = packet[position..end].try_into().unwrap();
                    addresses.push(std::net::IpAddr::V6(std::net::Ipv6Addr::from(bytes)));
                }
                _ => {}
            }
        }
        position = end;
    }
    Ok(addresses)
}

pub fn resolve_host_with_chain(chain: &DnsChain, cancellation: &CancellationToken, host: &str) -> io::Result<Vec<std::net::IpAddr>> {
    if let Ok(address) = host.parse::<std::net::IpAddr>() {
        return Ok(vec![address]);
    }
    let mut addresses = Vec::new();
    let mut last_error = None;
    for query_type in [1u16, 28u16] {
        let query = build_dns_query(host, query_type)?;
        match chain.resolve(cancellation, &query).and_then(|response| parse_dns_addresses(&response, query_type)) {
            Ok(found) => {
                for address in found {
                    if !addresses.contains(&address) {
                        addresses.push(address);
                    }
                }
            }
            Err(error) => last_error = Some(error),
        }
    }
    if addresses.is_empty() {
        return Err(last_error.unwrap_or_else(|| io::Error::new(
            io::ErrorKind::AddrNotAvailable, format!("DNS returned no addresses for {host}"),
        )));
    }
    Ok(addresses)
}

pub fn resolve_host(cancellation: &CancellationToken, host: &str) -> io::Result<Vec<std::net::IpAddr>> {
    if cancellation.is_cancelled() { return Err(io::Error::new(io::ErrorKind::Interrupted, "context canceled")); }
    if let Some(chain) = global_resolver() {
        return resolve_host_with_chain(&chain, cancellation, host);
    }
    if let Ok(address) = host.parse::<std::net::IpAddr>() {
        return Ok(vec![address]);
    }
    (host, 0).to_socket_addrs().map(|addresses| {
        let mut result = Vec::new();
        for address in addresses {
            if !result.contains(&address.ip()) {
                result.push(address.ip());
            }
        }
        result
    })
}

pub fn resolve_host_port(cancellation: &CancellationToken, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    resolve_host(cancellation, host).map(|addresses| addresses.into_iter()
        .map(|address| SocketAddr::new(address, port))
        .collect())
}

pub fn configure_wreq_builder(
    mut builder: wreq::ClientBuilder,
    hosts: &[&'static str],
    cancellation: &CancellationToken,
) -> wreq::ClientBuilder {
    for host in hosts {
        if cancellation.is_cancelled() { break; }
        if let Ok(addresses) = resolve_host_port(cancellation, host, 0) {
            if let Some(address) = addresses.into_iter().next() {
                builder = builder.resolve(*host, address);
            }
        }
    }
    builder
}


#[cfg(test)]
mod chain_exchange_tests {
    use super::*;
    use std::net::UdpSocket;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread::JoinHandle;

    struct FakeDns {
        address: String,
        count: Arc<AtomicUsize>,
        stopped: Arc<AtomicBool>,
        thread: Option<JoinHandle<()>>,
    }

    impl FakeDns {
        fn start(mode: &'static str, address: [u8; 4]) -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
            let local = socket.local_addr().unwrap().to_string();
            let count = Arc::new(AtomicUsize::new(0));
            let stopped = Arc::new(AtomicBool::new(false));
            let thread_count = Arc::clone(&count);
            let thread_stopped = Arc::clone(&stopped);
            let thread = std::thread::spawn(move || {
                let mut buffer = [0u8; 1500];
                while !thread_stopped.load(Ordering::SeqCst) {
                    let (size, peer) = match socket.recv_from(&mut buffer) {
                        Ok(value) => value,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock
                            || error.kind() == io::ErrorKind::TimedOut => continue,
                        Err(_) => return,
                    };
                    thread_count.fetch_add(1, Ordering::SeqCst);
                    if mode == "silent" || size < 12 {
                        continue;
                    }
                    let query = &buffer[..size];
                    let mut end = 12;
                    while end < query.len() && query[end] != 0 {
                        end += usize::from(query[end]) + 1;
                    }
                    let question_end = (end + 5).min(query.len());
                    let mut reply = query[..question_end].to_vec();
                    reply[2] = 0x81;
                    if mode == "refused" {
                        reply[3] = 0x05;
                        reply[6..8].copy_from_slice(&0u16.to_be_bytes());
                    } else {
                        reply[3] = 0x80;
                        let query_type = u16::from_be_bytes([
                            query[question_end - 4],
                            query[question_end - 3],
                        ]);
                        if query_type == 1 {
                            reply[6..8].copy_from_slice(&1u16.to_be_bytes());
                            reply.extend_from_slice(&[
                                0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4,
                                address[0], address[1], address[2], address[3],
                            ]);
                        } else {
                            reply[6..8].copy_from_slice(&0u16.to_be_bytes());
                        }
                    }
                    let _ = socket.send_to(&reply, peer);
                }
            });
            Self { address: local, count, stopped, thread: Some(thread) }
        }
    }

    impl Drop for FakeDns {
        fn drop(&mut self) {
            self.stopped.store(true, Ordering::SeqCst);
            if let Ok(socket) = UdpSocket::bind("127.0.0.1:0") {
                let _ = socket.send_to(&[0], &self.address);
            }
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    fn test_chain(primary: &FakeDns, fallback: &FakeDns) -> DnsChain {
        DnsChain::new(
            "test",
            vec![
                DnsUpstream {
                    kind: "udp".to_owned(),
                    addr: primary.address.clone(),
                    network: false,
                    backup: false,
                },
                DnsUpstream {
                    kind: "udp".to_owned(),
                    addr: fallback.address.clone(),
                    network: true,
                    backup: true,
                },
            ],
        )
    }

    fn query() -> Vec<u8> {
        build_dns_query("login.vk.ru", 1).unwrap()
    }

    fn response_ip(reply: &[u8]) -> std::net::IpAddr {
        parse_dns_addresses(reply, 1).unwrap()[0]
    }

    #[test]
    fn primary_dns_is_used_before_network_fallback() {
        let primary = FakeDns::start("answer", [1, 1, 1, 1]);
        let fallback = FakeDns::start("answer", [2, 2, 2, 2]);
        let chain = test_chain(&primary, &fallback);
        let cancellation = CancellationToken::new();
        let reply = chain.resolve(&cancellation, &query()).unwrap();
        assert_eq!(response_ip(&reply), "1.1.1.1".parse::<std::net::IpAddr>().unwrap());
        assert_eq!(fallback.count.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn silent_primary_falls_back_and_enters_cooldown() {
        let primary = FakeDns::start("silent", [0, 0, 0, 0]);
        let fallback = FakeDns::start("answer", [2, 2, 2, 2]);
        let chain = test_chain(&primary, &fallback);
        let started = Instant::now();
        let cancellation = CancellationToken::new();
        let reply = chain.resolve(&cancellation, &query()).unwrap();
        assert_eq!(response_ip(&reply), "2.2.2.2".parse::<std::net::IpAddr>().unwrap());
        assert!(started.elapsed() <= DNS_UDP_TIMEOUT + Duration::from_secs(1));

        let cancellation = CancellationToken::new();
        let reply = chain.resolve(&cancellation, &query()).unwrap();
        assert_eq!(response_ip(&reply), "2.2.2.2".parse::<std::net::IpAddr>().unwrap());
        assert_eq!(primary.count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn refused_dns_response_uses_the_next_upstream() {
        let primary = FakeDns::start("refused", [0, 0, 0, 0]);
        let fallback = FakeDns::start("answer", [2, 2, 2, 2]);
        let chain = test_chain(&primary, &fallback);
        let cancellation = CancellationToken::new();
        let reply = chain.resolve(&cancellation, &query()).unwrap();
        assert_eq!(response_ip(&reply), "2.2.2.2".parse::<std::net::IpAddr>().unwrap());
    }

    #[test]
    fn resolution_fails_when_all_upstreams_are_silent() {
        let primary = FakeDns::start("silent", [0, 0, 0, 0]);
        let fallback = FakeDns::start("silent", [0, 0, 0, 0]);
        let chain = test_chain(&primary, &fallback);
        assert!(chain.resolve(&CancellationToken::new(), &query()).is_err());
    }

    #[test]
    fn host_resolver_uses_the_supplied_dns_chain() {
        let primary = FakeDns::start("silent", [0, 0, 0, 0]);
        let fallback = FakeDns::start("answer", [3, 3, 3, 3]);
        let chain = test_chain(&primary, &fallback);
        let addresses = resolve_host_with_chain(&chain, &CancellationToken::new(), "login.vk.ru").unwrap();
        assert!(addresses.contains(&"3.3.3.3".parse().unwrap()));
    }
}
