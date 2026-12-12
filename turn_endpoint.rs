use std::io;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

use crate::dispatcher::PacketConn;
use crate::turn_tcp_conn::StunConn;

pub const TURN_TRANSPORT_UDP: &str = "udp";
pub const TURN_TRANSPORT_TCP: &str = "tcp";
pub const DEFAULT_TURN_PORT: &str = "3478";

pub fn normalize_turn_transport(value: &str) -> &'static str {
    if value.trim().eq_ignore_ascii_case(TURN_TRANSPORT_TCP) {
        TURN_TRANSPORT_TCP
    } else {
        TURN_TRANSPORT_UDP
    }
}

pub fn turn_urls_to_addresses(urls: &[String]) -> Vec<String> {
    urls.iter().filter_map(|url| {
        let clean = url.trim().split('?').next().unwrap_or("");
        let address = clean.strip_prefix("turn:")
            .or_else(|| clean.strip_prefix("turns:"))
            .unwrap_or(clean);
        if address.is_empty() { None } else { Some(address.to_string()) }
    }).collect()
}

pub fn split_host_port_default(value: &str, default_port: &str) -> Result<(String, String), String> {
    let value = value.trim();
    if value.is_empty() { return Err("пустой адрес".into()); }
    if value.starts_with('[') {
        if let Some(end) = value.find(']') {
            let host = &value[1..end];
            if host.is_empty() { return Err(format!("пустой хост в {value:?}")); }
            let rest = &value[end+1..];
            if rest.is_empty() { return Ok((host.to_string(), default_port.to_string())); }
            if let Some(port) = rest.strip_prefix(':') {
                return Ok((host.to_string(), port.to_string()));
            }
        }
        let host = value.strip_prefix('[').unwrap_or(value);
        let host = host.strip_suffix(']').unwrap_or(host);
        if host.contains('[') || host.contains(']') {
            return Err(format!("некорректный адрес {value:?}"));
        }
        return Ok((host.to_string(), default_port.to_string()));
    }
    if let Some((host, port)) = value.rsplit_once(':') {
        if !host.contains(':') {
            if host.is_empty() { return Err(format!("пустой хост в {value:?}")); }
            return Ok((host.to_string(), port.to_string()));
        }
    }
    if value.contains('[') || value.contains(']') {
        return Err(format!("некорректный адрес {value:?}"));
    }
    // Match net.SplitHostPort: an unbracketed IPv6 literal is accepted as a host
    // only by the fallback path, with the supplied default port.
    Ok((value.to_string(), default_port.to_string()))
}

pub fn parse_turn_hosts(value: &str) -> Vec<String> {
    value.split(|c: char| matches!(c, ',' | ';' | ' ' | '\n' | '\t'))
        .filter(|part| !part.trim().is_empty())
        .map(|part| part.trim().to_string())
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TurnParams {
    pub port: String,
    pub hosts: Vec<String>,
    pub hashes: Vec<String>,
    pub wrap_key: Vec<u8>,
    pub obfs_mode: String,
    pub no_dtls: bool,
    pub raw_mode: bool,
    pub transport: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TurnTarget {
    pub addr: String,
    pub transport: &'static str,
}

fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub fn select_turn_target(tp: &TurnParams, entries: &[String], idx: isize) -> Result<TurnTarget, String> {
    if entries.is_empty() { return Err("нет TURN URL в учетных данных".into()); }
    let index = if idx < 0 { idx.wrapping_neg() } else { idx };
    let entry = &entries[(index % entries.len() as isize) as usize];
    let (mut host, mut port) = split_host_port_default(entry, DEFAULT_TURN_PORT)
        .map_err(|e| format!("разбор TURN URL {entry:?}: {e}"))?;
    if !tp.port.is_empty() { port = tp.port.clone(); }
    if !tp.hosts.is_empty() {
        let selected = &tp.hosts[(index % tp.hosts.len() as isize) as usize];
        let (h, p) = split_host_port_default(selected, "")
            .map_err(|e| format!("свой TURN-адрес: {e}"))?;
        host = h;
        if !p.is_empty() { port = p; }
    }
    Ok(TurnTarget { addr: join_host_port(&host, &port), transport: normalize_turn_transport(&tp.transport) })
}


fn resolve_turn_addresses(value: &str, cancellation: &CancellationToken) -> io::Result<Vec<SocketAddr>> {
    let (host, port) = split_host_port_default(value, DEFAULT_TURN_PORT)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let port = port.parse::<u16>()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let addresses = crate::dns_chain::resolve_host_port(cancellation, &host, port)?;
    if addresses.is_empty() {
        return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "TURN address did not resolve"));
    }
    Ok(addresses)
}

pub const TURN_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

pub struct ConnectedUdpPacketConn {
    socket: UdpSocket,
}

impl ConnectedUdpPacketConn {
    pub fn new(socket: UdpSocket) -> Self { Self { socket } }
}

impl PacketConn for ConnectedUdpPacketConn {
    fn recv_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.socket.recv_from(buffer)
    }

    fn send_to(&self, buffer: &[u8], _address: SocketAddr) -> io::Result<usize> {
        self.socket.send(buffer)
    }

    #[cfg(unix)]
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        std::os::fd::AsRawFd::as_raw_fd(&self.socket)
    }
}

/// Opens the control transport used by the TURN client. TCP carries STUN and
/// ChannelData frames through the Pion-compatible STUNConn adapter.
fn dial_turn_conn_resolved(
    target: &TurnTarget,
    address: SocketAddr,
    timeout: Duration,
) -> io::Result<Arc<dyn PacketConn>> {
    if target.transport == TURN_TRANSPORT_TCP {
        let stream = TcpStream::connect_timeout(&address, timeout)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_millis(100)))?;
        return Ok(Arc::new(StunConn::new(stream)));
    }
    let bind_addr = if address.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = UdpSocket::bind(bind_addr)?;
    socket.connect(address)?;
    let socket_ref = socket2::SockRef::from(&socket);
    let _ = socket_ref.set_recv_buffer_size(crate::listen::SOCKET_BUF_SIZE);
    let _ = socket_ref.set_send_buffer_size(crate::listen::SOCKET_BUF_SIZE);
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;
    Ok(Arc::new(ConnectedUdpPacketConn::new(socket)))
}

fn dial_turn_conn_resolved_addresses(
    target: &TurnTarget,
    addresses: &[SocketAddr],
    deadline: Instant,
) -> io::Result<(Arc<dyn PacketConn>, SocketAddr)> {
    let Some(first) = addresses.first().copied() else {
        return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "TURN address did not resolve"));
    };

    if target.transport != TURN_TRANSPORT_TCP {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "TURN dial deadline exceeded"));
        }
        return dial_turn_conn_resolved(target, first, remaining).map(|conn| (conn, first));
    }

    let mut last_error = None;
    for (index, address) in addresses.iter().copied().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(last_error.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "TURN dial deadline exceeded")
            }));
        }
        let attempts_left = (addresses.len() - index) as u32;
        let attempt_timeout = if attempts_left > 1 {
            remaining / attempts_left
        } else {
            remaining
        };
        match dial_turn_conn_resolved(target, address, attempt_timeout) {
            Ok(conn) => return Ok((conn, address)),
            Err(error) => last_error = Some(error),
        }
    }

    Err(last_error.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::AddrNotAvailable, "TURN address did not resolve")
    }))
}

pub fn dial_turn_conn(target: &TurnTarget, timeout: Duration) -> io::Result<Arc<dyn PacketConn>> {
    let cancellation = CancellationToken::new();
    let deadline = Instant::now() + timeout;
    let addresses = resolve_turn_addresses(&target.addr, &cancellation)?;
    dial_turn_conn_resolved_addresses(target, &addresses, deadline).map(|(conn, _)| conn)
}

pub fn dial_turn_conn_default(target: &TurnTarget) -> io::Result<Arc<dyn PacketConn>> {
    dial_turn_conn(target, TURN_DIAL_TIMEOUT)
}


/// Selects the same per-session TURN endpoint as RunSession, opens its
/// transport, starts STUN reception, and performs the authenticated Allocate.
pub fn connect_turn_client_for_peer(
    params: &TurnParams,
    credentials: &crate::creds_teams_store::TurnCredentials,
    session_index: isize,
    peer: SocketAddr,
) -> Result<Arc<crate::turn_client::TurnClient>, crate::turn_client::TurnError> {
    let target = select_turn_target(params, &credentials.server_addrs, session_index)
        .map_err(crate::turn_client::TurnError::Protocol)?;
    let cancellation = CancellationToken::new();
    let deadline = Instant::now() + TURN_DIAL_TIMEOUT;
    let addresses = resolve_turn_addresses(&target.addr, &cancellation)?;
    let (conn, server_addr) = dial_turn_conn_resolved_addresses(&target, &addresses, deadline)?;
    let mut config = crate::turn_client::TurnClientConfig::new(
        server_addr,
        credentials.username.clone(),
        credentials.password.clone(),
    );
    config.requested_address_family = Some(if peer.is_ipv4() { 1 } else { 2 });
    let client = crate::turn_client::TurnClient::new(conn, config);
    client.listen()?;
    Ok(client)
}

pub fn connect_turn_client_for_peer_with_timeout(
    params: &TurnParams,
    credentials: &crate::creds_teams_store::TurnCredentials,
    session_index: isize,
    peer: SocketAddr,
    cancellation: &CancellationToken,
    dial_timeout: Duration,
) -> Result<Arc<crate::turn_client::TurnClient>, crate::turn_client::TurnError> {
    let target = select_turn_target(params, &credentials.server_addrs, session_index)
        .map_err(crate::turn_client::TurnError::Protocol)?;
    let dial_cancellation = cancellation.child_token();
    let timer_cancellation = dial_cancellation.clone();
    let (finished_tx, finished_rx) = std::sync::mpsc::sync_channel(1);
    let timer = std::thread::spawn(move || {
        if finished_rx.recv_timeout(dial_timeout).is_err() {
            timer_cancellation.cancel();
        }
    });
    let deadline = Instant::now() + dial_timeout;
    let result = (|| {
        if cancellation.is_cancelled() {
            return Err(crate::turn_client::TurnError::Transaction("context canceled".into()));
        }
        let addresses = resolve_turn_addresses(&target.addr, &dial_cancellation)?;
        if dial_cancellation.is_cancelled() {
            return Err(crate::turn_client::TurnError::Io(io::Error::new(io::ErrorKind::TimedOut, "TURN dial deadline exceeded")));
        }
        let (conn, server_addr) = dial_turn_conn_resolved_addresses(&target, &addresses, deadline)?;
        if cancellation.is_cancelled() {
            return Err(crate::turn_client::TurnError::Transaction("context canceled".into()));
        }
        if dial_cancellation.is_cancelled() {
            return Err(crate::turn_client::TurnError::Io(io::Error::new(io::ErrorKind::TimedOut, "TURN dial deadline exceeded")));
        }
        let mut config = crate::turn_client::TurnClientConfig::new(
            server_addr,
            credentials.username.clone(),
            credentials.password.clone(),
        );
        config.requested_address_family = Some(if peer.is_ipv4() { 1 } else { 2 });
        let client = crate::turn_client::TurnClient::new(conn, config);
        client.listen()?;
        if cancellation.is_cancelled() || dial_cancellation.is_cancelled() {
            client.close();
            return Err(crate::turn_client::TurnError::Transaction("context canceled".into()));
        }
        Ok(client)
    })();
    let _ = finished_tx.send(());
    let _ = timer.join();
    result
}

pub fn allocate_turn_relay(
    params: &TurnParams,
    credentials: &crate::creds_teams_store::TurnCredentials,
    session_index: isize,
    peer: SocketAddr,
) -> Result<(Arc<crate::turn_client::TurnClient>, crate::turn_client::TurnRelay), crate::turn_client::TurnError> {
    let client = connect_turn_client_for_peer(params, credentials, session_index, peer)?;
    match client.allocate_udp() {
        Ok(relay) => Ok((client, relay)),
        Err(error) => {
            client.close();
            Err(error)
        }
    }
}

pub fn allocate_turn_relay_with_timeouts(
    params: &TurnParams,
    credentials: &crate::creds_teams_store::TurnCredentials,
    session_index: isize,
    peer: SocketAddr,
    cancellation: &CancellationToken,
    dial_timeout: Duration,
    allocate_timeout: Duration,
) -> Result<(Arc<crate::turn_client::TurnClient>, crate::turn_client::TurnRelay), crate::turn_client::TurnError> {
    let client = connect_turn_client_for_peer_with_timeout(
        params, credentials, session_index, peer, cancellation, dial_timeout,
    )?;
    match client.allocate_udp_with_timeout(cancellation, allocate_timeout) {
        Ok(relay) => Ok((client, relay)),
        Err(error) => {
            client.close();
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(transport: &str, port: &str, hosts: &[&str]) -> TurnParams {
        TurnParams {
            port: port.to_owned(),
            hosts: hosts.iter().map(|value| (*value).to_owned()).collect(),
            hashes: Vec::new(),
            wrap_key: Vec::new(),
            obfs_mode: "audio".to_owned(),
            no_dtls: false,
            raw_mode: false,
            transport: transport.to_owned(),
        }
    }

    #[test]
    fn turn_urls_to_addresses_matches_source() {
        let got = turn_urls_to_addresses(&[
            "turn:1.2.3.4:3478?transport=udp".into(),
            "turns:turn.example.com:443?transport=tcp".into(),
            "  ".into(),
            "5.6.7.8:3478".into(),
        ]);
        assert_eq!(got, vec!["1.2.3.4:3478", "turn.example.com:443", "5.6.7.8:3478"]);
    }

    #[test]
    fn split_host_port_matches_unmatched_open_bracket_fallback() {
        assert_eq!(
            split_host_port_default("[host", DEFAULT_TURN_PORT).unwrap(),
            ("host".to_owned(), DEFAULT_TURN_PORT.to_owned())
        );
    }

    #[test]
    fn parses_turn_hosts_and_empty_input() {
        assert_eq!(
            parse_turn_hosts(" 1.2.3.4, 5.6.7.8:3478;[2001:db8::1]:443\n9.9.9.9 "),
            vec!["1.2.3.4", "5.6.7.8:3478", "[2001:db8::1]:443", "9.9.9.9"]
        );
        assert!(parse_turn_hosts("").is_empty());
    }

    #[test]
    fn transport_normalization_matches_source_cases() {
        for (input, expected) in [
            ("", "udp"),
            ("udp", "udp"),
            ("TCP", "tcp"),
            (" tcp ", "tcp"),
            ("tls", "udp"),
            ("junk", "udp"),
        ] {
            assert_eq!(normalize_turn_transport(input), expected, "{input:?}");
        }
    }

    #[test]
    fn selects_turn_targets_with_source_precedence_and_rotation() {
        let vk = vec!["1.1.1.1:3478".to_owned(), "2.2.2.2:3478".to_owned()];
        let cases = [
            (params("udp", "", &[]), 1, "2.2.2.2:3478", "udp"),
            (params("tcp", "", &[]), 2, "1.1.1.1:3478", "tcp"),
            (params("", "", &["9.9.9.9", "8.8.8.8"]), 1, "8.8.8.8:3478", "udp"),
            (params("", "1000", &["9.9.9.9:19302"]), 0, "9.9.9.9:19302", "udp"),
            (params("", "1000", &[]), 0, "1.1.1.1:1000", "udp"),
            (params("tcp", "", &["[2001:db8::1]:443"]), 0, "[2001:db8::1]:443", "tcp"),
            (params("", "", &[]), 0, "1.1.1.1:3478", "udp"),
        ];

        for (tp, index, address, transport) in cases {
            assert_eq!(
                select_turn_target(&tp, &vk, index).unwrap(),
                TurnTarget { addr: address.to_owned(), transport },
                "index {index}"
            );
        }

        assert_eq!(
            select_turn_target(&params("", "", &[]), &["1.1.1.1".into()], 0).unwrap().addr,
            "1.1.1.1:3478"
        );
        assert!(select_turn_target(&params("", "", &[]), &[], 0).is_err());
    }
}
