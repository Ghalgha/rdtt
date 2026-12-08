use std::io;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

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
        let end = value.find(']').ok_or_else(|| format!("некорректный адрес {value:?}"))?;
        let host = &value[1..end];
        if host.is_empty() { return Err(format!("пустой хост в {value:?}")); }
        let rest = &value[end+1..];
        if rest.is_empty() { return Ok((host.to_string(), default_port.to_string())); }
        let port = rest.strip_prefix(':').ok_or_else(|| format!("некорректный адрес {value:?}"))?;
        if port.is_empty() { return Err(format!("некорректный адрес {value:?}")); }
        return Ok((host.to_string(), port.to_string()));
    }
    if let Some((host, port)) = value.rsplit_once(':') {
        if !host.contains(':') && !port.is_empty() {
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
    let index = idx.wrapping_abs() as usize;
    let entry = &entries[index % entries.len()];
    let (mut host, mut port) = split_host_port_default(entry, DEFAULT_TURN_PORT)
        .map_err(|e| format!("разбор TURN URL {entry:?}: {e}"))?;
    if !tp.port.is_empty() { port = tp.port.clone(); }
    if !tp.hosts.is_empty() {
        let selected = &tp.hosts[index % tp.hosts.len()];
        let (h, p) = split_host_port_default(selected, "")
            .map_err(|e| format!("свой TURN-адрес: {e}"))?;
        host = h;
        if !p.is_empty() { port = p; }
    }
    Ok(TurnTarget { addr: join_host_port(&host, &port), transport: normalize_turn_transport(&tp.transport) })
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
        use std::os::fd::AsRawFd;
        self.socket.as_raw_fd()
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
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;
    Ok(Arc::new(ConnectedUdpPacketConn::new(socket)))
}

pub fn dial_turn_conn(target: &TurnTarget, timeout: Duration) -> io::Result<Arc<dyn PacketConn>> {
    let address = target.addr.as_str().to_socket_addrs()?.next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "TURN address did not resolve"))?;
    dial_turn_conn_resolved(target, address, timeout)
}

pub fn dial_turn_conn_default(target: &TurnTarget) -> io::Result<Arc<dyn PacketConn>> {
    dial_turn_conn(target, TURN_DIAL_TIMEOUT)
}

pub fn connect_turn_client(
    target: &TurnTarget,
    username: impl Into<String>,
    password: impl Into<String>,
    requested_address_family: Option<u8>,
) -> Result<Arc<crate::turn_client::TurnClient>, crate::turn_client::TurnError> {
    let server_addr = target.addr.to_socket_addrs()?.next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "TURN address did not resolve"))?;
    let conn = dial_turn_conn_resolved(target, server_addr, TURN_DIAL_TIMEOUT)?;
    let mut config = crate::turn_client::TurnClientConfig::new(server_addr, username, password);
    config.requested_address_family = requested_address_family.or(Some(if server_addr.is_ipv4() { 1 } else { 2 }));
    let client = crate::turn_client::TurnClient::new(conn, config);
    client.listen()?;
    Ok(client)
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
    let server_addr = target.addr.as_str().to_socket_addrs()?.next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "TURN address did not resolve"))?;
    let conn = dial_turn_conn_resolved(&target, server_addr, TURN_DIAL_TIMEOUT)?;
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

pub fn allocate_turn_relay(
    params: &TurnParams,
    credentials: &crate::creds_teams_store::TurnCredentials,
    session_index: isize,
    peer: SocketAddr,
) -> Result<(Arc<crate::turn_client::TurnClient>, crate::turn_client::TurnRelay), crate::turn_client::TurnError> {
    let client = connect_turn_client_for_peer(params, credentials, session_index, peer)?;
    let relay = client.allocate_udp()?;
    Ok((client, relay))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transport_defaults_to_udp() {
        assert_eq!(normalize_turn_transport(" UDP "), "udp");
        assert_eq!(normalize_turn_transport("TCP"), "tcp");
        assert_eq!(normalize_turn_transport("tls"), "udp");
    }
    #[test]
    fn turn_target_precedence_matches_source() {
        let tp = TurnParams { port: "9999".into(), hosts: vec!["[2001:db8::1]:443".into()], transport: "tcp".into() };
        let entries = vec!["turn:turn.example.org:3478?transport=udp".into()];
        assert_eq!(select_turn_target(&tp, &entries, 0).unwrap(),
            TurnTarget { addr: "[2001:db8::1]:443".into(), transport: "tcp" });
    }
}
