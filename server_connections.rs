use crate::wireguard::RunningWireGuard;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::time::Duration;
use crate::wireguard_auth::{self, AuthResult, GetConfigResult};

impl<T: PacketConnection> PacketConnection for std::sync::Arc<T> {
    fn read_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        (**self).read_from(buffer)
    }
    fn write_to(&self, buffer: &[u8], address: SocketAddr) -> io::Result<usize> {
        (**self).write_to(buffer, address)
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        (**self).local_addr()
    }
    fn set_deadline(&self, deadline: Option<Duration>) -> io::Result<()> {
        (**self).set_deadline(deadline)
    }
    fn set_read_deadline(&self, deadline: Option<Duration>) -> io::Result<()> {
        (**self).set_read_deadline(deadline)
    }
    fn set_write_deadline(&self, deadline: Option<Duration>) -> io::Result<()> {
        (**self).set_write_deadline(deadline)
    }
    fn close(&self) {
        (**self).close()
    }
}

pub trait PacketConnection: Send + Sync {
    fn read_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
    fn write_to(&self, buffer: &[u8], address: SocketAddr) -> io::Result<usize>;
    fn local_addr(&self) -> io::Result<SocketAddr>;
    fn set_deadline(&self, deadline: Option<Duration>) -> io::Result<()>;
    fn set_read_deadline(&self, deadline: Option<Duration>) -> io::Result<()>;
    fn set_write_deadline(&self, deadline: Option<Duration>) -> io::Result<()>;
    fn close(&self);
}

pub struct DirectConnection<P: PacketConnection> {
    packet_conn: P,
    remote_addr: SocketAddr,
}

impl<P: PacketConnection> DirectConnection<P> {
    pub fn new(packet_conn: P, remote_addr: SocketAddr) -> Self {
        Self { packet_conn, remote_addr }
    }

    pub fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }
}

impl<P: PacketConnection> Read for DirectConnection<P> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.packet_conn.read_from(buffer) {
                Ok((count, _)) => return Ok(count),
                Err(error) if error.kind() == io::ErrorKind::InvalidData || error.kind() == io::ErrorKind::UnexpectedEof => continue,
                Err(error) => return Err(error),
            }
        }
    }
}

impl<P: PacketConnection> Write for DirectConnection<P> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.packet_conn.write_to(buffer, self.remote_addr)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<P: PacketConnection> Drop for DirectConnection<P> {
    fn drop(&mut self) {
        self.packet_conn.close();
    }
}

impl<P: PacketConnection> crate::credential_connections::CredentialConnection for DirectConnection<P> {
    fn close(&self) {
        self.packet_conn.close();
    }
}

impl<P: PacketConnection> DirectConnection<P> {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.packet_conn.local_addr()
    }

    pub fn set_deadline(&self, deadline: Option<Duration>) -> io::Result<()> {
        self.packet_conn.set_deadline(deadline)
    }

    pub fn set_read_deadline(&self, deadline: Option<Duration>) -> io::Result<()> {
        self.packet_conn.set_read_deadline(deadline)
    }

    pub fn set_write_deadline(&self, deadline: Option<Duration>) -> io::Result<()> {
        self.packet_conn.set_write_deadline(deadline)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InitialRequest {
    GetConfig { client_port: String, device_id: String, password: String },
    Auth { device_id: String, password: String },
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectionAction {
    Reply(Vec<u8>),
    ReplyAndAwaitPacket { reply: Vec<u8>, device_id: String, password: String, timeout_secs: u64 },
    AwaitPacket { device_id: String, password: String, timeout_secs: u64 },
    Tunnel { device_id: String, password: String, first_packet: Vec<u8> },
    Close,
}

pub trait BidirectionalConnection: crate::credential_connections::CredentialConnection + Send + Sync {
    fn read_packet_stream(&self, buffer: &mut [u8]) -> io::Result<usize>;
    fn write_packet_stream(&self, buffer: &[u8]) -> io::Result<usize>;
    fn set_read_deadline(&self, deadline: Option<std::time::Instant>) -> io::Result<()>;
    fn set_write_deadline(&self, deadline: Option<std::time::Instant>) -> io::Result<()>;
    fn close_connection(&self);
    fn local_addr_string(&self) -> io::Result<String>;
    fn remote_addr_string(&self) -> String;
}

impl<P: PacketConnection> BidirectionalConnection for DirectConnection<P> {
    fn read_packet_stream(&self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.packet_conn.read_from(buffer) {
                Ok((count, _)) => return Ok(count),
                Err(error) if error.kind() == io::ErrorKind::InvalidData || error.kind() == io::ErrorKind::UnexpectedEof => continue,
                Err(error) => return Err(error),
            }
        }
    }

    fn write_packet_stream(&self, buffer: &[u8]) -> io::Result<usize> {
        self.packet_conn.write_to(buffer, self.remote_addr)
    }

    fn set_read_deadline(&self, deadline: Option<std::time::Instant>) -> io::Result<()> {
        self.packet_conn.set_read_deadline(deadline.map(|value| {
            value.saturating_duration_since(std::time::Instant::now())
        }))
    }

    fn set_write_deadline(&self, deadline: Option<std::time::Instant>) -> io::Result<()> {
        self.packet_conn.set_write_deadline(deadline.map(|value| {
            value.saturating_duration_since(std::time::Instant::now())
        }))
    }

    fn close_connection(&self) {
        self.packet_conn.close();
    }

    fn local_addr_string(&self) -> io::Result<String> {
        self.packet_conn.local_addr().map(|address| address.to_string())
    }

    fn remote_addr_string(&self) -> String {
        self.remote_addr.to_string()
    }
}

struct ActiveConnectionGuard;

impl ActiveConnectionGuard {
    fn new() -> Self {
        crate::server_runtime::TOTAL_CONNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        crate::server_runtime::ACTIVE_CONNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self
    }
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        crate::server_runtime::ACTIVE_CONNS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

pub fn handle_direct_connection(
    connection: std::sync::Arc<dyn BidirectionalConnection>,
    running: &RunningWireGuard,
    dns: &str,
    wg_endpoint: SocketAddr,
) -> io::Result<()> {
    let _active = ActiveConnectionGuard::new();
    connection.set_read_deadline(Some(std::time::Instant::now() + Duration::from_secs(30)))?;
    let mut buffer = vec![0u8; 1600];
    let count = connection.read_packet_stream(&mut buffer)?;
    let first_packet = buffer[..count].to_vec();
    let local = connection.local_addr_string()?;
    let remote = connection.remote_addr_string();

    let password = extract_password(&first_packet);
    let credential_matches = crate::server_obfs::connection_credential_matches(
        Some(&local), Some(&remote), &password,
    );
    let action = match parse_initial_request(&first_packet) {
        InitialRequest::GetConfig { client_port, device_id, password } => {
            if !credential_matches {
                let _ = connection.write_packet_stream(b"DENIED:wrong_password");
                return Ok(());
            }
            match wireguard_auth::handle_get_config_with_wg_and_reply(
                running,
                &device_id,
                &password,
                &client_port,
                dns,
                |reply| {
                    let _ = connection.write_packet_stream(reply);
                },
            ) {
                GetConfigResult::Config { .. } => ConnectionAction::AwaitPacket {
                    device_id,
                    password,
                    timeout_secs: 300,
                },
                GetConfigResult::Denied(_) | GetConfigResult::NoConfig => return Ok(()),
            }
        }
        _ => handle_initial_packet(
            running,
            &first_packet,
            credential_matches,
            dns,
        ),
    };

    let (device_id, authenticated_password) = match action {
        ConnectionAction::Reply(reply) => {
            let _ = connection.write_packet_stream(&reply)?;
            return Ok(());
        }
        ConnectionAction::ReplyAndAwaitPacket {
            reply, device_id, password, timeout_secs,
        } => {
            connection.write_packet_stream(&reply)?;
            connection.set_read_deadline(Some(
                std::time::Instant::now() + Duration::from_secs(timeout_secs),
            ))?;
            (device_id, password)
        }
        ConnectionAction::AwaitPacket {
            device_id, password, timeout_secs,
        } => {
            connection.set_read_deadline(Some(
                std::time::Instant::now() + Duration::from_secs(timeout_secs),
            ))?;
            (device_id, password)
        }
        ConnectionAction::Tunnel { .. } | ConnectionAction::Close => return Ok(()),
    };

    let credential_connection: std::sync::Arc<dyn crate::credential_connections::CredentialConnection> =
        connection.clone();
    let _credential_registration = crate::credential_connections::track_credential_connection(
        &authenticated_password,
        &device_id,
        credential_connection,
    );

    let count = connection.read_packet_stream(&mut buffer)?;
    let mut first_tunnel_packet = buffer[..count].to_vec();

    if first_tunnel_packet == b"READY" {
        connection.write_packet_stream(b"READY_OK")?;
        connection.set_read_deadline(Some(
            std::time::Instant::now() + Duration::from_secs(600),
        ))?;
        let count = connection.read_packet_stream(&mut buffer)?;
        first_tunnel_packet = buffer[..count].to_vec();
    }

    relay_wireguard(connection, &first_tunnel_packet, &device_id, wg_endpoint)
}

fn extract_password(packet: &[u8]) -> String {
    match parse_initial_request(packet) {
        InitialRequest::GetConfig { password, .. } | InitialRequest::Auth { password, .. } => password,
        InitialRequest::Other => String::new(),
    }
}

struct ActiveDeviceGuard {
    device_id: String,
}

impl ActiveDeviceGuard {
    fn new(device_id: &str) -> Self {
        crate::server_runtime::track_active_device(device_id);
        Self { device_id: device_id.to_owned() }
    }
}

impl Drop for ActiveDeviceGuard {
    fn drop(&mut self) {
        crate::server_runtime::untrack_active_device(&self.device_id);
    }
}

pub fn relay_wireguard(
    connection: std::sync::Arc<dyn BidirectionalConnection>,
    first_packet: &[u8],
    device_id: &str,
    wg_endpoint: SocketAddr,
) -> io::Result<()> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::thread;

    let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
    {
        let socket_ref = socket2::SockRef::from(&socket);
        let _ = socket_ref.set_recv_buffer_size(2 * 1024 * 1024);
        let _ = socket_ref.set_send_buffer_size(2 * 1024 * 1024);
    }
    socket.connect(wg_endpoint)?;
    socket.set_read_timeout(Some(Duration::from_secs(30 * 60)))?;
    if let Err(error) = socket.send(first_packet) {
        connection.close_connection();
        return Err(error);
    }
    crate::server_runtime::TOTAL_BYTES_FROM_CLIENT.fetch_add(
        first_packet.len() as i64,
        std::sync::atomic::Ordering::Relaxed,
    );

    let _active_device = if device_id.is_empty() {
        None
    } else {
        Some(ActiveDeviceGuard::new(device_id))
    };

    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let (done_tx, done_rx) = mpsc::channel::<()>();

    let uplink_connection = std::sync::Arc::clone(&connection);
    let uplink_socket = socket.try_clone()?;
    let uplink_stop = std::sync::Arc::clone(&stop);
    let uplink_done = done_tx.clone();
    let uplink = thread::Builder::new().name("wg-client-uplink".into()).spawn(move || {
        let mut buffer = vec![0u8; 65535];
        loop {
            if uplink_stop.load(Ordering::Acquire) {
                break;
            }
            if uplink_connection.set_read_deadline(Some(std::time::Instant::now() + Duration::from_secs(30 * 60))).is_err() {
                break;
            }
            let count = match uplink_connection.read_packet_stream(&mut buffer) {
                Ok(count) => count,
                Err(error) => {
                    let _ = error;
                    break;
                }
            };
            if count > 0 && buffer[0] == 0xff {
                if count >= 2 {
                    let _ = uplink_connection.write_packet_stream(&[0xff]);
                }
                continue;
            }
            crate::server_runtime::TOTAL_BYTES_FROM_CLIENT.fetch_add(count as i64, Ordering::Relaxed);
            if uplink_socket.send(&buffer[..count]).is_err() {
                break;
            }
        }
        let _ = uplink_done.send(());
    })?;

    let downlink_connection = std::sync::Arc::clone(&connection);
    let downlink_socket = socket.try_clone()?;
    let downlink_stop = std::sync::Arc::clone(&stop);
    let downlink_done = done_tx;
    let downlink = thread::Builder::new().name("wg-client-downlink".into()).spawn(move || {
        let mut buffer = vec![0u8; 65535];
        loop {
            if downlink_stop.load(Ordering::Acquire) {
                break;
            }
            match downlink_socket.recv(&mut buffer) {
                Ok(count) => {
                    crate::server_runtime::TOTAL_BYTES_TO_CLIENT.fetch_add(count as i64, Ordering::Relaxed);
                    if downlink_connection.write_packet_stream(&buffer[..count]).is_err() {
                        break;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut
                    || error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = downlink_done.send(());
    })?;

    let _ = done_rx.recv();
    stop.store(true, Ordering::Release);
    connection.close_connection();
    let _ = socket.set_read_timeout(Some(Duration::from_millis(100)));
    let _ = uplink.join();
    let _ = downlink.join();
    Ok(())
}

pub fn parse_initial_request(packet: &[u8]) -> InitialRequest {
    let packet = String::from_utf8_lossy(packet);
    if let Some(value) = packet.strip_prefix("GETCONF:") {
        let parts: Vec<&str> = value.trim().split('|').collect();
        return InitialRequest::GetConfig {
            client_port: parts.first().copied().unwrap_or("9000").to_owned(),
            device_id: parts.get(1).copied().unwrap_or("unknown").to_owned(),
            password: parts.get(2).copied().unwrap_or("").to_owned(),
        };
    }
    if let Some(value) = packet.strip_prefix("AUTH:") {
        let parts: Vec<&str> = value.trim().split('|').collect();
        return InitialRequest::Auth {
            device_id: parts.first().copied().unwrap_or("unknown").to_owned(),
            password: parts.get(1).copied().unwrap_or("").to_owned(),
        };
    }
    InitialRequest::Other
}

pub fn handle_initial_packet(
    running: &RunningWireGuard,
    packet: &[u8],
    credential_matches: bool,
    dns: &str,
) -> ConnectionAction {
    match parse_initial_request(packet) {
        InitialRequest::GetConfig { client_port, device_id, password } => {
            if !credential_matches {
                return denied("DENIED:wrong_password");
            }
            match wireguard_auth::handle_get_config_with_wg(
                running, &device_id, &password, &client_port, dns,
            ) {
                GetConfigResult::Config { text, .. } => ConnectionAction::ReplyAndAwaitPacket {
                    reply: text.into_bytes(),
                    device_id,
                    password,
                    timeout_secs: 300,
                },
                GetConfigResult::Denied(reason) => denied(reason),
                GetConfigResult::NoConfig => denied("NOCONF"),
            }
        }
        InitialRequest::Auth { device_id, password } => {
            if !credential_matches {
                return denied("DENIED:wrong_password");
            }
            let result = {
                let mut db = crate::server_runtime::runtime().db.lock().unwrap();
                wireguard_auth::handle_auth(&mut db, &device_id, &password)
            };
            match result {
                AuthResult::Authorized => ConnectionAction::AwaitPacket {
                    device_id, password, timeout_secs: 300,
                },
                AuthResult::Denied(reason) => denied(reason),
            }
        }
        InitialRequest::Other => ConnectionAction::Close,
    }
}

pub fn handle_post_config_packet(
    device_id: &str,
    password: &str,
    packet: &[u8],
) -> ConnectionAction {
    if password.is_empty() {
        return ConnectionAction::Close;
    }
    if packet == b"READY" {
        return ConnectionAction::ReplyAndAwaitPacket {
            reply: b"READY_OK".to_vec(),
            device_id: device_id.to_owned(),
            password: password.to_owned(),
            timeout_secs: 600,
        };
    }
    ConnectionAction::Tunnel {
        device_id: device_id.to_owned(),
        password: password.to_owned(),
        first_packet: packet.to_vec(),
    }
}

fn denied(reason: &str) -> ConnectionAction {
    ConnectionAction::Reply(reason.as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn getconf_defaults_match_source() {
        assert_eq!(parse_initial_request(b"GETCONF:"), InitialRequest::GetConfig {
            client_port: "9000".into(), device_id: "unknown".into(), password: String::new(),
        });
    }

    #[test]
    fn getconf_fields_match_source() {
        assert_eq!(parse_initial_request(b"GETCONF:51820|device-1|secret"), InitialRequest::GetConfig {
            client_port: "51820".into(), device_id: "device-1".into(), password: "secret".into(),
        });
    }

    #[test]
    fn auth_fields_match_source() {
        assert_eq!(parse_initial_request(b"AUTH:device-1|secret"), InitialRequest::Auth {
            device_id: "device-1".into(), password: "secret".into(),
        });
    }

    #[test]
    fn ready_packet_replies_then_waits_for_tunnel_data() {
        assert_eq!(
            handle_post_config_packet("device-1", "secret", b"READY"),
            ConnectionAction::ReplyAndAwaitPacket {
                reply: b"READY_OK".to_vec(),
                device_id: "device-1".into(),
                password: "secret".into(),
                timeout_secs: 600,
            }
        );
    }

    #[test]
    fn first_tunnel_packet_is_preserved() {
        assert_eq!(
            handle_post_config_packet("device-1", "secret", &[1, 2, 3]),
            ConnectionAction::Tunnel {
                device_id: "device-1".into(),
                password: "secret".into(),
                first_packet: vec![1, 2, 3],
            }
        );
    }

    #[test]
    fn unauthenticated_post_config_packet_closes() {
        assert_eq!(
            handle_post_config_packet("device-1", "", &[1]),
            ConnectionAction::Close
        );
    }
}
