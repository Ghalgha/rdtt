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

fn is_network_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::TimedOut
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
            | io::ErrorKind::AddrInUse
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
    )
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
                Err(error) if !is_network_error(&error) => continue,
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
                Err(error) if !is_network_error(&error) => continue,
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
    crate::server_runtime::TOTAL_CONNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    handle_direct_connection_counted(connection, running, dns, wg_endpoint)
}

pub fn handle_direct_connection_counted(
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

    // Keep malformed UTF-8 fields as bytes until the request has been classified.
    // Go strings preserve these bytes; Rust must not silently turn the packet into
    // an unrelated "Other" request and close the connection.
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

#[derive(Clone, Debug, PartialEq, Eq)]
enum InitialRequestBytes {
    GetConfig { client_port: Vec<u8>, device_id: Vec<u8>, password: Vec<u8> },
    Auth { device_id: Vec<u8>, password: Vec<u8> },
    Other,
}

fn trim_space_bytes(mut value: &[u8]) -> &[u8] {
    loop {
        if value.is_empty() { return value; }
        let first = match std::str::from_utf8(value) {
            Ok(text) => text.chars().next(),
            Err(error) if error.valid_up_to() > 0 => {
                std::str::from_utf8(&value[..error.valid_up_to()]).ok().and_then(|text| text.chars().next())
            }
            Err(_) => None,
        };
        let Some(first) = first else { break; };
        if !first.is_whitespace() { break; }
        value = &value[first.len_utf8()..];
    }
    loop {
        if value.is_empty() { return value; }
        let mut last = None;
        for offset in 1..=4.min(value.len()) {
            if let Ok(text) = std::str::from_utf8(&value[value.len()-offset..]) {
                let mut chars = text.chars();
                if let (Some(ch), None) = (chars.next(), chars.next()) {
                    if ch.len_utf8() == offset { last = Some(ch); break; }
                }
            }
        }
        let Some(last) = last else { break; };
        if !last.is_whitespace() { break; }
        value = &value[..value.len()-last.len_utf8()];
    }
    value
}

fn parse_initial_request_bytes(packet: &[u8]) -> InitialRequestBytes {
    fn fields(value: &[u8]) -> Vec<Vec<u8>> {
        trim_space_bytes(value).split(|byte| *byte == b'|').map(<[u8]>::to_vec).collect()
    }
    if let Some(value) = packet.strip_prefix(b"GETCONF:") {
        let parts = fields(value);
        return InitialRequestBytes::GetConfig {
            client_port: parts.first().cloned().unwrap_or_else(|| b"9000".to_vec()),
            device_id: parts.get(1).cloned().unwrap_or_else(|| b"unknown".to_vec()),
            password: parts.get(2).cloned().unwrap_or_default(),
        };
    }
    if let Some(value) = packet.strip_prefix(b"AUTH:") {
        let parts = fields(value);
        return InitialRequestBytes::Auth {
            device_id: parts.first().cloned().unwrap_or_else(|| b"unknown".to_vec()),
            password: parts.get(1).cloned().unwrap_or_default(),
        };
    }
    InitialRequestBytes::Other
}

pub fn parse_initial_request(packet: &[u8]) -> InitialRequest {
    match parse_initial_request_bytes(packet) {
        InitialRequestBytes::GetConfig { client_port, device_id, password } => {
            InitialRequest::GetConfig {
                client_port: crate::server_db::encode_go_string_bytes(&client_port),
                device_id: crate::server_db::encode_go_string_bytes(&device_id),
                password: crate::server_db::encode_go_string_bytes(&password),
            }
        }
        InitialRequestBytes::Auth { device_id, password } => {
            InitialRequest::Auth {
                device_id: crate::server_db::encode_go_string_bytes(&device_id),
                password: crate::server_db::encode_go_string_bytes(&password),
            }
        }
        InitialRequestBytes::Other => InitialRequest::Other,
    }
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
mod go_string_request_tests {
    use super::*;
    use crate::server_db::{decode_go_string_bytes, encode_go_string_bytes};

    #[test]
    fn auth_request_preserves_invalid_utf8_device_and_password_bytes() {
        let request = parse_initial_request(b"AUTH:device-\\xff|pass-\\xfe");
        let InitialRequest::Auth { device_id, password } = request else {
            panic!("AUTH request was not parsed");
        };
        assert_eq!(decode_go_string_bytes(&device_id), b"device-\\xff");
        assert_eq!(decode_go_string_bytes(&password), b"pass-\\xfe");
    }

    #[test]
    fn invalid_utf8_device_id_does_not_collide_with_replacement_character() {
        let invalid = encode_go_string_bytes(&[0xff]);
        let replacement = encode_go_string_bytes("\\u{fffd}".as_bytes());
        assert_ne!(invalid, replacement);
        assert_eq!(decode_go_string_bytes(&invalid), vec![0xff]);
        assert_eq!(decode_go_string_bytes(&replacement), "\\u{fffd}".as_bytes());
    }
}

