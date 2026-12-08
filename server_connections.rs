use crate::wireguard::RunningWireGuard;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::time::Duration;
use crate::wireguard_auth::{self, AuthResult, GetConfigResult};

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
                Err(error) if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut
                    || error.kind() == io::ErrorKind::Interrupted => return Err(error),
                Err(_) => continue,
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
}
