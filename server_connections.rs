use crate::wireguard::RunningWireGuard;
use crate::wireguard_auth::{self, AuthResult, GetConfigResult};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InitialRequest {
    GetConfig {
        client_port: String,
        device_id: String,
        password: String,
    },
    Auth {
        device_id: String,
        password: String,
    },
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectionAction {
    Reply(Vec<u8>),
    AwaitPacket {
        device_id: String,
        password: String,
    },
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
        InitialRequest::GetConfig {
            client_port,
            device_id,
            password,
        } => {
            if !credential_matches {
                return denied("DENIED:wrong_password");
            }
            match wireguard_auth::handle_get_config_with_wg(
                running,
                &device_id,
                &password,
                &client_port,
                dns,
            ) {
                GetConfigResult::Config { text, .. } => ConnectionAction::Reply(text.into_bytes()),
                GetConfigResult::Denied(reason) => denied(reason),
                GetConfigResult::NoConfig => denied("NOCONF"),
            }
        }
        InitialRequest::Auth {
            device_id,
            password,
        } => {
            if !credential_matches {
                return denied("DENIED:wrong_password");
            }
            let result = {
                let mut db = crate::server_runtime::runtime().db.lock().unwrap();
                wireguard_auth::handle_auth(&mut db, &device_id, &password)
            };
            match result {
                AuthResult::Authorized => ConnectionAction::AwaitPacket {
                    device_id,
                    password,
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
    let _ = (device_id, packet);
    ConnectionAction::AwaitPacket {
        device_id: device_id.to_owned(),
        password: password.to_owned(),
    }
}

pub fn handle_ready_packet(packet: &[u8]) -> ConnectionAction {
    if packet == b"READY" {
        ConnectionAction::Reply(b"READY_OK".to_vec())
    } else {
        ConnectionAction::AwaitPacket {
            device_id: String::new(),
            password: String::new(),
        }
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
        assert_eq!(
            parse_initial_request(b"GETCONF:"),
            InitialRequest::GetConfig {
                client_port: "9000".into(),
                device_id: "unknown".into(),
                password: String::new(),
            }
        );
    }

    #[test]
    fn getconf_fields_match_source() {
        assert_eq!(
            parse_initial_request(b"GETCONF:51820|device-1|secret"),
            InitialRequest::GetConfig {
                client_port: "51820".into(),
                device_id: "device-1".into(),
                password: "secret".into(),
            }
        );
    }

    #[test]
    fn auth_fields_match_source() {
        assert_eq!(
            parse_initial_request(b"AUTH:device-1|secret"),
            InitialRequest::Auth {
                device_id: "device-1".into(),
                password: "secret".into(),
            }
        );
    }
}
