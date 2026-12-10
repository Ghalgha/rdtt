//! Local UDP fixtures used by client diagnostic integration tests.
use std::{
    collections::BTreeMap,
    io,
    net::{SocketAddr, UdpSocket},
    sync::{atomic::{AtomicBool, AtomicUsize, Ordering}, Arc},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use crate::{obfs, server_netdiag::{DiagReply, DiagRequest, DIAG_REPLY_MAGIC, DIAG_REQUEST_MAGIC}};

fn normalize_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V4(ip) => std::net::IpAddr::V4(ip),
        std::net::IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(ip)),
    }
}

fn normalize_socket_addr(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(normalize_ip(address.ip()), address.port())
}

fn is_ipv4_address(address: SocketAddr) -> bool {
    match address.ip() {
        std::net::IpAddr::V4(_) => true,
        std::net::IpAddr::V6(ip) => ip.to_ipv4_mapped().is_some(),
    }
}

pub struct FakeDiagServer {
    socket: Arc<UdpSocket>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}
impl FakeDiagServer {
    pub fn start(bind: SocketAddr, keys: Vec<Vec<u8>>, status: impl Into<String>,
        ports: Option<BTreeMap<String, i32>>, max_request: usize, max_reply: usize) -> io::Result<Self> {
        let socket = Arc::new(UdpSocket::bind(bind)?);
        socket.set_read_timeout(Some(Duration::from_millis(100)))?;
        let stop = Arc::new(AtomicBool::new(false));
        let worker_socket = Arc::clone(&socket);
        let worker_stop = Arc::clone(&stop);
        let status = status.into();
        let worker = thread::Builder::new().name("fake-diag-server".into()).spawn(move || {
            let mut wire = vec![0u8; 4096];
            let mut plain = vec![0u8; 4096];
            while !worker_stop.load(Ordering::Acquire) {
                let (size, peer) = match worker_socket.recv_from(&mut wire) {
                    Ok(value) => value,
                    Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => continue,
                    Err(_) => return,
                };
                if size > max_request.saturating_add(120) { continue; }
                for key in &keys {
                    let Ok(plain_size) = obfs::unwrap_packet(key, &wire[..size], &mut plain) else { continue };
                    let packet = &plain[..plain_size];
                    if !packet.starts_with(DIAG_REQUEST_MAGIC.as_bytes()) { break; }
                    let Ok(request) = serde_json::from_slice::<DiagRequest>(&packet[DIAG_REQUEST_MAGIC.len()..]) else { break };
                    let mut reply = DiagReply { nonce: request.nonce, status: status.clone(),
                        listener: "dtls".into(), proto: 1, ports: ports.clone(), pad: String::new() };
                    let mut body = serde_json::to_vec(&reply).unwrap_or_default();
                    let mut response = [DIAG_REPLY_MAGIC.as_bytes(), body.as_slice()].concat();
                    let padding = request.reply_size.saturating_sub(response.len() as i64).saturating_sub(9);
                    if padding > 0 {
                        reply.pad = "0".repeat(padding as usize);
                        body = serde_json::to_vec(&reply).unwrap_or_default();
                        response = [DIAG_REPLY_MAGIC.as_bytes(), body.as_slice()].concat();
                    }
                    if response.len() > max_reply { break; }
                    let Ok(mut config) = obfs::new_obfs_config("audio") else { break };
                    if size > 1 {
                        config.payload_type = wire[1] & 0x7f;
                        if config.payload_type == 96 {
                            config.padding_max = 60;
                        }
                    }
                    let Ok(mut state) = obfs::new_obfs_state() else { break };
                    if let Ok(wrapped) = obfs::wrap_packet(key, &response, &config, &mut state) {
                        let _ = worker_socket.send_to(&wrapped, peer);
                    }
                    break;
                }
            }
        })?;
        Ok(Self { socket, stop, worker: Some(worker) })
    }
    pub fn addr(&self) -> io::Result<SocketAddr> { self.socket.local_addr() }
}
impl Drop for FakeDiagServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() { let _ = worker.join(); }
    }
}

pub struct StunResponder {
    socket: Arc<UdpSocket>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}
impl StunResponder {
    pub fn start(bind: SocketAddr) -> io::Result<Self> {
        let socket = Arc::new(UdpSocket::bind(bind)?);
        socket.set_read_timeout(Some(Duration::from_millis(100)))?;
        let stop = Arc::new(AtomicBool::new(false));
        let worker_socket = Arc::clone(&socket);
        let worker_stop = Arc::clone(&stop);
        let worker = thread::Builder::new().name("fake-stun-responder".into()).spawn(move || {
            let mut buffer = [0u8; 1500];
            while !worker_stop.load(Ordering::Acquire) {
                let (size, peer) = match worker_socket.recv_from(&mut buffer) {
                    Ok(value) => value,
                    Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => continue,
                    Err(_) => return,
                };
                if size < 20 { continue; }
                let mut response = buffer[..20].to_vec();
                response[..2].copy_from_slice(&0x0101u16.to_be_bytes());
                let _ = worker_socket.send_to(&response, peer);
            }
        })?;
        Ok(Self { socket, stop, worker: Some(worker) })
    }
    pub fn addr(&self) -> io::Result<SocketAddr> { self.socket.local_addr() }
}
impl Drop for StunResponder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() { let _ = worker.join(); }
    }
}


/// Authenticated UDP TURN fixture for diagnostic integration tests.
/// It implements Allocate, CreatePermission, ChannelBind, Send, Data indications and ChannelData.
pub struct FakeTurnServer {
    socket: Arc<UdpSocket>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    channel_data_packets: Arc<AtomicUsize>,
}
impl FakeTurnServer {
    pub fn start(bind: SocketAddr, denied_peer_ips: Vec<std::net::IpAddr>) -> io::Result<Self> {
        let denied_peer_ips: Vec<_> = denied_peer_ips.into_iter().map(normalize_ip).collect();
        use crate::turn_stun::*;
        struct Allocation {
            expires_at: Instant,
            relay: UdpSocket,
            address_is_ipv4: bool,
            permissions: std::collections::HashMap<std::net::IpAddr, Instant>,
            channels: std::collections::HashMap<u16, (SocketAddr, Instant)>,
            channels_by_peer: std::collections::HashMap<SocketAddr, (u16, Instant)>,
        }

        let socket = Arc::new(UdpSocket::bind(bind)?);
        socket.set_read_timeout(Some(Duration::from_millis(50)))?;
        let stop = Arc::new(AtomicBool::new(false));
        let worker_socket = Arc::clone(&socket);
        let worker_stop = Arc::clone(&stop);
        let channel_data_packets = Arc::new(AtomicUsize::new(0));
        let worker_channel_data_packets = Arc::clone(&channel_data_packets);
        let worker = thread::Builder::new().name("fake-turn-server".into()).spawn(move || {
            const USER: &str = "u";
            const PASS: &str = "p";
            const REALM: &str = "test";
            const NONCE: &str = "rdtt-test-nonce";
            const ALLOCATION_LIFETIME: Duration = Duration::from_secs(10 * 60);
            const PERMISSION_LIFETIME: Duration = Duration::from_secs(5 * 60);
            const CHANNEL_BIND_LIFETIME: Duration = Duration::from_secs(10 * 60);
            let mut allocations = std::collections::HashMap::<SocketAddr, Allocation>::new();
            let mut input = [0u8; 65536];
            let mut relay_input = [0u8; 1600];

            while !worker_stop.load(Ordering::Acquire) {
                let now = Instant::now();
                allocations.retain(|_, allocation| allocation.expires_at > now);
                for allocation in allocations.values_mut() {
                    allocation.permissions.retain(|_, expires_at| *expires_at > now);
                    allocation.channels.retain(|_, (_, expires_at)| *expires_at > now);
                    allocation.channels_by_peer.retain(|_, (_, expires_at)| *expires_at > now);
                }

                if let Ok((n, client)) = worker_socket.recv_from(&mut input) {
                    if is_stun_message(&input[..n]) {
                        let Ok(request) = Message::decode(&input[..n]) else { continue };
                        if request.method == METHOD_SEND && request.class == CLASS_INDICATION {
                            if let Some(allocation) = allocations.get(&client) {
                                if let (Ok(peer_raw), Ok(data)) = (request.get(ATTR_XOR_PEER_ADDRESS), request.get(ATTR_DATA)) {
                                    if let Ok(peer) = decode_xor_address(peer_raw, &request.transaction_id) {
                                        if !denied_peer_ips.contains(&normalize_ip(peer.ip()))
                                            && allocation.permissions.get(&normalize_ip(peer.ip())).is_some_and(|expires_at| *expires_at > Instant::now())
                                        {
                                            let _ = allocation.relay.send_to(data, normalize_socket_addr(peer));
                                        }
                                    }
                                }
                            }
                            continue;
                        }

                        let mut response = Message::new(request.method, CLASS_SUCCESS, request.transaction_id);
                        let authenticated = request.get_string(ATTR_USERNAME).ok().as_deref() == Some(USER)
                            && request.get_string(ATTR_REALM).ok().as_deref() == Some(REALM)
                            && request.get_string(ATTR_NONCE).ok().as_deref() == Some(NONCE)
                            && request.check_long_term_integrity(USER, REALM, PASS, &input[..n]).is_ok();
                        if !authenticated {
                            response.class = CLASS_ERROR;
                            if let Ok(error) = encode_error_code(401, "Unauthorized") { response.add(ATTR_ERROR_CODE, error); }
                            response.add_string(ATTR_REALM, REALM);
                            response.add_string(ATTR_NONCE, NONCE);
                        } else {
                            match request.method {
                                METHOD_ALLOCATE => {
                                    if allocations.contains_key(&client) {
                                        response.class = CLASS_ERROR;
                                        if let Ok(error) = encode_error_code(437, "Allocation Mismatch") {
                                            response.add(ATTR_ERROR_CODE, error);
                                        }
                                    } else {
                                        let relay = match UdpSocket::bind(if bind.is_ipv4() { "127.0.0.1:0" } else { "[::1]:0" }) {
                                            Ok(relay) => relay,
                                            Err(_) => {
                                                response.class = CLASS_ERROR;
                                                if let Ok(error) = encode_error_code(508, "Insufficient Capacity") {
                                                    response.add(ATTR_ERROR_CODE, error);
                                                }
                                                if let Ok(raw) = response.encode() { let _ = worker_socket.send_to(&raw, client); }
                                                continue;
                                            }
                                        };
                                        let _ = relay.set_nonblocking(true);
                                        let relay_addr = match relay.local_addr() {
                                            Ok(address) => address,
                                            Err(_) => continue,
                                        };
                                        allocations.insert(client, Allocation {
                                            expires_at: Instant::now() + ALLOCATION_LIFETIME,
                                            relay,
                                            address_is_ipv4: relay_addr.is_ipv4(),
                                            permissions: std::collections::HashMap::new(),
                                            channels: std::collections::HashMap::new(),
                                            channels_by_peer: std::collections::HashMap::new(),
                                        });
                                        response.add(ATTR_XOR_RELAYED_ADDRESS, encode_xor_address(relay_addr, &request.transaction_id));
                                        response.add(ATTR_XOR_MAPPED_ADDRESS, encode_xor_address(client, &request.transaction_id));
                                        response.add_u32(ATTR_LIFETIME, 600);
                                    }
                                }
                                METHOD_CREATE_PERMISSION => {
                                    if let Some(allocation) = allocations.get_mut(&client) {
                                        let peer_attributes: Vec<_> = request.attributes.iter()
                                            .filter(|attribute| attribute.kind == ATTR_XOR_PEER_ADDRESS)
                                            .collect();
                                        let mut permission_error = None;
                                        if peer_attributes.is_empty() {
                                            permission_error = Some((400, "Bad Request"));
                                        }
                                        for attribute in peer_attributes {
                                            match decode_xor_address(&attribute.value, &request.transaction_id) {
                                                Ok(peer) if is_ipv4_address(peer) != allocation.address_is_ipv4 => {
                                                    permission_error = Some((443, "Peer Address Family Mismatch"));
                                                    break;
                                                }
                                                Ok(peer) if denied_peer_ips.contains(&normalize_ip(peer.ip())) => {
                                                    permission_error = Some((403, "Forbidden"));
                                                    break;
                                                }
                                                Ok(peer) => {
                                                    allocation.permissions.insert(normalize_ip(peer.ip()), Instant::now() + PERMISSION_LIFETIME);
                                                }
                                                Err(_) => {
                                                    permission_error = Some((400, "Bad Request"));
                                                    break;
                                                }
                                            }
                                        }
                                        if let Some((code, reason)) = permission_error {
                                            response.class = CLASS_ERROR;
                                            if let Ok(error) = encode_error_code(code, reason) {
                                                response.add(ATTR_ERROR_CODE, error);
                                            }
                                        }
                                    } else {
                                        response.class = CLASS_ERROR;
                                        if let Ok(error) = encode_error_code(437, "Allocation Mismatch") {
                                            response.add(ATTR_ERROR_CODE, error);
                                        }
                                    }
                                }
                                METHOD_CHANNEL_BIND => {
                                    if let Some(allocation) = allocations.get_mut(&client) {
                                        let decoded = request.get(ATTR_XOR_PEER_ADDRESS)
                                            .and_then(|peer_raw| decode_xor_address(peer_raw, &request.transaction_id))
                                            .and_then(|peer| {
                                                let channel_raw = request.get(ATTR_CHANNEL_NUMBER)?;
                                                if channel_raw.len() != 4 {
                                                    return Err(StunError::InvalidAttribute("invalid CHANNEL-NUMBER length"));
                                                }
                                                Ok((peer, u16::from_be_bytes([channel_raw[0], channel_raw[1]])))
                                            });
                                        match decoded {
                                            Ok((peer, _channel)) if is_ipv4_address(peer) != allocation.address_is_ipv4 => {
                                                response.class = CLASS_ERROR;
                                                if let Ok(error) = encode_error_code(443, "Peer Address Family Mismatch") {
                                                    response.add(ATTR_ERROR_CODE, error);
                                                }
                                            }
                                            Ok((peer, _channel)) if denied_peer_ips.contains(&normalize_ip(peer.ip())) => {
                                                response.class = CLASS_ERROR;
                                                if let Ok(error) = encode_error_code(401, "Unauthorized") {
                                                    response.add(ATTR_ERROR_CODE, error);
                                                }
                                            }
                                            Ok((peer, channel)) => {
                                                let peer_channel = allocation.channels_by_peer.get(&normalize_socket_addr(peer)).map(|(number, _)| *number);
                                                let channel_peer = allocation.channels.get(&channel).map(|(bound_peer, _)| normalize_socket_addr(*bound_peer));
                                                if peer_channel.is_some_and(|number| number != channel)
                                                    || channel_peer.is_some_and(|bound_peer| bound_peer != normalize_socket_addr(peer))
                                                {
                                                    response.class = CLASS_ERROR;
                                                    if let Ok(error) = encode_error_code(400, "Bad Request") {
                                                        response.add(ATTR_ERROR_CODE, error);
                                                    }
                                                } else {
                                                    let expires_at = Instant::now() + CHANNEL_BIND_LIFETIME;
                                                    allocation.permissions.insert(normalize_ip(peer.ip()), Instant::now() + PERMISSION_LIFETIME);
                                                    allocation.channels.insert(channel, (peer, expires_at));
                                                    allocation.channels_by_peer.insert(normalize_socket_addr(peer), (channel, expires_at));
                                                }
                                            }
                                            Err(_) => {
                                                response.class = CLASS_ERROR;
                                                if let Ok(error) = encode_error_code(400, "Bad Request") {
                                                    response.add(ATTR_ERROR_CODE, error);
                                                }
                                            }
                                        }
                                    } else {
                                        response.class = CLASS_ERROR;
                                        if let Ok(error) = encode_error_code(437, "Allocation Mismatch") {
                                            response.add(ATTR_ERROR_CODE, error);
                                        }
                                    }
                                }
                                METHOD_REFRESH => {
                                    if allocations.contains_key(&client) {
                                        let requested_lifetime = request.get_u32(ATTR_LIFETIME).unwrap_or(600);
                                        let lifetime = if requested_lifetime < 3600 {
                                            requested_lifetime
                                        } else {
                                            600
                                        };
                                        if lifetime == 0 {
                                            allocations.remove(&client);
                                            response.add_u32(ATTR_LIFETIME, 0);
                                        } else {
                                            let lifetime = Duration::from_secs(lifetime as u64);
                                            if let Some(allocation) = allocations.get_mut(&client) {
                                                allocation.expires_at = Instant::now() + lifetime;
                                            }
                                            response.add_u32(ATTR_LIFETIME, lifetime.as_secs() as u32);
                                        }
                                    } else {
                                        response.class = CLASS_ERROR;
                                        if let Ok(error) = encode_error_code(437, "Allocation Mismatch") {
                                            response.add(ATTR_ERROR_CODE, error);
                                        }
                                    }
                                }
                                METHOD_SEND => {
                                    if let Some(allocation) = allocations.get(&client) {
                                        if let (Ok(peer_raw), Ok(data)) = (request.get(ATTR_XOR_PEER_ADDRESS), request.get(ATTR_DATA)) {
                                            if let Ok(peer) = decode_xor_address(peer_raw, &request.transaction_id) {
                                                if !denied_peer_ips.contains(&normalize_ip(peer.ip()))
                                                    && allocation.permissions.get(&normalize_ip(peer.ip())).is_some_and(|expires_at| *expires_at > Instant::now())
                                                {
                                                    let _ = allocation.relay.send_to(data, normalize_socket_addr(peer));
                                                }
                                            }
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                        if authenticated
                            && !(request.method == METHOD_CHANNEL_BIND && response.class == CLASS_ERROR)
                        {
                            let _ = response.add_long_term_integrity(USER, REALM, PASS);
                        }
                        if request.class == CLASS_REQUEST {
                            if let Ok(raw) = response.encode() { let _ = worker_socket.send_to(&raw, client); }
                        }
                    } else if n >= 4 {
                        let channel = u16::from_be_bytes([input[0], input[1]]);
                        if !(0x4000..=0x7fff).contains(&channel) {
                            continue;
                        }
                        let size = u16::from_be_bytes([input[2], input[3]]) as usize;
                        if let Some(allocation) = allocations.get(&client) {
                            if let Some((peer, _)) = allocation.channels.get(&channel).copied() {
                                if size <= n.saturating_sub(4) && !denied_peer_ips.contains(&normalize_ip(peer.ip())) {
                                    let _ = allocation.relay.send_to(&input[4..4 + size], normalize_socket_addr(peer));
                                    worker_channel_data_packets.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                }

                let mut failed_allocations = Vec::new();
                for (client, allocation) in allocations.iter_mut() {
                    loop {
                        match allocation.relay.recv_from(&mut relay_input) {
                            Ok((n, peer)) => {
                                if denied_peer_ips.contains(&normalize_ip(peer.ip())) { continue; }
                                if let Some((channel, _)) = allocation.channels_by_peer.get(&normalize_socket_addr(peer)).copied() {
                                    let mut frame = Vec::with_capacity(n + 4);
                                    frame.extend_from_slice(&channel.to_be_bytes());
                                    frame.extend_from_slice(&(n as u16).to_be_bytes());
                                    frame.extend_from_slice(&relay_input[..n]);
                                    frame.resize(4 + ((n + 3) & !3), 0);
                                    let _ = worker_socket.send_to(&frame, client);
                                } else if allocation.permissions.get(&normalize_ip(peer.ip())).is_some_and(|expires_at| *expires_at > Instant::now()) {
                                    let mut indication = Message::new(METHOD_DATA, CLASS_INDICATION, rand::random::<[u8; 12]>());
                                    indication.add(ATTR_XOR_PEER_ADDRESS, encode_xor_address(peer, &indication.transaction_id));
                                    indication.add(ATTR_DATA, &relay_input[..n]);
                                    if let Ok(raw) = indication.encode() { let _ = worker_socket.send_to(&raw, client); }
                                }
                            }
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                            Err(_) => {
                                failed_allocations.push(*client);
                                break;
                            }
                        }
                    }
                }
                for client in failed_allocations {
                    allocations.remove(&client);
                }
            }
        })?;
        Ok(Self { socket, stop, worker: Some(worker), channel_data_packets })
    }
    pub fn addr(&self) -> io::Result<SocketAddr> { self.socket.local_addr() }
    pub fn channel_data_packets(&self) -> usize { self.channel_data_packets.load(Ordering::Relaxed) }
}
impl Drop for FakeTurnServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() { let _ = worker.join(); }
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::{creds_teams_store::TurnCredentials, turn_endpoint::{allocate_turn_relay, TurnParams}};
    use std::net::UdpSocket;

    #[test]
    fn fake_turn_allocates_permission_and_relays_udp_data() {
        let turn = FakeTurnServer::start("127.0.0.1:0".parse().unwrap(), Vec::new()).unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let peer_worker = thread::spawn(move || {
            let mut data = [0u8; 128];
            for (expected, response) in [(&b"probe"[..], &b"reply"[..]), (&b"channel"[..], &b"second"[..])] {
                let (n, from) = peer.recv_from(&mut data).unwrap();
                assert_eq!(&data[..n], expected);
                peer.send_to(response, from).unwrap();
            }
        });
        let credentials = TurnCredentials {
            username: "u".into(),
            password: "p".into(),
            server_addrs: vec![turn.addr().unwrap().to_string()],
            expires_at: chrono::Utc::now() + chrono::Duration::minutes(5),
            link: String::new(),
        };
        let params = TurnParams {
            port: String::new(), hosts: Vec::new(), hashes: Vec::new(),
            wrap_key: Vec::new(), obfs_mode: "audio".into(), no_dtls: false,
            raw_mode: false, transport: "udp".into(),
        };
        let (client, relay) = allocate_turn_relay(&params, &credentials, 0, peer_addr).unwrap();
        relay.write_to(b"probe", peer_addr).unwrap();
        let mut response = [0u8; 128];
        let (n, from) = relay.read_from(&mut response, Some(Duration::from_secs(2))).unwrap();
        assert_eq!(from, peer_addr);
        assert_eq!(&response[..n], b"reply");
        thread::sleep(Duration::from_millis(300));
        relay.write_to(b"channel", peer_addr).unwrap();
        let (n, from) = relay.read_from(&mut response, Some(Duration::from_secs(2))).unwrap();
        assert_eq!(from, peer_addr);
        assert_eq!(&response[..n], b"second");
        peer_worker.join().unwrap();
        assert!(turn.channel_data_packets() > 0, "second exchange should use TURN ChannelData");
        relay.close().unwrap();
        client.close();
        drop(turn);
    }
}
