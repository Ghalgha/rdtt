use std::net::{IpAddr, Ipv6Addr};

use base64::{Engine as _, engine::general_purpose::STANDARD};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WgQuickConfig {
    pub private_key_hex: String,
    pub addresses: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
    pub mtu: usize,
    pub peer_public_hex: String,
    pub allowed_ips: Vec<String>,
    pub endpoint: String,
    pub keepalive: u16,
}

fn base64_key_to_hex(value: &str) -> Result<String, String> {
    // encoding/base64 in Go ignores CR and LF inside the encoded value.
    let normalized = value.trim().replace('\r', "").replace('\n', "");
    let raw = STANDARD.decode(normalized).map_err(|e| e.to_string())?;
    if raw.len() != 32 {
        return Err(format!("wireguard key must be 32 bytes, got {}", raw.len()));
    }
    Ok(hex::encode(raw))
}

fn parse_ip_addr(value: &str) -> Result<IpAddr, String> {
    if let Ok(address) = value.parse::<IpAddr>() {
        return Ok(address);
    }

    // Go netip.ParseAddr accepts IPv6 zone identifiers. The original
    // netstack subsequently uses only the address bytes, so discard the zone.
    if let Some((address, zone)) = value.split_once('%') {
        if zone.is_empty() {
            return Err(format!("invalid IP address {value:?}"));
        }
        return address
            .parse::<Ipv6Addr>()
            .map(IpAddr::V6)
            .map_err(|error| error.to_string());
    }

    value.parse::<IpAddr>().map_err(|error| error.to_string())
}

fn parse_ip_prefix_or_addr(value: &str) -> Result<IpAddr, String> {
    if let Some((address, prefix)) = value.split_once('/') {
        let ip: IpAddr = address.parse().map_err(|e| format!("{e}"))?;
        let bits: u32 = prefix.parse().map_err(|_| format!("invalid prefix {prefix:?}"))?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if bits > max { return Err(format!("prefix length {bits} out of range")); }
        Ok(ip)
    } else {
        parse_ip_addr(value)
    }
}

pub fn parse_wg_quick(config: &str) -> Result<WgQuickConfig, String> {
    let mut cfg = WgQuickConfig {
        private_key_hex: String::new(),
        addresses: Vec::new(),
        dns: Vec::new(),
        mtu: 1280,
        peer_public_hex: String::new(),
        allowed_ips: Vec::new(),
        endpoint: String::new(),
        keepalive: 25,
    };
    let mut section = String::new();
    for raw in config.split('\n') {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') { continue; }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len()-1].trim().to_ascii_lowercase();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue; };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        match section.as_str() {
            "interface" => match key.as_str() {
                "privatekey" => cfg.private_key_hex = base64_key_to_hex(value)
                    .map_err(|e| format!("PrivateKey: {e}"))?,
                "address" => for part in value.split(',') {
                    let part = part.trim();
                    if !part.is_empty() {
                        cfg.addresses.push(parse_ip_prefix_or_addr(part)
                            .map_err(|e| format!("Address {part:?}: {e}"))?);
                    }
                },
                "dns" => for part in value.split(',') {
                    let part = part.trim();
                    if !part.is_empty() {
                        cfg.dns.push(parse_ip_addr(part)
                            .map_err(|e| format!("DNS {part:?}: {e}"))?);
                    }
                },
                "mtu" => {
                    let mtu = value.parse::<isize>().map_err(|_| format!("MTU {value:?}: invalid"))?;
                    if mtu < 576 { return Err(format!("MTU {value:?}: invalid")); }
                    cfg.mtu = mtu as usize;
                },
                _ => {}
            },
            "peer" => match key.as_str() {
                "publickey" => cfg.peer_public_hex = base64_key_to_hex(value)
                    .map_err(|e| format!("PublicKey: {e}"))?,
                "allowedips" => for part in value.split(',') {
                    let part = part.trim();
                    if !part.is_empty() { cfg.allowed_ips.push(part.to_string()); }
                },
                "endpoint" => cfg.endpoint = value.to_string(),
                "persistentkeepalive" => {
                    let n = value.parse::<i64>().map_err(|_| format!("PersistentKeepalive {value:?}: invalid"))?;
                    if !(0..=65535).contains(&n) {
                        return Err(format!("PersistentKeepalive {value:?}: invalid"));
                    }
                    cfg.keepalive = n as u16;
                },
                _ => {}
            },
            _ => {}
        }
    }
    if cfg.private_key_hex.is_empty() || cfg.peer_public_hex.is_empty() {
        return Err("config missing PrivateKey or Peer PublicKey".into());
    }
    if cfg.addresses.is_empty() { return Err("config missing Address".into()); }
    if cfg.endpoint.is_empty() { return Err("config missing Endpoint".into()); }
    if cfg.allowed_ips.is_empty() { cfg.allowed_ips.push("0.0.0.0/0".into()); }
    if cfg.dns.is_empty() { cfg.dns.push("1.1.1.1".parse().unwrap()); }
    Ok(cfg)
}

impl WgQuickConfig {
    pub fn ipc_request(&self) -> String {
        let mut output = format!(
            "private_key={}\npublic_key={}\nendpoint={}\npersistent_keepalive_interval={}\n",
            self.private_key_hex, self.peer_public_hex, self.endpoint, self.keepalive
        );
        for ip in &self.allowed_ips {
            output.push_str(&format!("allowed_ip={ip}\n"));
        }
        output
    }
}

use chrono::Local;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

pub async fn run_socks5_server(
    config: &str,
    listen_addr: &str,
    auth_enabled: bool,
    username: &str,
    password: &str,
    cancellation: CancellationToken,
) -> Result<(), String> {
    let cfg = parse_wg_quick(config)?;

    let private_key: [u8; 32] = hex::decode(&cfg.private_key_hex)
        .map_err(|error| error.to_string())?
        .try_into()
        .map_err(|key: Vec<u8>| format!("WireGuard private key length {} != 32", key.len()))?;
    let peer_public_key: [u8; 32] = hex::decode(&cfg.peer_public_hex)
        .map_err(|error| error.to_string())?
        .try_into()
        .map_err(|key: Vec<u8>| format!("WireGuard public key length {} != 32", key.len()))?;

    let endpoint = cfg.endpoint
        .parse::<SocketAddr>()
        .map_err(|error| format!("WireGuard endpoint: {error}"))?;

    let allowed_ips = cfg.allowed_ips
        .iter()
        .map(|value| value.parse::<ipnetwork21::IpNetwork>()
            .map_err(|error| format!("WireGuard AllowedIPs {value:?}: {error}")))
        .collect::<Result<Vec<_>, _>>()?;
    let mut peer = gotatun::device::Peer::new(
        gotatun::x25519::PublicKey::from(peer_public_key),
    )
    .with_endpoint(endpoint)
    .with_allowed_ips(allowed_ips);
    peer.keepalive = if cfg.keepalive == 0 { None } else { Some(cfg.keepalive) };

    // IP packet lengths are bounded by the 16-bit length fields, while
    // the original Go netstack accepts MTU values larger than u16.
    let mtu = cfg.mtu.min(usize::from(u16::MAX)) as u16;
    let (wg_to_stack_tx, wg_to_stack_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
    let (stack_to_wg_tx, stack_to_wg_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);

    let tun_tx = crate::socks_netstack::TunPacketSend { tx: wg_to_stack_tx };
    let tun_rx = crate::socks_netstack::TunPacketRecv {
        rx: tokio::sync::Mutex::new(stack_to_wg_rx),
        mtu: gotatun::tun::MtuWatcher::new(mtu),
    };

    let wireguard = gotatun::device::build()
        .with_default_udp()
        .with_ip_pair(tun_tx, tun_rx)
        .with_private_key(gotatun::x25519::StaticSecret::from(private_key))
        .with_peer(peer)
        .build()
        .await
        .map_err(|error| format!("WireGuard device startup: {error}"))?;

    let addresses = cfg.addresses.iter().map(ToString::to_string).collect::<Vec<_>>().join(" ");
    socks_log_print(&format!(
        "[SOCKS] WireGuard поднят: адрес [{}], сервер {}",
        addresses, cfg.endpoint
    ));

    let (netstack, netstack_stop, netstack_thread) = crate::socks_netstack::spawn(
        cfg.addresses.clone(),
        cfg.dns.clone(),
        usize::from(mtu),
        wg_to_stack_rx,
        stack_to_wg_tx,
    );

    let listener = match TcpListener::bind(listen_addr).await {
        Ok(listener) => listener,
        Err(error) => {
            netstack_stop.store(true, std::sync::atomic::Ordering::Relaxed);
            let _ = netstack_thread.join();
            wireguard.stop().await;
            return Err(format!("listen {listen_addr}: {error}"));
        }
    };

    socks_log_print(&format!("[SOCKS] listening {listen_addr}"));

    let serve_result = loop {
        tokio::select! {
            _ = cancellation.cancelled() => break Ok(()),
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let netstack = netstack.clone();
                        let username = username.to_owned();
                        let password = password.to_owned();
                        tokio::spawn(async move {
                            if let Err(error) = handle_socks5_connection(
                                stream,
                                netstack,
                                auth_enabled,
                                &username,
                                &password,
                            ).await {
                                let message = format!("[ERR] socks: Failed to handle request: {error}");
                                if !is_benign_socks_noise(&message) {
                                    socks_log_print(&message);
                                }
                            }
                        });
                    }
                    Err(error) => break Err(format!("SOCKS5 accept: {error}")),
                }
            }
        }
    };

    netstack_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = netstack_thread.join();
    wireguard.stop().await;
    serve_result
}
async fn handle_socks5_connection(
    mut stream: TcpStream,
    engine: crate::socks_netstack::NetstackHandle,
    auth_enabled: bool,
    username: &str,
    password: &str,
) -> io::Result<()> {
    // ServeConn: read the SOCKS version and negotiate authentication.
    let mut version = [0u8; 1];
    stream.read_exact(&mut version).await?;
    if version[0] != 5 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("Unsupported SOCKS version: {}", version[0])));
    }

    let mut method_count = [0u8; 1];
    stream.read_exact(&mut method_count).await?;
    let mut methods = vec![0u8; method_count[0] as usize];
    stream.read_exact(&mut methods).await?;

    let available_method = if auth_enabled { 2 } else { 0 };
    if !methods.contains(&available_method) {
        stream.write_all(&[5, 0xff]).await?;
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "No supported authentication mechanism"));
    }
    stream.write_all(&[5, available_method]).await?;

    // UserPassAuthenticator (RFC 1929).
    if auth_enabled {
        let mut header = [0u8; 2];
        stream.read_exact(&mut header).await?;
        if header[0] != 1 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("Unsupported auth version: {}", header[0])));
        }

        let mut supplied_user = vec![0u8; header[1] as usize];
        stream.read_exact(&mut supplied_user).await?;

        let mut pass_len = [0u8; 1];
        stream.read_exact(&mut pass_len).await?;
        let mut supplied_pass = vec![0u8; pass_len[0] as usize];
        stream.read_exact(&mut supplied_pass).await?;

        if supplied_user != username.as_bytes() || supplied_pass != password.as_bytes() {
            stream.write_all(&[1, 1]).await?;
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "User authentication failed"));
        }
        stream.write_all(&[1, 0]).await?;
    }

    // NewRequest: version, command and reserved byte. The Go implementation
    // reads the reserved byte but does not validate its value.
    let mut request = [0u8; 3];
    stream.read_exact(&mut request).await?;
    if request[0] != 5 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("Unsupported command version: {}", request[0])));
    }
    let command = request[1];

    // readAddrSpec.
    let destination = read_socks5_address(&mut stream).await?;
    if matches!(&destination, Socks5Address::Unknown) {
        // ServeConn replies with addrTypeNotSupported when NewRequest
        // reports an unrecognized address type.
        stream.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(());
    }
    let mut port_bytes = [0u8; 2];
    stream.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);
    let host = match destination {
        Socks5Address::Ip(address) => normalize_ipv4_mapped(address).to_string(),
        Socks5Address::Name(name) => match String::from_utf8(name) {
            Ok(name) => name,
            Err(_) => {
                stream.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "Failed to resolve destination: invalid domain name",
                ));
            }
        },
        Socks5Address::Unknown => unreachable!(),
    };

    // handleRequest resolves FQDNs before switching on the command.
    let address = match host.parse::<IpAddr>() {
        Ok(address) => normalize_ipv4_mapped(address),
        Err(_) => match engine.resolve(&host).await {
            Ok(IpAddr::V4(address)) => IpAddr::V4(address),
            Ok(IpAddr::V6(_)) | Err(_) => {
                stream.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, format!("Failed to resolve destination '{host}'")));
            }
        },
    };

    // Rules are invoked only by CONNECT, BIND and UDP ASSOCIATE handlers.
    match command {
        1 => {
            if !address.is_ipv4() {
                stream.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "IPv6 blocked by rules"));
            }
        }
        2 | 3 => {
            if !address.is_ipv4() {
                stream.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "IPv6 blocked by rules"));
            }
            stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Ok(());
        }
        _ => {
            stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Err(io::Error::new(io::ErrorKind::Unsupported, format!("Unsupported command: {command}")));
        }
    };

    // Dial through the configured userspace network stack.
    let (to_tunnel, mut from_tunnel, bound_addr) = match engine
        .open_stream(SocketAddr::new(address, port))
        .await
    {
        Ok(stream) => stream,
        Err(error) => {
            let message = error.to_string();
            let reply = if message.contains("refused") {
                5 // connectionRefused
            } else if message.contains("network is unreachable") {
                3 // networkUnreachable
            } else {
                4 // hostUnreachable
            };
            stream.write_all(&[5, reply, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, format!("Connect to {host}:{port} failed: {error}")));
        }
    };

    // sendReply uses target.LocalAddr() as the BND.ADDR/BND.PORT.
    let mut reply = [0u8; 10];
    reply[0] = 5;
    reply[1] = 0;
    reply[2] = 0;
    reply[3] = 1;
    match bound_addr.ip() {
        IpAddr::V4(address) => reply[4..8].copy_from_slice(&address.octets()),
        IpAddr::V6(_) => {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "IPv4-only SOCKS dial returned IPv6 local address"));
        }
    }
    reply[8..10].copy_from_slice(&bound_addr.port().to_be_bytes());
    stream.write_all(&reply).await?;

    let (mut client_read, mut client_write) = stream.into_split();

    // proxy(target, req.bufConn): client -> target.
    let mut upload = tokio::spawn(async move {
        let mut buffer = vec![0u8; 16384];
        loop {
            let count = client_read.read(&mut buffer).await?;
            if count == 0 {
                return Ok::<(), io::Error>(());
            }
            to_tunnel.send(buffer[..count].to_vec()).await
                .map_err(|error| io::Error::new(io::ErrorKind::BrokenPipe, error))?;
        }
    });

    // proxy(conn, target): target -> client. EOF half-closes the client write side.
    let mut download = tokio::spawn(async move {
        let copy_result = async {
            while let Some(buffer) = from_tunnel.recv().await {
                client_write.write_all(&buffer).await?;
            }
            Ok::<(), io::Error>(())
        }.await;
        // armon/go-socks5 ignores the CloseWrite error after io.Copy.
        let _ = client_write.shutdown().await;
        copy_result
    });

    // armon/go-socks5 returns on the first non-nil copy error; a clean EOF
    // half-closes that direction and waits for the other direction to finish.
    let relay_result = tokio::select! {
        result = &mut upload => {
            match result {
                Ok(Ok(())) => match (&mut download).await {
                    Ok(result) => result,
                    Err(error) => Err(io::Error::new(io::ErrorKind::Other, error)),
                },
                Ok(Err(error)) => {
                    download.abort();
                    Err(error)
                }
                Err(error) => {
                    download.abort();
                    Err(io::Error::new(io::ErrorKind::Other, error))
                }
            }
        }
        result = &mut download => {
            match result {
                Ok(Ok(())) => match (&mut upload).await {
                    Ok(result) => result,
                    Err(error) => Err(io::Error::new(io::ErrorKind::Other, error)),
                },
                Ok(Err(error)) => {
                    upload.abort();
                    Err(error)
                }
                Err(error) => {
                    upload.abort();
                    Err(io::Error::new(io::ErrorKind::Other, error))
                }
            }
        }
    };

    relay_result
}



fn normalize_ipv4_mapped(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(address)),
        address => address,
    }
}

fn socks_log_print(message: &str) {
    let timestamp = Local::now().format("%Y/%m/%d %H:%M:%S");
    eprintln!("{timestamp} {message}");
}

fn is_benign_socks_noise(message: &str) -> bool {
    let lower = message.to_lowercase();
    if lower.contains("blocked by rules") || lower.contains("ipv6") {
        return true;
    }
    if message.contains('[') && message.contains(']') && message.contains(':')
        && (lower.contains("no route") || lower.contains("connect to"))
    {
        return true;
    }
    lower.contains("::") && (lower.contains("no route") || lower.contains("failed"))
}

enum Socks5Address {
    Ip(IpAddr),
    Name(Vec<u8>),
    Unknown,
}

async fn read_socks5_address(stream: &mut TcpStream) -> io::Result<Socks5Address> {
    let mut address_type = [0u8; 1];
    stream.read_exact(&mut address_type).await?;
    match address_type[0] {
        1 => {
            let mut address = [0u8; 4];
            stream.read_exact(&mut address).await?;
            Ok(Socks5Address::Ip(IpAddr::V4(Ipv4Addr::from(address))))
        }
        4 => {
            let mut address = [0u8; 16];
            stream.read_exact(&mut address).await?;
            Ok(Socks5Address::Ip(IpAddr::V6(std::net::Ipv6Addr::from(address))))
        }
        3 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            let mut name = vec![0u8; length[0] as usize];
            stream.read_exact(&mut name).await?;
            Ok(Socks5Address::Name(name))
        }
        _ => Ok(Socks5Address::Unknown),
    }
}
