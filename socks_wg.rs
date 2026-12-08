use std::net::IpAddr;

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
    let raw = STANDARD.decode(value.trim()).map_err(|e| e.to_string())?;
    if raw.len() != 32 {
        return Err(format!("wireguard key must be 32 bytes, got {}", raw.len()));
    }
    Ok(hex::encode(raw))
}

fn parse_ip_prefix_or_addr(value: &str) -> Result<IpAddr, String> {
    if let Some((address, prefix)) = value.split_once('/') {
        let ip: IpAddr = address.parse().map_err(|e| format!("{e}"))?;
        let bits: u32 = prefix.parse().map_err(|_| format!("invalid prefix {prefix:?}"))?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if bits > max { return Err(format!("prefix length {bits} out of range")); }
        Ok(ip)
    } else {
        value.parse().map_err(|e| format!("{e}"))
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
                        cfg.dns.push(part.parse::<IpAddr>()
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
                    let n = value.parse::<i32>().map_err(|_| format!("PersistentKeepalive {value:?}: invalid"))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn defaults_match_source() {
        let key = STANDARD.encode([1u8; 32]);
        let config = format!("[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {key}\nEndpoint = 127.0.0.1:56001\n");
        let parsed = parse_wg_quick(&config).unwrap();
        assert_eq!(parsed.mtu, 1280);
        assert_eq!(parsed.keepalive, 25);
        assert_eq!(parsed.dns, vec!["1.1.1.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(parsed.allowed_ips, vec!["0.0.0.0/0"]);
    }
}


use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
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

    let (endpoint_host, endpoint_port) =
        crate::turn_endpoint::split_host_port_default(&cfg.endpoint, "")
            .map_err(|error| format!("WireGuard endpoint: {error}"))?;
    let endpoint_port = endpoint_port
        .parse::<u16>()
        .map_err(|error| format!("WireGuard endpoint port: {error}"))?;
    let endpoint = crate::dns_chain::resolve_host_port(&endpoint_host, endpoint_port)
        .map_err(|error| format!("WireGuard endpoint resolution: {error}"))?
        .into_iter()
        .next()
        .ok_or_else(|| format!("WireGuard endpoint did not resolve: {}", cfg.endpoint))?;

    let bind_ip = if endpoint.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
    };
    let transport = wgproxyrs::tunnel::UdpTransport::new(
        SocketAddr::new(bind_ip, 0),
        endpoint,
    )
    .map_err(|error| format!("WireGuard UDP bind: {error}"))?;

    let tunnel = wgproxyrs::tunnel::WgTunnel::new(
        private_key,
        peer_public_key,
        None,
        if cfg.keepalive == 0 { None } else { Some(cfg.keepalive) },
        Box::new(transport),
    );
    let allowed_ips = cfg.allowed_ips
        .iter()
        .map(|value| wgproxyrs::config::Cidr::parse(value).map_err(|error| error.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    let addresses = cfg.addresses
        .iter()
        .copied()
        .map(|address| {
            let prefix = if address.is_ipv4() { 32 } else { 128 };
            wgproxyrs::config::Cidr::new(address, prefix)
                .map_err(|error| error.to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;

    let (engine, engine_thread) = wgproxyrs::stack::spawn_engine(
        vec![wgproxyrs::stack::PeerTunnel {
            tunnel,
            allowed_ips,
            endpoint: cfg.endpoint.clone(),
        }],
        wgproxyrs::stack::EngineConfig {
            addresses,
            dns_servers: cfg.dns.clone(),
            mtu: cfg.mtu,
        },
    );

    let listener = match TcpListener::bind(listen_addr).await {
        Ok(listener) => listener,
        Err(error) => {
            engine.stop();
            let _ = engine_thread.join();
            return Err(format!("listen {listen_addr}: {error}"));
        }
    };

    eprintln!("[SOCKS] WireGuard userspace поднят: {endpoint}");
    eprintln!("[SOCKS] listening {listen_addr}");

    loop {
        tokio::select! {
            _ = cancellation.cancelled() => break,
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let engine = engine.clone();
                        let cancellation = cancellation.clone();
                        let username = username.to_owned();
                        let password = password.to_owned();
                        tokio::spawn(async move {
                            let session_cancel = cancellation.clone();
                            tokio::select! {
                                _ = session_cancel.cancelled() => {}
                                _ = handle_socks5_connection(
                                    stream,
                                    engine,
                                    auth_enabled,
                                    &username,
                                    &password,
                                    cancellation,
                                ) => {}
                            }
                        });
                    }
                    Err(error) => {
                        engine.stop();
                        let _ = engine_thread.join();
                        return Err(format!("SOCKS5 accept: {error}"));
                    }
                }
            }
        }
    }

    engine.stop();
    let _ = engine_thread.join();
    Ok(())
}

async fn handle_socks5_connection(
    mut stream: TcpStream,
    engine: wgproxyrs::stack::EngineHandle,
    auth_enabled: bool,
    username: &str,
    password: &str,
    cancellation: CancellationToken,
) -> io::Result<()> {
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0u8; greeting[1] as usize];
    stream.read_exact(&mut methods).await?;

    let required_method = if auth_enabled { 2 } else { 0 };
    if !methods.contains(&required_method) {
        stream.write_all(&[5, 0xff]).await?;
        return Ok(());
    }
    stream.write_all(&[5, required_method]).await?;

    if auth_enabled {
        let mut auth_header = [0u8; 2];
        stream.read_exact(&mut auth_header).await?;
        if auth_header[0] != 1 {
            stream.write_all(&[1, 1]).await?;
            return Ok(());
        }
        let mut supplied_user = vec![0u8; auth_header[1] as usize];
        stream.read_exact(&mut supplied_user).await?;
        let mut pass_len = [0u8; 1];
        stream.read_exact(&mut pass_len).await?;
        let mut supplied_pass = vec![0u8; pass_len[0] as usize];
        stream.read_exact(&mut supplied_pass).await?;
        if supplied_user != username.as_bytes() || supplied_pass != password.as_bytes() {
            stream.write_all(&[1, 1]).await?;
            return Ok(());
        }
        stream.write_all(&[1, 0]).await?;
    }

    let mut request = [0u8; 4];
    stream.read_exact(&mut request).await?;
    if request[0] != 5 || request[2] != 0 {
        stream.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(());
    }
    if request[1] != 1 {
        stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(());
    }

    while !engine.is_up() {
        tokio::select! {
            _ = cancellation.cancelled() => return Ok(()),
            _ = tokio::time::sleep(std::time::Duration::from_millis(250)) => {}
        }
    }

    let host = match request[3] {
        1 => {
            let mut address = [0u8; 4];
            stream.read_exact(&mut address).await?;
            IpAddr::V4(Ipv4Addr::from(address)).to_string()
        }
        3 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            let mut name = vec![0u8; length[0] as usize];
            stream.read_exact(&mut name).await?;
            match String::from_utf8(name) {
                Ok(name) => name,
                Err(_) => {
                    stream.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    return Ok(());
                }
            }
        }
        4 => {
            let mut address = [0u8; 16];
            stream.read_exact(&mut address).await?;
            stream.read_exact(&mut [0u8; 2]).await?;
            stream.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Ok(());
        }
        _ => {
            stream.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Ok(());
        }
    };
    let mut port_bytes = [0u8; 2];
    stream.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);

    let address = match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => IpAddr::V4(address),
        Ok(IpAddr::V6(_)) => {
            stream.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Ok(());
        }
        Err(_) => match engine.resolve(&host).await {
            Ok(IpAddr::V4(address)) => IpAddr::V4(address),
            Ok(IpAddr::V6(_)) | Err(_) => {
                stream.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                return Ok(());
            }
        },
    };

    let (to_tunnel, mut from_tunnel) = match engine
        .open_stream(SocketAddr::new(address, port))
        .await
    {
        Ok(stream) => stream,
        Err(_) => {
            stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Ok(());
        }
    };

    stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let (mut client_read, mut client_write) = stream.into_split();

    let mut upload = tokio::spawn(async move {
        let mut buffer = vec![0u8; 16384];
        loop {
            let count = match client_read.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(count) => count,
            };
            if to_tunnel.send(buffer[..count].to_vec()).await.is_err() {
                break;
            }
        }
    });
    let mut download = tokio::spawn(async move {
        while let Some(buffer) = from_tunnel.recv().await {
            if client_write.write_all(&buffer).await.is_err() {
                break;
            }
        }
        let _ = client_write.shutdown().await;
    });

    tokio::select! {
        _ = cancellation.cancelled() => {
            upload.abort();
            download.abort();
        }
        _ = async {
            let _ = (&mut upload).await;
            let _ = (&mut download).await;
        } => {}
    }
    Ok(())
}
