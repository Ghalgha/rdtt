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
                    let mtu = value.parse::<i32>().map_err(|_| format!("MTU {value:?}: invalid"))?;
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
