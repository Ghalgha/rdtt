use std::net::{IpAddr, Ipv4Addr};

/// Selects the first IPv4 result, matching the Go netstack resolver.
pub fn first_ipv4_address(name: &str, addresses: &[String]) -> Result<Ipv4Addr, String> {
    for address in addresses {
        if let Ok(ip) = address.parse::<IpAddr>() {
            if let IpAddr::V4(ipv4) = ip {
                return Ok(ipv4);
            }
        }
    }
    Err(format!("no IPv4 addresses for {name}"))
}

/// The source SOCKS rule allows absent destinations and IPv4, but rejects IPv6.
pub fn allows_destination(ip: Option<IpAddr>) -> bool {
    ip.map(|address| address.is_ipv4()).unwrap_or(true)
}

/// Filters only the benign SOCKS diagnostics suppressed by the Go logger.
pub fn is_benign_socks_noise(message: &str) -> bool {
    let lower = message.to_lowercase();
    if lower.contains("blocked by rules") || lower.contains("ipv6") {
        return true;
    }
    if message.contains('[') && message.contains(']') && message.contains(':') {
        if lower.contains("no route") || lower.contains("connect to") {
            return true;
        }
    }
    message.contains("::")
        && (lower.contains("no route") || lower.contains("failed"))
}

/// Returns true for an IPv6 literal in a host:port address, as in dialIPv4Only.
pub fn should_skip_ipv6_dial(address: &str) -> bool {
    let Some((host, _port)) = address.rsplit_once(':') else {
        return false;
    };
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolver_selects_first_ipv4_only() {
        let addresses = vec!["2001:db8::1".into(), "192.0.2.4".into(), "192.0.2.5".into()];
        assert_eq!(first_ipv4_address("example.test", &addresses).unwrap(), Ipv4Addr::new(192, 0, 2, 4));
        assert_eq!(first_ipv4_address("example.test", &["2001:db8::1".into()]).unwrap_err(), "no IPv4 addresses for example.test");
    }

    #[test]
    fn ipv6_policy_and_log_filter_match_source_rules() {
        assert!(allows_destination(Some("192.0.2.1".parse().unwrap())));
        assert!(!allows_destination(Some("2001:db8::1".parse().unwrap())));
        assert!(allows_destination(None));
        assert!(is_benign_socks_noise("request blocked by rules"));
        assert!(is_benign_socks_noise("connect to [2001:db8::1]:443: no route"));
        assert!(!is_benign_socks_noise("authentication failed"));
        assert!(should_skip_ipv6_dial("[2001:db8::1]:443"));
        assert!(!should_skip_ipv6_dial("192.0.2.1:443"));
    }
}
