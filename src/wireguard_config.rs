use std::net::IpAddr;

use crate::utilities::run_cmd;

/// Matches the source loopback-only WireGuard bind policy.
pub fn allows_wireguard_endpoint(destination: Option<IpAddr>) -> bool {
    destination.is_some_and(|address| address.is_loopback())
}

/// Configures the TUN interface using the same commands and order as the Go source.
pub fn configure_interface(iface_name: &str, server_cidr: &str, mtu: usize) -> Result<(), String> {
    let mtu_value = mtu.to_string();
    let commands: [(&str, Vec<&str>); 3] = [
        ("ip", vec!["addr", "add", server_cidr, "dev", iface_name]),
        ("ip", vec!["link", "set", "mtu", &mtu_value, "dev", iface_name]),
        ("ip", vec!["link", "set", iface_name, "up"]),
    ];

    for (program, args) in commands {
        let (output, error) = run_cmd(program, &args);
        if error.is_some() && !output.contains("File exists") {
            let command = std::iter::once(program)
                .chain(args.iter().copied())
                .collect::<Vec<_>>()
                .join(" ");
            return Err(format!("{command}: {output}"));
        }
    }
    Ok(())
}

/// Builds the client configuration with the exact field order and formatting
/// used by the original buildClientConfig function.
pub fn build_client_config(
    server_public: &str,
    client_private: &str,
    client_ip: &str,
    client_port: &str,
    dns: &str,
    mtu: usize,
    keepalive: u16,
) -> String {
    format!(
        "[Interface]\nPrivateKey = {client_private}\nAddress = {client_ip}/32\nDNS = {dns}\nMTU = {mtu}\n\n[Peer]\nPublicKey = {server_public}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:{client_port}\nPersistentKeepalive = {keepalive}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_bind_rejects_missing_and_non_loopback_endpoints() {
        assert!(!allows_wireguard_endpoint(None));
        assert!(allows_wireguard_endpoint(Some("127.0.0.1".parse().unwrap())));
        assert!(allows_wireguard_endpoint(Some("::1".parse().unwrap())));
        assert!(!allows_wireguard_endpoint(Some("192.0.2.1".parse().unwrap())));
        assert!(!allows_wireguard_endpoint(Some("2001:db8::1".parse().unwrap())));
    }

    #[test]
    fn client_config_preserves_source_format_and_order() {
        assert_eq!(
            build_client_config("server-pub", "client-priv", "10.66.66.2", "56002", "8.8.8.8", 1280, 25),
            "[Interface]\nPrivateKey = client-priv\nAddress = 10.66.66.2/32\nDNS = 8.8.8.8\nMTU = 1280\n\n[Peer]\nPublicKey = server-pub\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:56002\nPersistentKeepalive = 25"
        );
    }
}
