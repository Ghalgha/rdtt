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

/// Filters a batch received by the WireGuard bind, retaining only loopback
/// destinations and compacting the packet, size, and endpoint arrays in place.
/// This is the filtering loop used by the source loopbackOnlyBind.Open wrapper.
pub fn retain_loopback_packets(
    packets: &mut [Vec<u8>],
    sizes: &mut [usize],
    endpoints: &mut [Option<IpAddr>],
    received: usize,
) -> usize {
    let mut kept = 0;
    for index in 0..received {
        if endpoints[index].is_none_or(|address| !address.is_loopback()) {
            continue;
        }
        if kept != index {
            packets[kept] = packets[index].clone();
            sizes[kept] = sizes[index];
            endpoints[kept] = endpoints[index];
        }
        kept += 1;
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receive_batch_keeps_only_loopback_endpoints_and_compacts_parallel_arrays() {
        let mut packets = vec![vec![1], vec![2], vec![3], vec![4]];
        let mut sizes = vec![1, 2, 3, 4];
        let mut endpoints = vec![
            Some("192.0.2.1".parse().unwrap()),
            Some("127.0.0.1".parse().unwrap()),
            None,
            Some("::1".parse().unwrap()),
        ];

        let kept = retain_loopback_packets(&mut packets, &mut sizes, &mut endpoints, 4);

        assert_eq!(kept, 2);
        assert_eq!(&packets[..kept], &[vec![2], vec![4]]);
        assert_eq!(&sizes[..kept], &[2, 4]);
        assert_eq!(
            &endpoints[..kept],
            &[Some("127.0.0.1".parse().unwrap()), Some("::1".parse().unwrap())]
        );
    }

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
