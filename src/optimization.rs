use crate::utilities::run_cmd;

/// Applies the TCP BBR settings used by the original server.
pub fn enable_bbr() {
    eprintln!("[SYS] Оптимизация TCP...");
    let (output, _) = run_cmd(
        "bash",
        &["-c", "sysctl net.ipv4.tcp_congestion_control"],
    );
    if output.contains("bbr") {
        eprintln!("[SYS] BBR уже активен ✓");
        return;
    }

    let commands: &[(&str, &[&str])] = &[
        ("sysctl", &["-w", "net.core.default_qdisc=fq"]),
        ("sysctl", &["-w", "net.ipv4.tcp_congestion_control=bbr"]),
        ("sysctl", &["-w", "net.core.rmem_max=25165824"]),
        ("sysctl", &["-w", "net.core.wmem_max=25165824"]),
        ("sysctl", &["-w", "net.ipv4.tcp_rmem=4096 87380 25165824"]),
        ("sysctl", &["-w", "net.ipv4.tcp_wmem=4096 65536 25165824"]),
    ];

    for (name, args) in commands {
        let _ = run_cmd(name, args);
    }
    eprintln!("[SYS] BBR включен ✓");
}
