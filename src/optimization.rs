use crate::utilities::run_cmd;
use chrono::Local;

fn log_println(message: &str) {
    eprintln!("{} {message}", Local::now().format("%Y/%m/%d %H:%M:%S"));
}
use chrono::Local;

fn log_println(message: &str) {
    eprintln!("{} {message}", Local::now().format("%Y/%m/%d %H:%M:%S"));
}

/// Applies the TCP BBR settings used by the original server.
pub fn enable_bbr() {
    log_println("[SYS] Оптимизация TCP...");
    let (output, _) = run_cmd(
        "bash",
        &["-c", "sysctl net.ipv4.tcp_congestion_control"],
    );
    if output.contains("bbr") {
        log_println("[SYS] BBR уже активен ✓");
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
    log_println("[SYS] BBR включен ✓");
}
