use std::fs;
use std::process::{Command, Stdio};
use std::sync::{OnceLock, RwLock};

use chrono::Local;

use crate::server_core::{RAW_SERVER_CIDR, WG_SERVER_CIDR};
use crate::utilities::{command_exists, get_default_interface};

static NAT_TYPE: OnceLock<RwLock<String>> = OnceLock::new();

fn log_line(message: &str) {
    eprintln!("{} {message}", Local::now().format("%Y/%m/%d %H:%M:%S"));
}

fn nat_type_storage() -> &'static RwLock<String> {
    NAT_TYPE.get_or_init(|| RwLock::new("Инициализация...".to_string()))
}

pub fn nat_type() -> String {
    nat_type_storage()
        .read()
        .map(|value| value.clone())
        .unwrap_or_default()
}

fn set_nat_type(value: &str) {
    if let Ok(mut current) = nat_type_storage().write() {
        *current = value.to_string();
    }
}

fn run_silent(program: &str, args: &[&str]) {
    let _ = Command::new(program)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

// ==================== NAT ====================
pub fn setup_full_cone_nat(wg_iface: &str) -> Result<(), String> {
    log_line("[NAT] ══════════════════════════════════════");

    let _ = fs::write("/proc/sys/net/ipv4/ip_forward", b"1");

    let ext_iface = get_default_interface();
    log_line(&format!("[NAT] Внешний: {ext_iface}"));

    if command_exists("iptables") {
        for _ in 0..5 {
            run_silent(
                "iptables",
                &[
                    "-t", "nat", "-D", "POSTROUTING", "-s", WG_SERVER_CIDR, "-o",
                    &ext_iface, "-m", "comment", "--comment", "WDTT_MANAGED", "-j",
                    "MASQUERADE",
                ],
            );
        }
        run_silent(
            "iptables",
            &[
                "-t", "nat", "-I", "POSTROUTING", "1", "-s", WG_SERVER_CIDR, "-o",
                &ext_iface, "-m", "comment", "--comment", "WDTT_MANAGED", "-j",
                "MASQUERADE",
            ],
        );
        set_nat_type("MASQUERADE iptables ✅");
        setup_forward_rules(wg_iface);
    } else if command_exists("nft") {
        setup_nft_nat(&ext_iface);
        set_nat_type("MASQUERADE nft ✅");
        setup_forward_rules(wg_iface);
    } else {
        let message = "NAT не настроен: нет iptables/nft";
        set_nat_type(message);
        log_line(&format!("[NAT] WARNING: {message}"));
    }

    log_line(&format!("[NAT] Режим: {}", nat_type()));
    eprintln!("[NAT] ══════════════════════════════════════");
    Ok(())
}

fn setup_nft_nat(ext_iface: &str) {
    run_silent("nft", &["add", "table", "ip", "wdtt"]);
    run_silent(
        "nft",
        &[
            "add",
            "chain",
            "ip",
            "wdtt",
            "postrouting",
            "{ type nat hook postrouting priority 100; }",
        ],
    );
    run_silent(
        "nft",
        &[
            "add",
            "rule",
            "ip",
            "wdtt",
            "postrouting",
            "ip",
            "saddr",
            WG_SERVER_CIDR,
            "oifname",
            ext_iface,
            "masquerade",
        ],
    );
}

pub fn setup_raw_nat(raw_iface: &str) -> Result<(), String> {
    let ext_iface = get_default_interface();
    log_line(&format!("[RAW-NAT] Внешний: {ext_iface}"));

    if command_exists("iptables") {
        for _ in 0..5 {
            run_silent(
                "iptables",
                &[
                    "-t", "nat", "-D", "POSTROUTING", "-s", RAW_SERVER_CIDR, "-o",
                    &ext_iface, "-m", "comment", "--comment", "WDTT_RAW_MANAGED", "-j",
                    "MASQUERADE",
                ],
            );
        }
        run_silent(
            "iptables",
            &[
                "-t", "nat", "-I", "POSTROUTING", "1", "-s", RAW_SERVER_CIDR, "-o",
                &ext_iface, "-m", "comment", "--comment", "WDTT_RAW_MANAGED", "-j",
                "MASQUERADE",
            ],
        );
        setup_forward_rules(raw_iface);
        setup_raw_mss_clamping();
    } else if command_exists("nft") {
        run_silent("nft", &["add", "table", "ip", "wdttraw"]);
        run_silent(
            "nft",
            &[
                "add",
                "chain",
                "ip",
                "wdttraw",
                "postrouting",
                "{ type nat hook postrouting priority 100; }",
            ],
        );
        run_silent(
            "nft",
            &[
                "add",
                "rule",
                "ip",
                "wdttraw",
                "postrouting",
                "ip",
                "saddr",
                RAW_SERVER_CIDR,
                "oifname",
                &ext_iface,
                "masquerade",
            ],
        );
        setup_forward_rules(raw_iface);
        setup_raw_mss_clamping();
    } else {
        return Err("нет iptables/nft для NAT raw-интерфейса".to_string());
    }

    Ok(())
}

fn setup_raw_mss_clamping() {
    if command_exists("iptables") {
        for direction in ["-s", "-d"] {
            run_silent(
                "iptables",
                &[
                    "-t", "mangle", "-D", "FORWARD", direction, RAW_SERVER_CIDR, "-p",
                    "tcp", "-m", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m",
                    "comment", "--comment", "WDTT_RAW_MANAGED", "-j", "TCPMSS",
                    "--clamp-mss-to-pmtu",
                ],
            );
            run_silent(
                "iptables",
                &[
                    "-t", "mangle", "-I", "FORWARD", direction, RAW_SERVER_CIDR, "-p",
                    "tcp", "-m", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m",
                    "comment", "--comment", "WDTT_RAW_MANAGED", "-j", "TCPMSS",
                    "--clamp-mss-to-pmtu",
                ],
            );
        }
        return;
    }

    if command_exists("nft") {
        run_silent("nft", &["add", "table", "inet", "wdttraw_mangle"]);
        run_silent(
            "nft",
            &[
                "add",
                "chain",
                "inet",
                "wdttraw_mangle",
                "forward",
                "{ type filter hook forward priority -150; policy accept; }",
            ],
        );
        run_silent(
            "nft",
            &[
                "add", "rule", "inet", "wdttraw_mangle", "forward", "ip", "saddr",
                RAW_SERVER_CIDR, "tcp", "flags", "syn", "tcp", "option", "maxseg",
                "size", "set", "rt", "mtu",
            ],
        );
        run_silent(
            "nft",
            &[
                "add", "rule", "inet", "wdttraw_mangle", "forward", "ip", "daddr",
                RAW_SERVER_CIDR, "tcp", "flags", "syn", "tcp", "option", "maxseg",
                "size", "set", "rt", "mtu",
            ],
        );
    }
}

fn setup_forward_rules(wg_iface: &str) {
    if command_exists("iptables") {
        for _ in 0..5 {
            run_silent(
                "iptables",
                &[
                    "-D", "FORWARD", "-i", wg_iface, "-m", "comment", "--comment",
                    "WDTT_MANAGED", "-j", "ACCEPT",
                ],
            );
            run_silent(
                "iptables",
                &[
                    "-D", "FORWARD", "-o", wg_iface, "-m", "comment", "--comment",
                    "WDTT_MANAGED", "-j", "ACCEPT",
                ],
            );
        }
        run_silent(
            "iptables",
            &[
                "-A", "FORWARD", "-i", wg_iface, "-m", "comment", "--comment",
                "WDTT_MANAGED", "-j", "ACCEPT",
            ],
        );
        run_silent(
            "iptables",
            &[
                "-A", "FORWARD", "-o", wg_iface, "-m", "comment", "--comment",
                "WDTT_MANAGED", "-j", "ACCEPT",
            ],
        );
        return;
    }

    if command_exists("nft") {
        run_silent("nft", &["add", "table", "inet", "wdtt"]);
        run_silent(
            "nft",
            &[
                "add",
                "chain",
                "inet",
                "wdtt",
                "forward",
                "{ type filter hook forward priority 0; policy accept; }",
            ],
        );
        run_silent(
            "nft",
            &["add", "rule", "inet", "wdtt", "forward", "iifname", wg_iface, "accept"],
        );
        run_silent(
            "nft",
            &["add", "rule", "inet", "wdtt", "forward", "oifname", wg_iface, "accept"],
        );
    }
}
