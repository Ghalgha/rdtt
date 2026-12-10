use rand::RngCore;

pub const CMD_TIMEOUT_MS: u64 = 900_000;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SshAuth {
    pub password: String,
    pub private_key: String,
    pub key_passphrase: String,
}

impl SshAuth {
    pub fn uses_key(&self) -> bool {
        !self.private_key.trim().is_empty()
    }

    pub fn sudo_password(&self) -> &str {
        &self.password
    }
}

/// Port of DeployTab.buildSshAuth.
pub fn build_ssh_auth(
    use_key: bool,
    password: &str,
    private_key: &str,
    key_passphrase: &str,
) -> SshAuth {
    if use_key {
        SshAuth {
            password: password.to_owned(),
            private_key: private_key.to_owned(),
            key_passphrase: key_passphrase.to_owned(),
        }
    } else {
        SshAuth {
            password: password.to_owned(),
            private_key: String::new(),
            key_passphrase: String::new(),
        }
    }
}

/// Port of DeployTab.generateAdminApiToken: 32 secure random bytes as lowercase hex.
pub fn generate_admin_api_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|error| error.to_string())?;
    Ok(hex::encode(bytes))
}

/// Port of DeployTab.shellQuote.
pub fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

/// Port of DeployTab.rootCommand.
pub fn root_command(command: &str) -> String {
    let quoted = shell_quote(command);
    format!(
        "if command -v sudo >/dev/null 2>&1; then sudo bash -c {quoted}; \
         elif [ \"$(id -u)\" = \"0\" ]; then bash -c {quoted}; \
         else echo 'error: root privileges required and sudo not found'; exit 1; fi"
    )
}

/// Port of DeployTab.File.containsBinaryToken.
pub fn contains_binary_token(data: &[u8], token: &str) -> bool {
    let needle = token.as_bytes();
    if needle.is_empty() || data.len() < needle.len() {
        return false;
    }
    data.windows(needle.len()).any(|window| window == needle)
}

/// Port of DeployTab.isUnsafeLegacyServerAsset.
pub fn is_unsafe_legacy_server_asset(data: &[u8]) -> bool {
    contains_binary_token(data, "/etc/wireguard")
        || (contains_binary_token(data, "wg0") && !contains_binary_token(data, "wdtt0"))
}

/// Port of DeployTab.normalizePort.
pub fn normalize_port(value: &str, fallback: &str) -> String {
    match value.parse::<i32>() {
        Ok(port) if (1..=65_535).contains(&port) => port.to_string(),
        _ => fallback.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_auth_selection_matches_source() {
        let auth = build_ssh_auth(true, "sudo-pass", "private-key", "key-pass");
        assert!(auth.uses_key());
        assert_eq!(auth.sudo_password(), "sudo-pass");
        assert_eq!(auth.private_key, "private-key");
        assert_eq!(auth.key_passphrase, "key-pass");

        let auth = build_ssh_auth(false, "password", "ignored-key", "ignored-pass");
        assert!(!auth.uses_key());
        assert_eq!(auth.private_key, "");
        assert_eq!(auth.key_passphrase, "");
    }

    #[test]
    fn generated_admin_token_is_32_bytes_of_lowercase_hex() {
        let token = generate_admin_api_token().unwrap();
        assert_eq!(token.len(), 64);
        assert!(token.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    }

    #[test]
    fn shell_commands_match_source_quoting() {
        assert_eq!(shell_quote("plain"), "'plain'");
        assert_eq!(shell_quote("a'b"), "'a'\"'\"'b'");
        let quoted = shell_quote("echo 'hello'");
        assert_eq!(
            root_command("echo 'hello'"),
            format!(
                "if command -v sudo >/dev/null 2>&1; then sudo bash -c {quoted}; elif [ \"$(id -u)\" = \"0\" ]; then bash -c {quoted}; else echo 'error: root privileges required and sudo not found'; exit 1; fi"
            )
        );
    }

    #[test]
    fn legacy_binary_checks_match_source() {
        assert!(is_unsafe_legacy_server_asset(b"contains /etc/wireguard"));
        assert!(is_unsafe_legacy_server_asset(b"old wg0 binary"));
        assert!(!is_unsafe_legacy_server_asset(b"wdtt0 without old wg0"));
        assert!(!is_unsafe_legacy_server_asset(b"clean binary"));
        assert!(contains_binary_token(b"abc\0def", "\0"));
        assert!(!contains_binary_token(b"abc", ""));
    }

    #[test]
    fn port_normalization_matches_source() {
        assert_eq!(normalize_port("22", "2222"), "22");
        assert_eq!(normalize_port("65535", "22"), "65535");
        assert_eq!(normalize_port("0", "22"), "22");
        assert_eq!(normalize_port("65536", "22"), "22");
        assert_eq!(normalize_port(" 22", "23"), "23");
        assert_eq!(normalize_port("-1", "22"), "22");
    }
}


#[derive(Clone, Debug, PartialEq)]
pub struct DeployProgressLine {
    pub value: f32,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq)]
pub enum DeployOutputLine {
    Progress(DeployProgressLine),
    Text(String),
    Suppressed,
}

pub fn prepare_sudo_command(command: &str) -> String {
    if command.contains("sudo") && !command.contains("sudo -S") {
        command.replace("sudo ", "sudo -S ")
    } else {
        command.to_owned()
    }
}

fn strip_ansi_color(line: &str) -> String {
    static ANSI: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    ANSI.get_or_init(|| regex::Regex::new(r"\x1b\[[;\d]*m").unwrap())
        .replace_all(line, "")
        .into_owned()
}

pub fn parse_deploy_progress_line(line: &str) -> Option<DeployProgressLine> {
    static PROGRESS: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let regex = PROGRESS.get_or_init(|| regex::Regex::new(r"^WDTT_PROGRESS\|(\d+\.?\d*)\|(.+)$").unwrap());
    let captures = regex.captures(line.trim())?;
    Some(DeployProgressLine {
        value: captures.get(1)?.as_str().parse::<f32>().unwrap_or(0.0),
        message: captures.get(2)?.as_str().to_owned(),
    })
}

pub fn parse_stdout_line(line: &str) -> DeployOutputLine {
    if let Some(progress) = parse_deploy_progress_line(line) {
        return DeployOutputLine::Progress(progress);
    }
    if line.contains("WDTT_PROGRESS") {
        return DeployOutputLine::Suppressed;
    }
    DeployOutputLine::Text(strip_ansi_color(line))
}

pub fn should_report_stdout_error(clean_line: &str) -> bool {
    clean_line.contains("[✗]") || clean_line.contains("FAIL") || (clean_line.to_ascii_lowercase().contains("error") && !clean_line.contains("2>/dev/null"))
}

pub fn should_report_stderr_error(clean_line: &str) -> bool {
    !clean_line.trim().is_empty() && !clean_line.starts_with("Warning:")
}

pub fn parse_stderr_line(line: &str) -> DeployOutputLine {
    if line.contains("password for") {
        return DeployOutputLine::Suppressed;
    }
    DeployOutputLine::Text(strip_ansi_color(line))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeployFailure {
    TunPermissionDenied,
    ScriptError,
    MissingAdminCertPin,
    ServiceNotActive,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeployEvaluation {
    pub success: bool,
    pub admin_api_token: String,
    pub admin_cert_pin: String,
    pub failure: Option<DeployFailure>,
}

pub fn evaluate_deploy_output(output: &str, admin_api_token: &str) -> DeployEvaluation {
    static PIN: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let regex = PIN.get_or_init(|| regex::Regex::new(r"WDTT_ADMIN_PIN\|(sha256/[A-Za-z0-9+/=]+)").unwrap());
    let cert_pin = regex.captures(output)
        .and_then(|captures| captures.get(1))
        .map(|value| value.as_str().to_owned())
        .unwrap_or_default();

    let failure = if output.contains("WDTT_DEPLOY_OK") && !cert_pin.is_empty() {
        None
    } else if output.contains("CreateTUN") && output.contains("operation not permitted") {
        Some(DeployFailure::TunPermissionDenied)
    } else if output.contains("error:") {
        Some(DeployFailure::ScriptError)
    } else if cert_pin.is_empty() {
        Some(DeployFailure::MissingAdminCertPin)
    } else {
        Some(DeployFailure::ServiceNotActive)
    };

    DeployEvaluation {
        success: failure.is_none(),
        admin_api_token: if failure.is_none() { admin_api_token.to_owned() } else { String::new() },
        admin_cert_pin: cert_pin,
        failure,
    }
}

pub fn build_deploy_command(
    admin_id: &str,
    dns_servers: &str,
    dtls_port: i32,
    wg_port: i32,
    ssh_port: i32,
    direct_port: Option<i32>,
    raw_port: Option<i32>,
) -> String {
    let direct = direct_port.map(|port| format!("WDTT_DIRECT_PORT={port} ")).unwrap_or_default();
    let raw = raw_port.map(|port| format!("WDTT_RAW_PORT={port} ")).unwrap_or_default();
    root_command(&format!(
        "chmod 600 /tmp/wdtt-admin.token /tmp/wdtt-main.password /tmp/wdtt-bot.token && env WDTT_ADMIN_ID={} WDTT_DNS_SERVERS={} WDTT_DTLS_PORT={dtls_port} WDTT_WG_PORT={wg_port} WDTT_SSH_PORT={ssh_port} {direct}{raw}bash /tmp/deploy.sh",
        shell_quote(admin_id), shell_quote(dns_servers),
    ))
}

pub fn uninstall_commands(dtls_port: i32, wg_port: i32, ssh_port: i32) -> Vec<(String, u64)> {
    vec![
        (root_command("systemctl unmask wdtt 2>/dev/null || true; systemctl stop wdtt 2>/dev/null || true; systemctl disable wdtt 2>/dev/null || true; rm -f /etc/systemd/system/wdtt.service; systemctl daemon-reload 2>/dev/null || true"), 15_000),
        (root_command(&format!("[ -f /tmp/deploy.sh ] && env WDTT_DTLS_PORT={dtls_port} WDTT_WG_PORT={wg_port} WDTT_SSH_PORT={ssh_port} bash /tmp/deploy.sh uninstall 2>/dev/null || true")), 30_000),
        (root_command("pkill -x wdtt-server 2>/dev/null || true; rm -f /usr/local/bin/wdtt-server"), 10_000),
        (root_command(&format!(
            "if command -v iptables >/dev/null 2>&1; then for i in 1 2 3 4 5; do for iface in $(ls /sys/class/net 2>/dev/null || true); do iptables -t nat -D POSTROUTING -s 10.66.0.0/16 -o \"$iface\" -m comment --comment WDTT_MANAGED -j MASQUERADE 2>/dev/null || true; done; iptables -D INPUT -p udp --dport {dtls_port} -m comment --comment WDTT_MANAGED -j ACCEPT 2>/dev/null || true; iptables -D INPUT -p udp --dport {wg_port} -m comment --comment WDTT_MANAGED -j ACCEPT 2>/dev/null || true; iptables -D INPUT -p udp --dport 56000 -m comment --comment WDTT_MANAGED -j ACCEPT 2>/dev/null || true; iptables -D INPUT -p udp --dport 56001 -m comment --comment WDTT_MANAGED -j ACCEPT 2>/dev/null || true; iptables -D INPUT -p tcp --dport 56002 -m comment --comment WDTT_MANAGED -j ACCEPT 2>/dev/null || true; iptables -D INPUT -p tcp --dport {ssh_port} -m comment --comment WDTT_MANAGED -j ACCEPT 2>/dev/null || true; iptables -D INPUT -p tcp --dport 22 -m comment --comment WDTT_MANAGED -j ACCEPT 2>/dev/null || true; iptables -D FORWARD -i wdtt0 -m comment --comment WDTT_MANAGED -j ACCEPT 2>/dev/null || true; iptables -D FORWARD -o wdtt0 -m comment --comment WDTT_MANAGED -j ACCEPT 2>/dev/null || true; done; fi; if command -v nft >/dev/null 2>&1; then nft delete table ip wdtt 2>/dev/null || true; nft delete table inet wdtt 2>/dev/null || true; nft delete table inet wdtt_mangle 2>/dev/null || true; fi"
        )), 15_000),
        (root_command("ip link show wdtt0 >/dev/null 2>&1 && ip link del wdtt0 2>/dev/null || true; [ -d /etc/wdtt ] && find /etc/wdtt -mindepth 1 -maxdepth 1 ! -name passwords.json -exec rm -rf {} + 2>/dev/null || true; [ -f /etc/wdtt/passwords.json ] && chmod 600 /etc/wdtt/passwords.json 2>/dev/null || true"), 10_000),
        (root_command("rm -f /etc/sysctl.d/99-wdtt.conf; sysctl --system >/dev/null 2>&1 || true"), 15_000),
    ]
}

/// Port of the DNS server string construction in DeployTab.performDeploy.
pub fn build_dns_servers(dns1: &str, dns2: &str) -> String {
    format!(
        "{}{}",
        if !dns1.trim().is_empty() { dns1 } else { "1.1.1.1" },
        if !dns2.trim().is_empty() { format!(",{dns2}") } else { String::new() }
    )
}

/// Extracts WDTT_ADMIN_PIN exactly as DeployTab.performDeploy does.
pub fn extract_admin_cert_pin(output: &str) -> String {
    static PIN: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let regex = PIN.get_or_init(|| regex::Regex::new(r"WDTT_ADMIN_PIN\|(sha256/[A-Za-z0-9+/=]+)").unwrap());
    regex.captures(output)
        .and_then(|captures| captures.get(1))
        .map(|value| value.as_str().to_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod deploy_helper_extra_tests {
    use super::*;

    #[test]
    fn dns_server_string_matches_perform_deploy() {
        assert_eq!(build_dns_servers("9.9.9.9", "8.8.8.8"), "9.9.9.9,8.8.8.8");
        assert_eq!(build_dns_servers("", "8.8.8.8"), "1.1.1.1,8.8.8.8");
        assert_eq!(build_dns_servers("9.9.9.9", ""), "9.9.9.9");
        assert_eq!(build_dns_servers("  ", ""), "1.1.1.1");
        assert_eq!(build_dns_servers(" 9.9.9.9 ", " 8.8.8.8 "), " 9.9.9.9 , 8.8.8.8 ");
    }

    #[test]
    fn admin_cert_pin_extraction_matches_deploy_output_regex() {
        assert_eq!(
            extract_admin_cert_pin("before WDTT_ADMIN_PIN|sha256/AbC+/== after"),
            "sha256/AbC+/=="
        );
        assert_eq!(extract_admin_cert_pin("WDTT_ADMIN_PIN|sha256/abc-_"), "sha256/abc");
        assert_eq!(extract_admin_cert_pin("no pin"), "");
    }

}

#[cfg(test)]
mod deploy_output_tests {
    use super::*;

    #[test]
    fn sudo_and_progress_output_match_ssh_client() {
        assert_eq!(prepare_sudo_command("sudo id"), "sudo -S id");
        assert_eq!(prepare_sudo_command("sudo -S id"), "sudo -S id");
        assert_eq!(prepare_sudo_command("echo sudo"), "echo sudo");
        assert_eq!(parse_deploy_progress_line(" WDTT_PROGRESS|0.08|Installing "), Some(DeployProgressLine { value: 0.08, message: "Installing".into() }));
        assert_eq!(parse_stdout_line("WDTT_PROGRESS invalid"), DeployOutputLine::Suppressed);
        assert_eq!(parse_stderr_line("sudo: password for root"), DeployOutputLine::Suppressed);
        assert!(should_report_stdout_error("[✗] failed"));
        assert!(should_report_stdout_error("error: failed"));
        assert!(!should_report_stdout_error("command 2>/dev/null"));
        assert!(!should_report_stderr_error("Warning: host key changed"));
        assert!(should_report_stderr_error("fatal error"));
        assert_eq!(parse_stdout_line("\u{001B}[31mFAIL\u{001B}[0m"), DeployOutputLine::Text("FAIL".into()));
    }

    #[test]
    fn deploy_result_selection_matches_original_branch_order() {
        let ok = evaluate_deploy_output("WDTT_DEPLOY_OK\nWDTT_ADMIN_PIN|sha256/abc==", "token");
        assert!(ok.success);
        assert_eq!(ok.admin_api_token, "token");
        assert_eq!(ok.admin_cert_pin, "sha256/abc==");
        assert_eq!(evaluate_deploy_output("CreateTUN operation not permitted error:", "token").failure, Some(DeployFailure::TunPermissionDenied));
        assert_eq!(evaluate_deploy_output("error: failed", "token").failure, Some(DeployFailure::ScriptError));
        assert_eq!(evaluate_deploy_output("WDTT_DEPLOY_OK", "token").failure, Some(DeployFailure::MissingAdminCertPin));
        assert_eq!(evaluate_deploy_output("WDTT_ADMIN_PIN|sha256/abc==", "token").failure, Some(DeployFailure::ServiceNotActive));
    }

    #[test]
    fn deploy_command_keeps_environment_order_and_quoting() {
        let command = build_deploy_command("admin'1", "1.1.1.1,1.0.0.1", 56000, 56001, 22, Some(56002), None);
        assert_eq!(shell_quote("admin'1"), "'admin'\"'\"'1'");
        let admin = command.find("WDTT_ADMIN_ID=").unwrap();
        let dns = command.find("WDTT_DNS_SERVERS=").unwrap();
        let dtls = command.find("WDTT_DTLS_PORT=56000").unwrap();
        let direct = command.find("WDTT_DIRECT_PORT=56002").unwrap();
        assert!(admin < dns && dns < dtls && dtls < direct);
        assert!(command.contains("bash -c"));
        
        
    }

    #[test]
    fn uninstall_sequence_has_original_timeouts_and_commands() {
        let commands = uninstall_commands(56000, 56001, 2222);
        assert_eq!(commands.iter().map(|(_, timeout)| *timeout).collect::<Vec<_>>(), vec![15_000, 30_000, 10_000, 15_000, 10_000, 15_000]);
        assert!(commands[1].0.contains("WDTT_DTLS_PORT=56000 WDTT_WG_PORT=56001 WDTT_SSH_PORT=2222"));
        assert!(commands[3].0.contains("10.66.0.0/16"));
        assert!(commands[4].0.contains("! -name passwords.json"));
    }
}
