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
