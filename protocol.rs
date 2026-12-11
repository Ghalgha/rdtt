use std::io::{self, Read, Write};
use std::time::Duration;

pub trait ProtocolConn: Read + Write {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
}

pub fn request_config<C: ProtocolConn>(
    conn: &mut C, local_port: &str, device_id: &str, password: &str
) -> Result<Vec<u8>, String> {
    let payload = format!("GETCONF:{local_port}|{device_id}|{password}");
    conn.write_all(payload.as_bytes()).map_err(|e| format!("отправка GETCONF: {e}"))?;
    conn.set_read_timeout(Some(Duration::from_secs(45)))
        .map_err(|e| format!("установка дедлайна: {e}"))?;
    let mut buffer = [0u8; 4096];
    let read_result = conn.read(&mut buffer);
    let _ = conn.set_read_timeout(None);
    let n = read_result.map_err(|e| format!("чтение ответа конфига: {e}"))?;
    let response = &buffer[..n];
    if response == b"NOCONF" { return Ok(Vec::new()); }
    if let Some(reason) = response.strip_prefix(b"DENIED:") {
        let message = match reason {
            b"wrong_password" => "неверный пароль подключения".to_string(),
            b"expired" => "срок действия пароля истёк".to_string(),
            b"device_mismatch" => "пароль привязан к другому устройству".to_string(),
            _ => format!("доступ запрещён ({})", String::from_utf8_lossy(reason)),
        };
        return Err(format!("FATAL_AUTH: {message}"));
    }
    Ok(response.to_vec())
}

pub fn send_auth<C: ProtocolConn>(conn: &mut C, device_id: &str, password: &str) -> Result<(), String> {
    let payload = format!("AUTH:{device_id}|{password}");
    conn.write_all(payload.as_bytes()).map_err(|e| format!("отправка AUTH: {e}"))?;
    Ok(())
}

pub fn request_raw_config<C: ProtocolConn>(
    conn: &mut C, device_id: &str, password: &str
) -> Result<(Vec<u8>, Vec<u8>, isize), String> {
    let payload = format!("GETCONF_RAW:{device_id}|{password}");
    conn.write_all(payload.as_bytes()).map_err(|e| format!("отправка GETCONF_RAW: {e}"))?;
    conn.set_read_timeout(Some(Duration::from_secs(45)))
        .map_err(|e| format!("установка дедлайна: {e}"))?;
    let mut buffer = [0u8; 4096];
    let read_result = conn.read(&mut buffer);
    let _ = conn.set_read_timeout(None);
    let n = read_result.map_err(|e| format!("чтение ответа RAWCONF: {e}"))?;
    let response = &buffer[..n];
    if response == b"NOCONF" { return Ok((Vec::new(), Vec::new(), 0)); }
    if let Some(reason) = response.strip_prefix(b"DENIED:") {
        let message = match reason {
            b"wrong_password" => "неверный пароль подключения".to_string(),
            b"expired" => "срок действия пароля истёк".to_string(),
            b"device_mismatch" => "пароль привязан к другому устройству".to_string(),
            _ => format!("доступ запрещён ({})", String::from_utf8_lossy(reason)),
        };
        return Err(format!("FATAL_AUTH: {message}"));
    }
    let raw = response.strip_prefix(b"RAWCONF:")
        .ok_or_else(|| format!("неожиданный ответ RAWCONF: {}", go_quote_bytes(response)))?;
    let mut parts = raw.split(|byte| *byte == b'|');
    let ip = trim_go_space(parts.next().unwrap_or_default()).to_vec();
    let dns = trim_go_space(parts.next().unwrap_or_default()).to_vec();
    let mtu_text = trim_go_space(parts.next().unwrap_or_default());
    if parts.next().is_some() {
        return Err(format!("некорректный формат RAWCONF: {}", go_quote_bytes(response)));
    }
    let mtu = std::str::from_utf8(mtu_text)
        .map_err(|_| format!("некорректный MTU в RAWCONF: {}", go_quote_bytes(mtu_text)))?
        .parse::<isize>()
        .map_err(|_| format!("некорректный MTU в RAWCONF: {:?}", String::from_utf8_lossy(mtu_text)))?;
    Ok((ip, dns, mtu))
}


fn go_quote_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut quoted = String::with_capacity(bytes.len() + 2);
    quoted.push('"');
    let mut remaining = bytes;

    while !remaining.is_empty() {
        match std::str::from_utf8(remaining) {
            Ok(valid) => {
                for character in valid.chars() {
                    match character {
                        '"' => quoted.push_str("\\\""),
                        '\\' => quoted.push_str("\\\\"),
                        '\u{0007}' => quoted.push_str("\\a"),
                        '\u{0008}' => quoted.push_str("\\b"),
                        '\u{000C}' => quoted.push_str("\\f"),
                        '\n' => quoted.push_str("\\n"),
                        '\r' => quoted.push_str("\\r"),
                        '\t' => quoted.push_str("\\t"),
                        '\u{000B}' => quoted.push_str("\\v"),
                        character if character.is_control() || character == '\u{2028}' || character == '\u{2029}' => {
                            let code = character as u32;
                            if code <= 0xFFFF {
                                let _ = write!(quoted, "\\u{code:04x}");
                            } else {
                                let _ = write!(quoted, "\\U{code:08x}");
                            }
                        }
                        character => quoted.push(character),
                    }
                }
                break;
            }
            Err(error) => {
                let valid_len = error.valid_up_to();
                if valid_len > 0 {
                    let valid = std::str::from_utf8(&remaining[..valid_len]).unwrap();
                    for character in valid.chars() {
                        match character {
                            '"' => quoted.push_str("\\\""),
                            '\\' => quoted.push_str("\\\\"),
                            '\u{0007}' => quoted.push_str("\\a"),
                            '\u{0008}' => quoted.push_str("\\b"),
                            '\u{000C}' => quoted.push_str("\\f"),
                            '\n' => quoted.push_str("\\n"),
                            '\r' => quoted.push_str("\\r"),
                            '\t' => quoted.push_str("\\t"),
                            '\u{000B}' => quoted.push_str("\\v"),
                            character if character.is_control() || character == '\u{2028}' || character == '\u{2029}' => {
                                let code = character as u32;
                                if code <= 0xFFFF {
                                    let _ = write!(quoted, "\\u{code:04x}");
                                } else {
                                    let _ = write!(quoted, "\\U{code:08x}");
                                }
                            }
                            character => quoted.push(character),
                        }
                    }
                }
                let invalid = &remaining[valid_len..];
                let invalid_len = error.error_len().unwrap_or(invalid.len()).max(1);
                for byte in &invalid[..invalid_len] {
                    let _ = write!(quoted, "\\x{byte:02x}");
                }
                remaining = &invalid[invalid_len..];
            }
        }
    }

    quoted.push('"');
    quoted
}

fn trim_go_space(mut bytes: &[u8]) -> &[u8] {
    while !bytes.is_empty() {
        let decoded = match std::str::from_utf8(bytes) {
            Ok(value) => value,
            Err(error) if error.valid_up_to() > 0 => {
                std::str::from_utf8(&bytes[..error.valid_up_to()]).unwrap()
            }
            Err(_) => break,
        };
        let Some(character) = decoded.chars().next() else { break };
        if !character.is_whitespace() { break; }
        bytes = &bytes[character.len_utf8()..];
    }
    loop {
        if bytes.is_empty() { break; }
        let mut trailing = None;
        for width in 1..=4.min(bytes.len()) {
            if let Ok(value) = std::str::from_utf8(&bytes[bytes.len() - width..]) {
                if let Some(character) = value.chars().next() {
                    if character.len_utf8() == width {
                        trailing = Some((width, character));
                        break;
                    }
                }
            }
        }
        match trailing {
            Some((width, character)) if character.is_whitespace() => {
                bytes = &bytes[..bytes.len() - width];
            }
            _ => break,
        }
    }
    bytes
}
