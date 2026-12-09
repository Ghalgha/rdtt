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
) -> Result<(String, String, isize), String> {
    let payload = format!("GETCONF_RAW:{device_id}|{password}");
    conn.write_all(payload.as_bytes()).map_err(|e| format!("отправка GETCONF_RAW: {e}"))?;
    conn.set_read_timeout(Some(Duration::from_secs(45)))
        .map_err(|e| format!("установка дедлайна: {e}"))?;
    let mut buffer = [0u8; 4096];
    let read_result = conn.read(&mut buffer);
    let _ = conn.set_read_timeout(None);
    let n = read_result.map_err(|e| format!("чтение ответа RAWCONF: {e}"))?;
    let response = String::from_utf8_lossy(&buffer[..n]).into_owned();
    if response == "NOCONF" { return Ok((String::new(), String::new(), 0)); }
    if let Some(reason) = response.strip_prefix("DENIED:") {
        let message = match reason {
            "wrong_password" => "неверный пароль подключения".to_string(),
            "expired" => "срок действия пароля истёк".to_string(),
            "device_mismatch" => "пароль привязан к другому устройству".to_string(),
            _ => format!("доступ запрещён ({reason})"),
        };
        return Err(format!("FATAL_AUTH: {message}"));
    }
    let raw = response.strip_prefix("RAWCONF:")
        .ok_or_else(|| format!("неожиданный ответ RAWCONF: {response:?}"))?;
    let mut parts = raw.split('|');
    let ip = parts.next().unwrap_or("").trim().to_string();
    let dns = parts.next().unwrap_or("").trim().to_string();
    let mtu_text = parts.next().unwrap_or("");
    if parts.next().is_some() {
        return Err(format!("некорректный формат RAWCONF: {response:?}"));
    }
    let mtu = mtu_text.trim().parse::<isize>()
        .map_err(|_| format!("некорректный MTU в RAWCONF: {mtu_text:?}"))?;
    Ok((ip, dns, mtu))
}
