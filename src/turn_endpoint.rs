use std::net::IpAddr;

pub const TURN_TRANSPORT_UDP: &str = "udp";
pub const TURN_TRANSPORT_TCP: &str = "tcp";
pub const DEFAULT_TURN_PORT: &str = "3478";

pub fn normalize_turn_transport(value: &str) -> &'static str {
    if value.trim().eq_ignore_ascii_case(TURN_TRANSPORT_TCP) {
        TURN_TRANSPORT_TCP
    } else {
        TURN_TRANSPORT_UDP
    }
}

pub fn turn_urls_to_addresses(urls: &[String]) -> Vec<String> {
    urls.iter().filter_map(|url| {
        let clean = url.trim().split('?').next().unwrap_or("");
        let address = clean.strip_prefix("turn:")
            .or_else(|| clean.strip_prefix("turns:"))
            .unwrap_or(clean);
        if address.is_empty() { None } else { Some(address.to_string()) }
    }).collect()
}

pub fn split_host_port_default(value: &str, default_port: &str) -> Result<(String, String), String> {
    let value = value.trim();
    if value.is_empty() { return Err("пустой адрес".into()); }
    if value.starts_with('[') {
        let end = value.find(']').ok_or_else(|| format!("некорректный адрес {value:?}"))?;
        let host = &value[1..end];
        if host.is_empty() { return Err(format!("пустой хост в {value:?}")); }
        let rest = &value[end+1..];
        if rest.is_empty() { return Ok((host.to_string(), default_port.to_string())); }
        let port = rest.strip_prefix(':').ok_or_else(|| format!("некорректный адрес {value:?}"))?;
        if port.is_empty() { return Err(format!("некорректный адрес {value:?}")); }
        return Ok((host.to_string(), port.to_string()));
    }
    if let Some((host, port)) = value.rsplit_once(':') {
        if !host.contains(':') && !port.is_empty() {
            if host.is_empty() { return Err(format!("пустой хост в {value:?}")); }
            return Ok((host.to_string(), port.to_string()));
        }
    }
    if value.contains('[') || value.contains(']') {
        return Err(format!("некорректный адрес {value:?}"));
    }
    // Match net.SplitHostPort: an unbracketed IPv6 literal is accepted as a host
    // only by the fallback path, with the supplied default port.
    Ok((value.to_string(), default_port.to_string()))
}

pub fn parse_turn_hosts(value: &str) -> Vec<String> {
    value.split(|c: char| matches!(c, ',' | ';' | ' ' | '\n' | '\t'))
        .filter(|part| !part.trim().is_empty())
        .map(|part| part.trim().to_string())
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TurnParams {
    pub port: String,
    pub hosts: Vec<String>,
    pub transport: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TurnTarget {
    pub addr: String,
    pub transport: &'static str,
}

fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub fn select_turn_target(tp: &TurnParams, entries: &[String], idx: isize) -> Result<TurnTarget, String> {
    if entries.is_empty() { return Err("нет TURN URL в учетных данных".into()); }
    let index = idx.wrapping_abs() as usize;
    let entry = &entries[index % entries.len()];
    let (mut host, mut port) = split_host_port_default(entry, DEFAULT_TURN_PORT)
        .map_err(|e| format!("разбор TURN URL {entry:?}: {e}"))?;
    if !tp.port.is_empty() { port = tp.port.clone(); }
    if !tp.hosts.is_empty() {
        let selected = &tp.hosts[index % tp.hosts.len()];
        let (h, p) = split_host_port_default(selected, "")
            .map_err(|e| format!("свой TURN-адрес: {e}"))?;
        host = h;
        if !p.is_empty() { port = p; }
    }
    Ok(TurnTarget { addr: join_host_port(&host, &port), transport: normalize_turn_transport(&tp.transport) })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transport_defaults_to_udp() {
        assert_eq!(normalize_turn_transport(" UDP "), "udp");
        assert_eq!(normalize_turn_transport("TCP"), "tcp");
        assert_eq!(normalize_turn_transport("tls"), "udp");
    }
    #[test]
    fn turn_target_precedence_matches_source() {
        let tp = TurnParams { port: "9999".into(), hosts: vec!["[2001:db8::1]:443".into()], transport: "tcp".into() };
        let entries = vec!["turn:turn.example.org:3478?transport=udp".into()];
        assert_eq!(select_turn_target(&tp, &entries, 0).unwrap(),
            TurnTarget { addr: "[2001:db8::1]:443".into(), transport: "tcp" });
    }
}
