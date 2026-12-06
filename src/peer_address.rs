pub fn has_explicit_port(peer: &str) -> bool {
    let trimmed = peer.trim();
    if trimmed.is_empty() { return false; }
    if trimmed.starts_with('[') {
        let Some(close) = trimmed.find(']') else { return false; };
        return trimmed.len() > close + 1 && trimmed.as_bytes()[close + 1] == b':';
    }
    let Some(last_colon) = trimmed.rfind(':') else { return false; };
    if last_colon == 0 { return false; }
    let port = &trimmed[last_colon + 1..];
    !port.is_empty() && port.chars().all(|c| c.is_ascii_digit())
}

pub fn host(peer: &str) -> String {
    let trimmed = peer.trim();
    if !has_explicit_port(trimmed) { return trimmed.to_string(); }
    if trimmed.starts_with('[') {
        let close = trimmed.find(']').expect("explicit bracketed port has closing bracket");
        return trimmed[1..close].to_string();
    }
    trimmed[..trimmed.rfind(':').expect("explicit port has colon")].to_string()
}

pub fn port(peer: &str) -> Option<i32> {
    let trimmed = peer.trim();
    if !has_explicit_port(trimmed) { return None; }
    trimmed.rsplit(':').next()?.parse().ok()
}

pub fn ensure_port(peer: &str, default_port: i32) -> String {
    let trimmed = peer.trim();
    if trimmed.is_empty() { return trimmed.to_string(); }
    if has_explicit_port(trimmed) { return trimmed.to_string(); }
    format!("{trimmed}:{default_port}")
}

/// Unlike ensure_port, always replaces the port, even when one is present.
pub fn with_port(peer: &str, new_port: i32) -> String {
    let trimmed = peer.trim();
    if trimmed.is_empty() { return trimmed.to_string(); }
    format!("{}:{new_port}", host(trimmed))
}

pub fn http_endpoint(peer: &str, default_port: i32) -> String {
    let trimmed = peer.trim();
    let effective_port = port(trimmed).unwrap_or(default_port);
    let effective_host = host(trimmed);
    let host_for_url = if effective_host.contains(':') {
        format!("[{effective_host}]")
    } else { effective_host };
    format!("{host_for_url}:{effective_port}")
}
