use std::fmt;

pub const MAX_RULES: usize = 100;
pub const MAX_EXCLUDE_PREFIXES: usize = 400;
pub const MAX_ALLOWED_PREFIXES: usize = 2000;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Ipv4Cidr {
    pub network: u32,
    pub prefix_len: u8,
}

impl Ipv4Cidr {
    pub const ALL: Self = Self { network: 0, prefix_len: 0 };

    pub fn new(network: u32, prefix_len: u8) -> Option<Self> {
        (prefix_len <= 32).then_some(Self { network, prefix_len })
    }

    pub fn network_cidr(self) -> Self {
        Self { network: self.network & self.mask(), prefix_len: self.prefix_len }
    }

    pub fn mask(self) -> u32 {
        if self.prefix_len == 0 { 0 } else { u32::MAX << (32 - self.prefix_len) }
    }

    pub fn contains(self, other: Self) -> bool {
        self.prefix_len <= other.prefix_len
            && (other.network & self.mask()) == self.network
    }

    pub fn overlaps(self, other: Self) -> bool {
        self.contains(other) || other.contains(self)
    }

    pub fn split(self) -> Option<(Self, Self)> {
        if self.prefix_len >= 32 { return None; }
        let prefix = self.prefix_len + 1;
        let left = Self { network: self.network, prefix_len: prefix };
        let right = Self {
            network: self.network | (1u32 << (32 - prefix)),
            prefix_len: prefix,
        };
        Some((left, right))
    }

    pub fn subtract(self, hole: Self) -> Vec<Self> {
        let this = self.network_cidr();
        let hole = hole.network_cidr();
        if !this.overlaps(hole) { return vec![this]; }
        if hole.contains(this) { return Vec::new(); }
        let mut result = Vec::new();
        let mut queue = std::collections::VecDeque::from([this]);
        while let Some(current) = queue.pop_front() {
            if !current.overlaps(hole) {
                result.push(current);
                continue;
            }
            if hole.contains(current) { continue; }
            if let Some((left, right)) = current.split() {
                queue.push_back(left);
                queue.push_back(right);
            }
        }
        result
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ip = std::net::Ipv4Addr::from(self.network);
        write!(f, "{ip}/{}", self.prefix_len)
    }
}

pub fn parse_rules(raw: &str) -> Vec<String> {
    let mut result = Vec::new();
    for line in raw.lines() {
        let rule = normalize_rule_input(line.split('#').next().unwrap_or("").trim());
        if !rule.is_empty() && !result.contains(&rule) {
            result.push(rule);
        }
    }
    result
}

pub fn limit_rules(rules: &[String]) -> Vec<String> {
    rules.iter().take(MAX_RULES).cloned().collect()
}

pub fn normalize_rule_input(raw: &str) -> String {
    let mut value = raw.trim().to_owned();
    if value.is_empty() { return value; }
    if value.starts_with("http://") || value.starts_with("https://")
        || value.to_ascii_lowercase().starts_with("http://")
        || value.to_ascii_lowercase().starts_with("https://")
    {
        let rest = value.split_once("://").map(|(_, rest)| rest).unwrap_or("");
        let authority = rest.split('/').next().unwrap_or("");
        let authority = authority.rsplit('@').next().unwrap_or("");
        let host = if authority.starts_with('[') {
            authority.split(']').next().unwrap_or("").trim_start_matches('[')
        } else {
            authority.split(':').next().unwrap_or("")
        };
        if host.is_empty() { return raw.trim().to_owned(); }
        value = host.to_owned();
    } else if value.contains('/') {
        value = value.split('/').next().unwrap_or("").trim().to_owned();
    }
    value.trim().trim_end_matches('.').to_owned()
}

pub fn has_domain_rules(raw: &str) -> bool {
    parse_rules(raw).iter().any(|rule| parse_rule(rule).is_none() && domain_lookup_hosts(rule).is_some())
}

pub fn domain_lookup_hosts(rule: &str) -> Option<Vec<String>> {
    let mut host = normalize_rule_input(rule).to_ascii_lowercase();
    if let Some(domain) = host.strip_prefix("*.") {
        if !is_domain_name(domain) { return None; }
        return Some(vec![domain.to_owned(), format!("www.{domain}")]);
    }
    if !is_domain_name(&host) { return None; }
    Some(vec![std::mem::take(&mut host)])
}

pub fn is_domain_name(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    if !host.contains('.') { return false; }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.iter().any(|label| {
        label.is_empty() || label.len() > 63
            || !label.as_bytes()[0].is_ascii_alphanumeric()
            || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) { return false; }
    labels.last().is_some_and(|tld| tld.bytes().any(|b| b.is_ascii_alphabetic()))
}

pub fn parse_rule(rule: &str) -> Option<Ipv4Cidr> {
    parse_cidr(rule).or_else(|| parse_ip_wildcard(rule))
}

pub fn parse_cidr(raw: &str) -> Option<Ipv4Cidr> {
    let value = raw.trim();
    let (address, prefix) = match value.split_once('/') {
        Some((address, prefix)) => (address, prefix.parse::<u8>().ok()?),
        None => (value, 32),
    };
    if prefix > 32 { return None; }
    let ip = parse_ipv4(address)?;
    Some(Ipv4Cidr { network: ip, prefix_len: prefix }.network_cidr())
}

pub fn parse_ip_wildcard(raw: &str) -> Option<Ipv4Cidr> {
    let parts: Vec<&str> = raw.trim().split('.').collect();
    if parts.len() != 4 || !parts.iter().any(|part| *part == "*") { return None; }
    let mut network = 0u32;
    let mut prefix = 0u8;
    let mut seen_star = false;
    for (index, part) in parts.iter().enumerate() {
        if *part == "*" {
            seen_star = true;
            continue;
        }
        if seen_star { return None; }
        let octet = part.parse::<u8>().ok()?;
        network |= (octet as u32) << (24 - 8 * index);
        prefix = ((index + 1) * 8) as u8;
    }
    Some(Ipv4Cidr { network, prefix_len: prefix }.network_cidr())
}

pub fn parse_ipv4(raw: &str) -> Option<u32> {
    let octets: Vec<u8> = raw.split('.').map(str::parse::<u8>).collect::<Result<_, _>>().ok()?;
    if octets.len() != 4 { return None; }
    Some(u32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]]))
}

pub fn complement_cidrs(holes: &[Ipv4Cidr]) -> Vec<Ipv4Cidr> {
    if holes.is_empty() { return vec![Ipv4Cidr::ALL]; }
    let mut ranges: Vec<(u64, u64)> = holes.iter().map(|hole| {
        let cidr = hole.network_cidr();
        let start = cidr.network as u64;
        let host_bits = 32 - cidr.prefix_len;
        let size = 1u64 << host_bits;
        (start, start + size - 1)
    }).collect();
    ranges.sort_by_key(|range| range.0);
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut() {
            if start <= last.1 + 1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    let mut output = Vec::with_capacity(merged.len() * 2 + 2);
    let mut cursor = 0u64;
    for (start, end) in merged {
        if cursor < start { output.extend(range_to_cidrs(cursor, start - 1)); }
        cursor = end + 1;
        if cursor > u32::MAX as u64 { break; }
    }
    if cursor <= u32::MAX as u64 { output.extend(range_to_cidrs(cursor, u32::MAX as u64)); }
    output
}

pub fn range_to_cidrs(start: u64, end: u64) -> Vec<Ipv4Cidr> {
    if start > end { return Vec::new(); }
    if start == 0 && end == u32::MAX as u64 { return vec![Ipv4Cidr::ALL]; }
    let mut result = Vec::with_capacity(8);
    let mut current = start;
    while current <= end {
        let alignment_bits = if current == 0 { 31 } else { (current.trailing_zeros() as u8).min(31) };
        let remaining = end - current + 1;
        let mut length_bits = 0u8;
        while length_bits < alignment_bits && (1u64 << (length_bits + 1)) <= remaining {
            length_bits += 1;
        }
        result.push(Ipv4Cidr {
            network: current as u32,
            prefix_len: 32 - length_bits,
        });
        current += 1u64 << length_bits;
    }
    result
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuildResult {
    pub allowed_ips: String,
    pub exclude_count: usize,
    pub unresolved: Vec<String>,
    pub truncated: bool,
    pub resolved_preview: Vec<String>,
}

pub fn build_allowed_ips_from_resolved(raw_rules: &str, resolved: &[(String, Vec<Ipv4Cidr>)]) -> BuildResult {
    let rules = limit_rules(&parse_rules(raw_rules));
    if rules.is_empty() {
        return BuildResult {
            allowed_ips: "0.0.0.0/0".into(),
            exclude_count: 0,
            unresolved: Vec::new(),
            truncated: false,
            resolved_preview: Vec::new(),
        };
    }
    let mut excludes = Vec::new();
    let mut unresolved = Vec::new();
    let mut preview = Vec::new();
    let mut truncated = false;
    for rule in &rules {
        if excludes.len() >= MAX_EXCLUDE_PREFIXES {
            truncated = true;
            break;
        }
        let parsed = parse_rule(rule);
        let addresses = if let Some(cidr) = parsed {
            vec![cidr]
        } else if let Some(hosts) = domain_lookup_hosts(rule) {
            let mut addresses = Vec::new();
            for host in hosts {
                if let Some((_, ips)) = resolved.iter().find(|(resolved_host, _)| resolved_host == &host) {
                    for ip in ips {
                        if !addresses.contains(ip) { addresses.push(*ip); }
                    }
                }
            }
            addresses
        } else {
            unresolved.push(rule.clone());
            continue;
        };
        if addresses.is_empty() {
            unresolved.push(rule.clone());
            continue;
        }
        excludes.extend(addresses.iter().copied());
        if parsed.is_none() && preview.len() < 4 {
            preview.push(format!("{} → {}", rule, addresses.iter().take(4).map(ToString::to_string).collect::<Vec<_>>().join(", ")));
        }
    }
    excludes.sort_by_key(|cidr| (cidr.network, cidr.prefix_len));
    excludes.dedup();
    let capped: Vec<Ipv4Cidr> = excludes.iter().take(MAX_EXCLUDE_PREFIXES).copied().collect();
    if excludes.len() > capped.len() { truncated = true; }
    let mut allowed = complement_cidrs(&capped);
    let mut applied = capped.len();
    if allowed.len() > MAX_ALLOWED_PREFIXES {
        truncated = true;
        let (mut low, mut high) = (0usize, capped.len());
        let mut best = Vec::new();
        let mut best_count = 0;
        while low <= high {
            let mid = (low + high) / 2;
            let candidate = complement_cidrs(&capped[..mid]);
            if candidate.len() <= MAX_ALLOWED_PREFIXES {
                best = candidate;
                best_count = mid;
                low = mid + 1;
            } else {
                if mid == 0 { break; }
                high = mid - 1;
            }
        }
        allowed = best;
        applied = best_count;
    }
    if allowed.is_empty() {
        return BuildResult {
            allowed_ips: "0.0.0.0/0".into(),
            exclude_count: applied,
            unresolved,
            truncated: true,
            resolved_preview: preview,
        };
    }
    BuildResult {
        allowed_ips: allowed.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "),
        exclude_count: applied,
        unresolved,
        truncated,
        resolved_preview: preview,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_normalizes_rules() {
        assert_eq!(parse_rules("example.com\n10.0.0.1\nexample.com # duplicate"), vec!["example.com", "10.0.0.1"]);
        assert_eq!(normalize_rule_input("https://whoer.net/ru"), "whoer.net");
        assert_eq!(domain_lookup_hosts("*.example.com").unwrap(), vec!["example.com", "www.example.com"]);
    }

    #[test]
    fn wildcard_and_cidr_parsing_match_source() {
        assert_eq!(parse_rule("10.2.*.*"), Some(Ipv4Cidr { network: 0x0a020000, prefix_len: 16 }));
        assert_eq!(parse_rule("10.2.3.4/24"), Some(Ipv4Cidr { network: 0x0a020300, prefix_len: 24 }));
        assert_eq!(parse_rule("10.*.2.*"), None);
    }

    #[test]
    fn complement_excludes_exact_holes() {
        let holes = [Ipv4Cidr { network: 0x08080808, prefix_len: 32 }];
        let allowed = complement_cidrs(&holes);
        assert!(!allowed.iter().any(|cidr| cidr.contains(holes[0])));
        assert!(allowed.iter().all(|cidr| !cidr.overlaps(holes[0])));
        assert_eq!(allowed.iter().map(|cidr| 1u64 << (32 - cidr.prefix_len)).sum::<u64>(), u32::MAX as u64);
    }

    #[test]
    fn build_uses_resolved_domain_addresses() {
        let result = build_allowed_ips_from_resolved(
            "example.com\n10.0.0.1",
            &[("example.com".into(), vec![Ipv4Cidr { network: 0x08080808, prefix_len: 32 }])],
        );
        assert_eq!(result.exclude_count, 2);
        assert!(result.allowed_ips.contains("0.0.0.0/5"));
    }
}
