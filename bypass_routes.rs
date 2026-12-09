use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Mutex, OnceLock};
use url::Url;

pub const MAX_RULES: usize = 100;
pub const MAX_EXCLUDE_PREFIXES: usize = 400;
pub const MAX_ALLOWED_PREFIXES: usize = 2000;
pub const MAX_PARALLEL_DNS_RULES: usize = 12;
pub const RESOLVE_TTL_MS: u64 = 5 * 60 * 1000;
pub const AUTO_REFRESH_INTERVAL_MS: u64 = 20 * 60 * 1000;

type ResolveCache = HashMap<String, (u64, Vec<Ipv4Cidr>)>;
static RESOLVE_CACHE: OnceLock<Mutex<ResolveCache>> = OnceLock::new();

fn resolve_cache() -> &'static Mutex<ResolveCache> {
    RESOLVE_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn clear_resolve_cache() {
    resolve_cache().lock().unwrap().clear();
}

/// Port of BypassRoutes.resolveHosts: cache successful A lookups for five
/// minutes and retain stale addresses when a refresh fails.
pub fn resolve_hosts_with_cache<F, E>(
    go_dns_arg: &str,
    hosts: &[String],
    now_ms: u64,
    mut lookup_a: F,
) -> Vec<Ipv4Cidr>
where
    F: FnMut(&str, &str) -> Result<Vec<Ipv4Cidr>, E>,
{
    let mut output = Vec::new();
    for host in hosts {
        let cache_key = format!("{go_dns_arg}|{host}");
        let cached = resolve_cache().lock().unwrap().get(&cache_key).cloned();
        if let Some((checked_at, addresses)) = cached.as_ref() {
            if now_ms.saturating_sub(*checked_at) < RESOLVE_TTL_MS && !addresses.is_empty() {
                for address in addresses {
                    if !output.contains(address) { output.push(*address); }
                }
                continue;
            }
        }
        let addresses = lookup_a(go_dns_arg, host).unwrap_or_default();
        let effective = if !addresses.is_empty() {
            addresses
        } else {
            cached.map(|(_, stale)| stale).unwrap_or_default()
        };
        if !effective.is_empty() {
            resolve_cache().lock().unwrap().insert(cache_key, (now_ms, effective.clone()));
            for address in effective {
                if !output.contains(&address) { output.push(address); }
            }
        }
    }
    output
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuildResult {
    pub allowed_ips: String,
    pub exclude_count: usize,
    pub unresolved: Vec<String>,
    pub truncated: bool,
    pub resolved_preview: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Ipv4Cidr {
    pub network: u32,
    pub prefix_len: u8,
}

impl Ipv4Cidr {
    pub const ALL: Self = Self { network: 0, prefix_len: 0 };

    pub fn network_cidr(self) -> Self {
        Self { network: self.network & self.mask(), prefix_len: self.prefix_len }
    }

    pub fn mask(self) -> u32 {
        if self.prefix_len == 0 { 0 } else { u32::MAX << (32 - self.prefix_len) }
    }

    pub fn contains(self, other: Self) -> bool {
        if self.prefix_len > other.prefix_len { return false; }
        (other.network & self.mask()) == self.network
    }

    pub fn overlaps(self, other: Self) -> bool {
        self.contains(other) || other.contains(self)
    }

    pub fn subtract(self, hole: Self) -> Vec<Self> {
        let this = self.network_cidr();
        let hole = hole.network_cidr();
        if !this.overlaps(hole) { return vec![this]; }
        if hole.contains(this) { return Vec::new(); }
        let mut result = Vec::with_capacity(8);
        let mut queue = VecDeque::new();
        queue.push_back(this);
        while let Some(current) = queue.pop_front() {
            if !current.overlaps(hole) {
                result.push(current);
                continue;
            }
            if hole.contains(current) { continue; }
            if current.prefix_len >= 32 { continue; }
            let (left, right) = current.split();
            queue.push_back(left);
            queue.push_back(right);
        }
        result
    }

    pub fn split(self) -> (Self, Self) {
        assert!(self.prefix_len < 32);
        let bit = 1u32 << (31 - self.prefix_len);
        (
            Self { network: self.network, prefix_len: self.prefix_len + 1 },
            Self { network: self.network | bit, prefix_len: self.prefix_len + 1 },
        )
    }

    pub fn from_address(bytes: &[u8]) -> Self {
        assert_eq!(bytes.len(), 4);
        Self {
            network: u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            prefix_len: 32,
        }
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", std::net::Ipv4Addr::from(self.network), self.prefix_len)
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
        value = Url::parse(&value)
            .ok()
            .and_then(|uri| uri.host_str().map(str::to_owned))
            .filter(|host| !host.is_empty())
            .unwrap_or_else(|| raw.trim().to_owned());
    } else if value.contains('/') {
        value = value.split('/').next().unwrap_or("").trim().to_owned();
    }
    value.trim().trim_end_matches('.').to_owned()
}

pub fn has_domain_rules(raw: &str) -> bool {
    parse_rules(raw).iter().any(|rule| parse_rule(rule).is_empty() && domain_lookup_hosts(rule).is_some())
}

pub fn domain_lookup_hosts(rule: &str) -> Option<Vec<String>> {
    let mut host = normalize_rule_input(rule).to_lowercase();
    if host.starts_with("*.") {
        host = host.strip_prefix("*.")?.to_owned();
        if !is_domain_name(&host) { return None; }
        return Some(vec![host.clone(), format!("www.{host}")]);
    }
    if !is_domain_name(&host) { return None; }
    Some(vec![host])
}

pub fn is_domain_name(host: &str) -> bool {
    if !(1..=253).contains(&host.len()) { return false; }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") || !host.contains('.') {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.iter().any(|label| {
        label.is_empty() || label.len() > 63
            || !label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || !label.as_bytes()[0].is_ascii_alphanumeric()
            || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
    }) { return false; }
    labels.last().is_some_and(|tld| tld.chars().any(char::is_alphabetic))
}

pub fn parse_rule(rule: &str) -> Vec<Ipv4Cidr> {
    if let Some(cidr) = parse_cidr(rule) { return vec![cidr]; }
    if let Some(cidr) = parse_ip_wildcard(rule) { return vec![cidr]; }
    Vec::new()
}

pub fn parse_cidr(raw: &str) -> Option<Ipv4Cidr> {
    let value = raw.trim();
    let slash = value.find('/');
    if slash.is_none() {
        return Some(Ipv4Cidr { network: parse_ipv4(value)?, prefix_len: 32 });
    }
    let slash = slash.unwrap();
    let ip = parse_ipv4(&value[..slash])?;
    let prefix = value[slash + 1..].parse::<i32>().ok()?;
    if !(0..=32).contains(&prefix) { return None; }
    Some(Ipv4Cidr { network: ip, prefix_len: prefix as u8 }.network_cidr())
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
        let octet = part.parse::<i32>().ok()?;
        if !(0..=255).contains(&octet) { return None; }
        network |= (octet as u32) << (24 - 8 * index);
        prefix = ((index + 1) * 8) as u8;
    }
    Some(Ipv4Cidr { network, prefix_len: prefix }.network_cidr())
}

pub fn parse_ipv4(raw: &str) -> Option<u32> {
    let parts: Vec<&str> = raw.split('.').collect();
    if parts.len() != 4 { return None; }
    let mut ip = 0u32;
    for (index, part) in parts.iter().enumerate() {
        let octet = part.parse::<i32>().ok()?;
        if !(0..=255).contains(&octet) { return None; }
        ip |= (octet as u32) << (24 - 8 * index);
    }
    Some(ip)
}

pub fn complement_cidrs(holes: &[Ipv4Cidr]) -> Vec<Ipv4Cidr> {
    if holes.is_empty() { return vec![Ipv4Cidr::ALL]; }
    let ranges: Vec<(u64, u64)> = holes.iter().map(|hole| {
        let cidr = hole.network_cidr();
        let start = cidr.network as u64;
        let host_bits = 32 - cidr.prefix_len;
        let size = if host_bits >= 32 { 0x1_0000_0000u64 } else { 1u64 << host_bits };
        (start, start + size - 1)
    }).collect();
    let mut ranges = ranges;
    ranges.sort_by_key(|range| range.0);
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if merged.is_empty() || start > merged.last().unwrap().1 + 1 {
            merged.push((start, end));
        } else {
            let previous = merged.pop().unwrap();
            merged.push((previous.0, previous.1.max(end)));
        }
    }
    let mut output = Vec::with_capacity(merged.len() * 2 + 2);
    let mut cursor = 0u64;
    for (start, end) in merged {
        if cursor < start { output.extend(range_to_cidrs(cursor, start - 1)); }
        cursor = end + 1;
        if cursor > 0xFFFF_FFFF { break; }
    }
    if cursor <= 0xFFFF_FFFF { output.extend(range_to_cidrs(cursor, 0xFFFF_FFFF)); }
    output
}

pub fn range_to_cidrs(start: u64, end: u64) -> Vec<Ipv4Cidr> {
    if start > end { return Vec::new(); }
    if start == 0 && end == 0xFFFF_FFFF { return vec![Ipv4Cidr::ALL]; }
    let mut output = Vec::with_capacity(8);
    let mut current = start;
    while current <= end {
        let remaining = end - current + 1;
        let alignment_bits = if current == 0 { 31 } else { (current.trailing_zeros() as u8).min(31) };
        let mut length_bits = 0u8;
        while length_bits < alignment_bits {
            let next_size = 1u64 << (length_bits + 1);
            if next_size > remaining { break; }
            length_bits += 1;
        }
        let block = 1u64 << length_bits;
        output.push(Ipv4Cidr { network: current as u32, prefix_len: 32 - length_bits });
        current += block;
    }
    output
}

/// Resolves the domain results supplied by the Android DNS layer and builds the
/// same AllowedIPs value as BypassRoutes.buildAllowedIps.
pub fn build_allowed_ips_from_resolved(
    raw_rules: &str,
    resolved: &[(String, Vec<Ipv4Cidr>)],
) -> BuildResult {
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

    // Kotlin uses LinkedHashSet here: count only unique CIDRs and preserve
    // their first-seen order before applying MAX_EXCLUDE_PREFIXES.
    let mut excludes = Vec::new();
    let mut unresolved = Vec::new();
    let mut resolved_preview = Vec::new();
    let mut truncated = false;

    for rule in &rules {
        if excludes.len() >= MAX_EXCLUDE_PREFIXES {
            truncated = true;
            break;
        }
        let parsed = parse_rule(rule);
        let (cidrs, is_domain) = if !parsed.is_empty() {
            (Some(parsed), false)
        } else if let Some(hosts) = domain_lookup_hosts(rule) {
            let mut found = Vec::new();
            for host in hosts {
                if let Some((_, addresses)) = resolved.iter().find(|(resolved_host, _)| resolved_host == &host) {
                    for address in addresses {
                        if !found.contains(address) { found.push(*address); }
                    }
                }
            }
            (if found.is_empty() { None } else { Some(found) }, true)
        } else {
            (None, false)
        };

        let Some(cidrs) = cidrs else {
            unresolved.push(rule.clone());
            continue;
        };
        for cidr in cidrs {
            if !excludes.contains(&cidr) {
                excludes.push(cidr);
            }
        }
        if is_domain && resolved_preview.len() < 4 {
            resolved_preview.push(format!(
                "{} → {}",
                rule,
                cidrs.iter().take(4).map(ToString::to_string).collect::<Vec<_>>().join(", ")
            ));
        }
    }

    let capped: Vec<Ipv4Cidr> = excludes.iter().take(MAX_EXCLUDE_PREFIXES).copied().collect();
    if excludes.len() > capped.len() { truncated = true; }

    let mut allowed = complement_cidrs(&capped);
    let mut applied_excludes = capped.len();
    if allowed.len() > MAX_ALLOWED_PREFIXES {
        truncated = true;
        let (mut low, mut high) = (0usize, capped.len());
        let mut best = Vec::new();
        let mut best_count = 0usize;
        while low <= high {
            let middle = (low + high) / 2;
            let candidate = complement_cidrs(&capped[..middle]);
            if candidate.len() <= MAX_ALLOWED_PREFIXES {
                best = candidate;
                best_count = middle;
                low = middle + 1;
            } else {
                if middle == 0 { break; }
                high = middle - 1;
            }
        }
        allowed = best;
        applied_excludes = best_count;
    }

    if allowed.is_empty() {
        return BuildResult {
            allowed_ips: "0.0.0.0/0".into(),
            exclude_count: applied_excludes,
            unresolved,
            truncated: true,
            resolved_preview,
        };
    }

    BuildResult {
        allowed_ips: allowed.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "),
        exclude_count: applied_excludes,
        unresolved,
        truncated,
        resolved_preview,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_original_rule_formats() {
        assert_eq!(parse_rules("example.com\n10.0.0.1\nexample.com # duplicate"), vec!["example.com", "10.0.0.1"]);
        assert_eq!(normalize_rule_input("https://whoer.net/ru"), "whoer.net");
        assert_eq!(domain_lookup_hosts("*.example.com").unwrap(), vec!["example.com", "www.example.com"]);
        assert_eq!(parse_rule("10.2.*.*"), vec![Ipv4Cidr { network: 0x0a020000, prefix_len: 16 }]);
        assert!(parse_rule("10.*.2.*").is_empty());
    }

    #[test]
    fn complement_matches_original_cidr_math() {
        let hole = Ipv4Cidr { network: 0x08080808, prefix_len: 32 };
        let allowed = complement_cidrs(&[hole]);
        assert!(allowed.iter().all(|cidr| !cidr.overlaps(hole)));
        assert_eq!(allowed.iter().map(|cidr| 1u64 << (32 - cidr.prefix_len)).sum::<u64>(), 0xFFFF_FFFFu64);
    }
}
