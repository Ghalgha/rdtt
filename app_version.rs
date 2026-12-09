const VERSION_NUMBER_PATTERN: &str = r"\d+(?:\.\d+)*";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedVersionTag {
    pub core: Vec<i32>,
    pub prerelease: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteVersionSource {
    Release,
    Tag,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppReleaseInfo {
    pub version_tag: String,
    pub release_url: String,
    pub source: RemoteVersionSource,
    pub download_url: Option<String>,
    pub release_notes: String,
    pub is_prerelease: bool,
}

pub const UPDATE_CHECK_NEVER: i32 = -1;
pub const DEFAULT_UPDATE_CHECK_INTERVAL_HOURS: i32 = 12;

pub fn update_interval_hours_to_millis(hours: i32) -> Option<i64> {
    if hours <= 0 { None } else { Some(i64::from(hours) * 60 * 60 * 1000) }
}

pub fn normalize_version_tag(version: &str) -> String {
    let trimmed = version.trim();
    if trimmed.is_empty() { return String::new(); }
    if trimmed.starts_with('v') || trimmed.starts_with('V') {
        trimmed.to_owned()
    } else {
        format!("v{trimmed}")
    }
}

fn digit_run_end(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len() && bytes[index].is_ascii_digit() { index += 1; }
    index
}

fn core_match_end(value: &str) -> Option<usize> {
    let bytes = value.as_bytes();
    let mut index = bytes.iter().position(|byte| byte.is_ascii_digit())?;
    index = digit_run_end(bytes, index);
    while index < bytes.len() && bytes[index] == b'.' {
        let next = index + 1;
        if next >= bytes.len() || !bytes[next].is_ascii_digit() { break; }
        index = digit_run_end(bytes, next);
    }
    Some(index)
}

pub fn parse_version_tag(version: &str) -> ParsedVersionTag {
    let normalized = normalize_version_tag(version);
    let normalized = normalized.strip_prefix('v').or_else(|| normalized.strip_prefix('V')).unwrap_or(&normalized);
    let Some(end) = core_match_end(normalized) else {
        return ParsedVersionTag { core: Vec::new(), prerelease: None };
    };
    let start = normalized.as_bytes().iter().position(|byte| byte.is_ascii_digit()).unwrap_or(end);
    let core = normalized[start..end].split('.').filter_map(|part| part.parse::<i32>().ok()).collect();
    let suffix = normalized[end..].trim().trim_start_matches('-').trim();
    ParsedVersionTag {
        core,
        prerelease: if suffix.is_empty() { None } else { Some(suffix.to_owned()) },
    }
}

fn numeric_parts(value: &str) -> Vec<i32> {
    let bytes = value.as_bytes();
    let mut parts = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index].is_ascii_digit() {
            let end = digit_run_end(bytes, index);
            if let Ok(number) = value[index..end].parse() { parts.push(number); }
            index = end;
        } else {
            index += 1;
        }
    }
    parts
}

fn compare_prerelease(remote: &str, local: &str) -> std::cmp::Ordering {
    let remote_nums = numeric_parts(remote);
    let local_nums = numeric_parts(local);
    for index in 0..remote_nums.len().max(local_nums.len()) {
        let remote_part = *remote_nums.get(index).unwrap_or(&0);
        let local_part = *local_nums.get(index).unwrap_or(&0);
        match remote_part.cmp(&local_part) {
            std::cmp::Ordering::Equal => {}
            ordering => return ordering,
        }
    }
    remote.to_lowercase().cmp(&local.to_lowercase())
}

pub fn is_newer_version(local: &str, remote: &str, include_prerelease: bool) -> bool {
    let local = parse_version_tag(local);
    let remote = parse_version_tag(remote);
    if remote.core.is_empty() { return false; }
    if local.core.is_empty() { return true; }

    for index in 0..local.core.len().max(remote.core.len()) {
        let local_part = *local.core.get(index).unwrap_or(&0);
        let remote_part = *remote.core.get(index).unwrap_or(&0);
        if remote_part > local_part { return true; }
        if remote_part < local_part { return false; }
    }

    match (&local.prerelease, &remote.prerelease) {
        (None, None) => false,
        (None, Some(_)) => include_prerelease,
        (Some(_), None) => true,
        (Some(local), Some(remote)) => compare_prerelease(remote, local).is_gt(),
    }
}

pub fn extract_tag_from_release_url(release_url: &str) -> Option<String> {
    let marker = "/releases/tag/";
    let index = release_url.find(marker)?;
    let tag = release_url[index + marker.len()..]
        .split(['?', '#', '/'])
        .next()
        .unwrap_or("")
        .trim();
    if tag.is_empty() { None } else { Some(normalize_version_tag(tag)) }
}

pub fn pick_apk_asset_url<'a>(assets: impl IntoIterator<Item = (&'a str, &'a str)>) -> Option<String> {
    let mut candidates = Vec::new();
    for (name, url) in assets {
        if name.to_ascii_lowercase().ends_with(".apk") && !url.trim().is_empty() {
            candidates.push((name.to_owned(), url.to_owned()));
        }
    }
    candidates.iter().find(|(name, _)| name.to_ascii_lowercase().contains("universal"))
        .or_else(|| candidates.iter().find(|(name, _)| name.to_ascii_lowercase().contains("arm64")))
        .or_else(|| candidates.first())
        .map(|(_, url)| url.clone())
}
