use rand::{Rng, thread_rng};
use serde::{Deserialize, Serialize};
use std::fs;

pub const PROFILE_FILE: &str = "vk_profile.json";
pub const CAPTCHA_BROWSER_FP_FILE: &str = "captcha_browser_fp";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Profile {
    pub user_agent: String,
    pub sec_ch_ua: String,
    pub sec_ch_ua_mobile: String,
    pub sec_ch_ua_platform: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SavedProfile {
    #[serde(flatten)]
    pub profile: Profile,
    pub device_json: String,
    pub browser_fp: String,
}

pub fn load_profile_from_disk() -> Result<SavedProfile, String> {
    let data = fs::read(PROFILE_FILE).map_err(|e| e.to_string())?;
    serde_json::from_slice(&data).map_err(|e| e.to_string())
}

pub fn get_random_profile() -> Profile {
    let profiles = profile_list();
    let index = thread_rng().gen_range(0..profiles.len());
    profiles[index].clone()
}

pub fn profile_list() -> [Profile; 9] { [

    Profile {
        user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36".into(),
        sec_ch_ua: r#""Chromium";v="146", "Not-A.Brand";v="24", "Google Chrome";v="146""#.into(),
        sec_ch_ua_mobile: "?0".into(),
        sec_ch_ua_platform: r#""Windows""#.into(),
    },
    Profile {
        user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36".into(),
        sec_ch_ua: r#""Chromium";v="145", "Not-A.Brand";v="99", "Google Chrome";v="145""#.into(),
        sec_ch_ua_mobile: "?0".into(),
        sec_ch_ua_platform: r#""Windows""#.into(),
    },
    Profile {
        user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36".into(),
        sec_ch_ua: r#""Chromium";v="144", "Not-A.Brand";v="8", "Google Chrome";v="144""#.into(),
        sec_ch_ua_mobile: "?0".into(),
        sec_ch_ua_platform: r#""Windows""#.into(),
    },
    Profile {
        user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36 Edg/146.0.0.0".into(),
        sec_ch_ua: r#""Chromium";v="146", "Not-A.Brand";v="24", "Microsoft Edge";v="146""#.into(),
        sec_ch_ua_mobile: "?0".into(),
        sec_ch_ua_platform: r#""Windows""#.into(),
    },
    Profile {
        user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36 Edg/145.0.0.0".into(),
        sec_ch_ua: r#""Chromium";v="145", "Not-A.Brand";v="99", "Microsoft Edge";v="145""#.into(),
        sec_ch_ua_mobile: "?0".into(),
        sec_ch_ua_platform: r#""Windows""#.into(),
    },
    Profile {
        user_agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36".into(),
        sec_ch_ua: r#""Chromium";v="146", "Not-A.Brand";v="24", "Google Chrome";v="146""#.into(),
        sec_ch_ua_mobile: "?0".into(),
        sec_ch_ua_platform: r#""macOS""#.into(),
    },
    Profile {
        user_agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36".into(),
        sec_ch_ua: r#""Chromium";v="145", "Not-A.Brand";v="99", "Google Chrome";v="145""#.into(),
        sec_ch_ua_mobile: "?0".into(),
        sec_ch_ua_platform: r#""macOS""#.into(),
    },
    Profile {
        user_agent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36".into(),
        sec_ch_ua: r#""Chromium";v="146", "Not-A.Brand";v="24", "Google Chrome";v="146""#.into(),
        sec_ch_ua_mobile: "?0".into(),
        sec_ch_ua_platform: r#""Linux""#.into(),
    },
    Profile {
        user_agent: "Mozilla/5.0 (X11; Ubuntu; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36".into(),
        sec_ch_ua: r#""Chromium";v="144", "Not-A.Brand";v="8", "Google Chrome";v="144""#.into(),
        sec_ch_ua_mobile: "?0".into(),
        sec_ch_ua_platform: r#""Linux""#.into(),
    },
] }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn random_profile_is_one_of_source_profiles() {
        let profile = get_random_profile();
        assert!(profile_list().iter().any(|candidate| candidate.user_agent == profile.user_agent));
    }
}
