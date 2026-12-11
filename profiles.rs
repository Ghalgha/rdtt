use rand::{Rng, thread_rng};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use chrono::Local;

pub const PROFILE_FILE: &str = "vk_profile.json";
pub const CAPTCHA_BROWSER_FP_FILE: &str = "captcha_browser_fp";

fn deserialize_null_default_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Profile {
    #[serde(deserialize_with = "deserialize_null_default_string")]
    pub user_agent: String,
    #[serde(deserialize_with = "deserialize_null_default_string")]
    pub sec_ch_ua: String,
    #[serde(deserialize_with = "deserialize_null_default_string")]
    pub sec_ch_ua_mobile: String,
    #[serde(deserialize_with = "deserialize_null_default_string")]
    pub sec_ch_ua_platform: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SavedProfile {
    #[serde(flatten)]
    pub profile: Profile,
    #[serde(deserialize_with = "deserialize_null_default_string")]
    pub device_json: String,
    #[serde(deserialize_with = "deserialize_null_default_string")]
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

// rotateCaptchaBrowserFP — полная ротация профиля капчи (fp + UA + device_json).
pub fn rotate_captcha_browser_fp() -> Result<SavedProfile, String> {
    rotate_captcha_profile()
}

pub fn rotate_captcha_profile() -> Result<SavedProfile, String> {
    let browser_fp = captcha_v2_browser_fp()?;
    let profile = get_random_profile();
    let device_json = captcha_v2_varied_device_json(CAPTCHA_V2_DEVICE_INFO);
    let saved = SavedProfile {
        profile,
        device_json,
        browser_fp: browser_fp.clone(),
    };
    let data = serde_json::to_vec(&saved).map_err(|error| error.to_string())?;
    write_profile_file(PROFILE_FILE, &data)?;
    write_profile_file(CAPTCHA_BROWSER_FP_FILE, browser_fp.as_bytes())?;
    eprintln!(
        "{} [КАПЧА] Новый профиль капчи (отпечаток {}…)",
        Local::now().format("%Y/%m/%d %H:%M:%S"),
        &browser_fp[..8]
    );
    Ok(saved)
}

fn write_profile_file(path: &str, data: &[u8]) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(path)
        .map_err(|error| error.to_string())?;
    file.write_all(data).map_err(|error| error.to_string())
}

const CAPTCHA_V2_DEVICE_INFO: &str = r#"{"screenWidth":1920,"screenHeight":1080,"screenAvailWidth":1920,"screenAvailHeight":1080,"innerWidth":1920,"innerHeight":951,"devicePixelRatio":1,"language":"en-US","languages":["en-US","en"],"webdriver":false,"hardwareConcurrency":8,"notificationsPermission":"denied"}"#;

pub fn captcha_v2_browser_fp() -> Result<String, String> {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|error| format!("browser fp generate: {error}"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

pub fn captcha_v2_varied_device_json(base: &str) -> String {
    use rand::Rng;
    let Ok(mut value) = serde_json::from_str::<serde_json::Value>(base) else {
        return base.to_owned();
    };
    let Some(object) = value.as_object_mut() else {
        return base.to_owned();
    };
    let mut rng = rand::thread_rng();

    for (key, delta) in [
        ("screenWidth", 18),
        ("screenHeight", 24),
        ("screenAvailWidth", 18),
        ("screenAvailHeight", 24),
        ("innerWidth", 18),
        ("innerHeight", 20),
    ] {
        if let Some(number) = object.get(key).and_then(serde_json::Value::as_f64) {
            let varied = number as i32 + rng.gen_range(-delta..=delta);
            object.insert(key.to_owned(), serde_json::Value::from(varied.max(320)));
        }
    }

    let dpr = object
        .get("devicePixelRatio")
        .and_then(serde_json::Value::as_f64);
    if dpr.is_none() || rng.gen_range(0..3) != 0 {
        let options = [1.0, 1.25, 1.5, 2.0, 2.5, 3.0];
        object.insert(
            "devicePixelRatio".to_owned(),
            serde_json::Value::from(options[rng.gen_range(0..options.len())]),
        );
    }

    object.insert(
        "hardwareConcurrency".to_owned(),
        serde_json::Value::from(4 + rng.gen_range(0..5)),
    );
    let languages: &[&str] = match rng.gen_range(0..3) {
        0 => &["ru-RU", "ru", "en-US"],
        1 => &["ru-RU", "ru"],
        _ => &["en-US", "en", "ru-RU"],
    };
    object.insert(
        "language".to_owned(),
        serde_json::Value::from(languages[0]),
    );
    object.insert(
        "languages".to_owned(),
        serde_json::Value::Array(
            languages
                .iter()
                .map(|language| serde_json::Value::from(*language))
                .collect(),
        ),
    );
    let permissions = ["default", "denied", "granted"];
    object.insert(
        "notificationsPermission".to_owned(),
        serde_json::Value::from(permissions[rng.gen_range(0..permissions.len())]),
    );

    serde_json::to_string(&value).unwrap_or_else(|_| base.to_owned())
}
