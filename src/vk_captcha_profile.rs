use rand::Rng;
use serde_json::json;
use std::io;
use std::net::IpAddr;
use std::path::Path;

/// Writes the Android VK CAPTCHA profile using the Android-generated UA and display metrics.
pub fn write_for_go(
    path: impl AsRef<Path>,
    user_agent: &str,
    screen_width: i32,
    screen_height: i32,
) -> io::Result<()> {
    let chrome_major = user_agent
        .split("Chrome/")
        .nth(1)
        .and_then(|v| v.split('/').next())
        .and_then(|v| v.split('.').next())
        .unwrap_or("131");
    let sec_ch_ua = format!(
        "\"Chromium\";v=\"{chrome_major}\", \"Not_A Brand\";v=\"24\", \"Google Chrome\";v=\"{chrome_major}\""
    );
    let is_mobile_ua = user_agent.to_lowercase().contains("mobile");

    let width = jitter(screen_width.max(320), 16);
    let height = jitter(screen_height.max(480), 20);
    let inner_height = jitter(((height as f64 * 0.88) as i32).max(400), 12);

    let mut rng = rand::thread_rng();
    let dpr_options = [1.0, 1.25, 1.5, 2.0, 2.5, 3.0];
    let dpr = dpr_options[rng.gen_range(0..dpr_options.len())];
    let lang_sets: [&[&str]; 3] = [
        &["ru-RU", "ru", "en-US"],
        &["ru-RU", "ru"],
        &["en-US", "en", "ru-RU"],
    ];
    let langs = lang_sets[rng.gen_range(0..lang_sets.len())];
    let hardware_concurrency = rng.gen_range(4..9);
    let notifications = ["default", "denied", "granted"][rng.gen_range(0..3)];

    let mut fp = [0u8; 16];
    rng.fill(&mut fp);
    let browser_fp = fp.iter().map(|b| format!("{b:02x}")).collect::<String>();

    let device_json = json!({
        "screenWidth": width,
        "screenHeight": height,
        "screenAvailWidth": width,
        "screenAvailHeight": height,
        "innerWidth": width,
        "innerHeight": inner_height,
        "devicePixelRatio": dpr,
        "language": langs[0],
        "languages": langs,
        "webdriver": false,
        "hardwareConcurrency": hardware_concurrency,
        "notificationsPermission": notifications
    });

    let profile = json!({
        "user_agent": user_agent,
        "sec_ch_ua": sec_ch_ua,
        "sec_ch_ua_mobile": if is_mobile_ua { "?1" } else { "?0" },
        "sec_ch_ua_platform": if is_mobile_ua { "\"Android\"" } else { "\"Windows\"" },
        "device_json": device_json.to_string(),
        "browser_fp": browser_fp
    });

    let encoded = serde_json::to_string(&profile)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    std::fs::write(path, encoded)
}

fn jitter(base: i32, delta: i32) -> i32 {
    (base + rand::thread_rng().gen_range(-delta..=delta)).max(320)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_profile_with_source_field_names_and_fingerprint() {
        let path = std::env::temp_dir().join(format!(
            "rdtt-vk-profile-{}.json",
            std::process::id()
        ));
        write_for_go(&path, "Mozilla/5.0 Chrome/146.0.0.0 Mobile", 1080, 2400).unwrap();
        let data = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        let value: serde_json::Value = serde_json::from_str(&data).unwrap();
        assert_eq!(value["user_agent"], "Mozilla/5.0 Chrome/146.0.0.0 Mobile");
        assert_eq!(value["sec_ch_ua_mobile"], "?1");
        assert_eq!(value["sec_ch_ua_platform"], "\"Android\"");
        assert_eq!(value["browser_fp"].as_str().unwrap().len(), 32);
        let device: serde_json::Value =
            serde_json::from_str(value["device_json"].as_str().unwrap()).unwrap();
        assert_eq!(device["webdriver"], false);
        assert!(device["screenWidth"].as_i64().unwrap() >= 320);
    }
}
