use rand::{Rng, SeedableRng};
use rand::rngs::StdRng;

/// Generates the same browser User-Agent variants as the Android implementation.
/// Android's Build.VERSION.RELEASE and Build.MODEL are supplied by the platform bridge.
pub fn generate(android_version: &str, device_model: &str, seed: Option<u64>) -> String {
    let mut rng = seed
        .map(StdRng::seed_from_u64)
        .unwrap_or_else(|| StdRng::from_entropy());
    generate_with_rng(android_version, device_model, &mut rng)
}

fn generate_with_rng<R: Rng + ?Sized>(
    android_version: &str,
    device_model: &str,
    rng: &mut R,
) -> String {
    const CHROME: [u32; 12] = [120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131];
    const FIREFOX: [u32; 11] = [120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130];
    const EDGE: [u32; 11] = [120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130];
    const YANDEX: [&str; 12] = [
        "24.1", "24.2", "24.3", "24.4", "24.5", "24.6",
        "24.7", "24.8", "24.9", "24.10", "24.11", "24.12",
    ];
    const OPERA: [u32; 10] = [106, 107, 108, 109, 110, 111, 112, 113, 114, 115];

    let android_platform = format!("Linux; Android {android_version}; {device_model}");
    let chrome_version = CHROME[rng.gen_range(0..CHROME.len())];
    let patch_version = rng.gen_range(0..99);
    let full_chrome_version = format!("{chrome_version}.0.{patch_version}.0");
    let browser_type = rng.gen_range(0..100);

    if browser_type < 60 {
        format!("Mozilla/5.0 ({android_platform}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{full_chrome_version} Mobile Safari/537.36")
    } else if browser_type < 75 {
        format!("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{full_chrome_version} Safari/537.36")
    } else if browser_type < 83 {
        let version = YANDEX[rng.gen_range(0..YANDEX.len())];
        let patch = rng.gen_range(0..9);
        format!("Mozilla/5.0 ({android_platform}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{chrome_version}.0.{patch_version}.0 YaBrowser/{version}.{patch} Yowser/2.5 Mobile Safari/537.36")
    } else if browser_type < 90 {
        let version = FIREFOX[rng.gen_range(0..FIREFOX.len())];
        format!("Mozilla/5.0 ({android_platform}; rv:{version}.0) Gecko/20100101 Firefox/{version}.0")
    } else if browser_type < 95 {
        let version = EDGE[rng.gen_range(0..EDGE.len())];
        format!("Mozilla/5.0 ({android_platform}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{full_chrome_version} Mobile Safari/537.36 EdgA/{version}.0.{}.{}",
            rng.gen_range(0..99), rng.gen_range(0..99))
    } else {
        let version = OPERA[rng.gen_range(0..OPERA.len())];
        format!("Mozilla/5.0 ({android_platform}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{full_chrome_version} Mobile Safari/537.36 OPR/{version}.0.{}",
            rng.gen_range(0..99))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_generation_is_deterministic_and_contains_device_data() {
        let first = generate("15", "Pixel 9", Some(42));
        let second = generate("15", "Pixel 9", Some(42));
        assert_eq!(first, second);
        assert!(first.contains("Android 15; Pixel 9") || first.contains("Windows NT 10.0"));
        assert!(first.starts_with("Mozilla/5.0 ("));
    }
}
