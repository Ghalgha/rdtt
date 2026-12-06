use rand::Rng;

/// Random desktop Chrome User-Agent for the WebView CAPTCHA.
const CHROME_BUILDS: [&str; 6] = [
    "146.0.0.0",
    "145.0.6422.60",
    "145.0.6422.53",
    "144.0.6367.78",
    "144.0.6367.61",
    "143.0.6312.99",
];

pub fn random_desktop() -> String {
    let build = CHROME_BUILDS[rand::thread_rng().gen_range(0..CHROME_BUILDS.len())];
    format!(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{build} Safari/537.36"
    )
}
