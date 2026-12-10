use crate::{
    captcha_v2_slider::{solve_slider_captcha_async, CaptchaV2SliderSessionAsync, SliderCheck},
    profiles::{get_random_profile, Profile, SavedProfile},
    vk_calls::VkCaptchaError,
};
use rand::{Rng, RngCore};
use regex::Regex;
use serde::{de::DeserializeOwned, Deserialize, Deserializer};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    error::Error,
    fmt,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, OnceLock,
    },
    time::Duration,
};
use wreq::{header::OrigHeaderMap, Client};
use wreq_util::{Emulation, Profile as HttpProfile};

pub const CAPTCHA_V2_API_VERSION: &str = "5.131";
pub const CAPTCHA_V2_SCRIPT_VERSION: &str = "1.1.1324";
pub const CAPTCHA_V2_MAX_ATTEMPTS: usize = 2;
pub const CAPTCHA_V2_MAX_SLIDER_CHECKS: usize = 2;
pub const CAPTCHA_V2_DEVICE_INFO: &str = r#"{"screenWidth":1920,"screenHeight":1080,"screenAvailWidth":1920,"screenAvailHeight":1080,"innerWidth":1920,"innerHeight":951,"devicePixelRatio":1,"language":"en-US","languages":["en-US","en"],"webdriver":false,"hardwareConcurrency":8,"notificationsPermission":"denied"}"#;

pub const ERR_CAPTCHA_V2_RATE_LIMIT: &str = "captcha session rate limit reached";
pub const ERR_CAPTCHA_V2_BOT: &str = "captcha bot challenge";
pub const ERR_CAPTCHA_SESSION_EXPIRED: &str = "captcha session expired, need fresh challenge";

type CaptchaResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

fn captcha_error(message: impl Into<String>) -> Box<dyn Error + Send + Sync> {
    Box::new(std::io::Error::new(std::io::ErrorKind::Other, message.into()))
}

fn deserialize_null_default<'de, T, D>(deserializer: D) -> Result<T, D::Error>
where
    T: DeserializeOwned + Default,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn deserialize_null_default_vec<'de, T, D>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    T: DeserializeOwned + Default,
    D: Deserializer<'de>,
{
    Ok(Option::<Vec<Option<T>>>::deserialize(deserializer)?
        .unwrap_or_default()
        .into_iter()
        .map(Option::unwrap_or_default)
        .collect())
}

async fn wait_captcha_v2_cancellable(
    cancelled: &AtomicBool,
    duration: Duration,
) -> CaptchaResult<()> {
    let deadline = tokio::time::Instant::now() + duration;
    loop {
        if cancelled.load(Ordering::SeqCst) {
            return Err(captcha_error("operation cancelled"));
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Ok(());
        }
        tokio::time::sleep(remaining.min(Duration::from_millis(10))).await;
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct CaptchaV2Init {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub data: CaptchaV2InitData,
}
#[derive(Clone, Debug, Default, Deserialize)]
pub struct CaptchaV2InitData {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub show_captcha_type: String,
    #[serde(default, deserialize_with = "deserialize_null_default_vec")]
    pub captcha_settings: Vec<CaptchaV2InitSetting>,
}
#[derive(Clone, Debug, Default, Deserialize)]
pub struct CaptchaV2InitSetting {
    #[serde(rename = "type", default, deserialize_with = "deserialize_null_default")]
    pub kind: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub settings: String,
}
#[derive(Clone, Debug, Default)]
pub struct CaptchaV2Page {
    pub pow_input: String,
    pub pow_difficulty: usize,
    pub script_url: String,
    pub init: Option<CaptchaV2Init>,
}
#[derive(Clone, Debug, Default)]
pub struct CaptchaV2Check {
    pub status: String,
    pub success_token: String,
    pub show_type: String,
}
#[derive(Debug)]
pub struct CaptchaV2ShowTypeError {
    pub show_type: String,
}
impl fmt::Display for CaptchaV2ShowTypeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "captcha show type mismatch: {}", self.show_type)
    }
}
impl Error for CaptchaV2ShowTypeError {}

static DEBUG_CACHE: OnceLock<std::sync::Mutex<std::collections::HashMap<String, String>>> =
    OnceLock::new();

pub struct CaptchaV2Session {
    pub ctx_cancelled: Arc<AtomicBool>,
    pub client: Client,
    pub profile: Profile,
    pub saved_profile: Option<SavedProfile>,
    pub varied_device_json: String,
    pub domain: String,
}

impl CaptchaV2Session {
    pub fn new(
        client: Client,
        ctx_cancelled: Arc<AtomicBool>,
        profile: Profile,
        saved_profile: Option<SavedProfile>,
        domain: String,
    ) -> CaptchaResult<Self> {
        Ok(Self {
            ctx_cancelled,
            client,
            profile,
            saved_profile,
            varied_device_json: String::new(),
            domain,
        })
    }

    pub fn cancel(&self) {
        self.ctx_cancelled.store(true, Ordering::SeqCst);
    }

    pub async fn solve_vk_captcha_v2_attempts(
        captcha_err: &VkCaptchaError,
        profile: Profile,
        client: Client,
        ctx_cancelled: Arc<AtomicBool>,
        saved_profile: Option<SavedProfile>,
        max_attempts: usize,
    ) -> CaptchaResult<String> {
        if captcha_err.session_token.is_empty() {
            return Err(captcha_error("no session_token in redirect_uri"));
        }
        let mut session = Self::new(
            client,
            ctx_cancelled,
            profile,
            saved_profile,
            captcha_domain_from_redirect_uri(&captcha_err.redirect_uri),
        )?;
        let attempts = max_attempts.max(1);
        for attempt in 1..=attempts {
            session.rotate_identity();
            match session.solve_once(captcha_err).await {
                Ok(token) => return Ok(token),
                Err(error) if error.to_string().contains(ERR_CAPTCHA_V2_RATE_LIMIT) => {
                    return Err(error)
                }
                Err(error) => {
                    eprintln!("[КАПЧА] v2: ошибка на попытке {attempt}: {error}");
                    wait_captcha_v2_cancellable(
                        &session.ctx_cancelled,
                        Duration::from_millis((attempt.min(10) * 500) as u64),
                    ).await?;
                }
            }
        }
        Err(captcha_error(format!("v2 captcha attempts exhausted ({attempts})")) )
    }

    async fn solve_once(&mut self, captcha_err: &VkCaptchaError) -> CaptchaResult<String> {
        let html = self.fetch_captcha_html(&captcha_err.redirect_uri).await?;
        let page = parse_captcha_v2_page(&html)?;
        if page.pow_input.is_empty() {
            return Err(captcha_error("failed to find PoW settings"));
        }
        let mut slider_settings = String::new();
        if let Some(init) = &page.init {
            for setting in &init.data.captcha_settings {
                if setting.kind == "slider" {
                    slider_settings = setting.settings.clone();
                }
            }
            if init.data.show_captcha_type == "slider" && slider_settings.is_empty() {
                return Err(captcha_error("failed to find slider captcha settings"));
            }
        }
        let hash = solve_captcha_pow_v2(
            &self.ctx_cancelled,
            &page.pow_input,
            page.pow_difficulty,
        );
        if hash.is_empty() {
            return Err(captcha_error("captcha pow failed"));
        }
        let domain = self.domain.clone();
        let base = captcha_v2_base_values(&captcha_err.session_token, &domain);
        self.captcha_request("captchaNotRobot.settings", &base)
            .await
            .map_err(|error| captcha_error(format!("captcha settings failed: {error}")))?;
        let browser_fp = match self.saved_profile.as_ref()
            .map(|p| p.browser_fp.trim().to_owned())
            .filter(|s| !s.is_empty()) {
            Some(value) => value,
            None => captcha_v2_browser_fp()?,
        };
        if let Some(version) = captcha_v2_version(&page.script_url) {
            if version != CAPTCHA_V2_SCRIPT_VERSION {
                eprintln!("[КАПЧА] v2: у VK новая версия скрипта капчи (у нас {}, у VK {})", CAPTCHA_V2_SCRIPT_VERSION, version);
            }
        }
        let debug_info = self.fetch_debug_info(&page.script_url).await
            .map_err(|error| captcha_error(format!(
                "failed to fetch debug info: {error} (script_version={CAPTCHA_V2_SCRIPT_VERSION})"
            )))?;
        let mut show_type = page.init.as_ref().map(|v| v.data.show_captcha_type.clone()).unwrap_or_default();
        let token = loop {
            let result = match show_type.as_str() {
                "slider" => {
                    solve_slider_captcha_async(
                        self, &captcha_err.session_token, &browser_fp, &hash,
                        &slider_settings, &debug_info,
                    ).await
                }
                "checkbox" | "" => self.solve_checkbox_captcha(
                    &captcha_err.session_token, &browser_fp, &hash, &debug_info
                ).await,
                other => return Err(captcha_error(format!("unsupported captcha type: {other}"))),
            };
            match result {
                Ok(token) => break token,
                Err(error) if error.to_string().contains(ERR_CAPTCHA_V2_BOT)
                    && !show_type.eq_ignore_ascii_case("slider")
                    && !slider_settings.is_empty() => {
                    show_type = "slider".to_owned();
                }
                Err(error) => {
                    if let Some(next) = captcha_show_type_from_error(&error.to_string()) {
                        show_type = next;
                    } else {
                        return Err(error);
                    }
                }
            }
        };
        let _ = self.captcha_request("captchaNotRobot.endSession", &base).await;
        Ok(token)
    }

    pub async fn fetch_captcha_html(&self, redirect_uri: &str) -> CaptchaResult<String> {
        self.do_raw("GET", redirect_uri, None, &[
            ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
            ("Sec-Fetch-Dest", "document"), ("Sec-Fetch-Mode", "navigate"),
            ("Sec-Fetch-Site", "cross-site"),
        ]).await
    }

    pub async fn fetch_debug_info(&self, script_url: &str) -> CaptchaResult<String> {
        let cache = DEBUG_CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
        if let Some(value) = cache.lock().unwrap().get(script_url).cloned() {
            return Ok(value);
        }
        let body = self.do_raw("GET", script_url, None, &[
            ("Accept", "text/javascript,*/*"), ("Referer", "https://id.vk.com/"),
        ]).await?;
        let re = Regex::new(r#"debug_info:(?:[^"]*\|\|)?"([a-fA-F0-9]{64})""#)?;
        let value = re.captures(&body).and_then(|c| c.get(1))
            .ok_or_else(|| captcha_error("debug_info match not found"))?.as_str().to_owned();
        cache.lock().unwrap().insert(script_url.to_owned(), value.clone());
        Ok(value)
    }

    pub async fn captcha_request(
        &self,
        method: &str,
        values: &[(&str, &str)],
    ) -> CaptchaResult<Value> {
        let endpoint = format!("https://api.vk.ru/method/{method}?v={CAPTCHA_V2_API_VERSION}");
        let body = captcha_v2_encode_form(values);
        let text = self.do_raw("POST", &endpoint, Some(&body), &[
            ("Origin", "https://id.vk.com"), ("Referer", "https://id.vk.com/"),
            ("Priority", "u=1, i"),
        ]).await?;
        let value: Value = serde_json::from_str(&text)
            .map_err(|error| captcha_error(format!("captcha api decode: {error}")))?;
        if !value.is_object() && !value.is_null() {
            return Err(captcha_error(format!(
                "captcha api decode: expected JSON object, got {value}"
            )));
        }
        Ok(value)
    }

    pub async fn perform_captcha_check(
        &self, session_token: &str, browser_fp: &str, hash: &str,
        answer_json: &str, cursor: &str, debug_info: &str,
    ) -> CaptchaResult<CaptchaV2Check> {
        use base64::Engine;
        let answer = base64::engine::general_purpose::STANDARD.encode(answer_json.as_bytes());
        let values = [
            ("session_token", session_token), ("domain", &self.domain), ("adFp", ""),
            ("accelerometer", "[]"), ("gyroscope", "[]"), ("motion", "[]"),
            ("cursor", cursor), ("taps", "[]"), ("connectionRtt", "[]"),
            ("connectionDownlink", "[]"), ("browser_fp", browser_fp), ("hash", hash),
            ("answer", &answer), ("debug_info", debug_info), ("access_token", ""),
        ];
        let raw = self.captcha_request("captchaNotRobot.check", &values).await
            .map_err(|error| captcha_error(format!("captcha check failed: {error}")))?;
        parse_captcha_v2_check(&raw)
    }

    pub async fn solve_checkbox_captcha(
        &self, session_token: &str, browser_fp: &str, hash: &str, debug_info: &str,
    ) -> CaptchaResult<String> {
        let device = self.device_json();
        let values = [
            ("session_token", session_token), ("domain", &self.domain), ("adFp", ""),
            ("browser_fp", browser_fp), ("device", &device), ("access_token", ""),
        ];
        self.captcha_request("captchaNotRobot.componentDone", &values).await
            .map_err(|error| captcha_error(format!("captcha componentDone failed: {error}")))?;
        let delay = {
            let mut rng = rand::thread_rng();
            Duration::from_millis(rng.gen_range(800..1300))
        };
        wait_captcha_v2_cancellable(
            &self.ctx_cancelled,
            delay,
        ).await?;
        let check = self.perform_captcha_check(session_token, browser_fp, hash, "{}", "[]", debug_info).await?;
        if !check.show_type.is_empty() && !check.show_type.eq_ignore_ascii_case("checkbox") {
            return Err(Box::new(CaptchaV2ShowTypeError { show_type: check.show_type }));
        }
        if check.status.eq_ignore_ascii_case("error_limit") {
            return Err(captcha_error(ERR_CAPTCHA_V2_RATE_LIMIT));
        }
        if check.status.eq_ignore_ascii_case("bot") {
            return Err(captcha_error(format!("{ERR_CAPTCHA_V2_BOT}: checkbox captcha rejected")));
        }
        if !check.status.eq_ignore_ascii_case("ok") {
            return Err(captcha_error(format!("checkbox captcha rejected: status={}", check.status)));
        }
        if check.success_token.is_empty() {
            return Err(captcha_error("captcha success token not found"));
        }
        Ok(check.success_token)
    }

    async fn do_raw(
        &self, method: &str, endpoint: &str, form: Option<&str>, extra: &[(&str, &str)],
    ) -> CaptchaResult<String> {
        if self.ctx_cancelled.load(Ordering::SeqCst) {
            return Err(captcha_error("operation cancelled"));
        }
        let mut emulation = wreq::IntoEmulation::into_emulation(
            Emulation::builder()
                .profile(HttpProfile::Chrome146)
                .headers(false)
                .build(),
        );
        emulation.http2_options = Some(
            wreq::http2::Http2Options::builder()
                .headers_pseudo_order(
                    wreq::http2::PseudoOrder::builder()
                        .push(wreq::http2::PseudoId::Method)
                        .push(wreq::http2::PseudoId::Path)
                        .push(wreq::http2::PseudoId::Authority)
                        .push(wreq::http2::PseudoId::Scheme)
                        .build(),
                )
                .build(),
        );
        let mut request = self.client.request(
            wreq::Method::from_bytes(method.as_bytes())?, endpoint
        )
        .emulation(emulation)
        .header("User-Agent", &self.profile.user_agent)
        .header("sec-ch-ua", &self.profile.sec_ch_ua)
        .header("sec-ch-ua-mobile", &self.profile.sec_ch_ua_mobile)
        .header("sec-ch-ua-platform", &self.profile.sec_ch_ua_platform)
        .header("Accept-Language", captcha_v2_accept_language(&self.profile))
        .header("DNT", "1")
        .header("Accept", "*/*")
        .header("Sec-Fetch-Site", "same-site")
        .header("Sec-Fetch-Mode", "cors")
        .header("Sec-Fetch-Dest", "empty")
        .header("Origin", "https://vk.com")
        .header("Referer", "https://vk.com/");
        if let Some(body) = form {
            request = request.header("Content-Type", "application/x-www-form-urlencoded").body(body.to_owned());
        }
        for (key, value) in extra {
            request = request.header(*key, *value);
        }
        let mut original_headers = OrigHeaderMap::new();
        for name in [
            "host",
            "content-length",
            "sec-ch-ua-platform",
            "accept-language",
            "sec-ch-ua",
            "content-type",
            "sec-ch-ua-mobile",
            "user-agent",
            "accept",
            "origin",
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-dest",
            "referer",
            "accept-encoding",
            "priority",
        ] {
            original_headers.insert(name);
        }
        request = request.orig_headers(original_headers);
        let operation = async {
            let response = request.send().await?;
            response.text().await
        };
        let cancelled = async {
            loop {
                if self.ctx_cancelled.load(Ordering::SeqCst) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            result = operation => Ok(result?),
            _ = cancelled => Err(captcha_error("operation cancelled")),
        }
    }

    fn device_json(&self) -> String {
        if !self.varied_device_json.trim().is_empty() {
            return self.varied_device_json.clone();
        }
        self.saved_profile.as_ref()
            .map(|p| p.device_json.clone())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| CAPTCHA_V2_DEVICE_INFO.to_owned())
    }

    fn rotate_identity(&mut self) {
        self.profile = get_random_profile();
        let Ok(fp) = captcha_v2_browser_fp() else { return };
        let base = self.saved_profile.as_ref()
            .map(|p| p.device_json.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(CAPTCHA_V2_DEVICE_INFO);
        self.varied_device_json = captcha_v2_varied_device_json(base);
        let saved = self.saved_profile.get_or_insert_with(SavedProfile::default);
        saved.profile = self.profile.clone();
        saved.browser_fp = fp;
    }
}

impl CaptchaV2SliderSessionAsync for CaptchaV2Session {
    fn domain_async(&self) -> &str { &self.domain }
    fn is_cancelled_async(&self) -> bool { self.ctx_cancelled.load(Ordering::SeqCst) }
    fn device_json_async(&self) -> String { self.device_json() }
    async fn captcha_request_async(
        &mut self, method: &str, values: &[(&str, &str)],
    ) -> Result<Value, Box<dyn Error + Send + Sync>> {
        CaptchaV2Session::captcha_request(self, method, values).await
    }
    async fn perform_captcha_check_async(
        &mut self, session_token: &str, browser_fp: &str, hash: &str,
        answer_json: &str, cursor: &str, debug_info: &str,
    ) -> Result<SliderCheck, Box<dyn Error + Send + Sync>> {
        let check = self.perform_captcha_check(
            session_token, browser_fp, hash, answer_json, cursor, debug_info
        ).await?;
        Ok(SliderCheck {
            status: check.status, success_token: check.success_token, show_type: check.show_type,
        })
    }
}

pub fn parse_captcha_v2_page(html: &str) -> CaptchaResult<CaptchaV2Page> {
    let init_re = Regex::new(r"(?s)window\.init\s*=\s*(\{.*?})\s*;")?;
    let script_re = Regex::new(r#"src="(https://[^"]+not_robot_captcha[^"]+)""#)?;
    let pow_re = Regex::new(r#"const\s+powInput\s*=\s*"([^"]+)""#)?;
    let difficulty_re = Regex::new(r"const\s+difficulty\s*=\s*(\d+)")?;
    let init_text = init_re.captures(html).and_then(|c| c.get(1)).ok_or_else(|| captcha_error("captcha init json not found"))?.as_str();
    let init: CaptchaV2Init = serde_json::from_str(init_text)
        .map_err(|error| captcha_error(format!("captcha init json parse: {error}")))?;
    let script_url = script_re.captures(html).and_then(|c| c.get(1)).ok_or_else(|| captcha_error("captcha script url not found"))?.as_str().to_owned();
    let pow_input = pow_re.captures(html).and_then(|c| c.get(1)).map(|m| m.as_str().to_owned()).unwrap_or_default();
    if pow_input.is_empty() {
        return Ok(CaptchaV2Page { pow_input, pow_difficulty: 0, script_url, init: Some(init) });
    }
    let difficulty_text = difficulty_re.captures(html).and_then(|c| c.get(1)).ok_or_else(|| captcha_error("captcha difficulty const not found"))?.as_str();
    let difficulty: usize = difficulty_text.parse()
        .map_err(|_| captcha_error(format!("invalid captcha difficulty \"{difficulty_text}\"")))?;
    if difficulty == 0 { return Err(captcha_error(format!("invalid captcha difficulty {difficulty_text}"))); }
    Ok(CaptchaV2Page { pow_input, pow_difficulty: difficulty, script_url, init: Some(init) })
}

pub fn parse_captcha_v2_check(raw: &Value) -> CaptchaResult<CaptchaV2Check> {
    let response = raw.get("response").and_then(Value::as_object).ok_or_else(|| captcha_error(format!("invalid captcha check response: {raw}")))?;
    let out = CaptchaV2Check {
        status: captcha_v2_stringify_any(response.get("status")),
        success_token: captcha_v2_stringify_any(response.get("success_token")),
        show_type: captcha_v2_stringify_any(response.get("show_captcha_type")),
    };
    if out.status.is_empty() { return Err(captcha_error(format!("captcha check status missing: {raw}"))); }
    Ok(out)
}

pub fn solve_captcha_pow_v2(cancelled: &AtomicBool, input: &str, difficulty: usize) -> String {
    if input.is_empty() || difficulty == 0 { return String::new(); }
    let target = "0".repeat(difficulty);
    for nonce in 1..=10_000_000u64 {
        if nonce % 4096 == 0 && cancelled.load(Ordering::SeqCst) { return String::new(); }
        let mut hasher = Sha256::new();
        hasher.update(input.as_bytes());
        hasher.update(nonce.to_string().as_bytes());
        let hash = hex::encode(hasher.finalize());
        if hash.starts_with(&target) { return hash; }
    }
    String::new()
}

pub fn captcha_domain_from_redirect_uri(uri: &str) -> String {
    url::Url::parse(uri).ok()
        .and_then(|u| u.query_pairs().find(|(k, _)| k == "domain").map(|(_, v)| v.into_owned()))
        .map(|v| if v.trim().is_empty() { "vk.com".to_owned() } else { v.trim().to_owned() })
        .unwrap_or_else(|| "vk.com".to_owned())
}

pub fn is_captcha_session_dead(error: &str) -> bool {
    let message = error.to_lowercase();
    message.contains("getcontent status:") || message.contains("error_limit")
}
pub fn is_captcha_session_exhausted(error: &str) -> bool {
    let message = error.to_lowercase();
    is_captcha_session_dead(error) || message.contains("rate limit")
}

pub fn captcha_v2_base_values<'a>(session_token: &'a str, domain: &'a str) -> [(&'static str, &'a str); 4] {
    [("session_token", session_token), ("domain", domain), ("adFp", ""), ("access_token", "")]
}
pub fn captcha_v2_accept_language(profile: &Profile) -> &'static str {
    if profile.sec_ch_ua_mobile.contains("?1") { "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7" } else { "en-US,en;q=0.9" }
}
pub fn captcha_v2_browser_fp() -> CaptchaResult<String> {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.try_fill_bytes(&mut bytes)?;
    Ok(hex::encode(bytes))
}
pub fn captcha_v2_varied_device_json(base: &str) -> String {
    let Ok(mut value) = serde_json::from_str::<Value>(base) else { return base.to_owned() };
    let Some(map) = value.as_object_mut() else { return base.to_owned() };
    let mut rng = rand::thread_rng();
    for (key, delta) in [("screenWidth",18),("screenHeight",24),("screenAvailWidth",18),("screenAvailHeight",24),("innerWidth",18),("innerHeight",20)] {
        if let Some(n) = map.get(key).and_then(Value::as_f64) {
            map.insert(key.into(), json!((n as i64 + rng.gen_range(-delta..=delta)).max(320)));
        }
    }
    if let Some(dpr) = map.get("devicePixelRatio").and_then(Value::as_f64) {
        if rng.gen_range(0..3) != 0 {
            let opts = [1.0,1.25,1.5,2.0,2.5,3.0];
            let value = opts[rng.gen_range(0..opts.len())];
            map.insert("devicePixelRatio".into(), captcha_v2_json_number(value));
        } else {
            map.insert("devicePixelRatio".into(), captcha_v2_json_number(dpr));
        }
    } else {
        let opts = [1.0,1.25,1.5,2.0,2.5,3.0];
        let value = opts[rng.gen_range(0..opts.len())];
        map.insert("devicePixelRatio".into(), captcha_v2_json_number(value));
    }
    map.insert("hardwareConcurrency".into(), json!(4 + rng.gen_range(0..5)));
    let langs: &[&str] = match rng.gen_range(0..3) {
        0 => &["ru-RU","ru","en-US"], 1 => &["ru-RU","ru"], _ => &["en-US","en","ru-RU"],
    };
    map.insert("language".into(), json!(langs[0]));
    map.insert("languages".into(), json!(langs));
    let perms = ["default","denied","granted"];
    map.insert("notificationsPermission".into(), json!(perms[rng.gen_range(0..3)]));
    serde_json::to_string(&captcha_v2_sort_json(&value))
        .map(|json| {
            json.replace('&', "\\u0026")
                .replace('<', "\\u003c")
                .replace('>', "\\u003e")
                .replace('\u{2028}', "\\u2028")
                .replace('\u{2029}', "\\u2029")
        })
        .unwrap_or_else(|_| base.to_owned())
}

fn captcha_v2_json_number(value: f64) -> Value {
    if value.fract() == 0.0 && value >= i64::MIN as f64 && value <= i64::MAX as f64 {
        json!(value as i64)
    } else {
        json!(value)
    }
}

pub fn captcha_v2_encode_form(values: &[(&str, &str)]) -> String {
    values.iter().map(|(k,v)| format!("{}={}", captcha_v2_query_escape(k), captcha_v2_query_escape(v))).collect::<Vec<_>>().join("&")
}
pub fn captcha_v2_query_escape(value: &str) -> String {
    let mut out = String::new();
    for byte in value.as_bytes() {
        match *byte {
            b' ' => out.push('+'),
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(*byte as char),
            b => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
fn captcha_v2_sort_json(value: &Value) -> Value {
    match value {
        Value::Object(object) => {
            let mut entries: Vec<_> = object.iter().collect();
            entries.sort_by(|(left, _), (right, _)| left.cmp(right));
            let mut sorted = serde_json::Map::new();
            for (key, value) in entries {
                sorted.insert(key.clone(), captcha_v2_sort_json(value));
            }
            Value::Object(sorted)
        }
        Value::Array(values) => {
            Value::Array(values.iter().map(captcha_v2_sort_json).collect())
        }
        _ => value.clone(),
    }
}

pub fn captcha_v2_stringify_any(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(v)) => v.clone(),
        Some(Value::Number(v)) => v.as_f64()
            .map(|number| format!("{number}"))
            .unwrap_or_else(|| v.to_string()),
        Some(Value::Bool(v)) => v.to_string(),
        Some(v) => serde_json::to_string(&captcha_v2_sort_json(v))
            .unwrap_or_else(|_| v.to_string())
            .replace('&', "\\u0026")
            .replace('<', "\\u003c")
            .replace('>', "\\u003e")
            .replace('\u{2028}', "\\u2028")
            .replace('\u{2029}', "\\u2029"),
    }
}
fn captcha_v2_version(url: &str) -> Option<String> {
    Regex::new(r"vkid/([0-9.]*)/not_robot_captcha\.js").ok()?.captures(url)?.get(1).map(|m|m.as_str().to_owned())
}
fn captcha_show_type_from_error(error: &str) -> Option<String> {
    Regex::new(r"captcha show type mismatch: (.+)").ok()?.captures(error)?.get(1).map(|m|m.as_str().to_owned())
}
