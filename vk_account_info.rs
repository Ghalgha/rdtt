use serde_json::Value;
use wreq::Client;
use wreq_util::{Emulation, Profile};

const API_VERSION: &str = "5.199";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VkAccount {
    pub id: i64,
    pub name: String,
}

fn opt_string(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(value)) => value.clone(),
        Some(value) => value.to_string(),
    }
}

/// Parses users.get response exactly as VkAccountInfo.parse in the Android client.
pub fn parse(body: &str) -> Option<VkAccount> {
    let root: Value = serde_json::from_str(body).ok()?;
    let user = root.get("response")?.as_array()?.first()?.as_object()?;
    let id = user.get("id").and_then(|value| {
        value.as_i64().or_else(|| value.as_str().and_then(|text| text.parse().ok()))
    }).unwrap_or(0);
    if id <= 0 { return None; }
    let name = [opt_string(user.get("first_name")), opt_string(user.get("last_name"))]
        .into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>().join(" ");
    Some(VkAccount { id, name })
}

/// Performs the users.get request. The Android layer remains responsible for
/// obtaining the authenticated WebView session token.
pub async fn current(access_token: &str) -> Option<VkAccount> {
    if access_token.is_empty() { return None; }
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("access_token", access_token);
    serializer.append_pair("v", API_VERSION);
    let url = format!("https://api.vk.ru/method/users.get?{}", serializer.finish());
    let cancellation = tokio_util::sync::CancellationToken::new();
    let emulation = Emulation::builder().profile(Profile::Chrome146).build();
    let client = crate::dns_chain::configure_wreq_builder(
        Client::builder(),
        &["api.vk.ru"],
        &cancellation,
    )
    .timeout(std::time::Duration::from_secs(8))
    .emulation(emulation)
    .build().ok()?;
    let response = client.get(url).send().await.ok()?;
    let body = response.bytes().await.ok()?;
    parse(&String::from_utf8_lossy(&body))
}
