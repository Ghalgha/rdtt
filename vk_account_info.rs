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
        None => String::new(),
        Some(Value::Null) => "null".to_owned(),
        Some(Value::String(value)) => value.clone(),
        Some(value) => value.to_string(),
    }
}

/// Parses users.get response exactly as VkAccountInfo.parse in the Android client.
pub fn parse(body: &str) -> Option<VkAccount> {
    let root: Value = serde_json::from_str(body).ok()?;
    let user = root.get("response")?.as_array()?.first()?.as_object()?;
    let id = user.get("id").and_then(|value| {
        value.as_i64()
            .or_else(|| value.as_f64().map(|number| number as i64))
            .or_else(|| value.as_str().and_then(|text| text.parse::<i64>().ok()
                .or_else(|| text.parse::<f64>().ok().map(|number| number as i64))))
    }).unwrap_or(0);
    if id <= 0 { return None; }
    let name = [opt_string(user.get("first_name")), opt_string(user.get("last_name"))]
        .into_iter().filter(|part| !part.trim().is_empty()).collect::<Vec<_>>().join(" ");
    Some(VkAccount { id, name })
}

/// Mirrors the Android current() session-cookie prerequisite.
pub async fn current_with_session_cookie(
    has_vk_session_cookie: bool,
    access_token: &str,
) -> Option<VkAccount> {
    if !has_vk_session_cookie {
        return None;
    }
    current(access_token).await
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
    .connect_timeout(std::time::Duration::from_secs(8))
    .read_timeout(std::time::Duration::from_secs(8))
    .emulation(emulation)
    .build().ok()?;
    let response = client.get(url).send().await.ok()?;
    let body = response.bytes().await.ok()?;
    parse(&String::from_utf8_lossy(&body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opt_long_truncates_fractional_json_numbers() {
        let body = r#"{"response":[{"id":123.9,"first_name":"Ada","last_name":"Lovelace"}]}"#;
        assert_eq!(parse(body).unwrap().id, 123);
    }

    #[test]
    fn blank_name_parts_are_omitted_like_kotlin_is_not_blank() {
        let body = r#"{"response":[{"id":1,"first_name":"   ","last_name":"Name"}]}"#;
        assert_eq!(parse(body).unwrap().name, "Name");
    }

    #[test]
    fn both_blank_name_parts_produce_empty_name() {
        let body = r#"{"response":[{"id":1,"first_name":" ","last_name":""}]}"#;
        assert_eq!(parse(body).unwrap().name, "");
    }
}
