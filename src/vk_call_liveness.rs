use serde_json::Value;

/// Result returned by VkCallLiveness.classify in the Android source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VkCallState {
    Alive,
    Ended(String),
    Unknown(String),
}

fn opt_string(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(value)) => value.clone(),
        Some(value) => value.to_string(),
    }
}

fn opt_int(value: Option<&Value>) -> i64 {
    match value {
        Some(Value::Number(number)) => number.as_i64().unwrap_or_else(|| number.as_f64().unwrap_or(0.0) as i64),
        Some(Value::String(value)) => value.parse::<i64>().unwrap_or(0),
        _ => 0,
    }
}

/// Mirrors the source JSONObject parsing and state classification.
pub fn classify(body: &str) -> VkCallState {
    if body.trim().is_empty() {
        return VkCallState::Unknown("пустой ответ".into());
    }
    let Ok(json) = serde_json::from_str::<Value>(body) else {
        return VkCallState::Unknown("не JSON".into());
    };
    if !json.is_object() {
        return VkCallState::Unknown("не JSON".into());
    }
    if !json.is_object() {
        return VkCallState::Unknown("не JSON".into());
    }
    if let Some(error) = json.get("error").filter(|value| value.is_object()) {
        let code = opt_int(error.get("error_code"));
        let message = opt_string(error.get("error_msg"));
        let lower = message.to_lowercase();
        return if code == 5 {
            VkCallState::Unknown(format!("token: {message}"))
        } else if code == 951
            || code == 954
            || (9000..=9004).contains(&code)
            || lower.contains("not found")
            || lower.contains("finished")
            || lower.contains("ended")
        {
            VkCallState::Ended(if message.is_empty() { format!("код {code}") } else { message })
        } else {
            VkCallState::Unknown(format!("VK {code}: {message}"))
        };
    }
    if json.get("response").filter(|value| value.is_object()).is_none() {
        return VkCallState::Unknown("нет response".into());
    }
    VkCallState::Alive
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_matches_vk_call_liveness_source() {
        assert_eq!(classify(""), VkCallState::Unknown("пустой ответ".into()));
        assert_eq!(classify("not-json"), VkCallState::Unknown("не JSON".into()));
        assert_eq!(classify("[]"), VkCallState::Unknown("не JSON".into()));
        assert_eq!(classify("42"), VkCallState::Unknown("не JSON".into()));
        assert_eq!(classify("[]"), VkCallState::Unknown("не JSON".into()));
        assert_eq!(classify("42"), VkCallState::Unknown("не JSON".into()));
        assert_eq!(
            classify(r#"{"error":{"error_code":5,"error_msg":"expired"}}"#),
            VkCallState::Unknown("token: expired".into())
        );
        assert_eq!(
            classify(r#"{"error":{"error_code":951,"error_msg":"Call ended"}}"#),
            VkCallState::Ended("Call ended".into())
        );
        assert_eq!(
            classify(r#"{"error":{"error_code":7,"error_msg":"denied"}}"#),
            VkCallState::Unknown("VK 7: denied".into())
        );
        assert_eq!(
            classify(r#"{"response":{}}"#),
            VkCallState::Alive
        );
        assert_eq!(
            classify(r#"{}"#),
            VkCallState::Unknown("нет response".into())
        );
    }
}
