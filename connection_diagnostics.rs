use chrono::{DateTime, Local, TimeZone};
use serde_json::Value;
use std::collections::BTreeMap;

pub const LINE_PREFIX: &str = "DIAG|";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagStepState { Running, Ok, Fail, Warn, Skip }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagSeverity { Ok, Warn, Error }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiagStep {
    pub id: String,
    pub title: String,
    pub state: DiagStepState,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiagVerdict {
    pub code: String,
    pub severity: DiagSeverity,
    pub title: String,
    pub text: String,
    pub actions: Vec<String>,
    pub facts: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct DiagnosticsState {
    pub run_id: i64,
    pub running: bool,
    /// The app requested the check, but Go has not started it yet.
    pub requested: bool,
    pub trigger: String,
    pub mode: String,
    pub steps: Vec<DiagStep>,
    pub verdict: Option<DiagVerdict>,
    pub started_at_ms: i64,
    pub finished_at_ms: i64,
}

impl DiagnosticsState {
    pub fn is_empty(&self) -> bool {
        !self.running && !self.requested && self.verdict.is_none() && self.steps.is_empty()
    }

    /// The process stopped during a check: steps exist, but there is no verdict.
    pub fn is_interrupted(&self) -> bool {
        !self.running && !self.requested && self.verdict.is_none() && !self.steps.is_empty()
    }

    pub fn is_fatal_password_verdict(&self) -> bool {
        self.verdict.as_ref().is_some_and(|verdict| matches!(
            verdict.code.as_str(),
            "password_unknown" | "password_expired" | "password_deactivated" | "device_limit"
        ))
    }
}

fn opt_string(value: Option<&Value>) -> String {
    match value {
        None => String::new(),
        Some(Value::Null) => "null".into(),
        Some(Value::String(value)) => value.clone(),
        Some(value) => value.to_string(),
    }
}

fn opt_long(value: Option<&Value>, default: i64) -> i64 {
    match value {
        Some(Value::Number(number)) => number.as_i64().or_else(|| number.as_f64().map(|n| n as i64)).unwrap_or(default),
        Some(Value::String(value)) => value.parse::<i64>().ok()
            .or_else(|| value.parse::<f64>().ok().map(|number| number as i64))
            .unwrap_or(default),
        _ => default,
    }
}

pub fn apply(state: &DiagnosticsState, line: &str, now_ms: i64) -> Option<DiagnosticsState> {
    let json_text = line.split_once(LINE_PREFIX).map(|(_, tail)| tail).unwrap_or(line);
    let json: Value = serde_json::from_str(json_text).ok()?;
    let run = opt_long(json.get("run"), 0);
    match opt_string(json.get("ev")).as_str() {
        "start" => Some(DiagnosticsState {
            run_id: run,
            running: true,
            trigger: opt_string(json.get("trigger")),
            mode: opt_string(json.get("mode")),
            started_at_ms: now_ms,
            ..DiagnosticsState::default()
        }),
        "step" => {
            if run != state.run_id { return None; }
            let step_id = opt_string(json.get("step"));
            let step = DiagStep {
                id: step_id.clone(),
                title: opt_string(json.get("title")),
                state: match opt_string(json.get("state")).as_str() {
                    "ok" => DiagStepState::Ok,
                    "fail" => DiagStepState::Fail,
                    "warn" => DiagStepState::Warn,
                    "skip" => DiagStepState::Skip,
                    _ => DiagStepState::Running,
                },
                text: opt_string(json.get("text")),
            };
            let mut next = state.clone();
            if let Some(index) = next.steps.iter().position(|existing| existing.id == step_id) {
                next.steps[index] = step;
            } else {
                next.steps.push(step);
            }
            Some(next)
        }
        "verdict" => {
            if run != state.run_id { return None; }
            let actions = json.get("actions").and_then(Value::as_array)
                .map(|items| items.iter().map(|item| opt_string(Some(item)))
                    .filter(|item| !item.trim().is_empty()).collect())
                .unwrap_or_default();
            let facts = json.get("facts").and_then(Value::as_object)
                .map(|object| object.iter().map(|(key, value)| (key.clone(), opt_string(Some(value)))).collect())
                .unwrap_or_default();
            let mut next = state.clone();
            next.verdict = Some(DiagVerdict {
                code: opt_string(json.get("code")),
                severity: match opt_string(json.get("sev")).as_str() {
                    "ok" => DiagSeverity::Ok,
                    "warn" => DiagSeverity::Warn,
                    _ => DiagSeverity::Error,
                },
                title: opt_string(json.get("title")),
                text: opt_string(json.get("text")),
                actions,
                facts,
            });
            Some(next)
        }
        "end" => {
            if run != state.run_id { return None; }
            let mut next = state.clone();
            for step in &mut next.steps {
                if step.state == DiagStepState::Running {
                    step.state = DiagStepState::Skip;
                    step.text = "не завершено".into();
                }
            }
            next.running = false;
            next.requested = false;
            next.finished_at_ms = now_ms;
            Some(next)
        }
        _ => None,
    }
}

pub fn action_label(action: &str) -> String {
    match action {
        "switch_raw" => "Перейти на Raw".into(),
        "switch_wg" => "Перейти на WG".into(),
        "switch_tcp" => "TURN через TCP".into(),
        "switch_udp" => "TURN через UDP".into(),
        "reconnect" => "Переподключить".into(),
        _ if action.starts_with("use_turn:") => format!("Закрепить TURN {}", &action["use_turn:".len()..]),
        _ => action.into(),
    }
}

fn mode_title(mode: &str) -> &str {
    match mode {
        "dtls" => "WG (DTLS)",
        "direct" => "Direct",
        "raw" => "Raw",
        _ => mode,
    }
}

/// Human-readable facts for the diagnostics screen; secrets are not included.
pub fn fact_rows(verdict: Option<&DiagVerdict>, mode: &str) -> Vec<(String, String)> {
    let facts = verdict.map(|value| &value.facts);
    let get = |key: &str| facts.and_then(|items| items.get(key)).cloned();
    let mut rows = Vec::new();
    if let Some(server) = get("server") { rows.push(("Сервер".into(), server)); }
    let display_mode = get("mode").unwrap_or_else(|| mode.to_owned());
    if !display_mode.trim().is_empty() {
        rows.push(("Режим".into(), mode_title(&display_mode).into()));
    }
    if let Some(turn) = get("turn") {
        let value = match get("transport") {
            Some(transport) => format!("{turn} · {}", transport.to_uppercase()),
            None => turn,
        };
        rows.push(("TURN VK".into(), value));
    }
    if let Some(rtt) = get("rtt_ms") { rows.push(("Задержка до сервера".into(), format!("{rtt} мс"))); }
    if let Some(turn) = get("good_turn") { rows.push(("Рабочий TURN".into(), turn)); }
    if let Some(raw) = get("alive_port") {
        let mut parts = raw.splitn(2, '=');
        let name = parts.next().unwrap_or("");
        let port = parts.next().unwrap_or("");
        rows.push(("Отвечает".into(), format!("{}, порт {port}", mode_title(name))));
    }
    if let Some(dk) = get("dk") {
        rows.push(("Ключ сервера в ссылке".into(), if dk == "true" { "есть" } else { "нет" }.into()));
    }
    if let Some(error) = get("error").filter(|value| !value.trim().is_empty()) {
        rows.push(("Ошибка".into(), error));
    }
    rows
}

/// Report text intended to be copied and shared in a support chat.
pub fn report_text(state: &DiagnosticsState) -> String {
    let timestamp = if state.finished_at_ms > 0 { state.finished_at_ms } else { state.started_at_ms };
    let time: DateTime<Local> = Local.timestamp_millis_opt(timestamp).single()
        .unwrap_or_else(|| Local.timestamp_millis_opt(0).single().unwrap());
    let mut output = format!("qWDTT — проверка соединения ({})\n", time.format("%d.%m.%Y %H:%M:%S"));
    if let Some(verdict) = &state.verdict {
        output.push_str(&format!("Итог: {} [{}]\n{}\n", verdict.title, verdict.code, verdict.text));
    }
    output.push('\n');
    for step in &state.steps {
        let mark = match step.state {
            DiagStepState::Ok => "✓",
            DiagStepState::Fail => "✗",
            DiagStepState::Warn => "!",
            DiagStepState::Skip => "–",
            DiagStepState::Running => "…",
        };
        output.push_str(&format!("{mark} {}: {}\n", step.title, step.text));
    }
    let rows = fact_rows(state.verdict.as_ref(), &state.mode);
    if !rows.is_empty() {
        output.push('\n');
        for (key, value) in rows {
            output.push_str(&format!("{key}: {value}\n"));
        }
    }
    output.trim_end().to_owned()
}

#[cfg(test)]
mod android_json_parity_tests {
    use super::*;

    #[test]
    fn opt_string_null_uses_android_null_sentinel_text() {
        assert_eq!(opt_string(Some(&Value::Null)), "null");
        assert_eq!(opt_string(None), "");
    }

    #[test]
    fn opt_long_does_not_convert_boolean_values() {
        assert_eq!(opt_long(Some(&Value::Bool(true)), 17), 17);
        assert_eq!(opt_long(Some(&Value::Bool(false)), 17), 17);
    }

    #[test]
    fn null_actions_and_facts_use_android_null_sentinel_text() {
        let state = DiagnosticsState::default();
        let line = r#"DIAG|{"run":0,"ev":"verdict","actions":[null,"reconnect"],"facts":{"server":null},"code":null}"#;
        let next = apply(&state, line, 123).unwrap();
        let verdict = next.verdict.unwrap();
        assert_eq!(verdict.actions, vec!["null".to_owned(), "reconnect".to_owned()]);
        assert_eq!(verdict.facts.get("server").map(String::as_str), Some("null"));
        assert_eq!(verdict.code, "null");
    }

    #[test]
    fn opt_long_coerces_fractional_numeric_strings_like_android() {
        assert_eq!(opt_long(Some(&Value::String("4.9".to_owned())), 0), 4);
    }

    #[test]
    fn fractional_run_number_uses_json_number_long_conversion() {
        let line = r#"DIAG|{"run":4.9,"ev":"start"}"#;
        let next = apply(&DiagnosticsState::default(), line, 123).unwrap();
        assert_eq!(next.run_id, 4);
    }
}
