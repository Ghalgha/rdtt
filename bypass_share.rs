use serde_json::Value;

pub const FORMAT: &str = "qwdtt-bypass";
pub const FORMAT_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Scope {
    #[default]
    All,
    Routes,
    Apps,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportResult {
    pub routes: usize,
    pub apps: usize,
    pub is_whitelist: bool,
    pub routes_truncated: bool,
    pub scope: Scope,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeekResult {
    pub has_routes: bool,
    pub has_apps: bool,
    pub routes_count: usize,
    pub apps_count: usize,
    pub is_whitelist: bool,
    pub is_plain_text: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportPlan {
    /// Some means that bypass routes must be saved, including an empty string.
    pub bypass_routes: Option<String>,
    /// Some means that the excluded-apps value and whitelist mode must be saved.
    pub exceptions: Option<(String, bool)>,
    pub clear_resolve_cache: bool,
    pub result: ImportResult,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportData<'a> {
    pub app_version: &'a str,
    pub bypass_routes: &'a str,
    pub excluded_apps: &'a str,
    pub is_whitelist: bool,
}

fn opt_string(value: Option<&Value>, default: &str) -> String {
    match value {
        None | Some(Value::Null) => default.to_owned(),
        Some(Value::String(value)) => value.clone(),
        Some(value) => value.to_string(),
    }
}

fn opt_bool(value: Option<&Value>, default: bool) -> bool {
    match value {
        Some(Value::Bool(value)) => *value,
        Some(Value::String(value)) if value.eq_ignore_ascii_case("true") => true,
        Some(Value::String(value)) if value.eq_ignore_ascii_case("false") => false,
        _ => default,
    }
}

fn parse_json_object(text: &str) -> Option<serde_json::Map<String, Value>> {
    serde_json::from_str::<Value>(text).ok()?.as_object().cloned()
}

fn app_count(raw: &str) -> usize {
    raw.split(',').map(str::trim).filter(|value| !value.is_empty()).count()
}

fn clean_input(raw: &str) -> String {
    raw.trim().strip_prefix('\u{FEFF}').unwrap_or(raw.trim()).to_owned()
}

pub fn peek(raw: &str) -> PeekResult {
    let text = clean_input(raw);
    if text.is_empty() {
        return PeekResult::default();
    }

    let json_result = (|| {
        let root = parse_json_object(&text)?;
        let format = opt_string(root.get("format"), "");
        if !format.is_empty() && format != FORMAT {
            return None;
        }
        if !root.contains_key("bypassRoutes") && !root.contains_key("excludedApps") {
            return None;
        }
        let routes = crate::bypass_routes::parse_rules(&opt_string(root.get("bypassRoutes"), ""));
        let apps = app_count(&opt_string(root.get("excludedApps"), ""));
        Some(PeekResult {
            has_routes: !routes.is_empty(),
            has_apps: apps > 0 || root.contains_key("isWhitelist"),
            routes_count: routes.len(),
            apps_count: apps,
            is_whitelist: opt_bool(root.get("isWhitelist"), false),
            is_plain_text: false,
        })
    })();

    json_result.unwrap_or_else(|| {
        let routes = crate::bypass_routes::parse_rules(&text);
        PeekResult {
            has_routes: !routes.is_empty(),
            has_apps: false,
            routes_count: routes.len(),
            apps_count: 0,
            is_whitelist: false,
            is_plain_text: true,
        }
    })
}

/// Produces the same data fields as BypassShare.importJson; the Android
/// SettingsStore writes are represented as explicit optional updates.
pub fn plan_import(raw: &str, scope: Scope, current_is_whitelist: bool) -> Result<ImportPlan, String> {
    let text = clean_input(raw);
    let root = parse_json_object(&text);
    let format = root.as_ref().map(|root| opt_string(root.get("format"), "")).unwrap_or_default();
    if !format.is_empty() && format != FORMAT {
        return Err(format!("Это не файл обхода qWDTT (format={format})"));
    }

    let is_json_bypass = root.as_ref().is_some_and(|root| {
        root.contains_key("bypassRoutes") || root.contains_key("excludedApps")
    });

    if !is_json_bypass {
        if scope == Scope::Apps {
            return Err("В файле нет списка приложений".to_owned());
        }
        let parsed = crate::bypass_routes::parse_rules(&text);
        let routes = crate::bypass_routes::limit_rules(&parsed);
        if routes.is_empty() {
            return Err("Пустой или неизвестный файл обхода".to_owned());
        }
        let routes_count = routes.len();
        return Ok(ImportPlan {
            bypass_routes: Some(routes.join("\n")),
            exceptions: None,
            clear_resolve_cache: true,
            result: ImportResult {
                routes: routes_count,
                apps: 0,
                is_whitelist: current_is_whitelist,
                routes_truncated: parsed.len() > routes_count,
                scope: Scope::Routes,
            },
        });
    }

    let root = root.expect("JSON bypass object was checked above");
    let apply_routes = matches!(scope, Scope::All | Scope::Routes);
    let apply_apps = matches!(scope, Scope::All | Scope::Apps);
    let mut routes_update = None;
    let mut exceptions_update = None;
    let mut routes_count = 0usize;
    let mut truncated = false;
    let mut apps_count = 0usize;
    let mut whitelist = current_is_whitelist;

    if apply_routes {
        if !root.contains_key("bypassRoutes") && scope == Scope::Routes {
            return Err("В файле нет списка сайтов/IP".to_owned());
        }
        if root.contains_key("bypassRoutes") {
            let parsed = crate::bypass_routes::parse_rules(&opt_string(root.get("bypassRoutes"), ""));
            let routes = crate::bypass_routes::limit_rules(&parsed);
            routes_count = routes.len();
            truncated = parsed.len() > routes_count;
            routes_update = Some(routes.join("\n"));
        }
    }

    if apply_apps {
        if !root.contains_key("excludedApps")
            && !root.contains_key("isWhitelist")
            && scope == Scope::Apps
        {
            return Err("В файле нет списка приложений".to_owned());
        }
        if root.contains_key("excludedApps") || root.contains_key("isWhitelist") {
            let apps = opt_string(root.get("excludedApps"), "");
            whitelist = opt_bool(root.get("isWhitelist"), false);
            apps_count = app_count(&apps);
            exceptions_update = Some((apps, whitelist));
        }
    }

    let clear_resolve_cache = routes_update.is_some();
    Ok(ImportPlan {
        bypass_routes: routes_update,
        clear_resolve_cache,
        exceptions: exceptions_update,
        result: ImportResult {
            routes: routes_count,
            apps: apps_count,
            is_whitelist: whitelist,
            routes_truncated: truncated,
            scope,
        },
    })
}

fn json_string(value: &str) -> String {
    serde_json::to_string(value).expect("serializing a string cannot fail")
}

/// Exports JSON in the same insertion order and with the same two-space
/// indentation as JSONObject.toString(2).
pub fn export_json(data: &ExportData<'_>, scope: Scope) -> String {
    let mut fields = vec![
        format!("  \"format\": {}", json_string(FORMAT)),
        format!("  \"formatVersion\": {FORMAT_VERSION}"),
        format!("  \"appVersion\": {}", json_string(data.app_version)),
    ];
    if matches!(scope, Scope::All | Scope::Routes) {
        fields.push(format!("  \"bypassRoutes\": {}", json_string(data.bypass_routes)));
    }
    if matches!(scope, Scope::All | Scope::Apps) {
        fields.push(format!("  \"excludedApps\": {}", json_string(data.excluded_apps)));
        fields.push(format!("  \"isWhitelist\": {}", data.is_whitelist));
    }
    format!("{{\n{}\n}}", fields.join(",\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peek_handles_json_and_plain_text_like_source() {
        let json = peek(r#"{"format":"qwdtt-bypass","bypassRoutes":"example.com\n1.2.3.4","excludedApps":"a, b,,","isWhitelist":true}"#);
        assert_eq!(json.routes_count, 2);
        assert_eq!(json.apps_count, 2);
        assert!(json.has_routes && json.has_apps && json.is_whitelist);
        assert!(!json.is_plain_text);

        let plain = peek("\u{FEFF} example.com\n1.2.3.4 ");
        assert_eq!(plain.routes_count, 2);
        assert!(plain.is_plain_text);
    }

    #[test]
    fn peek_falls_back_to_plain_text_for_unknown_json_format() {
        let result = peek(r#"{"format":"other","bypassRoutes":"example.com"}"#);
        assert!(result.is_plain_text);
        assert_eq!(result.routes_count, 1);
    }

    #[test]
    fn import_plan_preserves_scope_and_missing_fields() {
        let plan = plan_import(
            r#"{"bypassRoutes":"example.com","excludedApps":"com.a, com.b","isWhitelist":true}"#,
            Scope::Routes,
            false,
        ).unwrap();
        assert_eq!(plan.bypass_routes.as_deref(), Some("example.com"));
        assert!(plan.exceptions.is_none());
        assert!(plan.clear_resolve_cache);
        assert_eq!(plan.result.scope, Scope::Routes);
        assert!(!plan.result.is_whitelist);

        let plan = plan_import(
            r#"{"excludedApps":"com.a","isWhitelist":true}"#,
            Scope::All,
            false,
        ).unwrap();
        assert!(plan.bypass_routes.is_none());
        assert!(!plan.clear_resolve_cache);
        assert_eq!(plan.exceptions, Some(("com.a".to_owned(), true)));
    }

    #[test]
    fn import_plan_handles_plain_text_and_scope_errors() {
        let plan = plan_import("example.com\n1.2.3.4", Scope::All, true).unwrap();
        assert_eq!(plan.result.scope, Scope::Routes);
        assert_eq!(plan.result.routes, 2);
        assert!(plan.exceptions.is_none());

        assert_eq!(
            plan_import("example.com", Scope::Apps, false).unwrap_err(),
            "В файле нет списка приложений"
        );
        let empty_object = plan_import("{}", Scope::Routes, false).unwrap();
        assert_eq!(empty_object.result.routes, 1);
        assert_eq!(empty_object.bypass_routes.as_deref(), Some("{}"));
    }

    #[test]
    fn export_keeps_original_field_order_and_scope() {
        let all = export_json(&ExportData {
            app_version: "1.2.3",
            bypass_routes: "example.com",
            excluded_apps: "com.example",
            is_whitelist: true,
        }, Scope::All);
        assert!(all.find("\"format\"").unwrap() < all.find("\"formatVersion\"").unwrap());
        assert!(all.find("\"formatVersion\"").unwrap() < all.find("\"appVersion\"").unwrap());
        assert!(all.find("\"appVersion\"").unwrap() < all.find("\"bypassRoutes\"").unwrap());
        assert!(all.find("\"bypassRoutes\"").unwrap() < all.find("\"excludedApps\"").unwrap());

        let routes = export_json(&ExportData {
            app_version: "1",
            bypass_routes: "example.com",
            excluded_apps: "",
            is_whitelist: false,
        }, Scope::Routes);
        assert!(routes.contains("\"bypassRoutes\""));
        assert!(!routes.contains("\"excludedApps\""));
    }
}
