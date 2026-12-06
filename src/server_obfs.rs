use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use crate::wrap_key_store::wrap_key_id;

static WRAP_CREDENTIAL_BINDINGS: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

fn bindings() -> &'static Mutex<HashMap<String, String>> {
    WRAP_CREDENTIAL_BINDINGS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn wrap_connection_binding_id(local: Option<&str>, remote: Option<&str>) -> String {
    match (local, remote) {
        (Some(local), Some(remote)) => format!("{local}|{remote}"),
        _ => String::new(),
    }
}

pub fn bind_wrap_credential(binding_id: &str, key_id: &str) {
    bindings()
        .lock()
        .unwrap()
        .insert(binding_id.to_owned(), key_id.to_owned());
}

pub fn unbind_wrap_credential(binding_id: &str) {
    bindings().lock().unwrap().remove(binding_id);
}

pub fn connection_credential_matches(
    local: Option<&str>,
    remote: Option<&str>,
    password: &str,
) -> bool {
    if local.is_none() || remote.is_none() || password.is_empty() {
        return false;
    }
    let binding_id = wrap_connection_binding_id(local, remote);
    bindings()
        .lock()
        .unwrap()
        .get(&binding_id)
        .is_some_and(|value| value == &format!("pass:{}", wrap_key_id(password)))
}
