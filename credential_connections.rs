use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use crate::wrap_key_store::wrap_key_id;

pub trait CredentialConnection: Send + Sync {
    fn close(&self);
}

type ConnectionMap = HashMap<usize, (String, Arc<dyn CredentialConnection>)>;

#[derive(Default)]
struct CredentialConnections {
    items: HashMap<String, ConnectionMap>,
}

static CREDENTIAL_CONNECTIONS: OnceLock<Mutex<CredentialConnections>> = OnceLock::new();

fn connections() -> &'static Mutex<CredentialConnections> {
    CREDENTIAL_CONNECTIONS.get_or_init(|| Mutex::new(CredentialConnections::default()))
}

pub struct CredentialConnectionRegistration {
    owner_id: String,
    connection_id: usize,
    _connection: Arc<dyn CredentialConnection>,
}

pub fn track_credential_connection(
    password: &str,
    device_id: &str,
    connection: Arc<dyn CredentialConnection>,
) -> CredentialConnectionRegistration {
    let owner_id = wrap_key_id(password);
    let connection_id = Arc::as_ptr(&connection) as *const () as usize;
    let mut state = connections().lock().unwrap();
    state.items.entry(owner_id.clone()).or_default().insert(
        connection_id,
        (device_id.to_owned(), Arc::clone(&connection)),
    );
    CredentialConnectionRegistration {
        owner_id,
        connection_id,
        _connection: connection,
    }
}

impl Drop for CredentialConnectionRegistration {
    fn drop(&mut self) {
        let mut state = connections().lock().unwrap();
        if let Some(items) = state.items.get_mut(&self.owner_id) {
            items.remove(&self.connection_id);
            if items.is_empty() {
                state.items.remove(&self.owner_id);
            }
        }
    }
}

pub fn disconnect_credential_connections(password: &str) {
    disconnect_credential_device_connections(password, "");
}

pub fn disconnect_credential_device_connections(password: &str, device_id: &str) {
    let owner_id = wrap_key_id(password);
    let to_close = {
        let mut state = connections().lock().unwrap();
        let Some(items) = state.items.get_mut(&owner_id) else {
            return;
        };
        let ids: Vec<usize> = items
            .iter()
            .filter_map(|(id, (active_device_id, _))| {
                (device_id.is_empty() || active_device_id == device_id).then_some(*id)
            })
            .collect();
        let mut list = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some((_, connection)) = items.remove(&id) {
                list.push(connection);
            }
        }
        if items.is_empty() {
            state.items.remove(&owner_id);
        }
        list
    };
    for connection in to_close {
        connection.close();
    }
}
