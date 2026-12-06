use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const TEAMS_REUSE_MAX_AGE: Duration = Duration::hours(2);

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TurnCredentials {
    #[serde(rename = "Username")]
    pub username: String,
    #[serde(rename = "Password")]
    pub password: String,
    #[serde(rename = "ServerAddrs")]
    pub server_addrs: Vec<String>,
    #[serde(rename = "ExpiresAt")]
    pub expires_at: DateTime<Utc>,
    #[serde(rename = "Link")]
    pub link: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct TeamsStored {
    #[serde(rename = "Creds")]
    creds: TurnCredentials,
    #[serde(rename = "Minted")]
    minted: DateTime<Utc>,
}

static TEAMS_STORE_PATH: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();

fn store_path() -> &'static Mutex<Option<PathBuf>> {
    TEAMS_STORE_PATH.get_or_init(|| Mutex::new(None))
}

pub fn set_teams_cache_file(path: impl AsRef<Path>) {
    let path = path.as_ref();
    *store_path().lock().unwrap() = if path.as_os_str().is_empty() {
        None
    } else {
        Some(path.to_path_buf())
    };
}

fn read_teams_store_locked(path: Option<&Path>) -> HashMap<String, TeamsStored> {
    let Some(path) = path else {
        return HashMap::new();
    };
    let Ok(raw) = fs::read(path) else {
        return HashMap::new();
    };
    serde_json::from_slice(&raw).unwrap_or_default()
}

fn write_teams_store_locked(path: Option<&Path>, entries: &HashMap<String, TeamsStored>) {
    let Some(path) = path else {
        return;
    };
    let result = (|| -> std::io::Result<()> {
        let raw = serde_json::to_vec(entries)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let file_name = path.file_name().and_then(|name| name.to_str()).unwrap_or("teams");
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let temporary = parent.join(format!("{file_name}.{nonce}.{}.tmp", std::process::id()));

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        let write_result = file.write_all(&raw);
        let close_result = file.sync_all();
        drop(file);
        write_result?;
        close_result?;
        fs::rename(&temporary, path)?;
        Ok(())
    })();

    if let Err(error) = result {
        eprintln!("[VK Teams] Кэш кредов не сохранён: {error}");
    }
}

pub fn load_teams_stored(cache_id: i64, now: DateTime<Utc>) -> Option<TurnCredentials> {
    let guard = store_path().lock().unwrap();
    let entries = read_teams_store_locked(guard.as_deref());
    let entry = entries.get(&cache_id.to_string())?;
    if now - entry.minted > TEAMS_REUSE_MAX_AGE
        || now + Duration::minutes(1) >= entry.creds.expires_at
        || entry.creds.username.is_empty()
        || entry.creds.password.is_empty()
        || entry.creds.server_addrs.is_empty()
    {
        return None;
    }
    Some(entry.creds.clone())
}

pub fn save_teams_stored(cache_id: i64, creds: TurnCredentials) {
    let guard = store_path().lock().unwrap();
    let mut entries = read_teams_store_locked(guard.as_deref());
    entries.insert(
        cache_id.to_string(),
        TeamsStored {
            creds,
            minted: Utc::now(),
        },
    );
    write_teams_store_locked(guard.as_deref(), &entries);
}

pub fn drop_teams_stored(cache_id: i64) {
    let guard = store_path().lock().unwrap();
    let mut entries = read_teams_store_locked(guard.as_deref());
    if entries.remove(&cache_id.to_string()).is_some() {
        write_teams_store_locked(guard.as_deref(), &entries);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_cache_path_disables_disk_storage() {
        set_teams_cache_file("");
        assert!(store_path().lock().unwrap().is_none());
    }
}
