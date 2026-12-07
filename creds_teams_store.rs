use chrono::{DateTime, Duration, Local, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const TEAMS_REUSE_MIN_LEFT: Duration = Duration::minutes(30);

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

fn log_teams(message: impl std::fmt::Display) {
    eprintln!("{} {message}", Local::now().format("%Y/%m/%d %H:%M:%S"));
}

fn is_false(value: &bool) -> bool {
    !value
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct TeamsStored {
    #[serde(rename = "Creds")]
    creds: TurnCredentials,
    #[serde(rename = "Pending", default, skip_serializing_if = "is_false")]
    pending: bool,
}

#[derive(Default)]
struct TeamsStoreState {
    path: Option<PathBuf>,
    track_use: bool,
    own_pending: HashSet<String>,
}

static TEAMS_STORE: OnceLock<Mutex<TeamsStoreState>> = OnceLock::new();

fn teams_store() -> &'static Mutex<TeamsStoreState> {
    TEAMS_STORE.get_or_init(|| Mutex::new(TeamsStoreState::default()))
}

pub fn set_teams_cache_file(path: impl AsRef<Path>) {
    let path = path.as_ref();
    teams_store().lock().unwrap().path = if path.as_os_str().is_empty() {
        None
    } else {
        Some(path.to_path_buf())
    };
}

pub fn enable_teams_use_tracking() {
    teams_store().lock().unwrap().track_use = true;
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
    let raw = match serde_json::to_vec(entries) {
        Ok(raw) => raw,
        Err(error) => {
            log_teams(format_args!("[VK Teams] Кэш кредов не сохранён: {error}"));
            return;
        }
    };
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    // Go: os.CreateTemp(filepath.Dir(teamsCacheFile), "teams-*.tmp").
    let temporary = parent.join(format!("teams-{nonce}-{}.tmp", std::process::id()));

    let result = (|| -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(&raw)?;
        drop(file);
        fs::rename(&temporary, path)?;
        Ok(())
    })();

    // Go defers os.Remove(tmp.Name()), including after a successful rename.
    let _ = fs::remove_file(&temporary);
    if let Err(error) = result {
        log_teams(format_args!("[VK Teams] Кэш кредов не сохранён: {error}"));
    }
}

pub fn load_teams_stored(cache_id: i64, now: DateTime<Utc>) -> Option<TurnCredentials> {
    let mut state = teams_store().lock().unwrap();
    let mut entries = read_teams_store_locked(state.path.as_deref());
    let key = cache_id.to_string();
    let entry = entries.get(&key)?;
    if now + TEAMS_REUSE_MIN_LEFT >= entry.creds.expires_at
        || entry.creds.username.is_empty()
        || entry.creds.password.is_empty()
        || entry.creds.server_addrs.is_empty()
    {
        return None;
    }
    if entry.pending && !state.own_pending.contains(&key) {
        log_teams("[VK Teams] На сохранённых кредах в прошлый раз не поднялся ни один поток — беру новые");
        entries.remove(&key);
        write_teams_store_locked(state.path.as_deref(), &entries);
        return None;
    }
    if state.track_use && !entry.pending {
        let mut entry = entry.clone();
        entry.pending = true;
        entries.insert(key.clone(), entry);
        write_teams_store_locked(state.path.as_deref(), &entries);
        state.own_pending.insert(key);
    }
    entries.get(&cache_id.to_string()).map(|entry| entry.creds.clone())
}

pub fn save_teams_stored(cache_id: i64, creds: TurnCredentials) {
    let mut state = teams_store().lock().unwrap();
    let key = cache_id.to_string();
    let pending = state.track_use;
    let mut entries = read_teams_store_locked(state.path.as_deref());
    entries.insert(key.clone(), TeamsStored { creds, pending });
    write_teams_store_locked(state.path.as_deref(), &entries);
    if state.track_use {
        state.own_pending.insert(key);
    }
}

pub fn confirm_teams_stored(cache_id: i64) {
    let mut state = teams_store().lock().unwrap();
    let key = cache_id.to_string();
    if !state.own_pending.remove(&key) {
        return;
    }
    let mut entries = read_teams_store_locked(state.path.as_deref());
    if let Some(entry) = entries.get_mut(&key) {
        if entry.pending {
            entry.pending = false;
            write_teams_store_locked(state.path.as_deref(), &entries);
        }
    }
}

pub fn drop_teams_stored(cache_id: i64) {
    let mut state = teams_store().lock().unwrap();
    let key = cache_id.to_string();
    state.own_pending.remove(&key);
    let mut entries = read_teams_store_locked(state.path.as_deref());
    if entries.remove(&key).is_some() {
        write_teams_store_locked(state.path.as_deref(), &entries);
    }
}
