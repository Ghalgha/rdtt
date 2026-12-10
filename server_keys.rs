use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use rand::{RngCore, rngs::OsRng};
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Clone, Debug)]
pub struct WgKeys {
    pub server_private: String,
    pub server_public: String,
    pub client_private: String,
    pub client_public: String,
}

pub fn base64_to_hex(value: &str) -> Result<String, String> {
    let bytes = STANDARD.decode(value).map_err(|e| e.to_string())?;
    if bytes.len() != 32 {
        return Err(format!("key length {} != 32", bytes.len()));
    }
    Ok(hex::encode(bytes))
}

pub fn generate_key_pair() -> Result<(String, String), String> {
    let mut private = [0u8; 32];
    OsRng.try_fill_bytes(&mut private).map_err(|e| e.to_string())?;
    private[0] &= 248;
    private[31] = (private[31] & 127) | 64;
    let secret = StaticSecret::from(private);
    let public = PublicKey::from(&secret);
    Ok((STANDARD.encode(private), STANDARD.encode(public.as_bytes())))
}

pub fn load_or_generate_keys(dir: impl AsRef<Path>) -> Result<WgKeys, String> {
    let dir = dir.as_ref();
    let file = dir.join("wg-keys.dat");
    if let Ok(data) = fs::read(&file) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("protect key file: {e}"))?;
        }
        let text = String::from_utf8_lossy(&data);
        let lines: Vec<&str> = text.trim().split('\n').collect();
        if lines.len() >= 4 {
            let keys = WgKeys {
                server_private: lines[0].trim().to_string(),
                server_public: lines[1].trim().to_string(),
                client_private: lines[2].trim().to_string(),
                client_public: lines[3].trim().to_string(),
            };
            if [&keys.server_private, &keys.server_public, &keys.client_private, &keys.client_public]
                .iter().all(|key| base64_to_hex(key).is_ok()) {
                eprintln!("[WG] Ключи загружены из {}", file.display());
                return Ok(keys);
            }
        }
    }

    eprintln!("[WG] Генерирую новые ключи...");
    let (server_private, server_public) = generate_key_pair()?;
    let (client_private, client_public) = generate_key_pair()?;
    let keys = WgKeys { server_private, server_public, client_private, client_public };
    if !dir.exists() {
        let mut directory_builder = fs::DirBuilder::new();
        directory_builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            directory_builder.mode(0o700);
        }
        directory_builder.create(dir).map_err(|e| format!("create key directory: {e}"))?;
    }
    write_secret_file(&file, format!("{}\n{}\n{}\n{}\n",
        keys.server_private, keys.server_public, keys.client_private, keys.client_public).as_bytes())?;
    eprintln!("[WG] Ключи сохранены в {}", file.display());
    Ok(keys)
}

fn write_secret_file(path: &PathBuf, contents: &[u8]) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|e| format!("write key file: {e}"))?;
    file.write_all(contents).map_err(|e| format!("write key file: {e}"))?;
    Ok(())
}
