use hkdf::Hkdf;
use sha2::Sha256;

use crate::WRAP_KEY_LEN;

pub fn derive_wrap_key(password: &str) -> Result<[u8; WRAP_KEY_LEN], String> {
    if password.is_empty() {
        return Err("empty password".into());
    }
    let password_bytes = crate::server_db::decode_go_string_bytes(password);
    let hk = Hkdf::<Sha256>::new(Some(b"WDTT-WRAP-v1"), &password_bytes);
    let mut key = [0u8; WRAP_KEY_LEN];
    hk.expand(b"rtp-obfs/chacha20poly1305", &mut key)
        .map_err(|e| format!("derive wrap key: {e}"))?;
    Ok(key)
}
