use std::sync::Mutex;

use sha2::{Digest, Sha256};

use crate::{obfs::{evict_aead, unwrap_packet}, wrap::derive_wrap_key};

struct WrapKeyEntry {
    id: String,
    key: Vec<u8>,
}
#[derive(Default)]
pub struct WrapKeyStore {
    entries: Mutex<Vec<WrapKeyEntry>>,
}
impl WrapKeyStore {
    pub fn new() -> Self { Self::default() }

    pub fn set_passwords(&self, main_password: &str, generated: &[String]) -> Result<(), String> {
        let mut next: Vec<WrapKeyEntry> = Vec::with_capacity(generated.len()+1);
        let mut seen = std::collections::HashSet::with_capacity(generated.len()+1);
        if !main_password.is_empty() {
            let key = derive_wrap_key(main_password)?.to_vec();
            let id = format!("pass:{}", wrap_key_id(main_password));
            seen.insert(id.clone());
            next.push(WrapKeyEntry { id, key });
        }
        for password in generated {
            if password.is_empty() { continue; }
            let id = format!("pass:{}", wrap_key_id(password));
            if !seen.insert(id.clone()) { continue; }
            match derive_wrap_key(password) {
                Ok(key) => next.push(WrapKeyEntry { id, key: key.to_vec() }),
                Err(error) => {
                    for entry in &mut next { entry.key.fill(0); }
                    return Err(error);
                }
            }
        }
        let mut entries = self.entries.lock().unwrap();
        let mut old = std::mem::replace(&mut *entries, next);
        drop(entries);
        for entry in &mut old {
            evict_aead(&entry.key);
            entry.key.fill(0);
        }
        Ok(())
    }

    pub fn add_password(&self, password: &str) -> Result<(), String> {
        let key = derive_wrap_key(password)?.to_vec();
        let id = format!("pass:{}", wrap_key_id(password));
        let mut entries = self.entries.lock().unwrap();
        if entries.iter().any(|entry| entry.id == id) {
            let mut key = key;
            key.fill(0);
            return Ok(());
        }
        entries.push(WrapKeyEntry { id, key });
        Ok(())
    }

    pub fn remove_password(&self, password: &str) {
        let id = format!("pass:{}", wrap_key_id(password));
        let mut entries = self.entries.lock().unwrap();
        if let Some(index) = entries.iter().position(|entry| entry.id == id) {
            let mut entry = entries.remove(index);
            evict_aead(&entry.key);
            entry.key.fill(0);
        }
    }

    pub fn count(&self) -> usize {
        self.entries.lock().unwrap().len()
    }

    pub fn unwrap(&self, raw: &[u8], dst: &mut [u8]) -> Result<(Vec<u8>, String, usize), String> {
        if !crate::obfs::is_rtp_packet(raw) {
            return Err("wrap: non-obfs packet".into());
        }
        let entries = self.entries.lock().unwrap();
        if entries.is_empty() { return Err("wrap: no active keys".into()); }
        for entry in entries.iter() {
            if let Ok(n) = unwrap_packet(&entry.key, raw, dst) {
                return Ok((entry.key.clone(), entry.id.clone(), n));
            }
        }
        Err("wrap: auth failed".into())
    }
}

pub fn wrap_key_id(password: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"WDTT-WRAP-ID-v1\0");
    hasher.update(password.as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..8])
}

pub fn zero_bytes(bytes: &mut [u8]) {
    bytes.fill(0);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn key_ids_are_stable_and_password_scoped() {
        assert_eq!(wrap_key_id("password"), wrap_key_id("password"));
        assert_ne!(wrap_key_id("password"), wrap_key_id("Password"));
    }
    #[test]
    fn key_store_deduplicates_passwords() {
        let store = WrapKeyStore::new();
        store.set_passwords("main", &["generated".into(), "generated".into()]).unwrap();
        assert_eq!(store.count(), 2);
        store.add_password("main").unwrap();
        assert_eq!(store.count(), 2);
        store.remove_password("generated");
        assert_eq!(store.count(), 1);
    }
}
