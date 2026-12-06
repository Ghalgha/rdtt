use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, OnceLock};

use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce, Tag,
    aead::{AeadInPlace, KeyInit},
};
use rand::RngCore;

use crate::WRAP_KEY_LEN;
use crate::rtp_streams::{
    ObfsState, build_nonce, obfs_shape, put_rtp_header, rtp_header_length,
};

pub use crate::rtp_streams::ReplayWindow;

const RTP_HEADER_LEN_LEGACY: usize = 12;
const AEAD_TAG_LEN: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObfsConfig {
    pub ssrc: u32,
    pub payload_type: u8,
    pub padding_max: usize,
    pub unified: bool,
}

pub fn new_obfs_config(mode: &str) -> Result<ObfsConfig, String> {
    let mut bytes = [0u8; 4];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|error| error.to_string())?;
    let normalized = normalize_obfs_mode(mode);
    let video = normalized == "video";
    Ok(ObfsConfig {
        ssrc: u32::from_be_bytes(bytes),
        payload_type: if video { 96 } else { 111 },
        padding_max: if video { 60 } else { 24 },
        unified: normalized == "unified",
    })
}

pub fn normalize_obfs_mode(mode: &str) -> &'static str {
    match mode.trim().to_ascii_lowercase().as_str() {
        "video" => "video",
        "unified" => "unified",
        _ => "audio",
    }
}

pub fn new_obfs_state() -> io::Result<ObfsState> {
    ObfsState::new()
}

type AeadCache = HashMap<[u8; WRAP_KEY_LEN], Arc<ChaCha20Poly1305>>;
static AEAD_CACHE: OnceLock<Mutex<AeadCache>> = OnceLock::new();

fn aead_cache() -> &'static Mutex<AeadCache> {
    AEAD_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn get_aead(key: &[u8]) -> Result<Arc<ChaCha20Poly1305>, String> {
    if key.len() != WRAP_KEY_LEN {
        return Err(format!("obfs: key must be {WRAP_KEY_LEN} bytes"));
    }
    let key_bytes: [u8; WRAP_KEY_LEN] = key.try_into().unwrap();
    let mut cache = aead_cache()
        .lock()
        .map_err(|error| format!("obfs: cipher cache: {error}"))?;
    if let Some(aead) = cache.get(&key_bytes) {
        return Ok(Arc::clone(aead));
    }
    let aead = Arc::new(ChaCha20Poly1305::new(Key::from_slice(key)));
    cache.insert(key_bytes, Arc::clone(&aead));
    Ok(aead)
}

pub fn evict_aead(key: &[u8]) {
    if key.len() != WRAP_KEY_LEN {
        return;
    }
    let key_bytes: [u8; WRAP_KEY_LEN] = key.try_into().unwrap();
    if let Ok(mut cache) = aead_cache().lock() {
        cache.remove(&key_bytes);
    }
}

pub fn wrap_packet(
    key: &[u8],
    payload: &[u8],
    cfg: &ObfsConfig,
    state: &mut ObfsState,
) -> Result<Vec<u8>, String> {
    if key.len() != WRAP_KEY_LEN {
        return Err(format!(
            "obfs: key must be {WRAP_KEY_LEN} bytes (got {})",
            key.len()
        ));
    }
    if payload.is_empty() {
        return Err("obfs: empty payload".into());
    }

    let mut fields = state
        .next(cfg, payload.len())
        .map_err(|error| error.to_string())?;
    let nonce = build_nonce(fields.ssrc, fields.seq, fields.ts);
    let padding_total = obfs_shape(cfg, &mut fields, payload.len())
        .map_err(|error| format!("obfs: padding random: {error}"))?;

    let header_len = if fields.ext { 24 } else { RTP_HEADER_LEN_LEGACY };
    let mut out = vec![0u8; header_len + payload.len() + AEAD_TAG_LEN + padding_total];
    put_rtp_header(&mut out[..header_len], fields, padding_total > 0);

    let aead = get_aead(key).map_err(|error| format!("obfs: cipher init: {error}"))?;
    let mut encrypted = payload.to_vec();
    let tag = aead
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), &out[..header_len], &mut encrypted)
        .map_err(|error| format!("obfs: auth: {error}"))?;
    let payload_start = header_len;
    let tag_start = payload_start + encrypted.len();
    out[payload_start..tag_start].copy_from_slice(&encrypted);
    out[tag_start..tag_start + AEAD_TAG_LEN].copy_from_slice(&tag);

    if padding_total > 1 {
        let padding_end = out.len() - 1;
        rand::rngs::OsRng
            .try_fill_bytes(&mut out[tag_start + AEAD_TAG_LEN..padding_end])
            .map_err(|error| format!("obfs: padding bytes: {error}"))?;
    }
    if padding_total > 0 {
        let last = out.len() - 1;
        out[last] = padding_total as u8;
    }
    Ok(out)
}

pub fn unwrap_packet(key: &[u8], wire: &[u8], dst: &mut [u8]) -> Result<usize, String> {
    if key.len() != WRAP_KEY_LEN {
        return Err(format!(
            "obfs: key must be {WRAP_KEY_LEN} bytes (got {})",
            key.len()
        ));
    }
    if wire.len() < RTP_HEADER_LEN_LEGACY + 1 {
        return Err("obfs: packet too short".into());
    }
    if wire[0] >> 6 != 2 {
        return Err("obfs: not RTP v2".into());
    }

    let header_len = rtp_header_length(wire).map_err(str::to_owned)?;
    if wire.len() < header_len + 1 {
        return Err("obfs: packet too short for declared extension".into());
    }

    let seq = u16::from_be_bytes(wire[2..4].try_into().unwrap());
    let ts = u32::from_be_bytes(wire[4..8].try_into().unwrap());
    let ssrc = u32::from_be_bytes(wire[8..12].try_into().unwrap());
    let mut payload_end = wire.len();
    if wire[0] & 0x20 != 0 {
        let padding_len = usize::from(wire[wire.len() - 1]);
        if padding_len == 0 || padding_len > payload_end - header_len {
            return Err(format!("obfs: invalid padding length {padding_len}"));
        }
        payload_end -= padding_len;
    }

    let ciphertext_len = payload_end - header_len;
    if ciphertext_len <= AEAD_TAG_LEN {
        return Err("obfs: no payload after stripping header/padding".into());
    }
    let plaintext_len = ciphertext_len - AEAD_TAG_LEN;
    if plaintext_len > dst.len() {
        return Err("obfs: dst buffer too small".into());
    }

    let nonce = build_nonce(ssrc, seq, ts);
    let aead = get_aead(key).map_err(|error| format!("obfs: cipher init: {error}"))?;
    let mut plaintext = wire[header_len..header_len + plaintext_len].to_vec();
    let tag = Tag::from_slice(&wire[header_len + plaintext_len..payload_end]);
    aead.decrypt_in_place_detached(
        Nonce::from_slice(&nonce),
        &wire[..header_len],
        &mut plaintext,
        tag,
    )
    .map_err(|error| format!("obfs: auth: {error}"))?;
    dst[..plaintext_len].copy_from_slice(&plaintext);
    Ok(plaintext_len)
}

pub fn is_rtp_packet(wire: &[u8]) -> bool {
    if wire.len() < RTP_HEADER_LEN_LEGACY + 1 || wire[0] >> 6 != 2 {
        return false;
    }
    matches!(wire[1] & 0x7f, 111 | 96)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_audio_and_video() {
        let key = [7u8; WRAP_KEY_LEN];
        for mode in ["audio", "video", "unified"] {
            let cfg = new_obfs_config(mode).unwrap();
            let mut state = new_obfs_state().unwrap();
            let plain = b"wire-compatible packet";
            let wire = wrap_packet(&key, plain, &cfg, &mut state).unwrap();
            assert!(is_rtp_packet(&wire));
            let mut out = vec![0u8; 128];
            let n = unwrap_packet(&key, &wire, &mut out).unwrap();
            assert_eq!(&out[..n], plain);
            assert_eq!(cfg.unified, mode == "unified");
        }
    }
}
