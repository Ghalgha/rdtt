use std::collections::HashMap;
use std::sync::Mutex;

use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{AeadInPlace, KeyInit},
};
use rand::{RngCore, rngs::OsRng};

use crate::WRAP_KEY_LEN;

const REPLAY_WINDOW_SPAN: u64 = 4096 * 961;
const REPLAY_WINDOW_MAX_ENTRIES: usize = 8192;
const RTP_HEADER_LEN_FULL: usize = 24;
const RTP_HEADER_LEN_LEGACY: usize = 12;
const AEAD_TAG_LEN: usize = 16;

#[derive(Default)]
pub struct ReplayWindow {
    state: Mutex<ReplayState>,
}
#[derive(Default)]
struct ReplayState {
    seen: HashMap<[u8; 12], u64>,
    ssrc: u32,
    highest_time: u64,
    initialized: bool,
}
impl ReplayWindow {
    pub fn accept(&self, wire: &[u8]) -> bool {
        if wire.len() < RTP_HEADER_LEN_LEGACY { return false; }
        let ssrc = u32::from_be_bytes(wire[8..12].try_into().unwrap());
        let seq = u16::from_be_bytes(wire[2..4].try_into().unwrap());
        let ts = u32::from_be_bytes(wire[4..8].try_into().unwrap());
        let nonce = build_nonce(ssrc, seq, ts);
        let mut w = self.state.lock().unwrap();
        if !w.initialized {
            w.ssrc = ssrc;
            w.highest_time = ts as u64;
            w.seen = HashMap::with_capacity(4096);
            w.initialized = true;
        } else if w.ssrc != ssrc {
            return false;
        }
        if w.seen.contains_key(&nonce) { return false; }
        let base = w.highest_time & !0xffff_ffff;
        let mut extended = base | ts as u64;
        if extended + (1 << 31) < w.highest_time {
            extended += 1 << 32;
        } else if extended > w.highest_time + (1 << 31) && extended >= (1 << 32) {
            extended -= 1 << 32;
        }
        if extended + REPLAY_WINDOW_SPAN < w.highest_time { return false; }
        if extended > w.highest_time { w.highest_time = extended; }
        if w.seen.len() >= REPLAY_WINDOW_MAX_ENTRIES {
            let cutoff = w.highest_time - w.highest_time.min(REPLAY_WINDOW_SPAN);
            w.seen.retain(|_, packet_time| *packet_time >= cutoff);
            if w.seen.len() >= REPLAY_WINDOW_MAX_ENTRIES { return false; }
        }
        w.seen.insert(nonce, extended);
        true
    }
}

pub struct ObfsConfig {
    pub ssrc: u32,
    pub payload_type: u8,
    pub padding_max: usize,
}
pub fn new_obfs_config(mode: &str) -> Result<ObfsConfig, String> {
    let mut b = [0u8; 4];
    OsRng.try_fill_bytes(&mut b).map_err(|e| e.to_string())?;
    let video = mode.trim().eq_ignore_ascii_case("video");
    Ok(ObfsConfig {
        ssrc: u32::from_be_bytes(b),
        payload_type: if video { 96 } else { 111 },
        padding_max: if video { 60 } else { 24 },
    })
}
pub struct ObfsState {
    init_seq: u16,
    init_ts: u32,
    count: Mutex<u64>,
}
pub fn new_obfs_state() -> Result<ObfsState, String> {
    let mut b = [0u8; 6];
    OsRng.try_fill_bytes(&mut b).map_err(|e| e.to_string())?;
    Ok(ObfsState {
        init_seq: u16::from_be_bytes([b[0], b[1]]),
        init_ts: u32::from_be_bytes([b[2], b[3], b[4], b[5]]),
        count: Mutex::new(0),
    })
}
pub fn build_nonce(ssrc: u32, seq: u16, ts: u32) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0..4].copy_from_slice(&ssrc.to_be_bytes());
    n[4..6].copy_from_slice(&seq.to_be_bytes());
    n[8..12].copy_from_slice(&ts.to_be_bytes());
    n
}
fn cipher(key: &[u8]) -> Result<ChaCha20Poly1305, String> {
    if key.len() != WRAP_KEY_LEN {
        return Err(format!("obfs: key must be {WRAP_KEY_LEN} bytes"));
    }
    Ok(ChaCha20Poly1305::new(Key::from_slice(key)))
}
pub fn wrap_packet(key: &[u8], payload: &[u8], cfg: &ObfsConfig, state: &ObfsState) -> Result<Vec<u8>, String> {
    if key.len() != WRAP_KEY_LEN {
        return Err(format!("obfs: key must be {WRAP_KEY_LEN} bytes (got {})", key.len()));
    }
    if payload.is_empty() { return Err("obfs: empty payload".into()); }
    let c = {
        let mut count = state.count.lock().unwrap();
        let c = *count;
        *count = count.wrapping_add(1);
        c
    };
    let seq = state.init_seq.wrapping_add(c as u16);
    let ts = state.init_ts.wrapping_add((c as u32).wrapping_mul(960)).wrapping_add((c >> 16) as u32);
    let nonce = build_nonce(cfg.ssrc, seq, ts);
    let pad_rand = if cfg.padding_max > 0 {
        let mut random = [0u8; 1];
        OsRng.try_fill_bytes(&mut random).map_err(|e| format!("obfs: padding random: {e}"))?;
        random[0] as usize % cfg.padding_max
    } else { 0 };
    let pad_total = pad_rand + 1;
    let header_len = RTP_HEADER_LEN_LEGACY;
    let mut out = vec![0u8; header_len + payload.len() + AEAD_TAG_LEN + pad_total];
    out[0] = 0x80 | 0x20;
    out[1] = cfg.payload_type & 0x7f;
    out[2..4].copy_from_slice(&seq.to_be_bytes());
    out[4..8].copy_from_slice(&ts.to_be_bytes());
    out[8..12].copy_from_slice(&cfg.ssrc.to_be_bytes());
    let aead = cipher(key)?;
    let mut encrypted = payload.to_vec();
    let tag = aead.encrypt_in_place_detached(Nonce::from_slice(&nonce), &out[..header_len], &mut encrypted)
        .map_err(|e| format!("obfs: auth: {e}"))?;
    out[header_len..header_len + encrypted.len()].copy_from_slice(&encrypted);
    out[header_len + encrypted.len()..header_len + encrypted.len() + AEAD_TAG_LEN].copy_from_slice(&tag);
    if pad_rand > 0 {
        let padding_start = header_len + encrypted.len() + AEAD_TAG_LEN;
        let padding_end = out.len() - 1;
        OsRng.try_fill_bytes(&mut out[padding_start..padding_end]).map_err(|e| format!("obfs: padding bytes: {e}"))?;
    }
    let last = out.len()-1;
    out[last] = pad_total as u8;
    Ok(out)
}
pub fn unwrap_packet(key: &[u8], wire: &[u8], dst: &mut [u8]) -> Result<usize, String> {
    if key.len() != WRAP_KEY_LEN {
        return Err(format!("obfs: key must be {WRAP_KEY_LEN} bytes (got {})", key.len()));
    }
    if wire.len() < RTP_HEADER_LEN_LEGACY + 1 { return Err("obfs: packet too short".into()); }
    if wire[0] >> 6 != 2 { return Err("obfs: not RTP v2".into()); }
    let header_len = if wire[0] & 0x10 != 0 { RTP_HEADER_LEN_FULL } else { RTP_HEADER_LEN_LEGACY };
    if wire.len() < header_len + 1 { return Err("obfs: packet too short for declared extension".into()); }
    let seq = u16::from_be_bytes(wire[2..4].try_into().unwrap());
    let ts = u32::from_be_bytes(wire[4..8].try_into().unwrap());
    let ssrc = u32::from_be_bytes(wire[8..12].try_into().unwrap());
    let mut payload_end = wire.len();
    if wire[0] & 0x20 != 0 {
        let pad_len = wire[wire.len()-1] as usize;
        if pad_len == 0 || pad_len > payload_end-header_len {
            return Err(format!("obfs: invalid padding length {pad_len}"));
        }
        payload_end -= pad_len;
    }
    let ciphertext_len = payload_end-header_len;
    if ciphertext_len <= AEAD_TAG_LEN {
        return Err("obfs: no payload after stripping header/padding".into());
    }
    if ciphertext_len-AEAD_TAG_LEN > dst.len() { return Err("obfs: dst buffer too small".into()); }
    let nonce = build_nonce(ssrc, seq, ts);
    let aead = cipher(key)?;
    let plain_len = ciphertext_len-AEAD_TAG_LEN;
    dst[..plain_len].copy_from_slice(&wire[header_len..header_len+plain_len]);
    let tag = chacha20poly1305::Tag::from_slice(&wire[header_len+plain_len..payload_end]);
    aead.decrypt_in_place_detached(
        Nonce::from_slice(&nonce), &wire[..header_len], &mut dst[..plain_len], tag
    ).map_err(|e| format!("obfs: auth: {e}"))?;
    Ok(plain_len)
}
pub fn is_rtp_packet(wire: &[u8]) -> bool {
    if wire.len() < RTP_HEADER_LEN_LEGACY+1 || wire[0] >> 6 != 2 { return false; }
    matches!(wire[1] & 0x7f, 111 | 96)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn round_trip_audio_and_video() {
        let key = [7u8; WRAP_KEY_LEN];
        for mode in ["audio", "video"] {
            let cfg = new_obfs_config(mode).unwrap();
            let state = new_obfs_state().unwrap();
            let plain = b"wire-compatible packet";
            let wire = wrap_packet(&key, plain, &cfg, &state).unwrap();
            assert!(is_rtp_packet(&wire));
            let mut out = vec![0u8; 128];
            let n = unwrap_packet(&key, &wire, &mut out).unwrap();
            assert_eq!(&out[..n], plain);
        }
    }
}
