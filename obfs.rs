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
    let normalized = match mode.trim().to_ascii_lowercase().as_str() {
        "video" => "video",
        "unified" => "unified",
        _ => "audio",
    };
    let video = normalized == "video";
    Ok(ObfsConfig {
        ssrc: u32::from_be_bytes(bytes),
        payload_type: if video { 96 } else { 111 },
        padding_max: if video { 60 } else { 24 },
        unified: normalized == "unified",
    })
}

pub fn new_obfs_state() -> io::Result<ObfsState> {
    ObfsState::new()
}

type AeadCache = HashMap<[u8; WRAP_KEY_LEN], Arc<ChaCha20Poly1305>>;
static AEAD_CACHE: OnceLock<Mutex<AeadCache>> = OnceLock::new();

fn aead_cache() -> &'static Mutex<AeadCache> {
    AEAD_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn evict_aead(key: &[u8]) {
    if key.len() != WRAP_KEY_LEN {
        return;
    }
    let key_bytes: [u8; WRAP_KEY_LEN] = key.try_into().unwrap();
    if let Ok(mut cache) = aead_cache().lock() {
        cache.remove(&key_bytes);
    }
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
    use crate::rtp_streams::{obfs_partner_ssrc, ReplayWindow};
    use crate::wrap::derive_wrap_key;

    #[test]
    fn released_server_fixtures_are_readable() {
        let key = derive_wrap_key("cross-module-password").unwrap();
        let fixtures = [
            ("legacy", "a06f269022eff0ba0cde95d5f5744f1bcc80857a9721a7005a0f7d3a5f92ff83212052f93e7ebd5040178afef2f7b65335fbc5e58d674f2406c60d"),
            ("ext", "b06f69b1e3c4f2d72bc61e43bede0002325133a05175eb005cf36054b9e49f4d50d4ae8ed813186085cc767234e9aa0ced60d0889ddef343127193c0b761de9ca4f9e4a4280f"),
        ];
        let mut plain = [0u8; 256];
        for (name, encoded) in fixtures {
            let wire = hex::decode(encoded).unwrap();
            let size = unwrap_packet(&key, &wire, &mut plain).unwrap();
            assert_eq!(&plain[..size], format!("from-server:{name}").as_bytes());
        }
    }

    #[test]
    fn obfs_mode_normalization_matches_settings_store() {
        assert_eq!(new_obfs_config("VIDEO").unwrap().payload_type, 96);
        assert!(new_obfs_config("UNIFIED").unwrap().unified);
        assert_eq!(new_obfs_config(" video ").unwrap().payload_type, 96);
    }

    #[test]
    fn legacy_and_extension_packets_round_trip() {
        let key = derive_wrap_key("obfs-test-password").unwrap();
        let config = new_obfs_config("audio").unwrap();

        let mut legacy_state = new_obfs_state().unwrap();
        let legacy = wrap_packet(&key, b"legacy payload", &config, &mut legacy_state).unwrap();
        assert_eq!(legacy[0] & 0x10, 0);
        let mut plain = [0u8; 128];
        let size = unwrap_packet(&key, &legacy, &mut plain).unwrap();
        assert_eq!(&plain[..size], b"legacy payload");

        let mut extension_state = new_obfs_state().unwrap();
        extension_state.enable_extension();
        let extension = wrap_packet(&key, b"extension payload", &config, &mut extension_state).unwrap();
        assert_ne!(extension[0] & 0x10, 0);
        assert_eq!(extension.len() >= 24 + b"extension payload".len() + AEAD_TAG_LEN, true);
        let size = unwrap_packet(&key, &extension, &mut plain).unwrap();
        assert_eq!(&plain[..size], b"extension payload");
    }

    #[test]
    fn extension_offer_marks_only_the_first_ten_packets() {
        let key = derive_wrap_key("offer-test").unwrap();
        let config = new_obfs_config("audio").unwrap();
        let mut state = new_obfs_state().unwrap();
        state.offer_extension();
        for index in 0..15 {
            let wire = wrap_packet(&key, b"offer", &config, &mut state).unwrap();
            assert_eq!(wire[1] & 0x80 != 0, index < 10, "packet {index}");
            assert_eq!(wire[0] & 0x10, 0, "offer remains in legacy format");
        }
    }

    #[test]
    fn extension_header_uses_expected_layout() {
        let key = derive_wrap_key("extension-layout").unwrap();
        let config = new_obfs_config("audio").unwrap();
        let mut state = new_obfs_state().unwrap();
        state.enable_extension();
        let wire = wrap_packet(&key, b"payload", &config, &mut state).unwrap();
        assert_eq!(wire[0] & 0x10, 0x10);
        assert_eq!(&wire[12..14], &[0xbe, 0xde]);
        assert_eq!(&wire[14..16], &[0, 2]);
        assert_eq!(wire[16], 0x32);
        assert_eq!(wire[20], 0x51);
        assert_eq!(wire[23], 0);
    }

    #[test]
    fn replay_window_accepts_only_the_keyed_partner_stream() {
        let key = derive_wrap_key("replay-window").unwrap();
        let config = new_obfs_config("audio").unwrap();
        let partner = obfs_partner_ssrc(&key, config.ssrc);
        assert_ne!(partner, config.ssrc);
        assert_ne!(
            obfs_partner_ssrc(&derive_wrap_key("another-password").unwrap(), config.ssrc),
            partner
        );

        let packet = |ssrc: u32, sequence: u16| {
            let mut wire = vec![0u8; 13];
            wire[0] = 0x80;
            wire[2..4].copy_from_slice(&sequence.to_be_bytes());
            wire[8..12].copy_from_slice(&ssrc.to_be_bytes());
            wire
        };

        let window = ReplayWindow::default();
        assert!(window.accept(&key, &packet(config.ssrc, 1)));
        assert!(!window.paired());
        assert!(!window.accept(&key, &packet(config.ssrc ^ 0x55aa, 1)));
        assert!(window.accept(&key, &packet(partner, 1)));
        assert!(window.paired());
        assert!(!window.accept(&key, &packet(partner, 1)));
    }
}


#[cfg(test)]
mod packet_shape_tests {
    use super::*;

    #[test]
    fn padding_is_limited_to_small_packets_and_mtu_budget() {
        for (mode, inner_size, max_ip, max_padding) in [
            ("audio", 1280usize, 1352usize, 24usize),
            ("video", 1280, 1352, 60),
            ("audio", 1358, 1430, 24),
            ("video", 1358, 1430, 60),
        ] {
            let key = crate::wrap::derive_wrap_key("padding-test-password").unwrap();
            let config = new_obfs_config(mode).unwrap();
            let mut state = new_obfs_state().unwrap();
            state.enable_extension();
            let mut plain = vec![0u8; 2048];
            let mut padded = 0usize;
            let mut unpadded = 0usize;

            for index in 0..2000 {
                let size = if index == 1999 {
                    inner_size
                } else {
                    1 + index * inner_size / 2000
                };
                let payload = vec![index as u8; size];
                let wire = wrap_packet(&key, &payload, &config, &mut state).unwrap();
                let padding = wire.len() - 24 - size - AEAD_TAG_LEN;
                assert_eq!(wire[0] & 0x20 != 0, padding > 0);
                assert!(padding <= max_padding);
                if size >= 1000 {
                    assert_eq!(padding, 0);
                }
                if padding > 0 {
                    padded += 1;
                } else if size < 1000 {
                    unpadded += 1;
                }
                assert!(wire.len() + 32 <= max_ip);
                let decoded = unwrap_packet(&key, &wire, &mut plain).unwrap();
                assert_eq!(&plain[..decoded], payload.as_slice());
            }
            assert!(padded > 0, "{mode}: no packets were padded");
            assert!(unpadded > 0, "{mode}: no small packets were left unpadded");
        }
    }

    #[test]
    fn extension_header_layout_is_valid_for_audio_and_video() {
        for mode in ["audio", "video"] {
            let key = crate::wrap::derive_wrap_key("extension-header-test").unwrap();
            let config = new_obfs_config(mode).unwrap();
            let mut state = new_obfs_state().unwrap();
            let _ = wrap_packet(&key, b"legacy", &config, &mut state).unwrap();
            state.enable_extension();
            let mut previous_twcc: Option<u16> = None;
            let mut plain = [0u8; 64];

            for _ in 0..3 {
                let wire = wrap_packet(&key, b"extended", &config, &mut state).unwrap();
                assert_eq!(wire[0] & !0x20, 0x90);
                assert_eq!(wire[1] & 0x80, 0);
                assert_eq!(wire[1] & 0x7f, config.payload_type);
                assert_eq!(&wire[12..16], &[0xbe, 0xde, 0, 2]);
                assert_eq!(wire[16], 0x32);
                assert_eq!(wire[20], 0x51);
                assert_eq!(wire[23], 0);
                let twcc = u16::from_be_bytes([wire[21], wire[22]]);
                if let Some(previous) = previous_twcc {
                    assert_eq!(twcc, previous.wrapping_add(1));
                }
                previous_twcc = Some(twcc);
                let decoded = unwrap_packet(&key, &wire, &mut plain).unwrap();
                assert_eq!(&plain[..decoded], b"extended");
            }
        }
    }
}


#[cfg(test)]
mod extension_compatibility_tests {
    use super::*;
    use crate::rtp_streams::build_nonce;
    use crate::wrap::derive_wrap_key;

    #[test]
    fn unwrap_accepts_a_one_word_rtp_extension_block() {
        let key = derive_wrap_key("long-extension-test").unwrap();
        let config = new_obfs_config("audio").unwrap();
        let mut state = new_obfs_state().unwrap();
        let fields = state.next(&config, 12).unwrap();

        let mut header = vec![0u8; 20];
        header[0] = 0x90;
        header[1] = config.payload_type;
        header[2..4].copy_from_slice(&fields.seq.to_be_bytes());
        header[4..8].copy_from_slice(&fields.ts.to_be_bytes());
        header[8..12].copy_from_slice(&config.ssrc.to_be_bytes());
        header[12..16].copy_from_slice(&[0xbe, 0xde, 0, 1]);
        header[16..20].copy_from_slice(&[0x10, 0xaa, 0, 0]);

        let nonce = build_nonce(config.ssrc, fields.seq, fields.ts);
        let cipher = get_aead(&key).unwrap();
        let mut encrypted = b"one-word-ext".to_vec();
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), &header, &mut encrypted)
            .unwrap();

        let mut wire = header;
        wire.extend_from_slice(&encrypted);
        wire.extend_from_slice(&tag);
        let mut plain = [0u8; 64];
        let size = unwrap_packet(&key, &wire, &mut plain).unwrap();
        assert_eq!(&plain[..size], b"one-word-ext");
    }
}
