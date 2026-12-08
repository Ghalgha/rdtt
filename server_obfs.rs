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


use crate::obfs::{
    is_rtp_packet, new_obfs_config, new_obfs_state, unwrap_packet, wrap_packet, ObfsConfig,
    ReplayWindow,
};
use crate::rtp_streams::{obfs_peer_accepts_dual, obfs_peer_wants_extension, ObfsState};
use crate::wrap_key_store::{zero_bytes, WrapKeyStore};

/// Per-peer state corresponding to the Go wrapPacketConn.
pub struct WrapPacketSession {
    key: Vec<u8>,
    key_id: String,
    binding_id: String,
    selected: bool,
    config: Option<ObfsConfig>,
    write_state: Option<ObfsState>,
    replay: ReplayWindow,
    peer_extension: bool,
    peer_dual: bool,
}

impl Default for WrapPacketSession {
    fn default() -> Self {
        Self {
            key: Vec::new(),
            key_id: String::new(),
            binding_id: String::new(),
            selected: false,
            config: None,
            write_state: None,
            replay: ReplayWindow::default(),
            peer_extension: false,
            peer_dual: false,
        }
    }
}

impl WrapPacketSession {
    fn select_key(
        &mut self,
        key: Vec<u8>,
        key_id: String,
        raw: &[u8],
        local: &str,
        remote: &str,
        reset_replay: bool,
    ) -> Result<(), String> {
        if reset_replay {
            self.replay = ReplayWindow::default();
            self.peer_dual = false;
        }
        let config = new_obfs_config("audio")
            .map_err(|error| format!("wrap: random config: {error}"))?;
        let mut config = config;
        if raw.len() > 1 {
            config.payload_type = raw[1] & 0x7f;
            if config.payload_type == 96 {
                config.padding_max = 60;
            }
        }
        let mut state = new_obfs_state()
            .map_err(|error| format!("wrap: random state: {error}"))?;
        state.announce_dual();
        self.key = key;
        self.key_id = key_id.clone();
        self.binding_id = wrap_connection_binding_id(Some(local), Some(remote));
        bind_wrap_credential(&self.binding_id, &key_id);
        self.config = Some(config);
        self.write_state = Some(state);
        self.selected = true;
        Ok(())
    }

    fn note_peer_extension(&mut self, raw: &[u8]) {
        if obfs_peer_wants_extension(raw) {
            self.peer_extension = true;
        }
        if obfs_peer_accepts_dual(raw) || self.replay.paired() {
            self.peer_dual = true;
        }
    }

    pub fn read_first_packet(
        &mut self,
        key: Vec<u8>,
        key_id: String,
        raw: &[u8],
        decoded_len: usize,
        local: &str,
        remote: &str,
    ) -> Result<usize, String> {
        self.select_key(key, key_id, raw, local, remote, false)?;
        if !self.replay.accept(&self.key, raw) {
            return Err("wrap: replay".into());
        }
        self.note_peer_extension(raw);
        Ok(decoded_len)
    }

    /// Decrypt one incoming RTP-obfs datagram, selecting or refreshing its key.
    pub fn read_packet(
        &mut self,
        keys: &WrapKeyStore,
        raw: &[u8],
        dst: &mut [u8],
        local: &str,
        remote: &str,
    ) -> Result<usize, String> {
        if !self.selected {
            let (key, key_id, n) = keys.unwrap(raw, dst)?;
            self.select_key(key, key_id, raw, local, remote, false)?;
            if !self.replay.accept(&self.key, raw) {
                return Err("wrap: replay".into());
            }
            self.note_peer_extension(raw);
            return Ok(n);
        }

        match unwrap_packet(&self.key, raw, dst) {
            Ok(n) => {
                if !self.replay.accept(&self.key, raw) {
                    return Err("wrap: replay".into());
                }
                self.note_peer_extension(raw);
                Ok(n)
            }
            Err(original_error) => {
                let (key, key_id, n) = match keys.unwrap(raw, dst) {
                    Ok(value) => value,
                    Err(_) => return Err(format!("obfs unwrap: {original_error}")),
                };
                let changed = key != self.key;
                if changed {
                    self.replay = ReplayWindow::default();
                    self.peer_dual = false;
                }
                if !self.replay.accept(&key, raw) {
                    return Err("wrap: replay".into());
                }
                self.select_key(key, key_id, raw, local, remote, false)?;
                self.note_peer_extension(raw);
                Ok(n)
            }
        }
    }

    /// Encrypt one outgoing payload using the negotiated peer extensions.
    pub fn write_packet(&mut self, payload: &[u8]) -> Result<Vec<u8>, String> {
        if !self.selected || self.key.len() != crate::WRAP_KEY_LEN {
            return Err("wrap: key not selected".into());
        }
        if self.config.is_none() || self.write_state.is_none() {
            let config = new_obfs_config("audio")
                .map_err(|error| format!("wrap: random config: {error}"))?;
            let mut state = new_obfs_state()
                .map_err(|error| format!("wrap: random state: {error}"))?;
            state.announce_dual();
            self.config = Some(config);
            self.write_state = Some(state);
        }
        let config = self.config.as_ref().unwrap();
        let state = self.write_state.as_mut().unwrap();
        if self.peer_extension {
            state.enable_extension();
        }
        if self.peer_dual {
            state.enable_dual(&self.key, config.ssrc);
        }
        wrap_packet(&self.key, payload, config, state)
            .map_err(|error| format!("obfs wrap: {error}"))
    }

    pub fn answer_diag_request(
        &self,
        listener: &str,
        raw: &[u8],
        payload: &[u8],
        address: &str,
    ) -> Option<Vec<u8>> {
        let request = crate::server_netdiag::parse_diag_request(payload)?;
        crate::server_netdiag::server_diag().answer_diag_probe(
            listener,
            raw,
            &request,
            &self.key,
            &self.key_id,
            address,
        )
    }

    pub(crate) fn is_selected(&self) -> bool {
        self.selected
    }

    pub(crate) fn close(&mut self) {
        if !self.binding_id.is_empty() {
            unbind_wrap_credential(&self.binding_id);
            self.binding_id.clear();
        }
        zero_bytes(&mut self.key);
        self.key_id.clear();
        self.selected = false;
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }
}

impl Drop for WrapPacketSession {
    fn drop(&mut self) {
        if !self.binding_id.is_empty() {
            unbind_wrap_credential(&self.binding_id);
        }
        zero_bytes(&mut self.key);
    }
}

pub fn is_wrapped_rtp_packet(raw: &[u8]) -> bool {
    is_rtp_packet(raw)
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::wrap_key_store::wrap_key_id;
    use crate::obfs::{new_obfs_config, new_obfs_state, unwrap_packet, wrap_packet};
    use crate::rtp_streams::obfs_peer_wants_extension;
    use crate::wrap::derive_wrap_key;

    #[test]
    fn server_reads_released_client_fixtures() {
        let key = derive_wrap_key("cross-module-password").unwrap();
        let fixtures = [
            ("offer", "a0efa37e0d507840bc3216f708a59042ffacf15a5e7f287c31726b16bfad225f458350adc8746ca4ce76bde39f01"),
            ("ext", "b06fb19a03cddd25bc3216f7bede00023266f2155171cc007eafb990b4ea0497b80d7bb6ec4ac755a3dad71986ba255be27ee18ac14f7bd13c03"),
        ];
        let mut plain = [0u8; 256];
        for (name, encoded) in fixtures {
            let wire = hex::decode(encoded).unwrap();
            let size = unwrap_packet(&key, &wire, &mut plain).unwrap();
            assert_eq!(&plain[..size], format!("from-client:{name}").as_bytes());
            assert!(obfs_peer_wants_extension(&wire));
        }
    }

    #[test]
    fn server_answers_extension_offers_and_preserves_legacy_clients() {
        let key = derive_wrap_key("server-negotiation").unwrap();

        let config = new_obfs_config("audio").unwrap();
        let mut offering_state = new_obfs_state().unwrap();
        let mut offering = wrap_packet(&key, b"hello", &config, &mut offering_state).unwrap();
        offering[1] |= 0x80;

        let mut modern = WrapPacketSession::default();
        modern
            .read_first_packet(
                key.to_vec(),
                "pass:modern".to_owned(),
                &offering,
                5,
                "127.0.0.1:56000",
                "127.0.0.1:40000",
            )
            .unwrap();
        let modern_reply = modern.write_packet(b"hello").unwrap();
        assert_ne!(modern_reply[0] & 0x10, 0);
        assert!(crate::rtp_streams::obfs_peer_accepts_dual(&modern_reply));
        modern.close();

        let config = new_obfs_config("audio").unwrap();
        let mut legacy_state = new_obfs_state().unwrap();
        let legacy = wrap_packet(&key, b"hello", &config, &mut legacy_state).unwrap();

        let mut old = WrapPacketSession::default();
        old.read_first_packet(
            key.to_vec(),
            "pass:legacy".to_owned(),
            &legacy,
            5,
            "127.0.0.1:56000",
            "127.0.0.1:40001",
        )
        .unwrap();
        let old_reply = old.write_packet(b"hello").unwrap();
        assert_eq!(old_reply[0] & 0x10, 0);
        assert_eq!(old_reply[1] & 0x80, 0);
        old.close();
    }

    #[test]
    fn connection_binding_is_removed_when_session_closes() {
        let binding = wrap_connection_binding_id(Some("local"), Some("remote"));
        bind_wrap_credential(&binding, &format!("pass:{}", wrap_key_id("test")));
        assert!(connection_credential_matches(Some("local"), Some("remote"), "test"));
        unbind_wrap_credential(&binding);
        assert!(!connection_credential_matches(Some("local"), Some("remote"), "test"));
    }
}


#[cfg(test)]
mod dual_stream_tests {
    use super::*;
    use crate::obfs::{new_obfs_config, new_obfs_state, wrap_packet};
    use crate::rtp_streams::obfs_partner_ssrc;
    use crate::wrap::derive_wrap_key;

    #[test]
    fn server_mirrors_dual_stream_client_and_splits_large_downloads() {
        let key = derive_wrap_key("dual-stream-server-test").unwrap();
        let client_config = new_obfs_config("audio").unwrap();
        let mut client_state = new_obfs_state().unwrap();
        client_state.offer_extension();
        let first = wrap_packet(&key, b"hello", &client_config, &mut client_state).unwrap();

        let local = "127.0.0.1:56000";
        let remote = "127.0.0.1:40000";
        let mut session = WrapPacketSession::default();
        session
            .read_first_packet(
                key.to_vec(),
                "pass:dual".to_owned(),
                &first,
                5,
                local,
                remote,
            )
            .unwrap();

        let announcement = session.write_packet(b"welcome").unwrap();
        assert!(crate::rtp_streams::obfs_peer_accepts_dual(&announcement));

        client_state.enable_extension();
        assert!(client_state.enable_dual(&key, client_config.ssrc));
        let client_packet = wrap_packet(&key, b"small", &client_config, &mut client_state).unwrap();
        let keys = WrapKeyStore::new();
        keys.set_passwords("dual-stream-server-test", &[]).unwrap();
        let mut plain = [0u8; 2048];
        session
            .read_packet(&keys, &client_packet, &mut plain, local, remote)
            .unwrap();

        let server_audio_ssrc = session.config.as_ref().unwrap().ssrc;
        let small = session.write_packet(b"small reply").unwrap();
        assert_eq!(u32::from_be_bytes(small[8..12].try_into().unwrap()), server_audio_ssrc);
        assert_eq!(small[1] & 0x7f, 111);

        let large = session.write_packet(&vec![0x5a; 1200]).unwrap();
        assert_eq!(
            u32::from_be_bytes(large[8..12].try_into().unwrap()),
            obfs_partner_ssrc(&key, server_audio_ssrc)
        );
        assert_eq!(large[1] & 0x7f, 96);
        session.close();
    }

    #[test]
    fn server_stays_single_stream_for_a_single_stream_client() {
        let key = derive_wrap_key("single-stream-server-test").unwrap();
        let config = new_obfs_config("audio").unwrap();
        let mut client_state = new_obfs_state().unwrap();
        let first = wrap_packet(&key, b"hello", &config, &mut client_state).unwrap();

        let mut session = WrapPacketSession::default();
        session
            .read_first_packet(
                key.to_vec(),
                "pass:single".to_owned(),
                &first,
                5,
                "127.0.0.1:56000",
                "127.0.0.1:40001",
            )
            .unwrap();
        let audio_ssrc = session.config.as_ref().unwrap().ssrc;

        for size in [20usize, 1200] {
            let reply = session.write_packet(&vec![0x5a; size]).unwrap();
            assert_eq!(reply[0] & 0x10, 0);
            assert_eq!(reply[1] & 0x7f, 111);
            assert_eq!(u32::from_be_bytes(reply[8..12].try_into().unwrap()), audio_ssrc);
        }
        session.close();
    }
}


#[cfg(test)]
mod released_client_compatibility_tests {
    use super::*;
    use crate::obfs::{new_obfs_config, new_obfs_state, wrap_packet};
    use crate::rtp_streams::build_nonce;
    use crate::wrap::derive_wrap_key;
    use chacha20poly1305::{
        ChaCha20Poly1305, Key, Nonce, Tag,
        aead::{AeadInPlace, KeyInit},
    };

    fn released_client_unwrap(key: &[u8], wire: &[u8], dst: &mut [u8]) -> Result<usize, String> {
        if wire.len() < 13 || wire[0] >> 6 != 2 {
            return Err("invalid RTP packet".to_owned());
        }
        let header_len = if wire[0] & 0x10 != 0 { 24 } else { 12 };
        if wire.len() < header_len + 1 {
            return Err("short RTP extension".to_owned());
        }
        let mut payload_end = wire.len();
        if wire[0] & 0x20 != 0 {
            let padding = usize::from(wire[wire.len() - 1]);
            if padding == 0 || padding > payload_end - header_len {
                return Err("invalid RTP padding".to_owned());
            }
            payload_end -= padding;
        }
        let encrypted_len = payload_end - header_len;
        if encrypted_len <= 16 {
            return Err("missing encrypted payload".to_owned());
        }
        let plain_len = encrypted_len - 16;
        if plain_len > dst.len() {
            return Err("destination too small".to_owned());
        }
        let sequence = u16::from_be_bytes(wire[2..4].try_into().unwrap());
        let timestamp = u32::from_be_bytes(wire[4..8].try_into().unwrap());
        let ssrc = u32::from_be_bytes(wire[8..12].try_into().unwrap());
        let nonce = build_nonce(ssrc, sequence, timestamp);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
        let mut plain = wire[header_len..header_len + plain_len].to_vec();
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                &wire[..header_len],
                &mut plain,
                Tag::from_slice(&wire[header_len + plain_len..payload_end]),
            )
            .map_err(|error| error.to_string())?;
        dst[..plain_len].copy_from_slice(&plain);
        Ok(plain_len)
    }

    #[test]
    fn extension_packets_remain_readable_by_released_clients() {
        let key = derive_wrap_key("released-client").unwrap();
        let config = new_obfs_config("video").unwrap();
        let mut state = new_obfs_state().unwrap();
        state.enable_extension();
        let mut plain = vec![0u8; 2048];

        for index in 0..1000 {
            let payload = vec![index as u8; 1 + index % 1500];
            let wire = wrap_packet(&key, &payload, &config, &mut state).unwrap();
            let size = released_client_unwrap(&key, &wire, &mut plain).unwrap();
            assert_eq!(&plain[..size], payload.as_slice(), "packet {index}");
        }
    }
}


#[cfg(test)]
mod legacy_packet_tests {
    use super::*;
    use crate::obfs::{new_obfs_config, new_obfs_state, wrap_packet};
    use crate::wrap::derive_wrap_key;
    use chacha20poly1305::{
        ChaCha20Poly1305, Key, Nonce, Tag,
        aead::{AeadInPlace, KeyInit},
    };

    fn old_server_unwrap(key: &[u8], wire: &[u8], dst: &mut [u8]) -> Result<usize, String> {
        if wire.len() < 13 || wire[0] >> 6 != 2 {
            return Err("invalid RTP packet".to_owned());
        }
        let header_len = 12;
        let mut payload_end = wire.len();
        if wire[0] & 0x20 != 0 {
            let padding = usize::from(wire[wire.len() - 1]);
            if padding == 0 || padding > payload_end - header_len {
                return Err("invalid RTP padding".to_owned());
            }
            payload_end -= padding;
        }
        let encrypted_len = payload_end - header_len;
        if encrypted_len <= 16 {
            return Err("missing encrypted payload".to_owned());
        }
        let plain_len = encrypted_len - 16;
        if plain_len > dst.len() {
            return Err("destination too small".to_owned());
        }
        let sequence = u16::from_be_bytes(wire[2..4].try_into().unwrap());
        let timestamp = u32::from_be_bytes(wire[4..8].try_into().unwrap());
        let ssrc = u32::from_be_bytes(wire[8..12].try_into().unwrap());
        let nonce = crate::rtp_streams::build_nonce(ssrc, sequence, timestamp);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
        let mut plain = wire[header_len..header_len + plain_len].to_vec();
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                &wire[..header_len],
                &mut plain,
                Tag::from_slice(&wire[header_len + plain_len..payload_end]),
            )
            .map_err(|error| error.to_string())?;
        dst[..plain_len].copy_from_slice(&plain);
        Ok(plain_len)
    }

    #[test]
    fn legacy_packets_remain_readable_by_old_server() {
        let key = derive_wrap_key("legacy-compatibility").unwrap();
        let config = new_obfs_config("video").unwrap();
        let mut state = new_obfs_state().unwrap();
        let mut plain = vec![0u8; 2048];

        for size in [1usize, 100, 999, 1000, 1300] {
            let payload = vec![0x5a; size];
            let wire = wrap_packet(&key, &payload, &config, &mut state).unwrap();
            let decoded = old_server_unwrap(&key, &wire, &mut plain).unwrap();
            assert_eq!(&plain[..decoded], payload.as_slice(), "payload size {size}");
        }
    }
}
