use crate::obfs::ObfsConfig;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use std::collections::HashMap;
use std::io;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const REPLAY_WINDOW_PACKETS: u64 = 4096;
const REPLAY_WINDOW_MAX_ENTRIES: usize = 8192;
const EXT_OFFER_PACKETS: usize = 10;
const EXT_TIMESTAMP_LIMIT: u32 = 1 << 31;
const OBFS_PAD_PAYLOAD_LIMIT: usize = 1000;
const OBFS_AUDIO_PT: u8 = 111;
const OBFS_VIDEO_PT: u8 = 96;
const OBFS_AUDIO_MAX_WIRE: usize = 300;
const OBFS_AUDIO_MIN_WIRE: usize = 100;
const OBFS_AUDIO_PAD_SPREAD: usize = 50;
const OBFS_VIDEO_MARKER_ODDS: u8 = 8;
const OBFS_OPUS_FRAME_TICKS: i64 = 960;
const OBFS_MAX_FRAME_RUN: usize = 1 << 16;
const RTP_HEADER_LEN_FULL: usize = 24;
const RTP_HEADER_LEN_LEGACY: usize = 12;
const CHACHA20POLY1305_OVERHEAD: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObfsRekeyError;

impl std::fmt::Display for ObfsRekeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("obfs: RTP timestamp exhausted, reconnect required")
    }
}

impl std::error::Error for ObfsRekeyError {}

struct ReplayStream {
    ssrc: u32,
    highest: u64,
    seen: HashMap<[u8; 12], u64>,
}

pub struct ReplayWindow {
    streams: Mutex<Vec<ReplayStream>>,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self { streams: Mutex::new(Vec::new()) }
    }
}

impl ReplayWindow {
    pub fn accept(&self, key: &[u8], wire: &[u8]) -> bool {
        if wire.len() < RTP_HEADER_LEN_LEGACY {
            return false;
        }
        let ssrc = u32::from_be_bytes(wire[8..12].try_into().unwrap());
        let seq = u16::from_be_bytes(wire[2..4].try_into().unwrap());
        let ts = u32::from_be_bytes(wire[4..8].try_into().unwrap());
        let nonce = build_nonce(ssrc, seq, ts);
        let Ok(mut streams) = self.streams.lock() else { return false; };
        let index = if let Some(i) = streams.iter().position(|s| s.ssrc == ssrc) {
            i
        } else {
            match streams.len() {
                0 => {}
                1 => {
                    let first = streams[0].ssrc;
                    if ssrc != obfs_partner_ssrc(key, first)
                        && obfs_partner_ssrc(key, ssrc) != first
                    {
                        return false;
                    }
                }
                _ => return false,
            }
            streams.push(ReplayStream {
                ssrc,
                highest: (1u64 << 32) | u64::from(seq),
                seen: HashMap::with_capacity(4096),
            });
            streams.len() - 1
        };
        streams[index].accept(nonce, seq)
    }

    pub fn paired(&self) -> bool {
        self.streams.lock().map(|streams| streams.len() == 2).unwrap_or(false)
    }
}

impl ReplayStream {
    fn accept(&mut self, nonce: [u8; 12], seq: u16) -> bool {
        if self.seen.contains_key(&nonce) {
            return false;
        }
        let mut index = (self.highest & !0xffff) | u64::from(seq);
        if index.wrapping_add(1 << 15) < self.highest {
            index = index.wrapping_add(1 << 16);
        } else if index > self.highest.wrapping_add(1 << 15) {
            index = index.wrapping_sub(1 << 16);
        }
        if index.wrapping_add(REPLAY_WINDOW_PACKETS) < self.highest {
            return false;
        }
        if index > self.highest {
            self.highest = index;
        }
        if self.seen.len() >= REPLAY_WINDOW_MAX_ENTRIES {
            let cutoff = self.highest.wrapping_sub(REPLAY_WINDOW_PACKETS);
            self.seen.retain(|_, packet_index| *packet_index >= cutoff);
            if self.seen.len() >= REPLAY_WINDOW_MAX_ENTRIES {
                return false;
            }
        }
        self.seen.insert(nonce, index);
        true
    }
}

pub fn obfs_partner_ssrc(key: &[u8], ssrc: u32) -> u32 {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts keys of any size");
    mac.update(b"rtp-video-ssrc");
    mac.update(&ssrc.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let mut partner = u32::from_be_bytes(digest[..4].try_into().unwrap());
    if partner == ssrc {
        partner ^= 1;
    }
    partner
}

struct RtpVideoStream {
    ssrc: u32,
    init_seq: u16,
    base: u32,
    count: u64,
    start: Option<Instant>,
    last: i64,
}

impl Default for RtpVideoStream {
    fn default() -> Self {
        Self { ssrc: 0, init_seq: 0, base: 0, count: 0, start: None, last: 0 }
    }
}

pub struct ObfsState {
    init_seq: u16,
    init_ts: u32,
    count: u64,
    offer: usize,
    ext: bool,
    ext_base: u32,
    ext_start: Option<Instant>,
    ext_last: i64,
    frame_run: usize,
    last_ts: u32,
    twcc: u16,
    announce: bool,
    marks: usize,
    dual: bool,
    video: RtpVideoStream,
}

impl ObfsState {
    pub fn new() -> io::Result<Self> {
        let mut buf = [0u8; 14];
        rand::rngs::OsRng.try_fill_bytes(&mut buf).map_err(io::Error::other)?;
        let init_ts = u32::from_be_bytes(buf[2..6].try_into().unwrap());
        Ok(Self {
            init_seq: u16::from_be_bytes(buf[0..2].try_into().unwrap()),
            init_ts,
            count: 0,
            offer: 0,
            ext: false,
            ext_base: 0,
            ext_start: None,
            ext_last: 0,
            frame_run: 0,
            last_ts: init_ts,
            twcc: u16::from_be_bytes(buf[6..8].try_into().unwrap()),
            announce: false,
            marks: 0,
            dual: false,
            video: RtpVideoStream {
                init_seq: u16::from_be_bytes(buf[8..10].try_into().unwrap()),
                base: u32::from_be_bytes(buf[10..14].try_into().unwrap()),
                ..RtpVideoStream::default()
            },
        })
    }

    pub fn offer_extension(&mut self) {
        if !self.ext {
            self.offer = EXT_OFFER_PACKETS;
        }
    }

    pub fn announce_dual(&mut self) {
        self.announce = true;
    }

    pub fn enable_extension(&mut self) {
        if self.ext {
            return;
        }
        self.ext = true;
        self.offer = 0;
        self.ext_base = self.last_ts.wrapping_add(1);
        self.ext_start = Some(Instant::now());
        self.ext_last = -1;
        if self.announce {
            self.marks = EXT_OFFER_PACKETS;
        }
    }

    pub fn extension_enabled(&self) -> bool {
        self.ext
    }

    pub fn enable_dual(&mut self, key: &[u8], ssrc: u32) -> bool {
        if self.dual || !self.ext {
            return false;
        }
        self.dual = true;
        self.marks = EXT_OFFER_PACKETS;
        self.video.ssrc = obfs_partner_ssrc(key, ssrc);
        self.video.start = Some(Instant::now());
        self.video.last = -1;
        true
    }

    pub fn dual_enabled(&self) -> bool {
        self.dual
    }

    pub fn next(&mut self, cfg: &ObfsConfig, payload_len: usize) -> Result<RtpFields, ObfsRekeyError> {
        if self.dual && RTP_HEADER_LEN_FULL + payload_len + CHACHA20POLY1305_OVERHEAD > OBFS_AUDIO_MAX_WIRE {
            return self.next_video();
        }
        let pt = if self.dual { OBFS_AUDIO_PT } else { cfg.payload_type };
        let c = self.count;
        self.count += 1;
        let mut f = RtpFields {
            ssrc: cfg.ssrc,
            pt,
            seq: self.init_seq.wrapping_add(c as u16),
            dual: self.dual,
            ..RtpFields::default()
        };
        if !self.ext {
            f.ts = self.init_ts
                .wrapping_add((c as u32).wrapping_mul(960))
                .wrapping_add((c >> 16) as u32);
            self.last_ts = f.ts;
            if self.offer > 0 {
                self.offer -= 1;
                f.marker = true;
            }
            return Ok(f);
        }
        let start = self.ext_start.expect("extension start is set when enabled");
        let mut progress = rtp_ticks(start.elapsed(), pt) as i64;
        if pt == OBFS_AUDIO_PT {
            progress -= progress % OBFS_OPUS_FRAME_TICKS;
            if progress < self.ext_last {
                progress = self.ext_last;
            }
            if progress == self.ext_last && self.frame_run >= OBFS_MAX_FRAME_RUN {
                progress += OBFS_OPUS_FRAME_TICKS;
            }
        } else if progress <= self.ext_last {
            progress = self.ext_last + 1;
        }
        if progress >= i64::from(EXT_TIMESTAMP_LIMIT) {
            return Err(ObfsRekeyError);
        }
        if progress == self.ext_last {
            self.frame_run += 1;
        } else {
            self.frame_run = 1;
        }
        self.ext_last = progress;
        f.ts = self.ext_base.wrapping_add(progress as u32);
        self.last_ts = f.ts;
        if self.marks > 0 {
            self.marks -= 1;
            f.marker = true;
        }
        self.stamp(&mut f);
        Ok(f)
    }

    fn next_video(&mut self) -> Result<RtpFields, ObfsRekeyError> {
        let v = &mut self.video;
        let c = v.count;
        v.count += 1;
        let mut f = RtpFields {
            ssrc: v.ssrc,
            pt: OBFS_VIDEO_PT,
            seq: v.init_seq.wrapping_add(c as u16),
            dual: true,
            video: true,
            ..RtpFields::default()
        };
        let start = v.start.expect("video start is set when dual mode is enabled");
        let mut progress = rtp_ticks(start.elapsed(), OBFS_VIDEO_PT) as i64;
        if progress <= v.last {
            progress = v.last + 1;
        }
        if progress >= i64::from(EXT_TIMESTAMP_LIMIT) {
            return Err(ObfsRekeyError);
        }
        v.last = progress;
        f.ts = v.base.wrapping_add(progress as u32);
        self.stamp(&mut f);
        Ok(f)
    }

    fn stamp(&mut self, f: &mut RtpFields) {
        f.ext = true;
        f.abs = abs_send_time(SystemTime::now());
        f.twcc = self.twcc;
        self.twcc = self.twcc.wrapping_add(1);
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RtpFields {
    pub ssrc: u32,
    pub pt: u8,
    pub seq: u16,
    pub ts: u32,
    pub marker: bool,
    pub ext: bool,
    pub dual: bool,
    pub video: bool,
    pub abs: u32,
    pub twcc: u16,
}

fn rtp_ticks(elapsed: Duration, payload_type: u8) -> u64 {
    let rate = if payload_type == OBFS_VIDEO_PT { 90_000u64 } else { 48_000u64 };
    let secs = elapsed.as_secs();
    let nanos = u64::from(elapsed.subsec_nanos());
    secs * rate + nanos * rate / 1_000_000_000
}

fn abs_send_time(time: SystemTime) -> u32 {
    let elapsed = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let frac = (u64::from(elapsed.subsec_nanos()) << 18) / 1_000_000_000;
    (((elapsed.as_secs() << 18) | frac) & 0x00ff_ffff) as u32
}

pub fn obfs_shape(cfg: &ObfsConfig, f: &mut RtpFields, payload_len: usize) -> io::Result<usize> {
    if !f.dual && (cfg.padding_max <= 0 || payload_len >= OBFS_PAD_PAYLOAD_LIMIT) {
        return Ok(0);
    }
    let mut rnd = [0u8; 2];
    rand::rngs::OsRng
        .try_fill_bytes(&mut rnd)
        .map_err(io::Error::other)?;
    if !f.dual {
        return Ok(usize::from(rnd[0]) % (cfg.padding_max as usize + 1));
    }
    if f.video {
        f.marker = rnd[0] % OBFS_VIDEO_MARKER_ODDS == 0;
        return Ok(0);
    }
    let wire = RTP_HEADER_LEN_FULL + payload_len + CHACHA20POLY1305_OVERHEAD;
    if wire >= OBFS_AUDIO_MIN_WIRE {
        return Ok(0);
    }
    Ok(OBFS_AUDIO_MIN_WIRE + usize::from(rnd[1]) % (OBFS_AUDIO_PAD_SPREAD + 1) - wire)
}

pub fn build_nonce(ssrc: u32, seq: u16, ts: u32) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..4].copy_from_slice(&ssrc.to_be_bytes());
    nonce[4..6].copy_from_slice(&seq.to_be_bytes());
    nonce[8..12].copy_from_slice(&ts.to_be_bytes());
    nonce
}

pub fn put_rtp_header(out: &mut [u8], f: RtpFields, padded: bool) -> usize {
    out[0] = 0x80;
    if padded { out[0] |= 0x20; }
    out[1] = f.pt & 0x7f;
    if f.marker { out[1] |= 0x80; }
    out[2..4].copy_from_slice(&f.seq.to_be_bytes());
    out[4..8].copy_from_slice(&f.ts.to_be_bytes());
    out[8..12].copy_from_slice(&f.ssrc.to_be_bytes());
    if !f.ext { return RTP_HEADER_LEN_LEGACY; }
    out[0] |= 0x10;
    out[12] = 0xbe;
    out[13] = 0xde;
    out[14] = 0;
    out[15] = 2;
    out[16] = 0x32;
    out[17] = (f.abs >> 16) as u8;
    out[18] = (f.abs >> 8) as u8;
    out[19] = f.abs as u8;
    out[20] = 0x51;
    out[21..23].copy_from_slice(&f.twcc.to_be_bytes());
    out[23] = 0;
    RTP_HEADER_LEN_FULL
}

pub fn rtp_header_length(wire: &[u8]) -> Result<usize, &'static str> {
    if wire[0] & 0x10 == 0 { return Ok(RTP_HEADER_LEN_LEGACY); }
    if wire.len() < RTP_HEADER_LEN_LEGACY + 4 {
        return Err("obfs: packet too short for declared extension");
    }
    Ok(RTP_HEADER_LEN_LEGACY + 4 + 4 * usize::from(u16::from_be_bytes([wire[14], wire[15]])))
}

pub fn obfs_has_extension(wire: &[u8]) -> bool {
    !wire.is_empty() && wire[0] & 0x10 != 0
}

pub fn obfs_peer_accepts_dual(wire: &[u8]) -> bool {
    wire.len() > 1 && wire[0] & 0x10 != 0 && wire[1] & 0x80 != 0
}

pub fn obfs_peer_wants_extension(wire: &[u8]) -> bool {
    wire.len() > 1 && (wire[0] & 0x10 != 0 || wire[1] & 0x80 != 0)
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::obfs::{new_obfs_config, new_obfs_state, wrap_packet};

    #[test]
    fn extension_timestamps_follow_audio_and_video_clocks() {
        for (mode, rate) in [("audio", 48_000u64), ("video", 90_000u64)] {
            let config = new_obfs_config(mode).unwrap();
            let mut state = new_obfs_state().unwrap();
            let mut last_legacy = 0;
            for _ in 0..50 {
                last_legacy = state.next(&config, 1).unwrap().ts;
            }

            state.enable_extension();
            let first = state.next(&config, 1).unwrap();
            assert!((first.ts.wrapping_sub(last_legacy) as i32) > 0);
            let start = first.ts;
            let mut previous = start;
            for _ in 0..2_000 {
                let current = state.next(&config, 1).unwrap().ts;
                if mode == "audio" {
                    assert!((current.wrapping_sub(previous) as i32) >= 0);
                    assert_eq!(current.wrapping_sub(start) % OBFS_OPUS_FRAME_TICKS as u32, 0);
                } else {
                    assert!((current.wrapping_sub(previous) as i32) > 0);
                }
                previous = current;
            }

            let before = Instant::now();
            std::thread::sleep(Duration::from_millis(200));
            let current = state.next(&config, 1).unwrap().ts;
            let elapsed = before.elapsed().as_secs_f64();
            let advanced = f64::from(current.wrapping_sub(start));
            let expected = rate as f64 * elapsed;
            let lower = expected * 0.9 - OBFS_OPUS_FRAME_TICKS as f64;
            let upper = rate as f64 * (elapsed + 0.2);
            assert!(
                advanced >= lower && advanced <= upper,
                "{mode}: timestamp advanced {advanced} ticks over {elapsed:.3}s; expected about {expected}"
            );
        }
    }

    #[test]
    fn extension_requires_rekey_before_timestamp_wrap() {
        let config = new_obfs_config("audio").unwrap();
        let mut state = new_obfs_state().unwrap();
        state.enable_extension();
        state.ext_start = Some(
            Instant::now() - Duration::from_secs(u64::from(EXT_TIMESTAMP_LIMIT) / 48_000 + 1),
        );
        assert_eq!(state.next(&config, 1).unwrap_err(), ObfsRekeyError);
    }

    #[test]
    fn extension_nonces_never_repeat() {
        let config = new_obfs_config("audio").unwrap();
        let mut state = new_obfs_state().unwrap();
        state.enable_extension();
        let mut seen = std::collections::HashSet::with_capacity(200_000);
        for index in 0..200_000 {
            let fields = state.next(&config, 1).unwrap();
            let nonce = build_nonce(fields.ssrc, fields.seq, fields.ts);
            assert!(seen.insert(nonce), "nonce repeated at packet {index}");
        }
    }

    #[test]
    fn replay_window_rejects_duplicates_old_packets_and_foreign_streams() {
        let key = crate::wrap::derive_wrap_key("replay-window-source-test").unwrap();
        let config = new_obfs_config("audio").unwrap();
        let mut state = new_obfs_state().unwrap();
        state.enable_extension();
        let window = ReplayWindow::default();
        let mut packets = Vec::with_capacity(30_000);
        for index in 0..30_000 {
            let wire = wrap_packet(&key, b"r", &config, &mut state).unwrap();
            assert!(window.accept(&key, &wire), "fresh packet {index} rejected");
            packets.push(wire);
        }
        assert!(!window.accept(&key, packets.last().unwrap()));
        assert!(!window.accept(&key, &packets[24_999]));

        let mut reordered = new_obfs_state().unwrap();
        reordered.enable_extension();
        let late = wrap_packet(&key, b"late", &config, &mut reordered).unwrap();
        let reordered_window = ReplayWindow::default();
        for index in 0..100 {
            let wire = wrap_packet(&key, b"r", &config, &mut reordered).unwrap();
            assert!(reordered_window.accept(&key, &wire), "in-order packet {index} rejected");
        }
        assert!(reordered_window.accept(&key, &late));

        let foreign_config = new_obfs_config("audio").unwrap();
        let mut foreign_state = new_obfs_state().unwrap();
        foreign_state.enable_extension();
        let foreign = wrap_packet(&key, b"foreign", &foreign_config, &mut foreign_state).unwrap();
        assert!(!reordered_window.accept(&key, &foreign));
    }
}


#[cfg(test)]
mod audio_timing_tests {
    use super::*;
    use crate::obfs::new_obfs_config;

    #[test]
    fn audio_timestamps_follow_opus_frame_boundaries() {
        let config = new_obfs_config("audio").unwrap();
        let mut state = ObfsState::new().unwrap();
        state.enable_extension();
        let first = state.next(&config, 1).unwrap();
        let start = first.ts;
        let deadline = Instant::now() + Duration::from_millis(150);
        let mut frames = std::collections::HashSet::new();

        while Instant::now() < deadline {
            let timestamp = state.next(&config, 1).unwrap().ts;
            assert_eq!(
                timestamp.wrapping_sub(start) % OBFS_OPUS_FRAME_TICKS as u32,
                0
            );
            frames.insert(timestamp);
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!((4..=10).contains(&frames.len()), "{} distinct frames over 150ms", frames.len());
    }

    #[test]
    fn audio_frame_run_is_capped_before_advancing() {
        let config = new_obfs_config("audio").unwrap();
        let mut state = ObfsState::new().unwrap();
        state.enable_extension();
        state.ext_last = 1_000 * OBFS_OPUS_FRAME_TICKS as i64;
        state.frame_run = OBFS_MAX_FRAME_RUN - 2;

        let first = state.next(&config, 1).unwrap().ts;
        let second = state.next(&config, 1).unwrap().ts;
        assert_eq!(second, first);

        let third = state.next(&config, 1).unwrap().ts;
        assert_eq!(third.wrapping_sub(first), OBFS_OPUS_FRAME_TICKS as u32);

        let fourth = state.next(&config, 1).unwrap().ts;
        assert_eq!(fourth, third);
    }
}
