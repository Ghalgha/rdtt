use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crc32fast::hash as crc32;
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use sha1::Sha1;

pub const MAGIC_COOKIE: u32 = 0x2112_A442;

pub fn is_stun_message(data: &[u8]) -> bool {
    data.len() >= HEADER_SIZE && u32::from_be_bytes([data[4], data[5], data[6], data[7]]) == MAGIC_COOKIE
}
pub const HEADER_SIZE: usize = 20;
pub const TRANSACTION_ID_SIZE: usize = 12;
pub const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
pub const ATTR_USERNAME: u16 = 0x0006;
pub const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
pub const ATTR_ERROR_CODE: u16 = 0x0009;
pub const ATTR_CHANNEL_NUMBER: u16 = 0x000c;
pub const ATTR_LIFETIME: u16 = 0x000d;
pub const ATTR_XOR_PEER_ADDRESS: u16 = 0x0012;
pub const ATTR_DATA: u16 = 0x0013;
pub const ATTR_REALM: u16 = 0x0014;
pub const ATTR_NONCE: u16 = 0x0015;
pub const ATTR_XOR_RELAYED_ADDRESS: u16 = 0x0016;
pub const ATTR_REQUESTED_ADDRESS_FAMILY: u16 = 0x0017;
pub const ATTR_EVEN_PORT: u16 = 0x0018;
pub const ATTR_REQUESTED_TRANSPORT: u16 = 0x0019;
pub const ATTR_DONT_FRAGMENT: u16 = 0x001a;
pub const ATTR_RESERVATION_TOKEN: u16 = 0x0022;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
pub const ATTR_CONNECTION_ID: u16 = 0x002a;
pub const ATTR_FINGERPRINT: u16 = 0x8028;

pub const METHOD_BINDING: u16 = 0x001;
pub const METHOD_ALLOCATE: u16 = 0x003;
pub const METHOD_REFRESH: u16 = 0x004;
pub const METHOD_SEND: u16 = 0x006;
pub const METHOD_DATA: u16 = 0x007;
pub const METHOD_CREATE_PERMISSION: u16 = 0x008;
pub const METHOD_CHANNEL_BIND: u16 = 0x009;
pub const CLASS_REQUEST: u8 = 0;
pub const CLASS_INDICATION: u8 = 1;
pub const CLASS_SUCCESS: u8 = 2;
pub const CLASS_ERROR: u8 = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attribute {
    pub kind: u16,
    pub value: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub method: u16,
    pub class: u8,
    pub transaction_id: [u8; TRANSACTION_ID_SIZE],
    pub attributes: Vec<Attribute>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StunError {
    ShortHeader,
    InvalidType,
    InvalidCookie,
    InvalidLength,
    TruncatedAttribute,
    InvalidAttribute(&'static str),
    MissingAttribute(u16),
    IntegrityMismatch,
    FingerprintMismatch,
    InvalidAddress,
}

impl std::fmt::Display for StunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for StunError {}

impl Message {
    pub fn new(method: u16, class: u8, transaction_id: [u8; 12]) -> Self {
        Self { method, class, transaction_id, attributes: Vec::new() }
    }

    pub fn add(&mut self, kind: u16, value: impl AsRef<[u8]>) {
        self.attributes.push(Attribute { kind, value: value.as_ref().to_vec() });
    }

    pub fn add_string(&mut self, kind: u16, value: &str) {
        self.add(kind, value.as_bytes());
    }

    pub fn add_text(&mut self, kind: u16, value: &str) -> Result<(), StunError> {
        let maximum = match kind {
            ATTR_USERNAME => 513,
            ATTR_REALM | ATTR_NONCE => 763,
            _ => return Err(StunError::InvalidAttribute("unsupported text attribute")),
        };
        if value.len() > maximum {
            return Err(StunError::InvalidAttribute("text attribute exceeds maximum length"));
        }
        self.add_string(kind, value);
        Ok(())
    }

    pub fn add_u32(&mut self, kind: u16, value: u32) {
        self.add(kind, value.to_be_bytes());
    }

    pub fn get(&self, kind: u16) -> Result<&[u8], StunError> {
        self.attributes.iter().find(|a| a.kind == kind)
            .map(|a| a.value.as_slice()).ok_or(StunError::MissingAttribute(kind))
    }

    pub fn get_string(&self, kind: u16) -> Result<String, StunError> {
        String::from_utf8(self.get(kind)?.to_vec())
            .map_err(|_| StunError::InvalidAttribute("string is not UTF-8"))
    }

    pub fn get_u32(&self, kind: u16) -> Result<u32, StunError> {
        let v = self.get(kind)?;
        if v.len() != 4 { return Err(StunError::InvalidAttribute("u32 length")); }
        Ok(u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
    }

    pub fn encode(&self) -> Result<Vec<u8>, StunError> {
        let mut out = vec![0u8; HEADER_SIZE];
        let typ = encode_type(self.method, self.class)?;
        out[0..2].copy_from_slice(&typ.to_be_bytes());
        out[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
        out[8..20].copy_from_slice(&self.transaction_id);
        for attr in &self.attributes {
            if attr.value.len() > u16::MAX as usize { return Err(StunError::InvalidLength); }
            out.extend_from_slice(&attr.kind.to_be_bytes());
            out.extend_from_slice(&(attr.value.len() as u16).to_be_bytes());
            out.extend_from_slice(&attr.value);
            let padded = (attr.value.len() + 3) & !3;
            out.resize(out.len() + padded - attr.value.len(), 0);
        }
        let length = out.len() - HEADER_SIZE;
        if length > u16::MAX as usize { return Err(StunError::InvalidLength); }
        out[2..4].copy_from_slice(&(length as u16).to_be_bytes());
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, StunError> {
        if raw.len() < HEADER_SIZE { return Err(StunError::ShortHeader); }
        let typ = u16::from_be_bytes([raw[0], raw[1]]);
        if typ & 0xc000 != 0 { return Err(StunError::InvalidType); }
        if u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) != MAGIC_COOKIE {
            return Err(StunError::InvalidCookie);
        }
        let length = u16::from_be_bytes([raw[2], raw[3]]) as usize;
        if length % 4 != 0 || raw.len() < HEADER_SIZE + length {
            return Err(StunError::InvalidLength);
        }
        let mut transaction_id = [0u8; 12];
        transaction_id.copy_from_slice(&raw[8..20]);
        let (method, class) = decode_type(typ);
        let mut attributes = Vec::new();
        let mut offset = HEADER_SIZE;
        let end = HEADER_SIZE + length;
        while offset < end {
            if end - offset < 4 { return Err(StunError::TruncatedAttribute); }
            let kind = u16::from_be_bytes([raw[offset], raw[offset + 1]]);
            let size = u16::from_be_bytes([raw[offset + 2], raw[offset + 3]]) as usize;
            let value_start = offset + 4;
            let value_end = value_start.checked_add(size).ok_or(StunError::InvalidLength)?;
            let padded_end = value_start + ((size + 3) & !3);
            if value_end > end || padded_end > end { return Err(StunError::TruncatedAttribute); }
            attributes.push(Attribute { kind, value: raw[value_start..value_end].to_vec() });
            offset = padded_end;
        }
        Ok(Self { method, class, transaction_id, attributes })
    }

    pub fn add_long_term_integrity(&mut self, username: &str, realm: &str, password: &str) -> Result<(), StunError> {
        if self.attributes.iter().any(|a| a.kind == ATTR_FINGERPRINT) {
            return Err(StunError::InvalidAttribute("FINGERPRINT precedes MESSAGE-INTEGRITY"));
        }
        let key = long_term_key(username, realm, password);
        let mut raw = self.encode()?;
        let final_len = raw.len() + 24;
        if final_len - HEADER_SIZE > u16::MAX as usize { return Err(StunError::InvalidLength); }
        raw[2..4].copy_from_slice(&((final_len - HEADER_SIZE) as u16).to_be_bytes());
        let mut mac = Hmac::<Sha1>::new_from_slice(&key).map_err(|_| StunError::InvalidAttribute("HMAC key"))?;
        mac.update(&raw);
        let digest = mac.finalize().into_bytes();
        self.add(ATTR_MESSAGE_INTEGRITY, digest.as_slice());
        Ok(())
    }

    pub fn check_long_term_integrity(&self, username: &str, realm: &str, password: &str, raw: &[u8]) -> Result<(), StunError> {
        let attr = self.get(ATTR_MESSAGE_INTEGRITY)?;
        if attr.len() != 20 { return Err(StunError::InvalidAttribute("MESSAGE-INTEGRITY length")); }
        let mut pos = HEADER_SIZE;
        let mut found = false;
        for attribute in &self.attributes {
            if attribute.kind == ATTR_MESSAGE_INTEGRITY {
                found = true;
                break;
            }
            pos += 4 + ((attribute.value.len() + 3) & !3);
        }
        if !found || pos > raw.len() {
            return Err(StunError::MissingAttribute(ATTR_MESSAGE_INTEGRITY));
        }
        let mut prefix = raw[..pos].to_vec();
        let adjusted_len = pos + 24 - HEADER_SIZE;
        if adjusted_len > u16::MAX as usize { return Err(StunError::InvalidLength); }
        prefix[2..4].copy_from_slice(&(adjusted_len as u16).to_be_bytes());
        let key = long_term_key(username, realm, password);
        let mut mac = Hmac::<Sha1>::new_from_slice(&key).map_err(|_| StunError::InvalidAttribute("HMAC key"))?;
        mac.update(&prefix);
        mac.verify_slice(attr).map_err(|_| StunError::IntegrityMismatch)
    }

    pub fn add_fingerprint(&mut self) -> Result<(), StunError> {
        let mut raw = self.encode()?;
        let final_len = raw.len() + 8;
        if final_len - HEADER_SIZE > u16::MAX as usize { return Err(StunError::InvalidLength); }
        raw[2..4].copy_from_slice(&((final_len - HEADER_SIZE) as u16).to_be_bytes());
        let value = crc32(&raw) ^ 0x5354_554e;
        self.add(ATTR_FINGERPRINT, value.to_be_bytes());
        Ok(())
    }

    pub fn check_fingerprint(&self, raw: &[u8]) -> Result<(), StunError> {
        let value = self.get(ATTR_FINGERPRINT)?;
        if value.len() != 4 || raw.len() < 8 { return Err(StunError::InvalidAttribute("FINGERPRINT length")); }
        let pos = raw.windows(4).rposition(|w| w == [0x80, 0x28, 0, 4]).ok_or(StunError::MissingAttribute(ATTR_FINGERPRINT))?;
        let expected = crc32(&raw[..pos]) ^ 0x5354_554e;
        let actual = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
        if actual == expected { Ok(()) } else { Err(StunError::FingerprintMismatch) }
    }
}

pub fn encode_type(method: u16, class: u8) -> Result<u16, StunError> {
    if method > 0x0fff || class > 3 { return Err(StunError::InvalidType); }
    Ok((method & 0x000f) | ((method & 0x0070) << 1) |
        ((method & 0x0f80) << 2) | (((class as u16) & 1) << 4) |
        (((class as u16) & 2) << 7))
}

pub fn decode_type(value: u16) -> (u16, u8) {
    let method = (value & 0x000f) | ((value & 0x00e0) >> 1) | ((value & 0x3e00) >> 2);
    let class = (((value >> 4) & 1) | ((value >> 7) & 2)) as u8;
    (method, class)
}

pub fn long_term_key(username: &str, realm: &str, password: &str) -> [u8; 16] {
    let mut digest = Md5::new();
    digest.update(username.as_bytes());
    digest.update(b":");
    digest.update(realm.as_bytes());
    digest.update(b":");
    digest.update(password.as_bytes());
    digest.finalize().into()
}

pub fn encode_xor_address(address: SocketAddr, transaction_id: &[u8; 12]) -> Vec<u8> {
    let mut value = vec![0u8; if address.is_ipv4() { 8 } else { 20 }];
    let port = address.port() ^ ((MAGIC_COOKIE >> 16) as u16);
    value[1] = if address.is_ipv4() { 1 } else { 2 };
    value[2..4].copy_from_slice(&port.to_be_bytes());
    let mut mask = [0u8; 16];
    mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    mask[4..].copy_from_slice(transaction_id);
    match address.ip() {
        IpAddr::V4(ip) => {
            for (i, b) in ip.octets().iter().enumerate() { value[4 + i] = *b ^ mask[i]; }
        }
        IpAddr::V6(ip) => {
            for (i, b) in ip.octets().iter().enumerate() { value[4 + i] = *b ^ mask[i]; }
        }
    }
    value
}

pub fn decode_xor_address(value: &[u8], transaction_id: &[u8; 12]) -> Result<SocketAddr, StunError> {
    if value.len() < 4 { return Err(StunError::InvalidAddress); }
    let port = u16::from_be_bytes([value[2], value[3]]) ^ ((MAGIC_COOKIE >> 16) as u16);
    let mut mask = [0u8; 16];
    mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    mask[4..].copy_from_slice(transaction_id);
    match value[1] {
        1 if value.len() == 8 => {
            let mut ip = [0u8; 4];
            for i in 0..4 { ip[i] = value[4 + i] ^ mask[i]; }
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port))
        }
        2 if value.len() == 20 => {
            let mut ip = [0u8; 16];
            for i in 0..16 { ip[i] = value[4 + i] ^ mask[i]; }
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port))
        }
        _ => Err(StunError::InvalidAddress),
    }
}


pub fn requested_transport(protocol: u8) -> [u8; 4] {
    [protocol, 0, 0, 0]
}

pub fn requested_address_family(ipv6: bool) -> [u8; 4] {
    [if ipv6 { 2 } else { 1 }, 0, 0, 0]
}

pub fn even_port(reserve_next_port: bool) -> [u8; 1] {
    [if reserve_next_port { 0x80 } else { 0 }]
}

pub fn channel_number(channel: u16) -> [u8; 4] {
    let mut value = [0u8; 4];
    value[..2].copy_from_slice(&channel.to_be_bytes());
    value
}

pub fn decode_channel_number(value: &[u8]) -> Result<u16, StunError> {
    if value.len() != 4 { return Err(StunError::InvalidAttribute("CHANNEL-NUMBER length")); }
    let channel = u16::from_be_bytes([value[0], value[1]]);
    if !(0x4000..=0x7fff).contains(&channel) {
        return Err(StunError::InvalidAttribute("CHANNEL-NUMBER range"));
    }
    Ok(channel)
}

pub fn encode_error_code(code: u16, reason: &str) -> Result<Vec<u8>, StunError> {
    if !(300..=699).contains(&code) { return Err(StunError::InvalidAttribute("ERROR-CODE value")); }
    let mut value = vec![0, 0, ((code / 100) & 0x07) as u8, (code % 100) as u8];
    value.extend_from_slice(reason.as_bytes());
    Ok(value)
}

pub fn decode_error_code(value: &[u8]) -> Result<(u16, String), StunError> {
    if value.len() < 4 || value[0] != 0 || value[1] != 0 || value[2] & 0xf8 != 0 {
        return Err(StunError::InvalidAttribute("ERROR-CODE format"));
    }
    let code = (value[2] as u16) * 100 + value[3] as u16;
    let reason = String::from_utf8(value[4..].to_vec())
        .map_err(|_| StunError::InvalidAttribute("ERROR-CODE reason"))?;
    Ok((code, reason))
}

pub fn decode_requested_transport(value: &[u8]) -> Result<u8, StunError> {
    if value.len() != 4 || value[1..] != [0, 0, 0] {
        return Err(StunError::InvalidAttribute("REQUESTED-TRANSPORT format"));
    }
    Ok(value[0])
}

pub fn decode_requested_address_family(value: &[u8]) -> Result<u8, StunError> {
    if value.len() != 4 || value[1..] != [0, 0, 0] || !matches!(value[0], 1 | 2) {
        return Err(StunError::InvalidAttribute("REQUESTED-ADDRESS-FAMILY format"));
    }
    Ok(value[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_type_round_trip() {
        for method in [METHOD_BINDING, METHOD_ALLOCATE, METHOD_REFRESH, METHOD_SEND, METHOD_DATA, METHOD_CREATE_PERMISSION, METHOD_CHANNEL_BIND] {
            for class in 0..=3 {
                assert_eq!(decode_type(encode_type(method, class).unwrap()), (method, class));
            }
        }
    }

    #[test]
    fn message_round_trip_with_padding() {
        let mut message = Message::new(METHOD_ALLOCATE, CLASS_REQUEST, [7; 12]);
        message.add(ATTR_NONCE, b"abc");
        message.add_u32(ATTR_LIFETIME, 600);
        let raw = message.encode().unwrap();
        let decoded = Message::decode(&raw).unwrap();
        assert_eq!(decoded, message);
    }

    #[test]
    fn xor_address_round_trip_v4_v6() {
        for addr in [
            "192.0.2.1:3478".parse().unwrap(),
            "[2001:db8::1]:5000".parse().unwrap(),
        ] {
            let id = [0x42; 12];
            assert_eq!(decode_xor_address(&encode_xor_address(addr, &id), &id).unwrap(), addr);
        }
    }

    #[test]
    fn turn_attribute_wire_formats() {
        assert_eq!(requested_transport(17), [17, 0, 0, 0]);
        assert_eq!(requested_address_family(true), [2, 0, 0, 0]);
        assert_eq!(even_port(true), [0x80]);
        assert_eq!(decode_channel_number(&channel_number(0x4001)).unwrap(), 0x4001);
        assert_eq!(decode_error_code(&encode_error_code(438, "Stale Nonce").unwrap()).unwrap(), (438, "Stale Nonce".into()));
        assert_eq!(decode_requested_transport(&[17, 0, 0, 0]).unwrap(), 17);
        assert_eq!(decode_requested_address_family(&[2, 0, 0, 0]).unwrap(), 2);
    }

    #[test]
    fn long_term_integrity_uses_md5_key_and_sha1_hmac() {
        let mut message = Message::new(METHOD_ALLOCATE, CLASS_REQUEST, [9; 12]);
        message.add_string(ATTR_USERNAME, "user");
        message.add_string(ATTR_REALM, "realm");
        message.add_long_term_integrity("user", "realm", "pass").unwrap();
        message.add_fingerprint().unwrap();
        let raw = message.encode().unwrap();
        let decoded = Message::decode(&raw).unwrap();
        decoded.check_long_term_integrity("user", "realm", "pass", &raw).unwrap();
        decoded.check_fingerprint(&raw).unwrap();
    }

    #[test]
    fn integrity_cannot_follow_fingerprint() {
        let mut message = Message::new(METHOD_ALLOCATE, CLASS_REQUEST, [3; 12]);
        message.add_fingerprint().unwrap();
        assert_eq!(
            message.add_long_term_integrity("user", "realm", "pass"),
            Err(StunError::InvalidAttribute("FINGERPRINT precedes MESSAGE-INTEGRITY"))
        );
    }
}
