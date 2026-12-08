use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Mutex;

use crate::dispatcher::PacketConn;

const STUN_HEADER_SIZE: usize = 20;
const CHANNEL_DATA_HEADER_SIZE: usize = 4;
const CHANNEL_DATA_PADDING: usize = 4;
const MAGIC_COOKIE: u32 = 0x2112_A442;

const INVALID_TURN_FRAME: &str =
    "data is not a valid TURN frame, no STUN or ChannelData found";
const INCOMPLETE_TURN_FRAME: &str = "data contains incomplete STUN or TURN frame";
const TURN_FRAME_TOO_LARGE: &str = "TURN frame is larger than the supplied buffer";

struct StunConnReadState {
    stream: TcpStream,
    buffer: Vec<u8>,
}

/// TCP stream adapter matching pion/turn's STUNConn packet framing.
///
/// STUN messages and TURN ChannelData frames are kept intact when read from
/// the byte stream. Writes pass the packet bytes through unchanged.
pub struct StunConn {
    read_state: Mutex<StunConnReadState>,
    write_stream: Mutex<TcpStream>,
}

impl StunConn {
    pub fn new(stream: TcpStream) -> Self {
        let write_stream = stream
            .try_clone()
            .expect("clone TURN TCP stream for independent writes");
        Self {
            read_state: Mutex::new(StunConnReadState {
                stream,
                buffer: Vec::new(),
            }),
            write_stream: Mutex::new(write_stream),
        }
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.read_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stream
            .peer_addr()
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.read_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stream
            .local_addr()
    }
}

fn is_stun_message(buffer: &[u8]) -> bool {
    buffer.len() >= STUN_HEADER_SIZE
        && u32::from_be_bytes([buffer[4], buffer[5], buffer[6], buffer[7]]) == MAGIC_COOKIE
}

fn valid_channel_number(channel: u16) -> bool {
    (0x4000..=0x7fff).contains(&channel)
}

/// Returns the complete first TURN frame length, or the matching framing error.
fn consume_single_turn_frame(buffer: &[u8]) -> Result<usize, &'static str> {
    if buffer.len() < 9 {
        return Err(INCOMPLETE_TURN_FRAME);
    }

    let frame_size = if is_stun_message(buffer) {
        u16::from_be_bytes([buffer[2], buffer[3]]) as usize + STUN_HEADER_SIZE
    } else if valid_channel_number(u16::from_be_bytes([buffer[0], buffer[1]])) {
        let data_len = u16::from_be_bytes([buffer[2], buffer[3]]) as usize;
        let padded_len = (data_len + CHANNEL_DATA_PADDING - 1) & !(CHANNEL_DATA_PADDING - 1);
        padded_len + CHANNEL_DATA_HEADER_SIZE
    } else if buffer.len() < STUN_HEADER_SIZE {
        return Err(INCOMPLETE_TURN_FRAME);
    } else {
        return Err(INVALID_TURN_FRAME);
    };

    if buffer.len() < frame_size {
        return Err(INCOMPLETE_TURN_FRAME);
    }

    Ok(frame_size)
}

impl PacketConn for StunConn {
    fn recv_from(&self, payload: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut state = self
            .read_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        loop {
            match consume_single_turn_frame(&state.buffer) {
                Ok(frame_size) => {
                    if frame_size > payload.len() {
                        state.buffer.drain(..frame_size);
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            TURN_FRAME_TOO_LARGE,
                        ));
                    }

                    payload[..frame_size].copy_from_slice(&state.buffer[..frame_size]);
                    state.buffer.drain(..frame_size);
                    let address = state.stream.peer_addr()?;
                    return Ok((frame_size, address));
                }
                Err(INVALID_TURN_FRAME) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        INVALID_TURN_FRAME,
                    ));
                }
                Err(INCOMPLETE_TURN_FRAME) => {}
                Err(_) => unreachable!(),
            }

            let mut read_buffer = vec![0u8; payload.len()];
            let count = state.stream.read(&mut read_buffer)?;
            if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "TURN TCP stream closed",
                ));
            }
            state.buffer.extend_from_slice(&read_buffer[..count]);
        }
    }

    fn send_to(&self, buffer: &[u8], _address: SocketAddr) -> io::Result<usize> {
        self.write_stream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .write_all(buffer)
            .map(|()| buffer.len())
    }

    fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> io::Result<()> {
        self.read_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stream
            .set_read_timeout(timeout)
    }

    #[cfg(unix)]
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;

        self.read_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stream
            .as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stun_frame_length() {
        let mut frame = vec![0u8; STUN_HEADER_SIZE + 8];
        frame[2..4].copy_from_slice(&8u16.to_be_bytes());
        frame[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
        assert_eq!(consume_single_turn_frame(&frame), Ok(frame.len()));
    }

    #[test]
    fn parses_padded_channel_data_frame_length() {
        let mut frame = vec![0u8; CHANNEL_DATA_HEADER_SIZE + 8];
        frame[0..2].copy_from_slice(&0x4001u16.to_be_bytes());
        frame[2..4].copy_from_slice(&5u16.to_be_bytes());
        assert_eq!(consume_single_turn_frame(&frame), Ok(frame.len()));
    }

    #[test]
    fn accepts_full_pion_channel_number_range() {
        for channel in [0x4000u16, 0x4fff, 0x5000, 0x7fff] {
            let mut frame = vec![0u8; CHANNEL_DATA_HEADER_SIZE + 4];
            frame[0..2].copy_from_slice(&channel.to_be_bytes());
            assert_eq!(consume_single_turn_frame(&frame), Ok(frame.len()));
        }
    }

    #[test]
    fn rejects_channel_number_outside_pion_range() {
        let mut frame = vec![0u8; CHANNEL_DATA_HEADER_SIZE + 4];
        frame[0..2].copy_from_slice(&0x8000u16.to_be_bytes());
        assert_eq!(consume_single_turn_frame(&frame), Err(INVALID_TURN_FRAME));
    }

    #[test]
    fn rejects_non_turn_frame() {
        assert_eq!(consume_single_turn_frame(&[0x20; 20]), Err(INVALID_TURN_FRAME));
    }

    #[test]
    fn reports_incomplete_frame() {
        assert_eq!(consume_single_turn_frame(&[0x40; 9]), Err(INCOMPLETE_TURN_FRAME));
    }
}
