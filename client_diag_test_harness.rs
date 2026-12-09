//! Local UDP fixtures used by client diagnostic integration tests.
use std::{
    collections::BTreeMap,
    io,
    net::{SocketAddr, UdpSocket},
    sync::{atomic::{AtomicBool, Ordering}, Arc},
    thread::{self, JoinHandle},
    time::Duration,
};
use crate::{obfs, server_netdiag::{DiagReply, DiagRequest, DIAG_REPLY_MAGIC, DIAG_REQUEST_MAGIC}};

pub struct FakeDiagServer {
    socket: Arc<UdpSocket>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}
impl FakeDiagServer {
    pub fn start(bind: SocketAddr, keys: Vec<Vec<u8>>, status: impl Into<String>,
        ports: Option<BTreeMap<String, i32>>, max_request: usize, max_reply: usize) -> io::Result<Self> {
        let socket = Arc::new(UdpSocket::bind(bind)?);
        socket.set_read_timeout(Some(Duration::from_millis(100)))?;
        let stop = Arc::new(AtomicBool::new(false));
        let worker_socket = Arc::clone(&socket);
        let worker_stop = Arc::clone(&stop);
        let status = status.into();
        let worker = thread::Builder::new().name("fake-diag-server".into()).spawn(move || {
            let mut wire = vec![0u8; 65536];
            let mut plain = vec![0u8; 65536];
            while !worker_stop.load(Ordering::Acquire) {
                let (size, peer) = match worker_socket.recv_from(&mut wire) {
                    Ok(value) => value,
                    Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => continue,
                    Err(_) => return,
                };
                if size > max_request.saturating_add(120) { continue; }
                for key in &keys {
                    let Ok(plain_size) = obfs::unwrap_packet(key, &wire[..size], &mut plain) else { continue };
                    let packet = &plain[..plain_size];
                    if !packet.starts_with(DIAG_REQUEST_MAGIC.as_bytes()) { break; }
                    let Ok(request) = serde_json::from_slice::<DiagRequest>(&packet[DIAG_REQUEST_MAGIC.len()..]) else { break };
                    let mut reply = DiagReply { nonce: request.nonce, status: status.clone(),
                        listener: "dtls".into(), proto: 1, ports: ports.clone(), pad: String::new() };
                    let mut body = serde_json::to_vec(&reply).unwrap_or_default();
                    let mut response = [DIAG_REPLY_MAGIC.as_bytes(), body.as_slice()].concat();
                    let padding = request.reply_size.saturating_sub(response.len() as i64).saturating_sub(9);
                    if padding > 0 {
                        reply.pad = "0".repeat(padding as usize);
                        body = serde_json::to_vec(&reply).unwrap_or_default();
                        response = [DIAG_REPLY_MAGIC.as_bytes(), body.as_slice()].concat();
                    }
                    if response.len() > max_reply { break; }
                    let Ok(config) = obfs::new_obfs_config("audio") else { break };
                    let Ok(mut state) = obfs::new_obfs_state() else { break };
                    if let Ok(wrapped) = obfs::wrap_packet(key, &response, &config, &mut state) {
                        let _ = worker_socket.send_to(&wrapped, peer);
                    }
                    break;
                }
            }
        })?;
        Ok(Self { socket, stop, worker: Some(worker) })
    }
    pub fn addr(&self) -> io::Result<SocketAddr> { self.socket.local_addr() }
}
impl Drop for FakeDiagServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() { let _ = worker.join(); }
    }
}

pub struct StunResponder {
    socket: Arc<UdpSocket>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}
impl StunResponder {
    pub fn start(bind: SocketAddr) -> io::Result<Self> {
        let socket = Arc::new(UdpSocket::bind(bind)?);
        socket.set_read_timeout(Some(Duration::from_millis(100)))?;
        let stop = Arc::new(AtomicBool::new(false));
        let worker_socket = Arc::clone(&socket);
        let worker_stop = Arc::clone(&stop);
        let worker = thread::Builder::new().name("fake-stun-responder".into()).spawn(move || {
            let mut buffer = [0u8; 1500];
            while !worker_stop.load(Ordering::Acquire) {
                let (size, peer) = match worker_socket.recv_from(&mut buffer) {
                    Ok(value) => value,
                    Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => continue,
                    Err(_) => return,
                };
                if size < 20 { continue; }
                let mut response = buffer[..20].to_vec();
                response[..2].copy_from_slice(&0x0101u16.to_be_bytes());
                let _ = worker_socket.send_to(&response, peer);
            }
        })?;
        Ok(Self { socket, stop, worker: Some(worker) })
    }
    pub fn addr(&self) -> io::Result<SocketAddr> { self.socket.local_addr() }
}
impl Drop for StunResponder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() { let _ = worker.join(); }
    }
}
