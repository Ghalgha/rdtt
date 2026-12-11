use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use rtci_dtls::endpoint::{Endpoint, EndpointEvent};
use rtci_shared::TransportProtocol;
use tokio::sync::{Semaphore, oneshot};
use tokio_util::sync::CancellationToken;

use crate::dtls_config::new_session_dtls_config;
use crate::turn_client::{TurnError, TurnRelay};
use crate::turn_session::TurnObfsConn;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const PING_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const RECEIVE_POLL: Duration = Duration::from_millis(50);

static HANDSHAKE_SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn handshake_semaphore() -> &'static Arc<Semaphore> {
    HANDSHAKE_SEMAPHORE.get_or_init(|| Arc::new(Semaphore::new(16)))
}

pub trait DatagramIo: Send + Sync {
    fn recv_from(&self, buffer: &mut [u8], timeout: Duration) -> io::Result<(usize, SocketAddr)>;
    fn send_to(&self, buffer: &[u8], peer: SocketAddr) -> io::Result<usize>;
    fn send_to_until(&self, buffer: &[u8], peer: SocketAddr, deadline: Option<Instant>) -> io::Result<usize> {
        if deadline.is_some_and(|end| Instant::now() >= end) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "DTLS write timeout"));
        }
        let result = self.send_to(buffer, peer)?;
        if deadline.is_some_and(|end| Instant::now() > end) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "DTLS write timeout"));
        }
        Ok(result)
    }
}

pub struct RawTurnDatagram {
    relay: Arc<TurnRelay>,
}

impl RawTurnDatagram {
    pub fn new(relay: Arc<TurnRelay>) -> Self {
        Self { relay }
    }
}

impl DatagramIo for RawTurnDatagram {
    fn recv_from(&self, buffer: &mut [u8], timeout: Duration) -> io::Result<(usize, SocketAddr)> {
        self.relay.read_from(buffer, Some(timeout)).map_err(turn_io_error)
    }

    fn send_to(&self, buffer: &[u8], peer: SocketAddr) -> io::Result<usize> {
        self.relay.write_to(buffer, peer).map_err(turn_io_error)
    }

    fn send_to_until(&self, buffer: &[u8], peer: SocketAddr, deadline: Option<Instant>) -> io::Result<usize> {
        self.relay.write_to_until(buffer, peer, deadline).map_err(turn_io_error)
    }
}

impl DatagramIo for TurnObfsConn {
    fn recv_from(&self, buffer: &mut [u8], timeout: Duration) -> io::Result<(usize, SocketAddr)> {
        self.read_packet(buffer, Some(timeout)).map(|size| (size, self.remote_addr()))
    }

    fn send_to(&self, buffer: &[u8], _peer: SocketAddr) -> io::Result<usize> {
        self.write_packet(buffer)
    }
}

enum DtlsCommand {
    Write(Vec<u8>, Option<Instant>, Sender<Result<(), String>>),
    Close,
}

pub struct DtlsIo {
    commands: Sender<DtlsCommand>,
    incoming: Mutex<Receiver<Result<Vec<u8>, String>>>,
    pending: Mutex<VecDeque<u8>>,
    read_deadline: Mutex<Option<Instant>>,
    write_deadline: Mutex<Option<Instant>>,
    closed: AtomicBool,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl DtlsIo {
    pub async fn connect(
        transport: Arc<dyn DatagramIo>,
        local_addr: SocketAddr,
        peer: SocketAddr,
        cancellation: &CancellationToken,
    ) -> Result<Arc<Self>, String> {
        Self::connect_with_options(
            transport, local_addr, peer, cancellation, true, HANDSHAKE_TIMEOUT,
        ).await
    }

    pub async fn connect_ping(
        transport: Arc<dyn DatagramIo>,
        local_addr: SocketAddr,
        peer: SocketAddr,
        cancellation: &CancellationToken,
    ) -> Result<Arc<Self>, String> {
        Self::connect_with_options(
            transport, local_addr, peer, cancellation, false, PING_HANDSHAKE_TIMEOUT,
        ).await
    }

    async fn connect_with_options(
        transport: Arc<dyn DatagramIo>,
        local_addr: SocketAddr,
        peer: SocketAddr,
        cancellation: &CancellationToken,
        limit_parallel_handshakes: bool,
        handshake_timeout: Duration,
    ) -> Result<Arc<Self>, String> {
        let permit = if limit_parallel_handshakes {
            Some(tokio::select! {
                _ = cancellation.cancelled() => return Err("DTLS handshake cancelled".to_owned()),
                result = handshake_semaphore().clone().acquire_owned() => {
                    result.map_err(|error| error.to_string())?
                }
            })
        } else {
            None
        };

        let config = Arc::new(crate::dtls_config::new_session_dtls_config_with_timeout(handshake_timeout)?);
        let (commands, command_rx) = mpsc::channel();
        let (incoming_tx, incoming) = mpsc::channel();
        let (handshake_tx, handshake_rx) = oneshot::channel();

        let driver_transport = Arc::clone(&transport);
        let driver = thread::Builder::new()
            .name("turn-dtls".to_owned())
            .spawn(move || {
                drive_dtls(
                    driver_transport,
                    local_addr,
                    peer,
                    config,
                    command_rx,
                    incoming_tx,
                    handshake_tx,
                    permit,
                );
            })
            .map_err(|error| error.to_string())?;

        let connection = Arc::new(Self {
            commands,
            incoming: Mutex::new(incoming),
            pending: Mutex::new(VecDeque::new()),
            read_deadline: Mutex::new(None),
            write_deadline: Mutex::new(None),
            closed: AtomicBool::new(false),
            thread: Mutex::new(Some(driver)),
        });

        let handshake = tokio::select! {
            _ = cancellation.cancelled() => {
                connection.close();
                return Err("DTLS handshake cancelled".to_owned());
            }
            result = tokio::time::timeout(handshake_timeout, handshake_rx) => {
                match result {
                    Ok(Ok(result)) => result,
                    Ok(Err(_)) => Err("DTLS driver stopped during handshake".to_owned()),
                    Err(_) => Err("DTLS handshake timeout".to_owned()),
                }
            }
        };
        if let Err(error) = handshake {
            connection.close();
            return Err(error);
        }
        Ok(connection)
    }

    pub fn read_packet(&self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }

        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if pending.is_empty() {
            let mut incoming = self.incoming.lock().unwrap_or_else(|e| e.into_inner());
            let message = loop {
                let deadline = *self.read_deadline.lock().unwrap_or_else(|e| e.into_inner());
                let timeout = match deadline {
                    Some(deadline) => {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            return Err(io::Error::new(io::ErrorKind::TimedOut, "DTLS read timeout"));
                        }
                        remaining.min(RECEIVE_POLL)
                    }
                    None => RECEIVE_POLL,
                };
                match incoming.recv_timeout(timeout) {
                    Ok(message) => break message,
                    Err(RecvTimeoutError::Timeout) => {
                        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                            return Err(io::Error::new(io::ErrorKind::TimedOut, "DTLS read timeout"));
                        }
                    }
                    Err(RecvTimeoutError::Disconnected) => {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "DTLS connection closed"));
                    }
                }
            };
            match message {
                Ok(data) => pending.extend(data),
                Err(error) => return Err(io::Error::new(io::ErrorKind::ConnectionAborted, error)),
            }
        }

        let count = buffer.len().min(pending.len());
        for slot in &mut buffer[..count] {
            *slot = pending.pop_front().unwrap();
        }
        Ok(count)
    }

    pub fn write_packet(&self, buffer: &[u8]) -> io::Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "DTLS connection closed"));
        }
        let deadline = *self.write_deadline.lock().unwrap_or_else(|e| e.into_inner());
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "DTLS write timeout"));
        }
        let (result_tx, result_rx) = mpsc::channel();
        self.commands
            .send(DtlsCommand::Write(buffer.to_vec(), deadline, result_tx))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "DTLS driver stopped"))?;
        let result = match deadline {
            Some(deadline) => result_rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .map_err(|error| match error {
                    RecvTimeoutError::Timeout => io::Error::new(io::ErrorKind::TimedOut, "DTLS write timeout"),
                    RecvTimeoutError::Disconnected => io::Error::new(io::ErrorKind::BrokenPipe, "DTLS driver stopped"),
                })?,
            None => result_rx.recv()
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "DTLS driver stopped"))?,
        };
        result.map_err(|error| io::Error::new(io::ErrorKind::Other, error))?;
        Ok(buffer.len())
    }

    pub fn set_read_deadline(&self, deadline: Option<Instant>) {
        *self.read_deadline.lock().unwrap_or_else(|e| e.into_inner()) = deadline;
    }

    pub fn set_write_deadline(&self, deadline: Option<Instant>) {
        *self.write_deadline.lock().unwrap_or_else(|e| e.into_inner()) = deadline;
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = self.commands.send(DtlsCommand::Close);
        }
        if let Some(thread) = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = thread.join();
        }
    }
}

impl Read for DtlsIo {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.read_packet(buffer)
    }
}

impl Write for DtlsIo {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.write_packet(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl crate::protocol::ProtocolConn for DtlsIo {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.set_read_deadline(timeout.map(|duration| Instant::now() + duration));
        Ok(())
    }
}

impl Drop for DtlsIo {
    fn drop(&mut self) {
        self.close();
    }
}

fn drive_dtls(
    transport: Arc<dyn DatagramIo>,
    local_addr: SocketAddr,
    peer: SocketAddr,
    config: Arc<rtci_dtls::config::HandshakeConfig>,
    command_rx: Receiver<DtlsCommand>,
    incoming_tx: Sender<Result<Vec<u8>, String>>,
    handshake_tx: oneshot::Sender<Result<(), String>>,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
) {
    let mut endpoint = Endpoint::new(local_addr, TransportProtocol::UDP, None);
    let mut handshake_tx = Some(handshake_tx);
    let now = Instant::now();
    if let Err(error) = endpoint.connect(now, peer, config, None) {
        let message = error.to_string();
        if let Some(sender) = handshake_tx.take() {
            let _ = sender.send(Err(message.clone()));
        }
        let _ = incoming_tx.send(Err(message));
        return;
    }

    if let Err(error) = flush_transmits(&mut endpoint, &*transport, peer) {
        let message = error.to_string();
        if let Some(sender) = handshake_tx.take() {
            let _ = sender.send(Err(message.clone()));
        }
        let _ = incoming_tx.send(Err(message));
        return;
    }

    let mut handshake_complete = false;
    let mut handshake_permit = permit;
    let mut buffer = vec![0u8; 2048];

    loop {
        match command_rx.try_recv() {
            Ok(DtlsCommand::Write(data, deadline, result_tx)) => {
                let result = if deadline.is_some_and(|end| Instant::now() >= end) {
                    Err(io::Error::new(io::ErrorKind::TimedOut, "DTLS write timeout"))
                } else {
                    endpoint.write(Instant::now(), peer, &data)
                        .map_err(|error| io::Error::new(io::ErrorKind::Other, error.to_string()))
                        .and_then(|_| flush_transmits_until(&mut endpoint, &*transport, peer, deadline))
                };
                match result {
                    Ok(()) => {
                        let _ = result_tx.send(Ok(()));
                    }
                    Err(error) => {
                        let message = error.to_string();
                        let _ = result_tx.send(Err(message.clone()));
                        if !handshake_complete {
                            if let Some(sender) = handshake_tx.take() {
                                let _ = sender.send(Err(message.clone()));
                            }
                        }
                        let _ = incoming_tx.send(Err(message));
                        break;
                    }
                }
            }
            Ok(DtlsCommand::Close) => {
                let _ = endpoint.stop(Instant::now(), peer);
                flush_transmits(&mut endpoint, &*transport, peer);
                break;
            }
            Err(mpsc::TryRecvError::Disconnected) => break,
            Err(mpsc::TryRecvError::Empty) => {}
        }

        match transport.recv_from(&mut buffer, RECEIVE_POLL) {
            Ok((size, source)) if source == peer => {
                let events = endpoint.read(
                    Instant::now(),
                    peer,
                    None,
                    BytesMut::from(&buffer[..size]),
                );
                match events {
                    Ok(events) => {
                        for event in events {
                            match event {
                                EndpointEvent::HandshakeComplete => {
                                    handshake_complete = true;
                                    drop(handshake_permit.take());
                                    if let Some(sender) = handshake_tx.take() {
                                        let _ = sender.send(Ok(()));
                                    }
                                }
                                EndpointEvent::ApplicationData(data) => {
                                    let _ = incoming_tx.send(Ok(data.to_vec()));
                                }
                                EndpointEvent::PeerClosed => {
                                    let _ = incoming_tx.send(Err("DTLS peer closed".to_owned()));
                                    flush_transmits(&mut endpoint, &*transport, peer);
                                    return;
                                }
                                EndpointEvent::EarlyData(_) | EndpointEvent::PeerAuthenticated => {}
                                _ => {}
                            }
                        }
                    }
                    Err(error) if endpoint.is_connection_failed(&peer) => {
                        let message = error.to_string();
                        if let Some(sender) = handshake_tx.take() {
                            let _ = sender.send(Err(message.clone()));
                        }
                        let _ = incoming_tx.send(Err(message));
                        break;
                    }
                    Err(_) => {}
                }
            }
            Ok((_size, _source)) => {}
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
            Err(error) => {
                let message = error.to_string();
                if let Some(sender) = handshake_tx.take() {
                    let _ = sender.send(Err(message.clone()));
                }
                let _ = incoming_tx.send(Err(message));
                break;
            }
        }

        if let Some(deadline) = endpoint.poll_timeout(&peer) {
            if Instant::now() >= deadline {
                if let Err(error) = endpoint.handle_timeout(peer, Instant::now()) {
                    let message = error.to_string();
                    if let Some(sender) = handshake_tx.take() {
                        let _ = sender.send(Err(message.clone()));
                    }
                    let _ = incoming_tx.send(Err(message));
                    break;
                }
            }
        }

        if endpoint.is_connection_failed(&peer) {
            let message = "DTLS association failed".to_owned();
            if let Some(sender) = handshake_tx.take() {
                let _ = sender.send(Err(message.clone()));
            }
            let _ = incoming_tx.send(Err(message));
            break;
        }

        if let Err(error) = flush_transmits(&mut endpoint, &*transport, peer) {
            let message = error.to_string();
            if let Some(sender) = handshake_tx.take() {
                let _ = sender.send(Err(message.clone()));
            }
            let _ = incoming_tx.send(Err(message));
            break;
        }
    }

    if !handshake_complete {
        if let Some(sender) = handshake_tx.take() {
            let _ = sender.send(Err("DTLS connection closed before handshake completed".to_owned()));
        }
    }
}

fn flush_transmits(
    endpoint: &mut Endpoint,
    transport: &dyn DatagramIo,
    peer: SocketAddr,
) -> io::Result<()> {
    flush_transmits_until(endpoint, transport, peer, None)
}

fn flush_transmits_until(
    endpoint: &mut Endpoint,
    transport: &dyn DatagramIo,
    peer: SocketAddr,
    deadline: Option<Instant>,
) -> io::Result<()> {
    while let Some(message) = endpoint.poll_transmit() {
        if deadline.is_some_and(|end| Instant::now() >= end) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "DTLS write timeout"));
        }
        transport.send_to_until(&message.message, peer, deadline)?;
    }
    Ok(())
}

fn turn_io_error(error: TurnError) -> io::Error {
    let kind = match &error {
        TurnError::ReadTimeout => io::ErrorKind::TimedOut,
        TurnError::Closed => io::ErrorKind::BrokenPipe,
        TurnError::Io(inner) => inner.kind(),
        _ => io::ErrorKind::InvalidData,
    };
    io::Error::new(kind, error.to_string())
}
