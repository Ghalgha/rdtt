use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use rtci_dtls::endpoint::{Endpoint, EndpointEvent};
use rtci_shared::TransportProtocol;

use crate::server_connections::{BidirectionalConnection, PacketConnection};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);
const RECEIVE_POLL: Duration = Duration::from_millis(50);

enum Command {
    Write(Vec<u8>, Sender<io::Result<()>>),
    Close,
}

pub struct ServerDtlsConnection {
    commands: Sender<Command>,
    incoming: Mutex<Receiver<io::Result<Vec<u8>>>>,
    pending: Mutex<VecDeque<u8>>,
    read_deadline: Mutex<Option<Instant>>,
    write_deadline: Mutex<Option<Instant>>,
    closed: AtomicBool,
    thread: Mutex<Option<JoinHandle<()>>>,
    local: SocketAddr,
    remote: SocketAddr,
}

impl ServerDtlsConnection {
    pub fn accept(
        packet_connection: Arc<crate::server_listener::WrappedPacketConnection>,
        config: Arc<rtci_dtls::config::HandshakeConfig>,
    ) -> Result<Arc<Self>, String> {
        let local = packet_connection.local_addr().map_err(|error| error.to_string())?;
        let remote = packet_connection.remote_addr();
        let (commands, command_rx) = mpsc::channel();
        let (incoming_tx, incoming) = mpsc::channel();
        let (handshake_tx, handshake_rx) = mpsc::channel();

        let driver_connection = Arc::clone(&packet_connection);
        let driver = thread::Builder::new()
            .name("server-dtls".to_owned())
            .spawn(move || {
                drive_server_dtls(
                    driver_connection,
                    local,
                    remote,
                    config,
                    command_rx,
                    incoming_tx,
                    handshake_tx,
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
            local,
            remote,
        });

        match handshake_rx.recv_timeout(HANDSHAKE_TIMEOUT + Duration::from_secs(1)) {
            Ok(Ok(())) => Ok(connection),
            Ok(Err(error)) => {
                connection.close();
                Err(error)
            }
            Err(RecvTimeoutError::Timeout) => {
                connection.close();
                Err("DTLS handshake timeout".to_owned())
            }
            Err(RecvTimeoutError::Disconnected) => {
                connection.close();
                Err("DTLS driver stopped during handshake".to_owned())
            }
        }
    }

    fn read_stream(&self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }

        let mut pending = self.pending.lock().unwrap_or_else(|error| error.into_inner());
        if pending.is_empty() {
            let incoming = self.incoming.lock().unwrap_or_else(|error| error.into_inner());
            let data = loop {
                let deadline = *self.read_deadline.lock().unwrap_or_else(|error| error.into_inner());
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
                    Ok(result) => break result?,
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
            pending.extend(data);
        }

        let count = buffer.len().min(pending.len());
        for slot in &mut buffer[..count] {
            *slot = pending.pop_front().unwrap();
        }
        Ok(count)
    }

    fn write_stream(&self, buffer: &[u8]) -> io::Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "DTLS connection closed"));
        }
        let deadline = *self.write_deadline.lock().unwrap_or_else(|error| error.into_inner());
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "DTLS write timeout"));
        }
        let (result_tx, result_rx) = mpsc::channel();
        self.commands
            .send(Command::Write(buffer.to_vec(), result_tx))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "DTLS driver stopped"))?;
        match deadline {
            Some(deadline) => result_rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .map_err(|error| match error {
                    RecvTimeoutError::Timeout => io::Error::new(io::ErrorKind::TimedOut, "DTLS write timeout"),
                    RecvTimeoutError::Disconnected => io::Error::new(io::ErrorKind::BrokenPipe, "DTLS driver stopped"),
                })??,
            None => result_rx.recv()
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "DTLS driver stopped"))??,
        }
        Ok(buffer.len())
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = self.commands.send(Command::Close);
        }
        if let Some(thread) = self.thread.lock().unwrap_or_else(|error| error.into_inner()).take() {
            let _ = thread.join();
        }
    }
}

impl BidirectionalConnection for ServerDtlsConnection {
    fn read_packet_stream(&self, buffer: &mut [u8]) -> io::Result<usize> {
        self.read_stream(buffer)
    }

    fn write_packet_stream(&self, buffer: &[u8]) -> io::Result<usize> {
        self.write_stream(buffer)
    }

    fn set_read_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        *self.read_deadline.lock().unwrap_or_else(|error| error.into_inner()) = deadline;
        Ok(())
    }

    fn set_write_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        *self.write_deadline.lock().unwrap_or_else(|error| error.into_inner()) = deadline;
        Ok(())
    }

    fn close_connection(&self) {
        self.close();
    }

    fn local_addr_string(&self) -> io::Result<String> {
        Ok(self.local.to_string())
    }

    fn remote_addr_string(&self) -> String {
        self.remote.to_string()
    }
}

impl crate::credential_connections::CredentialConnection for ServerDtlsConnection {
    fn close(&self) {
        ServerDtlsConnection::close(self);
    }
}

impl Drop for ServerDtlsConnection {
    fn drop(&mut self) {
        self.close();
    }
}

fn drive_server_dtls(
    packet_connection: Arc<crate::server_listener::WrappedPacketConnection>,
    local: SocketAddr,
    remote: SocketAddr,
    config: Arc<rtci_dtls::config::HandshakeConfig>,
    command_rx: Receiver<Command>,
    incoming_tx: Sender<io::Result<Vec<u8>>>,
    handshake_tx: Sender<Result<(), String>>,
) {
    let mut endpoint = Endpoint::new(local, TransportProtocol::UDP, Some(config));
    let handshake_deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let mut handshake_complete = false;
    let mut buffer = vec![0u8; 8192];

    loop {
        match command_rx.try_recv() {
            Ok(Command::Write(data, result_tx)) => {
                let result = endpoint.write(Instant::now(), remote, &data)
                    .map_err(|error| io::Error::other(error.to_string()))
                    .and_then(|_| flush_transmits(&mut endpoint, &*packet_connection, remote));
                let _ = result_tx.send(result);
            }
            Ok(Command::Close) => {
                let _ = endpoint.stop(Instant::now(), remote);
                let _ = flush_transmits(&mut endpoint, &*packet_connection, remote);
                break;
            }
            Err(mpsc::TryRecvError::Disconnected) => break,
            Err(mpsc::TryRecvError::Empty) => {}
        }

        if !handshake_complete && Instant::now() >= handshake_deadline {
            let _ = handshake_tx.send(Err("DTLS handshake timeout".to_owned()));
            let _ = incoming_tx.send(Err(io::Error::new(io::ErrorKind::TimedOut, "DTLS handshake timeout")));
            break;
        }

        let _ = packet_connection.set_read_deadline(Some(RECEIVE_POLL));
        match packet_connection.read_from(&mut buffer) {
            Ok((size, source)) if source == remote => {
                match endpoint.read(Instant::now(), remote, None, BytesMut::from(&buffer[..size])) {
                    Ok(events) => {
                        for event in events {
                            match event {
                                EndpointEvent::HandshakeComplete => {
                                    if !handshake_complete {
                                        handshake_complete = true;
                                        let _ = handshake_tx.send(Ok(()));
                                    }
                                }
                                EndpointEvent::ApplicationData(data) => {
                                    if incoming_tx.send(Ok(data.to_vec())).is_err() {
                                        return;
                                    }
                                }
                                EndpointEvent::PeerClosed => {
                                    let _ = incoming_tx.send(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "DTLS peer closed",
                                    )));
                                    let _ = flush_transmits(&mut endpoint, &*packet_connection, remote);
                                    return;
                                }
                                EndpointEvent::EarlyData(_) | EndpointEvent::PeerAuthenticated => {}
                                _ => {}
                            }
                        }
                    }
                    Err(error) if endpoint.is_connection_failed(&remote) => {
                        let message = error.to_string();
                        if !handshake_complete {
                            let _ = handshake_tx.send(Err(message.clone()));
                        }
                        let _ = incoming_tx.send(Err(io::Error::new(io::ErrorKind::ConnectionAborted, message)));
                        break;
                    }
                    Err(_) => {}
                }
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
            Err(error) => {
                let message = error.to_string();
                if !handshake_complete {
                    let _ = handshake_tx.send(Err(message.clone()));
                }
                let _ = incoming_tx.send(Err(io::Error::new(error.kind(), message)));
                break;
            }
        }

        if let Some(deadline) = endpoint.poll_timeout(&remote) {
            if Instant::now() >= deadline {
                if let Err(error) = endpoint.handle_timeout(remote, Instant::now()) {
                    let message = error.to_string();
                    if !handshake_complete {
                        let _ = handshake_tx.send(Err(message.clone()));
                    }
                    let _ = incoming_tx.send(Err(io::Error::new(io::ErrorKind::ConnectionAborted, message)));
                    break;
                }
            }
        }

        if endpoint.is_connection_failed(&remote) {
            let message = "DTLS association failed".to_owned();
            if !handshake_complete {
                let _ = handshake_tx.send(Err(message.clone()));
            }
            let _ = incoming_tx.send(Err(io::Error::new(io::ErrorKind::ConnectionAborted, message)));
            break;
        }

        if let Err(error) = flush_transmits(&mut endpoint, &*packet_connection, remote) {
            let message = error.to_string();
            if !handshake_complete {
                let _ = handshake_tx.send(Err(message.clone()));
            }
            let _ = incoming_tx.send(Err(error));
            break;
        }
    }

    if !handshake_complete {
        let _ = handshake_tx.send(Err("DTLS connection closed before handshake completed".to_owned()));
    }
}

fn flush_transmits(
    endpoint: &mut Endpoint,
    packet_connection: &dyn PacketConnection,
    remote: SocketAddr,
) -> io::Result<()> {
    while let Some(message) = endpoint.poll_transmit() {
        packet_connection.write_to(&message.message, remote)?;
    }
    Ok(())
}
