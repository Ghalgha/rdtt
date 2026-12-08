use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use rtci_crypto::{RTCCryptoProvider, default_provider};
use rtci_dtls::cipher_suite::CipherSuiteId;
use rtci_dtls::config::{ConfigBuilder, DtlsVersion, ExtendedMasterSecretType, HandshakeConfig};
use rtci_dtls::crypto::Certificate;
use rtci_dtls::endpoint::{Endpoint, EndpointEvent};
use rtci_shared::TransportProtocol;

use crate::server_connections::{BidirectionalConnection, PacketConnection};
use crate::server_listener::WrappedPacketConnection;

const RECEIVE_POLL: Duration = Duration::from_millis(50);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

pub fn new_server_dtls_config() -> Result<Arc<HandshakeConfig>, String> {
    let provider: Arc<dyn RTCCryptoProvider> =
        default_provider().map_err(|error| error.to_string())?;
    let certificate = Certificate::generate_self_signed(
        Vec::<String>::new(),
        provider.crypto(),
    )
    .map_err(|error| error.to_string())?;

    let config = ConfigBuilder::default()
        .with_crypto_provider(provider)
        .with_certificates(vec![certificate])
        .with_cipher_suites(vec![
            CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256,
        ])
        .with_extended_master_secret(ExtendedMasterSecretType::Require)
        .with_connection_id(Some(8))
        .with_mtu(1100)
        .with_protocol_versions(DtlsVersion::Dtls1_2, DtlsVersion::Dtls1_2)
        .build(false, None)
        .map_err(|error| error.to_string())?;
    Ok(Arc::new(config))
}

enum ServerDtlsCommand {
    Write(Vec<u8>),
    Close,
}

pub struct ServerDtlsConnection {
    commands: Sender<ServerDtlsCommand>,
    incoming: Mutex<Receiver<Result<Vec<u8>, String>>>,
    pending: Mutex<VecDeque<u8>>,
    read_deadline: Mutex<Option<Instant>>,
    write_deadline: Mutex<Option<Instant>>,
    closed: AtomicBool,
    thread: Mutex<Option<JoinHandle<()>>>,
    packet_connection: Arc<WrappedPacketConnection>,
}

impl ServerDtlsConnection {
    pub fn accept(
        packet_connection: Arc<WrappedPacketConnection>,
        config: Arc<HandshakeConfig>,
    ) -> Result<Arc<Self>, String> {
        let local = packet_connection.local_addr()
            .map_err(|error| error.to_string())?;
        let remote = packet_connection.remote_addr();
        let (commands, command_rx) = mpsc::channel();
        let (incoming_tx, incoming) = mpsc::channel();
        let (handshake_tx, handshake_rx) = mpsc::channel();

        let driver_connection = Arc::clone(&packet_connection);
        let thread = thread::Builder::new()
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
            thread: Mutex::new(Some(thread)),
            packet_connection,
        });

        match handshake_rx.recv_timeout(HANDSHAKE_TIMEOUT) {
            Ok(Ok(())) => Ok(connection),
            Ok(Err(error)) => {
                connection.close_connection();
                Err(error)
            }
            Err(RecvTimeoutError::Timeout) => {
                connection.close_connection();
                Err("DTLS handshake timeout".to_owned())
            }
            Err(RecvTimeoutError::Disconnected) => {
                connection.close_connection();
                Err("DTLS driver stopped during handshake".to_owned())
            }
        }
    }

    fn read_timeout(&self) -> Duration {
        match *self.read_deadline.lock().unwrap_or_else(|error| error.into_inner()) {
            Some(deadline) => deadline.saturating_duration_since(Instant::now()).min(RECEIVE_POLL),
            None => RECEIVE_POLL,
        }
    }
}

impl BidirectionalConnection for ServerDtlsConnection {
    fn read_packet_stream(&self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut pending = self.pending.lock().unwrap_or_else(|error| error.into_inner());
        if pending.is_empty() {
            let deadline = *self.read_deadline.lock().unwrap_or_else(|error| error.into_inner());
            let mut incoming = self.incoming.lock().unwrap_or_else(|error| error.into_inner());
            let message = loop {
                if deadline.is_some_and(|value| Instant::now() >= value) {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "DTLS read timeout"));
                }
                match incoming.recv_timeout(self.read_timeout()) {
                    Ok(message) => break message,
                    Err(RecvTimeoutError::Timeout) => {
                        if deadline.is_some_and(|value| Instant::now() >= value) {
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

    fn write_packet_stream(&self, buffer: &[u8]) -> io::Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "DTLS connection closed"));
        }
        if self.write_deadline.lock().unwrap_or_else(|error| error.into_inner())
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "DTLS write timeout"));
        }
        self.commands.send(ServerDtlsCommand::Write(buffer.to_vec()))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "DTLS driver stopped"))?;
        Ok(buffer.len())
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
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = self.commands.send(ServerDtlsCommand::Close);
            self.packet_connection.close();
        }
        if let Some(thread) = self.thread.lock().unwrap_or_else(|error| error.into_inner()).take() {
            let _ = thread.join();
        }
    }

    fn local_addr_string(&self) -> io::Result<String> {
        self.packet_connection.local_addr().map(|address| address.to_string())
    }

    fn remote_addr_string(&self) -> String {
        self.packet_connection.remote_addr().to_string()
    }
}

impl crate::credential_connections::CredentialConnection for ServerDtlsConnection {
    fn close(&self) {
        self.close_connection();
    }
}

impl Drop for ServerDtlsConnection {
    fn drop(&mut self) {
        self.close_connection();
    }
}

fn drive_server_dtls(
    packet_connection: Arc<WrappedPacketConnection>,
    local: SocketAddr,
    remote: SocketAddr,
    config: Arc<HandshakeConfig>,
    command_rx: Receiver<ServerDtlsCommand>,
    incoming_tx: Sender<Result<Vec<u8>, String>>,
    handshake_tx: Sender<Result<(), String>>,
) {
    let mut endpoint = Endpoint::new(local, TransportProtocol::UDP, Some(config));
    let mut handshake_tx = Some(handshake_tx);
    let mut handshake_complete = false;
    let mut buffer = vec![0u8; 65535];

    loop {
        match command_rx.try_recv() {
            Ok(ServerDtlsCommand::Write(data)) => {
                if let Err(error) = endpoint.write(Instant::now(), remote, &data) {
                    let message = error.to_string();
                    if let Some(sender) = handshake_tx.take() {
                        let _ = sender.send(Err(message.clone()));
                    }
                    let _ = incoming_tx.send(Err(message));
                    break;
                }
            }
            Ok(ServerDtlsCommand::Close) => {
                let _ = endpoint.stop(Instant::now(), remote);
                flush_server_transmits(&mut endpoint, &*packet_connection, remote);
                break;
            }
            Err(mpsc::TryRecvError::Disconnected) => break,
            Err(mpsc::TryRecvError::Empty) => {}
        }

        let _ = packet_connection.set_read_deadline(Some(RECEIVE_POLL));
        match packet_connection.read_from(&mut buffer) {
            Ok((size, source)) if source == remote => {
                match endpoint.read(Instant::now(), remote, None, BytesMut::from(&buffer[..size])) {
                    Ok(events) => {
                        for event in events {
                            match event {
                                EndpointEvent::HandshakeComplete => {
                                    handshake_complete = true;
                                    if let Some(sender) = handshake_tx.take() {
                                        let _ = sender.send(Ok(()));
                                    }
                                }
                                EndpointEvent::ApplicationData(data) => {
                                    let _ = incoming_tx.send(Ok(data.to_vec()));
                                }
                                EndpointEvent::PeerClosed => {
                                    let _ = incoming_tx.send(Err("DTLS peer closed".to_owned()));
                                    flush_server_transmits(&mut endpoint, &*packet_connection, remote);
                                    return;
                                }
                                EndpointEvent::EarlyData(_) | EndpointEvent::PeerAuthenticated => {}
                                _ => {}
                            }
                        }
                    }
                    Err(error) if endpoint.is_connection_failed(&remote) => {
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
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {}
            Err(error) => {
                let message = error.to_string();
                if let Some(sender) = handshake_tx.take() {
                    let _ = sender.send(Err(message.clone()));
                }
                let _ = incoming_tx.send(Err(message));
                break;
            }
        }

        if let Some(deadline) = endpoint.poll_timeout(&remote) {
            if Instant::now() >= deadline {
                if let Err(error) = endpoint.handle_timeout(remote, Instant::now()) {
                    let message = error.to_string();
                    if let Some(sender) = handshake_tx.take() {
                        let _ = sender.send(Err(message.clone()));
                    }
                    let _ = incoming_tx.send(Err(message));
                    break;
                }
            }
        }

        if endpoint.is_connection_failed(&remote) {
            let message = "DTLS association failed".to_owned();
            if let Some(sender) = handshake_tx.take() {
                let _ = sender.send(Err(message.clone()));
            }
            let _ = incoming_tx.send(Err(message));
            break;
        }

        if let Err(error) = flush_server_transmits(&mut endpoint, &*packet_connection, remote) {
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

fn flush_server_transmits(
    endpoint: &mut Endpoint,
    packet_connection: &dyn PacketConnection,
    remote: SocketAddr,
) -> io::Result<()> {
    while let Some(message) = endpoint.poll_transmit() {
        let sent = packet_connection.write_to(&message.message, remote)?;
        if sent != message.message.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short DTLS datagram write"));
        }
    }
    Ok(())
}
