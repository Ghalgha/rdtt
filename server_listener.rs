use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::credential_connections::CredentialConnection;
use crate::server_obfs::{WrapPacketSession, is_wrapped_rtp_packet};
use crate::wrap_key_store::WrapKeyStore;

pub struct WrappedPacketConnection {
    socket: Arc<UdpSocket>,
    session: Mutex<WrapPacketSession>,
    incoming: Mutex<mpsc::Receiver<Vec<u8>>>,
    incoming_tx: mpsc::SyncSender<Vec<u8>>,
    remote: SocketAddr,
    local: SocketAddr,
    read_deadline: Mutex<Option<Instant>>,
    write_deadline: Mutex<Option<Instant>>,
    closed: AtomicBool,
    close_tx: mpsc::Sender<SocketAddr>,
}

impl WrappedPacketConnection {
    fn new(
        socket: Arc<UdpSocket>,
        session: WrapPacketSession,
        incoming: mpsc::Receiver<Vec<u8>>,
        incoming_tx: mpsc::SyncSender<Vec<u8>>,
        close_tx: mpsc::Sender<SocketAddr>,
        remote: SocketAddr,
        local: SocketAddr,
    ) -> Self {
        Self {
            socket,
            session: Mutex::new(session),
            incoming: Mutex::new(incoming),
            incoming_tx,
            remote,
            local,
            read_deadline: Mutex::new(None),
            write_deadline: Mutex::new(None),
            closed: AtomicBool::new(false),
            close_tx,
        }
    }

    pub fn remote_addr(&self) -> SocketAddr {
        self.remote
    }
}

impl crate::server_connections::PacketConnection for WrappedPacketConnection {
    fn read_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "packet connection closed"));
        }
        let deadline = *self.read_deadline.lock().unwrap();
        let timeout = deadline
            .map(|value| value.saturating_duration_since(Instant::now()))
            .unwrap_or(Duration::from_secs(30 * 60));
        match self.incoming.lock().unwrap().recv_timeout(timeout) {
            Ok(packet) => {
                if self.closed.load(Ordering::Acquire) {
                    return Err(io::Error::new(io::ErrorKind::NotConnected, "packet connection closed"));
                }
                if packet.len() > buffer.len() {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "packet buffer too small"));
                }
                buffer[..packet.len()].copy_from_slice(&packet);
                Ok((packet.len(), self.remote))
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                Err(io::Error::new(io::ErrorKind::TimedOut, "packet read deadline"))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(io::Error::new(io::ErrorKind::UnexpectedEof, "packet connection closed"))
            }
        }
    }

    fn write_to(&self, buffer: &[u8], address: SocketAddr) -> io::Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "packet connection closed"));
        }
        if self.write_deadline.lock().unwrap().is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "packet write deadline"));
        }
        let wrapped = self.session.lock().unwrap().write_packet(buffer)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        self.socket.send_to(&wrapped, address).map(|_| buffer.len())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn set_deadline(&self, deadline: Option<Duration>) -> io::Result<()> {
        let deadline = deadline.map(|value| Instant::now() + value);
        *self.read_deadline.lock().unwrap() = deadline;
        *self.write_deadline.lock().unwrap() = deadline;
        Ok(())
    }

    fn set_read_deadline(&self, deadline: Option<Duration>) -> io::Result<()> {
        *self.read_deadline.lock().unwrap() = deadline.map(|value| Instant::now() + value);
        Ok(())
    }

    fn set_write_deadline(&self, deadline: Option<Duration>) -> io::Result<()> {
        *self.write_deadline.lock().unwrap() = deadline.map(|value| Instant::now() + value);
        Ok(())
    }

    fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = self.incoming_tx.try_send(Vec::new());
            let _ = self.close_tx.send(self.remote);
        }
    }
}

impl CredentialConnection for WrappedPacketConnection {
    fn close(&self) {
        <Self as crate::server_connections::PacketConnection>::close(self);
    }
}

pub struct WrappedUdpListener {
    accept_rx: Mutex<mpsc::Receiver<(Arc<WrappedPacketConnection>, SocketAddr)>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    socket: Arc<UdpSocket>,
}

impl WrappedUdpListener {
    pub fn bind(
        name: impl Into<String>,
        address: SocketAddr,
        keys: &'static WrapKeyStore,
    ) -> io::Result<Self> {
        if keys.count() == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "wrap: no active keys"));
        }
        let socket = Arc::new(UdpSocket::bind(address)?);
        {
            let socket_ref = socket2::SockRef::from(&*socket);
            socket_ref.set_recv_buffer_size(8 * 1024 * 1024)?;
            socket_ref.set_send_buffer_size(8 * 1024 * 1024)?;
        }
        socket.set_read_timeout(Some(Duration::from_millis(100)))?;
        let local = socket.local_addr()?;
        let (accept_tx, accept_rx) = mpsc::sync_channel(256);
        let (close_tx, close_rx) = mpsc::channel::<SocketAddr>();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread_socket = Arc::clone(&socket);
        let name = name.into();

        let thread = thread::Builder::new()
            .name(format!("wrapped-udp-{name}"))
            .spawn(move || {
                let mut peers: HashMap<SocketAddr, Arc<WrappedPacketConnection>> = HashMap::new();
                let mut wire = vec![0u8; 2048];
                let mut plain = vec![0u8; 1600];

                while !thread_stop.load(Ordering::Acquire) {
                    while let Ok(remote) = close_rx.try_recv() {
                        peers.remove(&remote);
                    }
                    let (count, remote) = match thread_socket.recv_from(&mut wire) {
                        Ok(value) => value,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock
                            || error.kind() == io::ErrorKind::TimedOut
                            || error.kind() == io::ErrorKind::Interrupted => continue,
                        Err(error) => {
                            eprintln!("[WRAP] UDP receive error on {name}: {error}");
                            break;
                        }
                    };
                    let raw = &wire[..count];

                    if let Some(peer) = peers.get(&remote) {
                        let decoded = peer.session.lock().unwrap().read_packet(
                            keys, raw, &mut plain, &local.to_string(), &remote.to_string(),
                        );
                        match decoded {
                            Ok(size) => {
                                if peer.incoming_tx.try_send(plain[..size].to_vec()).is_err() {
                                    eprintln!("[WRAP] packet queue full for {remote}");
                                }
                            }
                            Err(_) => {}
                        }
                        continue;
                    }

                    let mut session = WrapPacketSession::default();
                    let decoded = session.read_packet(
                        keys, raw, &mut plain, &local.to_string(), &remote.to_string(),
                    );
                    let size = match decoded {
                        Ok(size) => size,
                        Err(_) => {
                            handle_diagnostic_or_auth_failure(&thread_socket, &name, raw, remote);
                            continue;
                        }
                    };
                    if crate::server_netdiag::parse_diag_request(&plain[..size]).is_some() {
                        if let Some(reply) = session.answer_diag_request(
                            &name, raw, &plain[..size], &remote.to_string(),
                        ) {
                            let _ = thread_socket.send_to(&reply, remote);
                        }
                        continue;
                    }

                    let (packet_tx, packet_rx) = mpsc::sync_channel(256);
                    let connection = Arc::new(WrappedPacketConnection::new(
                        Arc::clone(&thread_socket), session, packet_rx, packet_tx.clone(), close_tx.clone(), remote, local,
                    ));
                    if packet_tx.send(plain[..size].to_vec()).is_err() {
                        continue;
                    }
                    if accept_tx.send((Arc::clone(&connection), remote)).is_err() {
                        break;
                    }
                    peers.insert(remote, connection);
                    // The packet sender is retained by the peer entry below.
                    let _ = packet_tx;
                }
            })?;

        Ok(Self {
            accept_rx: Mutex::new(accept_rx),
            stop,
            thread: Some(thread),
            socket,
        })
    }

    pub fn accept(&self) -> io::Result<(Arc<WrappedPacketConnection>, SocketAddr)> {
        loop {
            match self.accept_rx.lock().unwrap().recv_timeout(Duration::from_millis(100)) {
                Ok(connection) => return Ok(connection),
                Err(mpsc::RecvTimeoutError::Timeout) if !self.stop.load(Ordering::Acquire) => continue,
                Err(_) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "wrapped UDP listener closed")),
            }
        }
    }

    pub fn accept_direct_connection(
        &self,
    ) -> io::Result<(Arc<dyn crate::server_connections::BidirectionalConnection>, SocketAddr)> {
        let (packet_connection, remote) = self.accept()?;
        let direct = Arc::new(crate::server_connections::DirectConnection::new(
            packet_connection,
            remote,
        ));
        Ok((direct, remote))
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.socket.set_read_timeout(Some(Duration::from_millis(10)));
    }

    pub fn close(&mut self) {
        self.shutdown();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub struct RawListenerHandle {
    listener: Arc<WrappedUdpListener>,
    cancelled: Arc<AtomicBool>,
    thread: Option<JoinHandle<io::Result<()>>>,
}

impl RawListenerHandle {
    pub fn shutdown(&mut self) -> io::Result<()> {
        self.cancelled.store(true, Ordering::Release);
        self.listener.shutdown();
        if let Some(thread) = self.thread.take() {
            thread.join().map_err(|_| io::Error::other("raw listener thread panicked"))??;
        }
        Ok(())
    }
}

impl Drop for RawListenerHandle {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        self.listener.shutdown();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub fn start_raw_listener(
    address: SocketAddr,
    router: Arc<crate::raw_downlink::RawRouter>,
    dns: String,
) -> io::Result<RawListenerHandle> {
    let listener = Arc::new(WrappedUdpListener::bind(
        "raw",
        address,
        crate::server_runtime::server_wrap_keys(),
    )?);
    let local = listener.local_addr()?;
    crate::server_netdiag::server_diag().set_port("raw", &local.to_string());
    let cancelled = Arc::new(AtomicBool::new(false));
    let thread_listener = Arc::clone(&listener);
    let thread_cancelled = Arc::clone(&cancelled);
    let thread = thread::Builder::new()
        .name("raw-listener".into())
        .spawn(move || serve_raw(thread_listener, router, dns, thread_cancelled))?;
    Ok(RawListenerHandle { listener, cancelled, thread: Some(thread) })
}

pub fn serve_raw(
    listener: Arc<WrappedUdpListener>,
    router: Arc<crate::raw_downlink::RawRouter>,
    dns: String,
    cancelled: Arc<AtomicBool>,
) -> io::Result<()> {
    while !listener.stop.load(Ordering::Acquire) {
        let (connection, remote) = match listener.accept_direct_connection() {
            Ok(value) => value,
            Err(_) if listener.stop.load(Ordering::Acquire) => return Ok(()),
            Err(error) => {
                eprintln!("[RAW] accept {error}");
                continue;
            }
        };
        let router = Arc::clone(&router);
        let dns = dns.clone();
        let cancelled = Arc::clone(&cancelled);
        thread::Builder::new()
            .name(format!("raw-client-{remote}"))
            .spawn(move || {
                crate::raw_connection::handle_conn_raw(
                    Arc::clone(&connection),
                    router,
                    &dns,
                    &cancelled,
                );
                connection.close_connection();
            })?;
    }
    Ok(())
}

pub struct DirectListenerHandle {
    listener: Arc<WrappedUdpListener>,
    thread: Option<JoinHandle<io::Result<()>>>,
}

impl DirectListenerHandle {
    pub fn shutdown(&mut self) -> io::Result<()> {
        self.listener.shutdown();
        if let Some(thread) = self.thread.take() {
            thread.join().map_err(|_| io::Error::other("direct listener thread panicked"))??;
        }
        Ok(())
    }
}

impl Drop for DirectListenerHandle {
    fn drop(&mut self) {
        self.listener.shutdown();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub fn start_direct_listener(
    address: SocketAddr,
    running: Arc<crate::wireguard::RunningWireGuard>,
    dns: String,
    wg_endpoint: SocketAddr,
) -> io::Result<DirectListenerHandle> {
    let listener = Arc::new(WrappedUdpListener::bind(
        "direct",
        address,
        crate::server_runtime::server_wrap_keys(),
    )?);
    let local = listener.local_addr()?;
    crate::server_netdiag::server_diag().set_port("direct", &local.to_string());
    let thread_listener = Arc::clone(&listener);
    let thread = thread::Builder::new()
        .name("direct-listener".into())
        .spawn(move || serve_direct(thread_listener, running, dns, wg_endpoint))?;
    Ok(DirectListenerHandle { listener, thread: Some(thread) })
}

pub fn serve_direct(
    listener: Arc<WrappedUdpListener>,
    running: Arc<crate::wireguard::RunningWireGuard>,
    dns: String,
    wg_endpoint: SocketAddr,
) -> io::Result<()> {
    while !listener.stop.load(Ordering::Acquire) {
        let (connection, remote) = match listener.accept_direct_connection() {
            Ok(value) => value,
            Err(error) if listener.stop.load(Ordering::Acquire) => return Ok(()),
            Err(error) => {
                eprintln!("[DIRECT] accept {error}");
                continue;
            }
        };
        let running = Arc::clone(&running);
        let dns = dns.clone();
        thread::Builder::new()
            .name(format!("direct-client-{remote}"))
            .spawn(move || {
                if let Err(error) = crate::server_connections::handle_direct_connection(
                    Arc::clone(&connection),
                    &running,
                    &dns,
                    wg_endpoint,
                ) {
                    eprintln!("[DIRECT] {remote}: {error}");
                }
                connection.close_connection();
            })?;
    }
    Ok(())
}

impl Drop for WrappedUdpListener {
    fn drop(&mut self) {
        self.close();
    }
}

fn handle_diagnostic_or_auth_failure(
    socket: &UdpSocket,
    listener: &str,
    raw: &[u8],
    remote: SocketAddr,
) {
    match crate::server_netdiag::server_diag().try_diag_key(listener, raw, &remote.to_string()) {
        crate::server_netdiag::DiagProbeResult::Reply(reply) => {
            let _ = socket.send_to(&reply, remote);
        }
        crate::server_netdiag::DiagProbeResult::Consumed => {}
        crate::server_netdiag::DiagProbeResult::NotProbe => {
            if is_wrapped_rtp_packet(raw) {
                crate::server_netdiag::server_diag().note_auth_failure(listener, &remote.to_string());
            }
        }
    }
}
