use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use crate::creds_teams_store::TurnCredentials;
use crate::obfs::{self, ObfsConfig, ReplayWindow};
use crate::rtp_streams::{ObfsState, obfs_has_extension, obfs_peer_accepts_dual};
use crate::turn_client::{TurnClient, TurnError, TurnRelay};
use crate::turn_endpoint::{
    connect_turn_client_for_peer_with_timeout, TurnParams, TURN_DIAL_TIMEOUT,
};

#[derive(Debug)]
pub enum TurnSessionError {
    Credentials(String),
    Turn(TurnError),
    Task(String),
}

impl std::fmt::Display for TurnSessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Credentials(error) => write!(f, "TURN credentials: {error}"),
            Self::Turn(error) => write!(f, "TURN session: {error}"),
            Self::Task(error) => write!(f, "TURN session task: {error}"),
        }
    }
}

impl std::error::Error for TurnSessionError {}

pub struct TurnSession {
    client: Arc<TurnClient>,
    relay: Arc<TurnRelay>,
}


pub struct TurnObfsConn {
    relay: Arc<TurnRelay>,
    peer: SocketAddr,
    key: Vec<u8>,
    config: ObfsConfig,
    write_state: Mutex<ObfsState>,
    replay: ReplayWindow,
}

impl TurnObfsConn {
    pub fn local_addr(&self) -> SocketAddr {
        self.relay.local_addr()
    }

    pub fn remote_addr(&self) -> SocketAddr {
        self.peer
    }

    pub fn set_deadline(&self, deadline: Option<Instant>) {
        self.relay.set_read_deadline(deadline);
    }

    pub fn set_read_deadline(&self, deadline: Option<Instant>) {
        self.relay.set_read_deadline(deadline);
    }

    pub fn set_write_deadline(&self, deadline: Option<Instant>) {
        self.relay.set_write_deadline(deadline);
    }
}

impl TurnObfsConn {
    pub fn read_packet(&self, buffer: &mut [u8], timeout: Option<Duration>) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut wire = vec![0u8; buffer.len() + 128];
        loop {
            let (size, _) = self.relay.read_from(&mut wire, timeout).map_err(turn_io_error)?;
            let packet = &wire[..size];
            if !obfs::is_rtp_packet(packet) {
                continue;
            }
            let plaintext_size = match obfs::unwrap_packet(&self.key, packet, buffer) {
                Ok(size) => size,
                Err(_) => continue,
            };
            if !self.replay.accept(&self.key, packet) {
                continue;
            }
            if obfs_has_extension(packet) {
                let mut state = self.write_state.lock().unwrap_or_else(|e| e.into_inner());
                state.enable_extension();
                if self.config.unified
                    && obfs_peer_accepts_dual(packet)
                    && state.enable_dual(&self.key, self.config.ssrc)
                {
                    eprintln!("[ПРЯМОЙ] RTP: голос и видео идут отдельными потоками");
                }
            }
            return Ok(plaintext_size);
        }
    }

    pub fn write_packet(&self, buffer: &[u8]) -> io::Result<usize> {
        let wrapped = {
            let mut state = self.write_state.lock().unwrap_or_else(|e| e.into_inner());
            obfs::wrap_packet(&self.key, buffer, &self.config, &mut state)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
        };
        self.relay.write_to(&wrapped, self.peer).map_err(turn_io_error)?;
        Ok(buffer.len())
    }
}

impl Read for TurnObfsConn {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.read_packet(buffer, None)
    }
}

impl crate::protocol::ProtocolConn for TurnObfsConn {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.set_read_deadline(timeout.map(|duration| Instant::now() + duration));
        Ok(())
    }
}

impl Write for TurnObfsConn {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.write_packet(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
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


impl TurnSession {
    pub async fn connect<F, Fut>(
        cancellation: &CancellationToken,
        params: TurnParams,
        stream_id: i64,
        link: &str,
        session_index: isize,
        peer: SocketAddr,
        allocate_gate: Option<Arc<tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Instant>>>>,
        fetch_credentials: F,
    ) -> Result<Self, TurnSessionError>
    where
        F: FnOnce(String, i64) -> Fut,
        Fut: std::future::Future<Output = Result<TurnCredentials, String>>,
    {
        let credentials = crate::credentials::get_or_refresh_credentials(
            cancellation,
            stream_id,
            link,
            fetch_credentials,
        )
        .await
        .map_err(TurnSessionError::Credentials)?;

        if cancellation.is_cancelled() {
            return Err(TurnSessionError::Credentials(
                "credential request cancelled".to_owned(),
            ));
        }

        let connect_cancellation = cancellation.clone();
        let client = tokio::task::spawn_blocking(move || {
            connect_turn_client_for_peer_with_timeout(
                &params,
                &credentials,
                session_index,
                peer,
                &connect_cancellation,
                TURN_DIAL_TIMEOUT,
            )
        })
        .await
        .map_err(|error| TurnSessionError::Task(error.to_string()))?
        .map_err(TurnSessionError::Turn)?;

        if let Some(gate) = allocate_gate {
            let mut gate = gate.lock().await;
            tokio::select! {
                _ = cancellation.cancelled() => {
                    client.close();
                    return Err(TurnSessionError::Credentials(
                        "credential request cancelled".to_owned(),
                    ));
                }
                _ = gate.recv() => {}
            }
        }

        if cancellation.is_cancelled() {
            client.close();
            return Err(TurnSessionError::Credentials(
                "credential request cancelled".to_owned(),
            ));
        }

        let allocation_client = Arc::clone(&client);
        let allocation = tokio::task::spawn_blocking(move || allocation_client.allocate_udp()).await;
        let relay = match allocation {
            Ok(Ok(relay)) => relay,
            Ok(Err(error)) => {
                if crate::credentials::is_auth_error(&error.to_string()) {
                    crate::credentials::handle_auth_error(stream_id);
                }
                let message = error.to_string();
                client.close();
                if message.to_ascii_lowercase().contains("quota") || message.contains("486") {
                    return Err(TurnSessionError::Turn(error));
                }
                return Err(TurnSessionError::Task(format!("TURN Allocate: {message}")));
            }
            Err(error) => {
                client.close();
                return Err(TurnSessionError::Task(error.to_string()));
            }
        };

        crate::credentials::reset_error_count(stream_id);

        Ok(Self {
            client,
            relay: Arc::new(relay),
        })
    }

    pub fn client(&self) -> &Arc<TurnClient> {
        &self.client
    }

    pub fn relay(&self) -> &TurnRelay {
        &self.relay
    }

    pub fn relay_arc(&self) -> Arc<TurnRelay> {
        Arc::clone(&self.relay)
    }

    pub fn obfs_direct_conn(
        &self,
        key: Vec<u8>,
        mode: &str,
        peer: SocketAddr,
    ) -> Result<TurnObfsConn, String> {
        if key.len() != crate::WRAP_KEY_LEN {
            return Err(format!("obfs: key must be {} bytes", crate::WRAP_KEY_LEN));
        }
        let config = obfs::new_obfs_config(mode)?;
        let mut write_state = ObfsState::new().map_err(|error| error.to_string())?;
        write_state.offer_extension();
        Ok(TurnObfsConn {
            relay: Arc::clone(&self.relay),
            peer,
            key,
            config,
            write_state: Mutex::new(write_state),
            replay: ReplayWindow::default(),
        })
    }

    pub fn start_binding_keepalive(
        &self,
        cancellation: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let client = Arc::clone(&self.client);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(10));
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = cancellation.cancelled() => return,
                    _ = ticker.tick() => {
                        let keepalive_client = Arc::clone(&client);
                        let _ = tokio::task::spawn_blocking(move || keepalive_client.send_binding_request()).await;
                    }
                }
            }
        })
    }

    pub fn close(&self) -> Result<(), TurnError> {
        let relay_result = self.relay.close();
        self.client.close();
        relay_result
    }
}
