use std::io::{self, Read, Write};
use std::sync::atomic::Ordering;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::{Rng, RngCore};
use tokio::sync::mpsc as async_mpsc;
use tokio_util::sync::CancellationToken;

use crate::credentials;
use crate::dispatcher::Dispatcher;
use crate::dtls_transport::{DatagramIo, DtlsIo, RawTurnDatagram};
use crate::flow_pin::WorkerSlot;
use crate::liveness::{LivenessPlanner, SessionLiveness, LOW_POWER_MODE, SERVER_ANSWERS_KEEPALIVE, LIVENESS_TICK};
use crate::protocol::{self, ProtocolConn};
use crate::stats::Stats;
use crate::turn_endpoint::TurnParams;
use crate::turn_session::{TurnObfsConn, TurnSession};

const WORKER_SEND_BUFFER: usize = 128;
const WORKER_PRIORITY_BUFFER: usize = 32;
const SESSION_READ_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const SESSION_WRITE_TIMEOUT: Duration = Duration::from_secs(3);

trait SessionIo: Send + Sync {
    fn read_packet(&self, buffer: &mut [u8]) -> io::Result<usize>;
    fn write_packet(&self, buffer: &[u8]) -> io::Result<usize>;
    fn set_read_deadline(&self, deadline: Option<Instant>);
    fn set_write_deadline(&self, deadline: Option<Instant>);
    fn close(&self);
}

impl SessionIo for TurnObfsConn {
    fn read_packet(&self, buffer: &mut [u8]) -> io::Result<usize> {
        TurnObfsConn::read_packet(self, buffer, None)
    }

    fn write_packet(&self, buffer: &[u8]) -> io::Result<usize> {
        TurnObfsConn::write_packet(self, buffer)
    }

    fn set_read_deadline(&self, deadline: Option<Instant>) {
        TurnObfsConn::set_read_deadline(self, deadline);
    }

    fn set_write_deadline(&self, deadline: Option<Instant>) {
        TurnObfsConn::set_write_deadline(self, deadline);
    }

    fn close(&self) {}
}

impl SessionIo for DtlsIo {
    fn read_packet(&self, buffer: &mut [u8]) -> io::Result<usize> {
        DtlsIo::read_packet(self, buffer)
    }

    fn write_packet(&self, buffer: &[u8]) -> io::Result<usize> {
        DtlsIo::write_packet(self, buffer)
    }

    fn set_read_deadline(&self, deadline: Option<Instant>) {
        DtlsIo::set_read_deadline(self, deadline);
    }

    fn set_write_deadline(&self, deadline: Option<Instant>) {
        DtlsIo::set_write_deadline(self, deadline);
    }

    fn close(&self) {
        DtlsIo::close(self);
    }
}

struct SessionCleanup {
    cancellation: CancellationToken,
    connection: Arc<dyn SessionIo>,
    binding_keepalive: tokio::task::JoinHandle<()>,
    turn_session: TurnSession,
    dispatcher: Arc<Dispatcher>,
    slot: Option<Arc<WorkerSlot>>,
    stats: Arc<Stats>,
    counted: bool,
}

impl Drop for SessionCleanup {
    fn drop(&mut self) {
        self.cancellation.cancel();
        self.connection.set_read_deadline(Some(Instant::now()));
        self.connection.close();
        self.binding_keepalive.abort();
        let _ = self.turn_session.close();
        if let Some(slot) = self.slot.as_ref() {
            self.dispatcher.unregister(slot);
        }
        if self.counted {
            self.stats.active_connections.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

struct ProtocolAdapter {
    inner: Arc<dyn SessionIo>,
}

impl Read for ProtocolAdapter {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.inner.read_packet(buffer)
    }
}

impl Write for ProtocolAdapter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.inner.write_packet(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ProtocolConn for ProtocolAdapter {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_deadline(timeout.map(|duration| Instant::now() + duration));
        Ok(())
    }
}

fn unix_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn report_session_error(sender: &mpsc::SyncSender<String>, cancellation: &CancellationToken, error: impl ToString) {
    let _ = sender.try_send(error.to_string());
    cancellation.cancel();
}

pub async fn run_session<F, Fut>(
    cancellation: &CancellationToken,
    params: TurnParams,
    stream_id: i64,
    link: &str,
    session_id: usize,
    peer: std::net::SocketAddr,
    dispatcher: Arc<Dispatcher>,
    local_port: &str,
    get_config: bool,
    config_channel: Option<async_mpsc::Sender<Vec<u8>>>,
    device_id: &str,
    password: &str,
    stats: Arc<Stats>,
    allocate_gate: Option<Arc<tokio::sync::Mutex<async_mpsc::Receiver<Instant>>>>,
    fetch_credentials: F,
) -> Result<bool, String>
where
    F: FnOnce(String, i64) -> Fut + Send,
    Fut: std::future::Future<Output = Result<crate::creds_teams_store::TurnCredentials, String>> + Send,
{
    let session_cancel = cancellation.child_token();
    let turn_session = TurnSession::connect(
        &session_cancel,
        params.clone(),
        stream_id,
        link,
        session_id as isize,
        peer,
        allocate_gate,
        fetch_credentials,
    )
    .await
    .map_err(|error| error.to_string())?;

    let binding_keepalive = turn_session.start_binding_keepalive(session_cancel.clone());
    let use_wrap = params.wrap_key.len() == crate::WRAP_KEY_LEN;
    let direct_mode = use_wrap && (params.no_dtls || params.raw_mode);

    let active_conn: Arc<dyn SessionIo> = if direct_mode {
        match turn_session.obfs_direct_conn(params.wrap_key.clone(), &params.obfs_mode, peer) {
            Ok(connection) => Arc::new(connection),
            Err(error) => {
                session_cancel.cancel();
                binding_keepalive.abort();
                let _ = turn_session.close();
                return Err(error);
            }
        }
    } else {
        let transport: Arc<dyn DatagramIo> = if use_wrap {
            match turn_session.obfs_direct_conn(params.wrap_key.clone(), &params.obfs_mode, peer) {
                Ok(connection) => Arc::new(connection),
                Err(error) => {
                    session_cancel.cancel();
                    binding_keepalive.abort();
                    let _ = turn_session.close();
                    return Err(error);
                }
            }
        } else {
            Arc::new(RawTurnDatagram::new(turn_session.relay_arc()))
        };
        match DtlsIo::connect(
            transport,
            turn_session.relay().local_addr(),
            peer,
            &session_cancel,
        )
        .await {
            Ok(connection) => connection,
            Err(error) => {
                session_cancel.cancel();
                binding_keepalive.abort();
                let _ = turn_session.close();
                return Err(error);
            }
        }
    };

    let mut cleanup = SessionCleanup {
        cancellation: session_cancel.clone(),
        connection: Arc::clone(&active_conn),
        binding_keepalive,
        turn_session,
        dispatcher: Arc::clone(&dispatcher),
        slot: None,
        stats: Arc::clone(&stats),
        counted: false,
    };

    stats.active_connections.fetch_add(1, Ordering::SeqCst);
    cleanup.counted = true;

    let mut config_delivered = false;
    let mut protocol_conn = ProtocolAdapter {
        inner: Arc::clone(&active_conn),
    };

    if get_config && config_channel.is_some() {
        if params.raw_mode {
            match protocol::request_raw_config(&mut protocol_conn, device_id, password) {
                Ok((ip, dns, mtu)) if !ip.is_empty() => {
                    let mut config = b"RAWCONF:".to_vec();
                    config.extend_from_slice(&ip);
                    config.push(b'|');
                    config.extend_from_slice(&dns);
                    config.push(b'|');
                    config.extend_from_slice(mtu.to_string().as_bytes());
                    let _ = config_channel.as_ref().unwrap().try_send(config);
                    config_delivered = true;
                }
                Ok(_) => {}
                Err(error) if error.contains("FATAL_AUTH") => {
                    return Err(error);
                }
                Err(error) => {
                    eprintln!("[ВОРКЕР #{session_id}] Ошибка RAW-конфига: {error}");
                }
            }
        } else {
            match protocol::request_config(&mut protocol_conn, local_port, device_id, password) {
                Ok(config) if !config.is_empty() => {
                    let _ = config_channel.as_ref().unwrap().try_send(config);
                    config_delivered = true;
                }
                Ok(_) => {}
                Err(error) if error.contains("FATAL_AUTH") => {
                    return Err(error);
                }
                Err(error) => {
                    eprintln!("[ВОРКЕР #{session_id}] Ошибка конфига: {error}");
                }
            }
        }
    } else if let Err(error) = protocol::send_auth(&mut protocol_conn, device_id, password) {
        eprintln!("[ВОРКЕР #{session_id}] Ошибка авторизации: {error}");
    }

    if crate::vk_account::get_vk_auth_mode() == crate::vk_account::VK_AUTH_MODE_TEAMS {
        crate::creds_teams_store::confirm_teams_stored(credentials::cache_id(stream_id));
    }

    let slot = Arc::new(WorkerSlot::new(
        session_id,
        WORKER_SEND_BUFFER,
        WORKER_PRIORITY_BUFFER,
    ));
    dispatcher.register(Arc::clone(&slot));
    cleanup.slot = Some(Arc::clone(&slot));

    let (session_error_tx, session_error_rx) = mpsc::sync_channel::<String>(1);
    let liveness = Arc::new(SessionLiveness::new_shared(
        unix_millis(),
        &SERVER_ANSWERS_KEEPALIVE,
    ));

    let keepalive_slot = Arc::clone(&slot);
    let keepalive_liveness = Arc::clone(&liveness);
    let keepalive_cancel = session_cancel.clone();
    let keepalive_error = session_error_tx.clone();
    let device_id_bytes = {
        let mut bytes = [0u8; 16];
        let source = device_id.as_bytes();
        let count = source.len().min(bytes.len());
        bytes[..count].copy_from_slice(&source[..count]);
        bytes
    };
    let keepalive_thread = thread::Builder::new()
        .name(format!("session-keepalive-{session_id}"))
        .spawn(move || {
            let mut planner = LivenessPlanner::new_arc(keepalive_liveness, Instant::now());
            while !keepalive_cancel.is_cancelled() {
                thread::sleep(LIVENESS_TICK);
                if keepalive_cancel.is_cancelled() {
                    return;
                }
                let step = planner.step(Instant::now(), unix_millis(), LOW_POWER_MODE.load(Ordering::SeqCst));
                if step.dead {
                    report_session_error(
                        &keepalive_error,
                        &keepalive_cancel,
                        format!("поток не отвечает {} с", step.silent / 1_000),
                    );
                    return;
                }
                if !step.send_keepalive {
                    continue;
                }
                let mut random = [0u8; 1];
                let _ = rand::rngs::OsRng.try_fill_bytes(&mut random);
                let size = 25 + rand::thread_rng().gen_range(0..20);
                let mut packet = vec![0xFF; size];
                packet[1..17].copy_from_slice(&device_id_bytes);
                let _ = keepalive_slot.prio_ch.try_send(packet);
            }
        })
        .map_err(|error| error.to_string())?;

    let writer_conn = Arc::clone(&active_conn);
    let writer_slot = Arc::clone(&slot);
    let writer_cancel = session_cancel.clone();
    let writer_error = session_error_tx.clone();
    let writer_thread = thread::Builder::new()
        .name(format!("session-writer-{session_id}"))
        .spawn(move || {
            while !writer_cancel.is_cancelled() {
                let Some(packet) = writer_slot.recv_timeout_biased(Duration::from_millis(100)) else {
                    continue;
                };
                writer_conn.set_write_deadline(Some(Instant::now() + SESSION_WRITE_TIMEOUT));
                if let Err(error) = writer_conn.write_packet(&packet) {
                    report_session_error(&writer_error, &writer_cancel, format!("transport writer: {error}"));
                    return;
                }
            }
        })
        .map_err(|error| error.to_string())?;

    let reader_conn = Arc::clone(&active_conn);
    let reader_cancel = session_cancel.clone();
    let reader_error = session_error_tx.clone();
    let reader_liveness = Arc::clone(&liveness);
    let return_channel = dispatcher.return_ch.clone();
    let reader_thread = thread::Builder::new()
        .name(format!("session-reader-{session_id}"))
        .spawn(move || {
            let mut buffer = vec![0u8; 2000];
            while !reader_cancel.is_cancelled() {
                reader_conn.set_read_deadline(Some(Instant::now() + SESSION_READ_TIMEOUT));
                let size = match reader_conn.read_packet(&mut buffer) {
                    Ok(size) => size,
                    Err(error) if error.kind() == io::ErrorKind::TimedOut => continue,
                    Err(_error) if reader_cancel.is_cancelled() => return,
                    Err(error) => {
                        report_session_error(&reader_error, &reader_cancel, format!("transport reader: {error}"));
                        return;
                    }
                };
                if size == 1 && buffer[0] == 0xFF {
                    reader_liveness.note_pong(unix_millis());
                    continue;
                }
                reader_liveness.note_rx(unix_millis());
                let mut packet = buffer[..size].to_vec();
                loop {
                    if reader_cancel.is_cancelled() {
                        return;
                    }
                    match return_channel.send_timeout(packet, Duration::from_millis(100)) {
                        Ok(()) => break,
                        Err(crossbeam_channel::SendTimeoutError::Timeout(returned)) => {
                            packet = returned;
                        }
                        Err(crossbeam_channel::SendTimeoutError::Disconnected(_)) => {
                            report_session_error(&reader_error, &reader_cancel, "dispatcher return channel closed");
                            return;
                        }
                    }
                }
            }
        })
        .map_err(|error| error.to_string())?;

    let session_error = loop {
        if let Ok(error) = session_error_rx.try_recv() {
            break Some(error);
        }
        tokio::select! {
            _ = cancellation.cancelled() => {
                session_cancel.cancel();
                break None;
            }
            _ = session_cancel.cancelled() => {
                break session_error_rx.try_recv().ok();
            }
            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
    };

    active_conn.set_read_deadline(Some(Instant::now()));
    if params.raw_mode && cancellation.is_cancelled() {
        active_conn.set_write_deadline(Some(Instant::now() + Duration::from_millis(500)));
        let mut adapter = ProtocolAdapter {
            inner: Arc::clone(&active_conn),
        };
        let _ = adapter.write_all(format!("DISCONNECT_RAW:{device_id}").as_bytes());
    }
    session_cancel.cancel();

    let _ = tokio::task::spawn_blocking(move || {
        let _ = keepalive_thread.join();
        let _ = writer_thread.join();
        let _ = reader_thread.join();
    })
    .await;
    drop(cleanup);

    match session_error {
        Some(error) => Err(error),
        None if cancellation.is_cancelled() => Err("session cancelled".to_owned()),
        None => Ok(config_delivered),
    }
}
