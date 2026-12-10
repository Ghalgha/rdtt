use crossbeam_channel::{bounded, Receiver, Sender, TrySendError};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, UdpSocket};
#[cfg(unix)]
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::flow_pin::{FlowPinner, WorkerSlot};
use crate::stats::Stats;

const RETURN_CH_BUF: usize = 512;

pub trait PacketConn: Send + Sync {
    fn recv_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
    fn send_to(&self, buffer: &[u8], address: SocketAddr) -> io::Result<usize>;
    #[cfg(unix)]
    fn as_raw_fd(&self) -> RawFd;
}

impl PacketConn for UdpSocket {
    fn recv_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        UdpSocket::recv_from(self, buffer)
    }

    fn send_to(&self, buffer: &[u8], address: SocketAddr) -> io::Result<usize> {
        UdpSocket::send_to(self, buffer, address)
    }

    #[cfg(unix)]
    fn as_raw_fd(&self) -> RawFd {
        AsRawFd::as_raw_fd(self)
    }
}
const MAX_DWELL_MS: i64 = 15;
const PRIO_THRESHOLD: usize = 128;
const READ_BUF_SIZE: usize = 1600;

static PACKET_POOL: OnceLock<Mutex<Vec<Vec<u8>>>> = OnceLock::new();

fn packet_pool() -> &'static Mutex<Vec<Vec<u8>>> {
    PACKET_POOL.get_or_init(|| Mutex::new(Vec::new()))
}

fn get_pkt_buf(size: usize) -> Vec<u8> {
    let mut buffer = packet_pool()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .pop()
        .unwrap_or_else(|| Vec::with_capacity(2048));
    if buffer.capacity() < size {
        buffer = Vec::with_capacity(size);
    }
    buffer.resize(size, 0);
    buffer
}

fn put_pkt_buf(mut buffer: Vec<u8>) {
    if buffer.capacity() < 2048 {
        return;
    }
    buffer.clear();
    packet_pool()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(buffer);
}

pub fn chunk_size_for(packet_size: usize) -> usize {
    match packet_size {
        n if n > 1100 => 64,
        701..=1100 => 24,
        301..=700 => 8,
        101..=300 => 3,
        _ => 1,
    }
}

struct DispatcherState {
    workers: Vec<Arc<WorkerSlot>>,
    rr_index: usize,
    rr_count: usize,
    last_packet_time: i64,
    chunk_start_time: i64,
    pinner: FlowPinner,
}

pub struct Dispatcher {
    local_conn: Option<Arc<dyn PacketConn>>,
    tun_file: Mutex<Option<Arc<File>>>,
    ready: (Mutex<bool>, Condvar),
    client_addr: Mutex<Option<SocketAddr>>,
    state: Mutex<DispatcherState>,
    pub return_ch: Sender<Vec<u8>>,
    return_rx: Receiver<Vec<u8>>,
    cancelled: AtomicBool,
    threads: Mutex<Vec<JoinHandle<()>>>,
    stats: Arc<Stats>,
    first_packet_up: AtomicBool,
    first_packet_down: AtomicBool,
    first_read_error: AtomicBool,
    first_write_error: AtomicBool,
    tun_read_count: AtomicI64,
    tun_sent_count: AtomicI64,
    tun_dropped_count: AtomicI64,
}

impl Dispatcher {
    pub fn new(local_conn: Arc<dyn PacketConn>, stats: Arc<Stats>) -> Arc<Self> {
        Self::start(Some(local_conn), true, stats)
    }

    pub fn new_pending_tun(stats: Arc<Stats>) -> Arc<Self> {
        Self::start(None, false, stats)
    }

    fn start(local_conn: Option<Arc<dyn PacketConn>>, ready: bool, stats: Arc<Stats>) -> Arc<Self> {
        let (return_ch, return_rx) = bounded(RETURN_CH_BUF);
        let dispatcher = Arc::new(Self {
            local_conn,
            tun_file: Mutex::new(None),
            ready: (Mutex::new(ready), Condvar::new()),
            client_addr: Mutex::new(None),
            state: Mutex::new(DispatcherState {
                workers: Vec::new(),
                rr_index: 0,
                rr_count: 0,
                last_packet_time: 0,
                chunk_start_time: 0,
                pinner: FlowPinner::default(),
            }),
            return_ch,
            return_rx,
            cancelled: AtomicBool::new(false),
            threads: Mutex::new(Vec::new()),
            stats,
            first_packet_up: AtomicBool::new(false),
            first_packet_down: AtomicBool::new(false),
            first_read_error: AtomicBool::new(false),
            first_write_error: AtomicBool::new(false),
            tun_read_count: AtomicI64::new(0),
            tun_sent_count: AtomicI64::new(0),
            tun_dropped_count: AtomicI64::new(0),
        });

        let read_dispatcher = Arc::clone(&dispatcher);
        let read_thread = thread::Builder::new()
            .name("dispatcher-read".to_owned())
            .spawn(move || read_dispatcher.read_loop())
            .expect("start dispatcher read loop");
        let write_dispatcher = Arc::clone(&dispatcher);
        let write_thread = thread::Builder::new()
            .name("dispatcher-write".to_owned())
            .spawn(move || write_dispatcher.write_loop())
            .expect("start dispatcher write loop");
        dispatcher.threads.lock().unwrap().extend([read_thread, write_thread]);
        dispatcher
    }

    pub fn attach_tun(&self, file: Arc<File>) {
        *self.tun_file.lock().unwrap() = Some(file);
        let (ready, changed) = &self.ready;
        *ready.lock().unwrap() = true;
        changed.notify_all();
    }

    pub fn shutdown(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.ready.1.notify_all();
        let mut threads = self.threads.lock().unwrap();
        for thread in threads.drain(..) {
            let _ = thread.join();
        }
    }

    pub fn register(&self, worker: Arc<WorkerSlot>) {
        let mut state = self.state.lock().unwrap();
        state.workers.push(Arc::clone(&worker));
        let count = state.workers.len();
        drop(state);
        eprintln!("[ДИСП] Воркер #{} зарегистрирован (всего: {count})", worker.id);
    }

    pub fn unregister(&self, worker: &Arc<WorkerSlot>) {
        let mut state = self.state.lock().unwrap();
        if let Some(index) = state.workers.iter().position(|item| Arc::ptr_eq(item, worker)) {
            state.workers.remove(index);
        }
        let remaining = state.workers.len();
        if state.rr_index >= remaining && remaining > 0 {
            state.rr_index %= remaining;
        }
        state.rr_count = 0;
        drop(state);
        eprintln!("[ДИСП] Воркер #{} отключён (осталось: {remaining})", worker.id);
    }

    fn wait_ready(&self) -> bool {
        let (ready, changed) = &self.ready;
        let mut ready = ready.lock().unwrap();
        while !*ready && !self.cancelled.load(Ordering::SeqCst) {
            ready = changed.wait(ready).unwrap();
        }
        *ready && !self.cancelled.load(Ordering::SeqCst)
    }

    fn read_loop(&self) {
        if !self.wait_ready() {
            return;
        }
        let mut buffer = vec![0u8; READ_BUF_SIZE];
        loop {
            if self.cancelled.load(Ordering::SeqCst) {
                return;
            }

            let tun_file = self.tun_file.lock().unwrap().clone();
            #[cfg(unix)]
            {
                let fd = if let Some(file) = tun_file.as_ref() {
                    file.as_raw_fd()
                } else if let Some(socket) = self.local_conn.as_ref() {
                    socket.as_raw_fd()
                } else {
                    return;
                };
                match wait_readable(fd, &self.cancelled) {
                    Ok(true) => {}
                    Ok(false) => return,
                    Err(error) => {
                        self.log_read_error("poll", &error);
                        thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                }
            }
            let (count, source) = if let Some(file) = tun_file.as_ref() {
                match (&**file).read(&mut buffer) {
                    Ok(count) => (count, None),
                    Err(error) => {
                        if self.cancelled.load(Ordering::SeqCst) {
                            return;
                        }
                        self.log_read_error("tunFile", &error);
                        thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                }
            } else if let Some(socket) = self.local_conn.as_ref() {
                match PacketConn::recv_from(&**socket, &mut buffer) {
                    Ok((count, address)) => (count, Some(address)),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(error) => {
                        if self.cancelled.load(Ordering::SeqCst) {
                            return;
                        }
                        self.log_read_error("localConn", &error);
                        thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                }
            } else {
                return;
            };

            if let Some(address) = source {
                *self.client_addr.lock().unwrap() = Some(address);
            }
            self.stats.total_bytes_up.fetch_add(count as i64, Ordering::SeqCst);

            if tun_file.is_some() {
                let read = self.tun_read_count.fetch_add(1, Ordering::SeqCst) + 1;
                if read % 200 == 0 {
                    crate::raw_diagf!(
                        "readLoop: прочитано из TUN={} отправлено={} дропнуто={}",
                        read,
                        self.tun_sent_count.load(Ordering::SeqCst),
                        self.tun_dropped_count.load(Ordering::SeqCst)
                    );
                }
            }

            if !self.first_packet_up.swap(true, Ordering::SeqCst) {
                if tun_file.is_some() {
                    eprintln!("[ДИСП] Первый пакет из TUN ({count} байт)");
                } else if let Some(address) = source {
                    eprintln!("[ДИСП] Первый пакет от WireGuard ({count} байт, {address})");
                }
            }

            let mut packet = get_pkt_buf(count);
            packet.copy_from_slice(&buffer[..count]);
            let packet_size = count;
            let mut state = self.state.lock().unwrap();
            let worker_count = state.workers.len();
            if worker_count == 0 {
                drop(state);
                put_pkt_buf(packet);
                continue;
            }

            let now = unix_millis();
            let last_time = state.last_packet_time;
            state.last_packet_time = now;
            if last_time > 0 && now - last_time > 10 {
                state.rr_index = (state.rr_index + 1) % worker_count;
                state.rr_count = 0;
                state.chunk_start_time = now;
            }

            let packet = if tun_file.is_some() {
                {
                    let send_result = {
                        let state = &mut *state;
                        let pinner = &mut state.pinner;
                        let workers = &state.workers;
                        pinner.send(workers, packet, now)
                    };
                    match send_result {
                    Ok(()) => {
                        self.tun_sent_count.fetch_add(1, Ordering::SeqCst);
                        drop(state);
                        continue;
                    }
                    Err(packet) => packet,
                    }
                }
            } else {
                packet
            };

            let mut packet = packet;
            if packet_size <= PRIO_THRESHOLD {
                let index = state.rr_index % worker_count;
                let mut pending = Some(packet);
                let mut sent = false;
                for offset in 0..worker_count {
                    let alternative = (index + offset) % worker_count;
                    match state.workers[alternative].prio_ch.try_send(pending.take().unwrap()) {
                        Ok(()) => { sent = true; break; }
                        Err(TrySendError::Full(returned)) | Err(TrySendError::Disconnected(returned)) => pending = Some(returned),
                    }
                }
                if sent {
                    if tun_file.is_some() {
                        self.tun_sent_count.fetch_add(1, Ordering::SeqCst);
                    }
                    drop(state);
                    continue;
                }
                packet = pending.unwrap();
            }

            let chunk = chunk_size_for(packet_size);
            if state.chunk_start_time == 0 {
                state.chunk_start_time = now;
            } else if now - state.chunk_start_time >= MAX_DWELL_MS {
                state.rr_index = (state.rr_index + 1) % worker_count;
                state.rr_count = 0;
                state.chunk_start_time = now;
            }

            let index = state.rr_index % worker_count;
            let mut pending = Some(packet);
            let mut sent = false;
            for offset in 0..worker_count {
                let alternative = (index + offset) % worker_count;
                match state.workers[alternative].send_ch.try_send(pending.take().unwrap()) {
                    Ok(()) => {
                        sent = true;
                        if offset == 0 {
                            state.rr_count += 1;
                            if state.rr_count >= chunk {
                                state.rr_index = (index + 1) % worker_count;
                                state.rr_count = 0;
                                state.chunk_start_time = now;
                            }
                        } else {
                            state.rr_index = alternative;
                            state.rr_count = 1;
                            state.chunk_start_time = now;
                        }
                        break;
                    }
                    Err(TrySendError::Full(returned)) | Err(TrySendError::Disconnected(returned)) => pending = Some(returned),
                }
            }

            if sent {
                if tun_file.is_some() {
                    self.tun_sent_count.fetch_add(1, Ordering::SeqCst);
                }
            } else {
                put_pkt_buf(pending.unwrap());
                state.rr_index = (index + 1) % worker_count;
                state.rr_count = 0;
                if tun_file.is_some() {
                    let dropped = self.tun_dropped_count.fetch_add(1, Ordering::SeqCst) + 1;
                    if dropped == 1 || dropped % 50 == 0 {
                        crate::raw_diagf!(
                            "readLoop: пакет из TUN ДРОПНУТ — все воркеры перегружены (дропнуто всего={dropped})"
                        );
                    }
                }
            }
            drop(state);
        }
    }

    fn log_read_error(&self, source: &str, error: &io::Error) {
        if !self.first_read_error.swap(true, Ordering::SeqCst) {
            crate::raw_diagf!("readLoop: первая ошибка чтения из {source}: {error}");
        }
    }

    fn write_loop(&self) {
        if !self.wait_ready() {
            return;
        }
        loop {
            if self.cancelled.load(Ordering::SeqCst) {
                return;
            }
            let packet = match self.return_rx.recv_timeout(Duration::from_millis(100)) {
                Ok(packet) => packet,
                Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
                Err(crossbeam_channel::RecvTimeoutError::Disconnected) => return,
            };

            let tun_file = self.tun_file.lock().unwrap().clone();
            if let Some(file) = tun_file.as_ref() {
                if !self.first_packet_down.swap(true, Ordering::SeqCst) {
                    eprintln!("[ДИСП] Первый пакет в TUN ({} байт)", packet.len());
                }
                if let Err(error) = (&**file).write(&packet) {
                    if self.cancelled.load(Ordering::SeqCst) {
                        put_pkt_buf(packet);
                        return;
                    }
                    if !self.first_write_error.swap(true, Ordering::SeqCst) {
                        crate::raw_diagf!("writeLoop: первая ошибка записи в tunFile: {error}");
                    }
                }
                self.stats.total_bytes_down.fetch_add(packet.len() as i64, Ordering::SeqCst);
                put_pkt_buf(packet);
                continue;
            }

            let address = *self.client_addr.lock().unwrap();
            let Some(address) = address else {
                put_pkt_buf(packet);
                continue;
            };
            if !self.first_packet_down.swap(true, Ordering::SeqCst) {
                eprintln!("[ДИСП] Первый пакет в WireGuard ({} байт, {address})", packet.len());
            }
            if let Some(socket) = self.local_conn.as_ref() {
                #[cfg(unix)]
                loop {
                    if self.cancelled.load(Ordering::SeqCst) {
                        put_pkt_buf(packet);
                        return;
                    }
                    match wait_writable(socket.as_raw_fd(), &self.cancelled) {
                        Ok(true) => {}
                        Ok(false) => {
                            put_pkt_buf(packet);
                            return;
                        }
                        Err(error) => {
                            if !self.first_write_error.swap(true, Ordering::SeqCst) {
                                crate::raw_diagf!("writeLoop: poll localConn: {error}");
                            }
                            break;
                        }
                    }
                    match PacketConn::send_to(&**socket, &packet, address) {
                        Ok(_) => break,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(error) => {
                            if !self.first_write_error.swap(true, Ordering::SeqCst) {
                                crate::raw_diagf!("writeLoop: первая ошибка записи в localConn: {error}");
                            }
                            break;
                        }
                    }
                }
                #[cfg(not(unix))]
                if PacketConn::send_to(&**socket, &packet, address).is_err()
                    && self.cancelled.load(Ordering::SeqCst)
                {
                    put_pkt_buf(packet);
                    return;
                }
            }
            self.stats.total_bytes_down.fetch_add(packet.len() as i64, Ordering::SeqCst);
            put_pkt_buf(packet);
        }
    }
}

#[cfg(unix)]
fn wait_readable(fd: std::os::fd::RawFd, cancelled: &AtomicBool) -> io::Result<bool> {
    wait_for_event(fd, libc::POLLIN, cancelled)
}

#[cfg(unix)]
fn wait_writable(fd: std::os::fd::RawFd, cancelled: &AtomicBool) -> io::Result<bool> {
    wait_for_event(fd, libc::POLLOUT, cancelled)
}

#[cfg(unix)]
fn wait_for_event(
    fd: std::os::fd::RawFd,
    events: libc::c_short,
    cancelled: &AtomicBool,
) -> io::Result<bool> {
    while !cancelled.load(Ordering::SeqCst) {
        let mut descriptor = libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut descriptor, 1, 100) };
        if result > 0 {
            return Ok(true);
        }
        if result == 0 {
            continue;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    Ok(false)
}

fn unix_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}


