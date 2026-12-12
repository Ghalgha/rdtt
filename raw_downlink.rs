use std::io::{Read, Write};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::sync::atomic::AtomicU32;
use std::fs::File;
use std::time::{SystemTime, UNIX_EPOCH};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::thread::{self, JoinHandle};

use crate::buffers::put_buf_2048;
use crate::server_runtime::{
    TOTAL_BYTES_TO_CLIENT, add_raw_downlink_bytes,
};

pub const DOWNLINK_MAX_DWELL_MS: i64 = 15;
pub const DOWNLINK_WORKER_BUF: usize = 256;

pub fn downlink_chunk_size_for(packet_size: usize) -> usize {
    if packet_size > 1100 {
        64
    } else if packet_size >= 701 {
        24
    } else if packet_size >= 301 {
        8
    } else if packet_size >= 101 {
        3
    } else {
        1
    }
}

pub struct DownlinkWorker {
    sender: Mutex<Option<SyncSender<Vec<u8>>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl DownlinkWorker {
    pub fn new(mut connection: Box<dyn Write + Send>, device_id: String) -> Self {
        let (sender, receiver) = mpsc::sync_channel::<Vec<u8>>(DOWNLINK_WORKER_BUF);
        let thread = thread::spawn(move || {
            while let Ok(packet) = receiver.recv() {
                if connection.write(&packet).is_ok() {
                    TOTAL_BYTES_TO_CLIENT.fetch_add(packet.len() as i64, Ordering::Relaxed);
                    add_raw_downlink_bytes(&device_id, packet.len() as i64);
                }
                put_buf_2048(packet);
            }
        });
        Self {
            sender: Mutex::new(Some(sender)),
            thread: Mutex::new(Some(thread)),
        }
    }

    pub fn enqueue(&self, packet: Vec<u8>) -> bool {
        let guard = self.sender.lock().unwrap();
        let Some(sender) = guard.as_ref() else {
            put_buf_2048(packet);
            return false;
        };
        match sender.try_send(packet) {
            Ok(()) => true,
            Err(TrySendError::Full(packet) | TrySendError::Disconnected(packet)) => {
                put_buf_2048(packet);
                false
            }
        }
    }

    pub fn stop(&self) {
        self.sender.lock().unwrap().take();
        if let Some(thread) = self.thread.lock().unwrap().take() {
            let _ = thread.join();
        }
    }
}

impl Drop for DownlinkWorker {
    fn drop(&mut self) {
        self.stop();
    }
}


#[derive(Default)]
struct RawClientSessions {
    workers: Vec<Arc<Mutex<DownlinkWorker>>>,
    rr_index: usize,
    rr_count: usize,
    chunk_start_ms: i64,
}

pub struct RawRouter {
    file: Mutex<File>,
    sessions: Mutex<HashMap<String, RawClientSessions>>,
    pub(crate) uplink_error_logged: AtomicU32,
    pub(crate) first_uplink: AtomicU32,
    first_downlink: AtomicU32,
    no_session_logged: AtomicU32,
}

impl RawRouter {
    pub fn new(file: File) -> std::io::Result<Arc<Self>> {
        let read_file = file.try_clone()?;
        let router = Arc::new(Self {
            file: Mutex::new(file),
            sessions: Mutex::new(HashMap::new()),
            uplink_error_logged: AtomicU32::new(0),
            first_uplink: AtomicU32::new(0),
            first_downlink: AtomicU32::new(0),
            no_session_logged: AtomicU32::new(0),
        });
        let reader = Arc::clone(&router);
        thread::spawn(move || reader.downlink_loop(read_file));
        Ok(router)
    }

    pub fn register(
        &self,
        ip: &str,
        connection: Box<dyn Write + Send>,
        device_id: String,
    ) -> Arc<Mutex<DownlinkWorker>> {
        let worker = Arc::new(Mutex::new(DownlinkWorker::new(connection, device_id)));
        let mut sessions = self.sessions.lock().unwrap();
        sessions.entry(ip.to_owned()).or_default().workers.push(Arc::clone(&worker));
        worker
    }

    pub fn unregister(&self, ip: &str, worker: &Arc<Mutex<DownlinkWorker>>) {
        {
            let mut sessions = self.sessions.lock().unwrap();
            if let Some(session) = sessions.get_mut(ip) {
                if let Some(index) = session.workers.iter().position(|existing| Arc::ptr_eq(existing, worker)) {
                    session.workers.remove(index);
                }
                if session.rr_index >= session.workers.len() {
                    session.rr_index = 0;
                }
                session.rr_count = 0;
                if session.workers.is_empty() {
                    sessions.remove(ip);
                }
            }
        }
        worker.lock().unwrap().stop();
    }

    pub fn pick_downlink_conn(&self, destination: &str, packet_size: usize) -> Option<Arc<Mutex<DownlinkWorker>>> {
        let mut sessions = self.sessions.lock().unwrap();
        let session = sessions.get_mut(destination)?;
        if session.workers.is_empty() {
            return None;
        }
        if session.rr_index >= session.workers.len() {
            session.rr_index = 0;
        }

        let now = SystemTime::now().duration_since(UNIX_EPOCH)
            .unwrap_or_default().as_millis() as i64;
        if session.chunk_start_ms == 0 {
            session.chunk_start_ms = now;
        } else if now - session.chunk_start_ms >= DOWNLINK_MAX_DWELL_MS {
            session.rr_index = (session.rr_index + 1) % session.workers.len();
            session.rr_count = 0;
            session.chunk_start_ms = now;
        }

        let worker = Arc::clone(&session.workers[session.rr_index]);
        session.rr_count += 1;
        if session.rr_count >= downlink_chunk_size_for(packet_size) {
            session.rr_index = (session.rr_index + 1) % session.workers.len();
            session.rr_count = 0;
            session.chunk_start_ms = now;
        }
        Some(worker)
    }

    pub fn write_uplink(&self, packet: &[u8]) -> std::io::Result<usize> {
        self.file.lock().unwrap().write(packet)
    }

    fn downlink_loop(self: Arc<Self>, mut file: File) {
        let mut buffer = [0u8; 2048];
        loop {
            let count = match file.read(&mut buffer) {
                Ok(count) => count,
                Err(error) => {
                    crate::server_log!("[RAW] downlink остановлен: {error}");
                    return;
                }
            };
            let packet = &buffer[..count];
            if packet.len() < 20 || packet[0] >> 4 != 4 {
                continue;
            }
            let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]).to_string();
            let Some(worker) = self.pick_downlink_conn(&destination, packet.len()) else {
                if self.no_session_logged.compare_exchange(0, 1, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
                    crate::server_log!("[RAW] downlink: нет сессии для {destination} (пакет от интернета, но клиент не зарегистрирован)");
                }
                continue;
            };
            if self.first_downlink.compare_exchange(0, 1, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
                crate::server_log!("[RAW] Первый downlink-пакет доставлен клиенту {destination} ({} байт)", packet.len());
            }
            let mut output = crate::buffers::get_buf_2048();
            output[..packet.len()].copy_from_slice(packet);
            output.truncate(packet.len());
            worker.lock().unwrap().enqueue(output);
        }
    }
}


#[cfg(target_os = "linux")]
#[repr(C)]
struct IfReq {
    name: [libc::c_char; libc::IFNAMSIZ],
    flags: libc::c_short,
    padding: [u8; 22],
}

#[cfg(target_os = "linux")]
fn create_basic_tun_file(name: &str, nonblock: bool) -> std::io::Result<File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};

    let path = CString::new("/dev/net/tun").unwrap();
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let interface = CString::new(name).map_err(|error| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, error)
    })?;
    if interface.as_bytes().len() >= libc::IFNAMSIZ {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "interface name too long"));
    }

    let mut request = IfReq {
        name: [0; libc::IFNAMSIZ],
        flags: (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short,
        padding: [0; 22],
    };
    for (index, byte) in interface.as_bytes_with_nul().iter().enumerate() {
        request.name[index] = *byte as libc::c_char;
    }

    const TUNSETIFF: libc::c_ulong = 0x400454ca;
    if unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF, &mut request) } < 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Other,
            format!("TUNSETIFF: {}", std::io::Error::last_os_error()),
        ));
    }
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let flags = if nonblock { flags | libc::O_NONBLOCK } else { flags & !libc::O_NONBLOCK };
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(file)
}

#[cfg(not(target_os = "linux"))]
fn create_basic_tun_file(_name: &str, _nonblock: bool) -> std::io::Result<File> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "TUN creation is supported only on Linux",
    ))
}

fn create_raw_tun_file(name: &str) -> std::io::Result<File> {
    create_basic_tun_file(name, false)
}

pub fn new_raw_router() -> Result<Arc<RawRouter>, String> {
    use crate::nat::setup_raw_nat;
    use crate::server_core::{RAW_IFACE_NAME, RAW_MTU, RAW_SERVER_CIDR};
    use crate::utilities::{run_cmd, run_cmd_silent};
    use std::time::Duration;

    run_cmd_silent("ip", &["link", "del", RAW_IFACE_NAME]);
    thread::sleep(Duration::from_millis(100));

    let tun_file = create_raw_tun_file(RAW_IFACE_NAME)
        .map_err(|error| format!("raw TUN: {error}"))?;
    let mtu = RAW_MTU.to_string();
    let commands = [
        vec!["ip", "addr", "add", RAW_SERVER_CIDR, "dev", RAW_IFACE_NAME],
        vec!["ip", "link", "set", "mtu", mtu.as_str(), "dev", RAW_IFACE_NAME],
        vec!["ip", "link", "set", RAW_IFACE_NAME, "up"],
    ];
    for command in commands {
        let (output, error) = run_cmd(command[0], &command[1..]);
        if error.is_some() && !output.contains("File exists") {
            return Err(format!("{}: {}", command.join(" "), output));
        }
    }

    setup_raw_nat(RAW_IFACE_NAME)?;
    let router = RawRouter::new(tun_file)
        .map_err(|error| format!("raw TUN router: {error}"))?;
    crate::server_log!(
        "[RAW] TUN {} поднят ({}), MTU {}",
        RAW_IFACE_NAME, RAW_SERVER_CIDR, RAW_MTU
    );
    Ok(router)
}
