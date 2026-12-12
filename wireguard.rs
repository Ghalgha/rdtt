use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use gotatun::device::{
    Device, DeviceBuilder, Peer,
    uapi::UapiServer,
};
use gotatun::packet::{Packet, PacketBufPool};
use gotatun::tun::tun_async_device::TunDevice;
use gotatun::udp::{
    UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams,
    socket::UdpSocketFactory,
};

pub type WgDevice = Device<(LoopbackOnlyUdpFactory, TunDevice, TunDevice)>;

#[derive(Default)]
pub struct LoopbackOnlyUdpFactory {
    inner: UdpSocketFactory,
}

#[derive(Clone)]
pub struct LoopbackOnlyUdpSend<S> {
    inner: S,
}

pub struct LoopbackOnlyUdpRecv<R> {
    inner: R,
}

impl UdpTransportFactory for LoopbackOnlyUdpFactory {
    type Send = LoopbackOnlyUdpSend<<UdpSocketFactory as UdpTransportFactory>::Send>;
    type Recv = LoopbackOnlyUdpRecv<<UdpSocketFactory as UdpTransportFactory>::Recv>;

    async fn bind(
        &mut self,
        params: &UdpTransportFactoryParams,
    ) -> io::Result<(Self::Send, Self::Recv)> {
        let (send, recv) = self.inner.bind(params).await?;
        Ok((
            LoopbackOnlyUdpSend { inner: send },
            LoopbackOnlyUdpRecv { inner: recv },
        ))
    }
}

impl<S: UdpSend> UdpSend for LoopbackOnlyUdpSend<S> {
    type SendManyBuf = S::SendManyBuf;

    fn send_to(
        &self,
        packet: Packet,
        destination: SocketAddr,
    ) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            if !destination.ip().is_loopback() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "WireGuard endpoint outside loopback rejected",
                ));
            }
            self.inner.send_to(packet, destination).await
        }
    }
}

impl<R: UdpRecv> UdpRecv for LoopbackOnlyUdpRecv<R> {
    type RecvManyBuf = R::RecvManyBuf;

    async fn recv_from(
        &mut self,
        pool: &mut PacketBufPool,
    ) -> io::Result<(Packet, SocketAddr)> {
        loop {
            let (packet, source) = self.inner.recv_from(pool).await?;
            if source.ip().is_loopback() {
                return Ok((packet, source));
            }
        }
    }
}

pub fn decode_private_key(value: &str) -> Result<gotatun::x25519::StaticSecret, String> {
    let bytes = STANDARD.decode(value.trim()).map_err(|e| format!("WireGuard private key: {e}"))?;
    let key: [u8; 32] = bytes
        .try_into()
        .map_err(|bytes: Vec<u8>| format!("WireGuard private key length {} != 32", bytes.len()))?;
    Ok(gotatun::x25519::StaticSecret::from(key))
}

pub fn decode_public_key(value: &str) -> Result<gotatun::x25519::PublicKey, String> {
    let bytes = STANDARD.decode(value.trim()).map_err(|e| format!("WireGuard public key: {e}"))?;
    let key: [u8; 32] = bytes
        .try_into()
        .map_err(|bytes: Vec<u8>| format!("WireGuard public key length {} != 32", bytes.len()))?;
    Ok(gotatun::x25519::PublicKey::from(key))
}

#[cfg(unix)]
struct UapiSocket {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    path: std::path::PathBuf,
}

#[cfg(unix)]
impl Drop for UapiSocket {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(not(unix))]
struct UapiSocket;

fn create_uapi_server(iface_name: &str) -> Result<(UapiServer, UapiSocket), String> {
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixListener;
        let directory = std::path::Path::new("/var/run/wireguard");
        std::fs::create_dir_all(directory).map_err(|e| format!("WireGuard UAPI directory: {e}"))?;
        let path = directory.join(format!("{iface_name}.sock"));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path)
            .map_err(|e| format!("WireGuard UAPI socket: {e}"))?;
        listener.set_nonblocking(true)
            .map_err(|e| format!("WireGuard UAPI nonblocking: {e}"))?;
        let (client, server) = UapiServer::new();
        let socket_client = client.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("wireguard-uapi-listener".into())
            .spawn(move || {
                while !thread_stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => socket_client.clone().wrap_read_write(stream),
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(50));
                        }
                        Err(error) => {
                            eprintln!("[WG] UAPI accept: {error}");
                            break;
                        }
                    }
                }
            })
            .map_err(|e| format!("WireGuard UAPI thread: {e}"))?;
        Ok((server, UapiSocket { stop, thread: Some(thread), path }))
    }
    #[cfg(not(unix))]
    {
        let (_, server) = UapiServer::new();
        Ok((server, UapiSocket))
    }
}

#[cfg(unix)]
fn send_uapi_set(iface_name: &str, request: &str) -> Result<(), String> {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;

    let path = format!("/var/run/wireguard/{iface_name}.sock");
    let mut stream = UnixStream::connect(&path)
        .map_err(|e| format!("WireGuard UAPI connect {path}: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("WireGuard UAPI read timeout: {e}"))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("WireGuard UAPI write timeout: {e}"))?;
    stream.write_all(request.as_bytes())
        .map_err(|e| format!("WireGuard UAPI write: {e}"))?;
    stream.flush().map_err(|e| format!("WireGuard UAPI flush: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut response = String::new();
    loop {
        let mut line = String::new();
        let count = reader.read_line(&mut line)
            .map_err(|e| format!("WireGuard UAPI response: {e}"))?;
        if count == 0 {
            break;
        }
        let done = line.trim().is_empty();
        response.push_str(&line);
        if done {
            break;
        }
    }

    if response.lines().any(|line| line.trim() == "errno=0") {
        Ok(())
    } else {
        Err(format!("WireGuard UAPI rejected request: {}", response.trim()))
    }
}

#[cfg(not(unix))]
fn send_uapi_set(_iface_name: &str, _request: &str) -> Result<(), String> {
    Err("WireGuard UAPI socket transport is unavailable on this platform".into())
}

pub struct RunningWireGuard {
    device: tokio::sync::Mutex<Option<WgDevice>>,
    pub keys: crate::server_keys::WgKeys,
    _uapi_socket: UapiSocket,
}

impl RunningWireGuard {
    pub async fn stop(&self) {
        let device = self.device.lock().await.take();
        if let Some(device) = device {
            device.stop().await;
        }
    }
}

pub async fn start_userspace_wg(
    listen_port: u16,
    server_private_key: &str,
    peers: Vec<Peer>,
    keys: crate::server_keys::WgKeys,
) -> Result<RunningWireGuard, String> {
    use crate::server_core::{WG_IFACE_NAME, WG_MTU, WG_SERVER_CIDR};
    use crate::utilities::run_cmd_silent;

    run_cmd_silent("ip", &["link", "del", WG_IFACE_NAME]);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let private_key = decode_private_key(server_private_key)?;
    let (uapi_server, uapi_socket) = create_uapi_server(WG_IFACE_NAME)?;

    let tun_device = match DeviceBuilder::new()
        .with_udp(LoopbackOnlyUdpFactory::default())
        .create_tun(WG_IFACE_NAME)
    {
        Ok(builder) => builder,
        Err(optimized_error) => {
            let tun = create_basic_tun_device(WG_IFACE_NAME, WG_MTU as u16)
                .map_err(|fallback_error| {
                    format!("CreateTUN: {optimized_error}; fallback: {fallback_error}")
                })?;
            eprintln!("[WG] Совместимый TUN без VNET_HDR: {optimized_error}");
            DeviceBuilder::new()
                .with_udp(LoopbackOnlyUdpFactory::default())
                .with_ip(tun)
        }
    };

    let builder = tun_device
        .with_private_key(private_key)
        .with_listen_port(0)
        .with_peers(peers)
        .with_uapi(uapi_server);

    let device = builder
        .build()
        .await
        .map_err(|e| format!("WireGuard device: {e}"))?;

    if let Err(error) = send_uapi_set(WG_IFACE_NAME, &format!("listen_port={listen_port}\n\n")) {
        device.stop().await;
        return Err(error);
    }

    if let Err(error) = crate::wireguard_config::configure_interface(
        WG_IFACE_NAME,
        WG_SERVER_CIDR,
        WG_MTU,
    ) {
        device.stop().await;
        return Err(error);
    }

    if let Err(error) = crate::nat::setup_full_cone_nat(WG_IFACE_NAME) {
        device.stop().await;
        return Err(error);
    }

    eprintln!("[WG] Запущен на порту {listen_port}");
    Ok(RunningWireGuard {
        device: tokio::sync::Mutex::new(Some(device)),
        keys,
        _uapi_socket: uapi_socket,
    })
}

pub fn persisted_peers(db: &crate::server_db::Database) -> Vec<Peer> {
    db.devices
        .values()
        .filter_map(Option::as_ref)
        .filter(|device| !device.pub_key.is_empty() && !device.ip.is_empty())
        .filter_map(|device| {
            let public_key = match decode_public_key(&device.pub_key) {
                Ok(key) => key,
                Err(error) => {
                    eprintln!("[WG] Некорректный публичный ключ устройства {}: {error}", device.device_id);
                    return None;
                }
            };
            let allowed_ip = match format!("{}/32", device.ip).parse::<ipnetwork21::IpNetwork>() {
                Ok(network) => network,
                Err(error) => {
                    eprintln!("[WG] Некорректный IP устройства {}: {error}", device.device_id);
                    return None;
                }
            };
            let mut peer = Peer::new(public_key);
            peer.allowed_ips.push(allowed_ip);
            Some(peer)
        })
        .collect()
}

pub fn upsert_peer(
    _running: &RunningWireGuard,
    client: &crate::server_db::ClientDevice,
) -> Result<(), String> {
    if client.pub_key.is_empty() || client.ip.is_empty() {
        return Ok(());
    }
    let public_key = crate::server_keys::base64_to_hex(&client.pub_key)?;
    send_uapi_set(
        crate::server_core::WG_IFACE_NAME,
        &format!("public_key={public_key}\nallowed_ip={}/32\n\n", client.ip),
    )
}

pub fn remove_peer(
    _running: &RunningWireGuard,
    client: &crate::server_db::ClientDevice,
) -> Result<(), String> {
    if client.pub_key.is_empty() {
        return Ok(());
    }
    let public_key = crate::server_keys::base64_to_hex(&client.pub_key)?;
    send_uapi_set(
        crate::server_core::WG_IFACE_NAME,
        &format!("public_key={public_key}\nremove=true\n\n"),
    )
}

pub async fn start_from_server_runtime(
    config_dir: impl AsRef<std::path::Path>,
    listen_port: u16,
) -> Result<RunningWireGuard, String> {
    let keys = crate::server_keys::load_or_generate_keys(config_dir)?;
    let peers = {
        let db = crate::server_runtime::runtime().db.lock().unwrap();
        persisted_peers(&db)
    };
    let server_private = keys.server_private.clone();
    let running = start_userspace_wg(listen_port, &server_private, peers, keys).await?;
    if let Ok(removed) = crate::wireguard_auth::cleanup_expired_passwords_with_wg(&running) {
        if removed > 0 {
            eprintln!("[DB] Удалено истёкших паролей при старте: {removed}");
        }
    }
    {
        let db = crate::server_runtime::runtime().db.lock().unwrap();
        sync_persisted_peers(&running, &db)?;
    }
    Ok(running)
}

pub fn sync_persisted_peers(
    running: &RunningWireGuard,
    db: &crate::server_db::Database,
) -> Result<(), String> {
    for client in db.devices.values() {
        if let Some(client) = client {
            let _ = upsert_peer(running, client);
        }
    }
    Ok(())
}

pub fn remove_peer_by_public_key_uapi(public_key_base64: &str) -> Result<(), String> {
    if public_key_base64.is_empty() {
        return Ok(());
    }
    let public_key = crate::server_keys::base64_to_hex(public_key_base64)?;
    send_uapi_set(
        crate::server_core::WG_IFACE_NAME,
        &format!("public_key={public_key}\nremove=true\n\n"),
    )
}

#[cfg(unix)]
pub fn get_uapi() -> Result<String, String> {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;

    let path = format!("/var/run/wireguard/{}.sock", crate::server_core::WG_IFACE_NAME);
    let mut stream = UnixStream::connect(&path)
        .map_err(|e| format!("WireGuard UAPI connect {path}: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("WireGuard UAPI read timeout: {e}"))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("WireGuard UAPI write timeout: {e}"))?;
    stream.write_all(b"get=1\n\n")
        .map_err(|e| format!("WireGuard UAPI get write: {e}"))?;
    stream.flush().map_err(|e| format!("WireGuard UAPI get flush: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut response = String::new();
    loop {
        let mut line = String::new();
        let count = reader.read_line(&mut line)
            .map_err(|e| format!("WireGuard UAPI get response: {e}"))?;
        if count == 0 {
            break;
        }
        let done = line.trim().is_empty();
        response.push_str(&line);
        if done {
            break;
        }
    }

    if response.lines().any(|line| line.trim() == "errno=0") {
        Ok(response)
    } else {
        Err(format!("WireGuard UAPI get failed: {}", response.trim()))
    }
}

#[cfg(not(unix))]
pub fn get_uapi() -> Result<String, String> {
    Err("WireGuard UAPI socket transport is unavailable on this platform".into())
}

#[cfg(target_os = "linux")]
fn create_basic_tun_device(name: &str, mtu: u16) -> Result<TunDevice, String> {
    use std::ffi::CString;
    use std::fs::OpenOptions;
    use std::os::fd::IntoRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC)
        .open("/dev/net/tun")
        .map_err(|e| format!("open /dev/net/tun: {e}"))?;

    let name_c = CString::new(name)
        .map_err(|e| format!("TUN interface name: {e}"))?;
    let name_bytes = name_c.as_bytes_with_nul();
    if name_bytes.len() > libc::IFNAMSIZ {
        return Err(format!("TUN interface name too long: {name}"));
    }

    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in request.ifr_name.iter_mut().zip(name_bytes.iter()) {
        *dst = *src as libc::c_char;
    }
    request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;

    let fd = file.into_raw_fd();
    if unsafe { libc::ioctl(fd, TUNSETIFF, &request) } < 0 {
        let error = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!("TUNSETIFF: {error}"));
    }

    let mut config = gotatun::tun::tun::Configuration::default();
    config
        .raw_fd(fd)
        .close_fd_on_drop(true)
        .tun_name(name)
        .mtu(mtu);
    let device = gotatun::tun::tun::create_as_async(&config)
        .map_err(|e| format!("fallback TUN initialization: {e}"))?;
    TunDevice::from_tun_device(device)
        .map_err(|e| format!("fallback TUN device: {e}"))
}

#[cfg(not(target_os = "linux"))]
fn create_basic_tun_device(_name: &str, _mtu: u16) -> Result<TunDevice, String> {
    Err("fallback TUN creation is only available on Linux".into())
}
