use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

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

pub async fn start_userspace_wg(
    listen_port: u16,
    server_private_key: &str,
    peers: Vec<Peer>,
) -> Result<WgDevice, String> {
    use crate::server_core::{WG_IFACE_NAME, WG_MTU, WG_SERVER_CIDR};
    use crate::utilities::run_cmd_silent;

    run_cmd_silent("ip", &["link", "del", WG_IFACE_NAME]);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let private_key = decode_private_key(server_private_key)?;
    let uapi = UapiServer::default_unix_socket(WG_IFACE_NAME, None, None)
        .map_err(|e| format!("WireGuard UAPI socket: {e}"))?;

    let builder = DeviceBuilder::new()
        .with_udp(LoopbackOnlyUdpFactory::default())
        .create_tun(WG_IFACE_NAME)
        .map_err(|e| format!("WireGuard TUN: {e}"))?
        .with_private_key(private_key)
        .with_listen_port(listen_port)
        .with_peers(peers)
        .with_uapi(uapi);

    let device = builder
        .build()
        .await
        .map_err(|e| format!("WireGuard device: {e}"))?;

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
    Ok(device)
}

pub fn persisted_peers(db: &crate::server_db::Database) -> Vec<Peer> {
    db.devices
        .values()
        .filter(|device| !device.pub_key.is_empty() && !device.ip.is_empty())
        .filter_map(|device| {
            let public_key = match decode_public_key(&device.pub_key) {
                Ok(key) => key,
                Err(error) => {
                    eprintln!("[WG] Некорректный публичный ключ устройства {}: {error}", device.device_id);
                    return None;
                }
            };
            let allowed_ip = match format!("{}/32", device.ip).parse::<ipnetwork::IpNetwork>() {
                Ok(network) => network,
                Err(error) => {
                    eprintln!("[WG] Некорректный IP устройства {}: {error}", device.device_id);
                    return None;
                }
            };
            Some(Peer::new(public_key).with_allowed_ip(allowed_ip))
        })
        .collect()
}

pub async fn upsert_peer(
    device: &WgDevice,
    client: &crate::server_db::ClientDevice,
) -> Result<(), String> {
    if client.pub_key.is_empty() || client.ip.is_empty() {
        return Ok(());
    }
    let public_key = decode_public_key(&client.pub_key)?;
    let allowed_ip = format!("{}/32", client.ip)
        .parse::<ipnetwork::IpNetwork>()
        .map_err(|e| format!("WireGuard allowed IP: {e}"))?;
    device
        .add_or_update_peer(Peer::new(public_key).with_allowed_ip(allowed_ip))
        .await
        .map_err(|e| format!("WireGuard peer update: {e}"))
}

pub async fn remove_peer(
    device: &WgDevice,
    client: &crate::server_db::ClientDevice,
) -> Result<(), String> {
    if client.pub_key.is_empty() {
        return Ok(());
    }
    let public_key = decode_public_key(&client.pub_key)?;
    device
        .write(async |device| device.remove_peer(&public_key).await)
        .await
        .map(|_| ())
        .map_err(|e| format!("WireGuard peer removal: {e}"))
}

pub struct RunningWireGuard {
    pub device: WgDevice,
    pub keys: crate::server_keys::WgKeys,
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
    let device = start_userspace_wg(listen_port, &keys.server_private, peers).await?;
    Ok(RunningWireGuard { device, keys })
}

pub async fn sync_persisted_peers(
    device: &WgDevice,
    db: &crate::server_db::Database,
) -> Result<(), String> {
    for client in db.devices.values() {
        upsert_peer(device, client).await?;
    }
    Ok(())
}
