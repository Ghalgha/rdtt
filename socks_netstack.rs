use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant as StdInstant};

use gotatun::packet::{Ip, Packet, PacketBufPool};
use gotatun::tun::{IpRecv, IpSend, MtuWatcher};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{
    ChecksumCapabilities, Device as SmolDevice, DeviceCapabilities, Medium, RxToken, TxToken,
};
use smoltcp::socket::{dns, tcp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    DnsQueryType, HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv6Address,
};
use tokio::sync::{mpsc, oneshot};

pub type ByteTx = mpsc::Sender<Vec<u8>>;
pub type ByteRx = mpsc::Receiver<Vec<u8>>;

enum Command {
    Connect {
        target: SocketAddr,
        to_stack: ByteRx,
        from_stack: ByteTx,
        ack: oneshot::Sender<Result<SocketAddr, String>>,
    },
    Resolve {
        name: String,
        reply: oneshot::Sender<Result<IpAddr, String>>,
    },
}

pub struct NetstackHandle {
    commands: mpsc::Sender<Command>,
}

impl Clone for NetstackHandle {
    fn clone(&self) -> Self {
        Self {
            commands: self.commands.clone(),
        }
    }
}

impl NetstackHandle {
    pub async fn open_stream(
        &self,
        target: SocketAddr,
    ) -> Result<(ByteTx, ByteRx, SocketAddr), String> {
        let (to_stack_tx, to_stack_rx) = mpsc::channel(128);
        let (from_stack_tx, from_stack_rx) = mpsc::channel(128);
        let (ack_tx, ack_rx) = oneshot::channel();
        self.commands
            .send(Command::Connect {
                target,
                to_stack: to_stack_rx,
                from_stack: from_stack_tx,
                ack: ack_tx,
            })
            .await
            .map_err(|_| "netstack stopped".to_owned())?;

        let local = match ack_rx.await {
            Ok(Ok(local)) => local,
            Ok(Err(error)) => return Err(error),
            Err(_) => return Err("netstack stopped".to_owned()),
        };
        Ok((to_stack_tx, from_stack_rx, local))
    }

    pub async fn resolve(&self, name: &str) -> Result<IpAddr, String> {
        if let Ok(address) = name.parse::<IpAddr>() {
            return Ok(address);
        }

        let (reply_tx, reply_rx) = oneshot::channel();
        self.commands
            .send(Command::Resolve {
                name: name.to_owned(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| "netstack stopped".to_owned())?;

        match reply_rx.await {
            Ok(result) => result,
            Err(_) => Err("netstack stopped".to_owned()),
        }
    }
}

pub(crate) struct TunPacketSend {
    pub(crate) tx: mpsc::Sender<Vec<u8>>,
}

impl IpSend for TunPacketSend {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        self.tx
            .send(packet.into_bytes().as_ref().to_vec())
            .await
            .map_err(|error| io::Error::new(io::ErrorKind::BrokenPipe, error))
    }
}

pub(crate) struct TunPacketRecv {
    pub(crate) rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    pub(crate) mtu: MtuWatcher,
}

impl IpRecv for TunPacketRecv {
    async fn recv<'a>(
        &'a mut self,
        _pool: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        let bytes = self
            .rx
            .get_mut()
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "netstack channel closed"))?;
        let packet = Packet::<[u8]>::copy_from(bytes.as_slice())
            .try_into_ip()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(std::iter::once(packet))
    }

    fn mtu(&self) -> MtuWatcher {
        self.mtu.clone()
    }
}

struct PacketDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl PacketDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
            mtu,
        }
    }

    fn push_rx(&mut self, packet: Vec<u8>) {
        self.rx_queue.push_back(packet);
    }

    fn drain_tx(&mut self) -> Vec<Vec<u8>> {
        self.tx_queue.drain(..).collect()
    }
}

struct PacketRxToken(Vec<u8>);

impl RxToken for PacketRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct PacketTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl TxToken for PacketTxToken<'_> {
    fn consume<R, F>(self, length: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut packet = vec![0; length];
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}

impl SmolDevice for PacketDevice {
    type RxToken<'a> = PacketRxToken where Self: 'a;
    type TxToken<'a> = PacketTxToken<'a> where Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.rx_queue.pop_front().map(|packet| {
            (
                PacketRxToken(packet),
                PacketTxToken(&mut self.tx_queue),
            )
        })
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(PacketTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.max_transmission_unit = self.mtu;
        capabilities.max_burst_size = None;
        capabilities.medium = Medium::Ip;
        capabilities.checksum = ChecksumCapabilities::default();
        capabilities
    }
}

struct TcpConnection {
    handle: SocketHandle,
    to_stack: ByteRx,
    from_stack: Option<ByteTx>,
    download_staging: VecDeque<Vec<u8>>,
    remote_eof: bool,
    connected: bool,
    ack: Option<oneshot::Sender<Result<SocketAddr, String>>>,
    local_addr: SocketAddr,
    staging: VecDeque<u8>,
    client_gone: bool,
    fin_sent: bool,
    connect_error: Option<String>,
}

struct PendingDns {
    handles: Vec<(dns::QueryHandle, bool)>,
    ipv4_address: Option<Ipv4Addr>,
    has_any_address: bool,
    had_error: bool,
    reply: Option<oneshot::Sender<Result<IpAddr, String>>>,
}

pub fn spawn(
    addresses: Vec<IpAddr>,
    dns_servers: Vec<IpAddr>,
    mtu: usize,
    wg_to_stack_rx: mpsc::Receiver<Vec<u8>>,
    stack_to_wg_tx: mpsc::Sender<Vec<u8>>,
) -> (NetstackHandle, Arc<AtomicBool>, JoinHandle<()>) {
    let (command_tx, command_rx) = mpsc::channel(64);
    let stopped = Arc::new(AtomicBool::new(false));
    let thread_stopped = stopped.clone();

    let has_v6 = addresses.iter().any(IpAddr::is_ipv6);
    let local_v4 = addresses
        .iter()
        .copied()
        .find(IpAddr::is_ipv4)
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

    let join = thread::Builder::new()
        .name("socks-netstack".to_owned())
        .spawn(move || {
            run(
                addresses,
                dns_servers,
                has_v6,
                mtu,
                local_v4,
                wg_to_stack_rx,
                stack_to_wg_tx,
                command_rx,
                thread_stopped,
            );
        })
        .expect("spawn SOCKS netstack thread");

    (
        NetstackHandle {
            commands: command_tx,
        },
        stopped,
        join,
    )
}


fn tcp_connect_error(packet: &[u8]) -> Option<(u16, &'static str)> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let ip_header_len = usize::from(packet[0] & 0x0f) * 4;
    if ip_header_len < 20 || packet.len() < ip_header_len {
        return None;
    }

    match packet[9] {
        6 => {
            if packet.len() < ip_header_len + 20 || packet[ip_header_len + 13] & 0x04 == 0 {
                return None;
            }
            let local_port = u16::from_be_bytes([
                packet[ip_header_len + 2],
                packet[ip_header_len + 3],
            ]);
            Some((local_port, "connection refused"))
        }
        1 => {
            if packet.len() < ip_header_len + 8 + 20 {
                return None;
            }
            let icmp_offset = ip_header_len;
            if packet[icmp_offset] != 3 {
                return None;
            }
            let reason = match packet[icmp_offset + 1] {
                0 => "network is unreachable",
                1 => "host unreachable",
                _ => return None,
            };
            let original_ip = icmp_offset + 8;
            if packet.len() < original_ip + 20 || packet[original_ip] >> 4 != 4 {
                return None;
            }
            let original_header_len = usize::from(packet[original_ip] & 0x0f) * 4;
            if original_header_len < 20 || packet.len() < original_ip + original_header_len + 4
                || packet[original_ip + 9] != 6
            {
                return None;
            }
            let tcp_offset = original_ip + original_header_len;
            let local_port = u16::from_be_bytes([
                packet[tcp_offset],
                packet[tcp_offset + 1],
            ]);
            Some((local_port, reason))
        }
        _ => None,
    }
}

fn smol_ip(address: IpAddr) -> IpAddress {
    match address {
        IpAddr::V4(address) => IpAddress::Ipv4(address),
        IpAddr::V6(address) => IpAddress::Ipv6(address),
    }
}

fn std_ip(address: IpAddress) -> IpAddr {
    match address {
        IpAddress::Ipv4(address) => IpAddr::V4(address),
        IpAddress::Ipv6(address) => IpAddr::V6(address),
        #[allow(unreachable_patterns)]
        _ => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    }
}

fn run(
    addresses: Vec<IpAddr>,
    dns_servers: Vec<IpAddr>,
    has_v6: bool,
    mtu: usize,
    local_v4: IpAddr,
    mut wg_to_stack_rx: mpsc::Receiver<Vec<u8>>,
    stack_to_wg_tx: mpsc::Sender<Vec<u8>>,
    mut command_rx: mpsc::Receiver<Command>,
    stopped: Arc<AtomicBool>,
) {
    let epoch = StdInstant::now();
    let now = || SmolInstant::from_millis(epoch.elapsed().as_millis() as i64);

    let mut device = PacketDevice::new(mtu);
    let mut interface = Interface::new(
        Config::new(HardwareAddress::Ip),
        &mut device,
        now(),
    );
    interface.update_ip_addrs(|ip_addresses| {
        for address in &addresses {
            let prefix = if address.is_ipv4() { 32 } else { 128 };
            let _ = ip_addresses.push(IpCidr::new(smol_ip(*address), prefix));
        }
    });
    if addresses.iter().any(IpAddr::is_ipv4) {
        let _ = interface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::UNSPECIFIED);
    }
    if addresses.iter().any(IpAddr::is_ipv6) {
        let _ = interface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::UNSPECIFIED);
    }

    let mut sockets = SocketSet::new(Vec::new());
    let dns_addresses: Vec<IpAddress> = dns_servers.into_iter().map(smol_ip).collect();
    let dns_handle = sockets.add(dns::Socket::new(&dns_addresses, Vec::new()));

    let mut connections: Vec<TcpConnection> = Vec::new();
    let mut pending_dns: Vec<PendingDns> = Vec::new();
    let mut next_port = 49152u16;

    while !stopped.load(Ordering::Relaxed) {
        loop {
            match command_rx.try_recv() {
                Ok(Command::Connect {
                    target,
                    to_stack,
                    from_stack,
                    ack,
                }) => {
                    let mut ack = Some(ack);
                    let mut socket = tcp::Socket::new(
                        tcp::SocketBuffer::new(vec![0; 65536]),
                        tcp::SocketBuffer::new(vec![0; 65536]),
                    );
                    socket.set_nagle_enabled(false);
                    let mut attempts = 0usize;
                    let local_port = loop {
                        if attempts >= 16384 {
                            if let Some(ack) = ack.take() { let _ = ack.send(Err("no ephemeral TCP ports available".to_owned())); }
                            break None;
                        }
                        let candidate = next_port;
                        next_port = if next_port == u16::MAX {
                            49152
                        } else {
                            next_port + 1
                        };
                        attempts += 1;
                        if !connections.iter().any(|connection| connection.local_addr.port() == candidate) {
                            break Some(candidate);
                        }
                    };
                    let Some(local_port) = local_port else {
                        continue;
                    };
                    let remote = (smol_ip(target.ip()), target.port());
                    let local_addr = SocketAddr::new(local_v4, local_port);
                    match socket.connect(interface.context(), remote, local_port) {
                        Ok(()) => {
                            let handle = sockets.add(socket);
                            connections.push(TcpConnection {
                                handle,
                                to_stack,
                                from_stack: Some(from_stack),
                                download_staging: VecDeque::new(),
                                remote_eof: false,
                                connected: false,
                                ack: ack.take(),
                                local_addr,
                                staging: VecDeque::new(),
                                client_gone: false,
                                fin_sent: false,
                                connect_error: None,
                            });
                        }
                        Err(error) => {
                            if let Some(ack) = ack.take() { let _ = ack.send(Err(error.to_string())); }
                        }
                    }
                }
                Ok(Command::Resolve { name, reply }) => {
                    let dns_socket = sockets.get_mut::<dns::Socket>(dns_handle);
                    let mut handles = Vec::with_capacity(if has_v6 { 2 } else { 1 });
                    let mut had_error = false;

                    match dns_socket.start_query(interface.context(), &name, DnsQueryType::A) {
                        Ok(handle) => handles.push((handle, true)),
                        Err(_) => had_error = true,
                    }

                    if has_v6 {
                        match dns_socket.start_query(interface.context(), &name, DnsQueryType::Aaaa) {
                            Ok(handle) => handles.push((handle, false)),
                            Err(_) => had_error = true,
                        }
                    }

                    if handles.is_empty() {
                        let _ = reply.send(Err("DNS query failed".to_owned()));
                    } else {
                        pending_dns.push(PendingDns {
                            handles,
                            ipv4_address: None,
                            has_any_address: false,
                            had_error,
                            reply: Some(reply),
                        });
                    }
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    stopped.store(true, Ordering::Relaxed);
                    break;
                }
            }
        }

        while let Ok(packet) = wg_to_stack_rx.try_recv() {
            if let Some((local_port, error)) = tcp_connect_error(&packet) {
                for connection in connections.iter_mut() {
                    if connection.local_addr.port() == local_port && connection.ack.is_some() {
                        connection.connect_error = Some(error.to_owned());
                    }
                }
            }
            device.push_rx(packet);
        }

        interface.poll(now(), &mut device, &mut sockets);

        for packet in device.drain_tx() {
            if stack_to_wg_tx.blocking_send(packet).is_err() {
                stopped.store(true, Ordering::Relaxed);
                break;
            }
        }

        let mut dns_index = 0;
        while dns_index < pending_dns.len() {
            let mut query_index = 0;
            while query_index < pending_dns[dns_index].handles.len() {
                let (handle, is_ipv4_query) = pending_dns[dns_index].handles[query_index];
                let dns_socket = sockets.get_mut::<dns::Socket>(dns_handle);
                match dns_socket.get_query_result(handle) {
                    Ok(addresses) => {
                        let pending = &mut pending_dns[dns_index];
                        if !addresses.is_empty() {
                            pending.has_any_address = true;
                        }
                        if is_ipv4_query && pending.ipv4_address.is_none() {
                            pending.ipv4_address = addresses
                                .iter()
                                .copied()
                                .map(std_ip)
                                .find_map(|address| match address {
                                    IpAddr::V4(address) => Some(address),
                                    IpAddr::V6(_) => None,
                                });
                        }
                        pending.handles.remove(query_index);
                    }
                    Err(dns::GetQueryResultError::Pending) => query_index += 1,
                    Err(dns::GetQueryResultError::Failed) => {
                        pending_dns[dns_index].had_error = true;
                        pending_dns[dns_index].handles.remove(query_index);
                    }
                }
            }

            if pending_dns[dns_index].handles.is_empty() {
                let pending = pending_dns.remove(dns_index);
                if let Some(reply) = pending.reply {
                    let result = if let Some(address) = pending.ipv4_address {
                        Ok(IpAddr::V4(address))
                    } else if !pending.has_any_address && pending.had_error {
                        Err("DNS query failed".to_owned())
                    } else {
                        Err("no IPv4 addresses returned".to_owned())
                    };
                    let _ = reply.send(result);
                }
            } else {
                dns_index += 1;
            }
        }

        let mut remove = Vec::new();
        for connection in connections.iter_mut() {
            let socket = sockets.get_mut::<tcp::Socket>(connection.handle);

            if connection.ack.as_ref().is_some_and(|ack| ack.is_closed()) {
                socket.abort();
                remove.push(connection.handle);
                continue;
            }

            if let Some(error) = connection.connect_error.take() {
                if let Some(ack) = connection.ack.take() {
                    let _ = ack.send(Err(error));
                }
                socket.abort();
                remove.push(connection.handle);
                continue;
            }

            if connection.ack.is_some() {
                match socket.state() {
                    state if state != tcp::State::SynSent && state != tcp::State::Closed => {
                        connection.connected = true;
                        if let Some(ack) = connection.ack.take() {
                            let _ = ack.send(Ok(connection.local_addr));
                        }
                    }
                    tcp::State::Closed => {
                        if let Some(ack) = connection.ack.take() {
                            let _ = ack.send(Err("connection closed before it was established".to_owned()));
                        }
                    }
                    _ => {}
                }
            }

            if !connection.client_gone && connection.staging.len() < 65536 {
                loop {
                    match connection.to_stack.try_recv() {
                        Ok(chunk) => connection.staging.extend(chunk),
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            connection.client_gone = true;
                            break;
                        }
                    }
                }
            }

            while socket.can_send() && !connection.staging.is_empty() {
                let (front, back) = connection.staging.as_slices();
                let data = if front.is_empty() { back } else { front };
                match socket.send_slice(data) {
                    Ok(length) if length > 0 => {
                        connection.staging.drain(..length);
                    }
                    _ => break,
                }
            }

            if connection.client_gone && connection.staging.is_empty() && !connection.fin_sent {
                socket.close();
                connection.fin_sent = true;
            }

            let mut client_gone = false;

            // Flush bytes already removed from smoltcp's receive buffer before
            // reading more. A full Tokio channel must apply backpressure, not
            // discard TCP payload.
            while let Some(sender) = connection.from_stack.as_ref() {
                let Some(buffer) = connection.download_staging.pop_front() else {
                    break;
                };
                match sender.try_send(buffer) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(buffer)) => {
                        connection.download_staging.push_front(buffer);
                        break;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        client_gone = true;
                        break;
                    }
                }
            }

            // Do not dequeue from TCP while the userspace client channel is full.
            while !client_gone
                && connection.download_staging.is_empty()
                && connection.from_stack.is_some()
                && socket.can_recv()
            {
                let mut buffer = vec![0u8; 16384];
                match socket.recv_slice(&mut buffer) {
                    Ok(length) if length > 0 => {
                        buffer.truncate(length);
                        connection.download_staging.push_back(buffer);
                        if let Some(sender) = connection.from_stack.as_ref() {
                            if let Some(buffer) = connection.download_staging.pop_front() {
                                match sender.try_send(buffer) {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Full(buffer)) => {
                                        connection.download_staging.push_front(buffer);
                                        break;
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                        client_gone = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    _ => break,
                }
            }

            // Go's net.Conn exposes remote FIN as EOF independently of the
            // still-open client-to-target direction.
            if connection.connected
                && !connection.remote_eof
                && connection.download_staging.is_empty()
                && !socket.may_recv()
            {
                connection.from_stack.take();
                connection.remote_eof = true;
            }

            if client_gone || socket.state() == tcp::State::Closed {
                remove.push(connection.handle);
            }
        }

        if !remove.is_empty() {
            connections.retain(|connection| !remove.contains(&connection.handle));
            for handle in remove {
                sockets.remove(handle);
            }
        }

        thread::sleep(Duration::from_millis(1));
    }
}
