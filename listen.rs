use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{ToSocketAddrs, UdpSocket};

pub(crate) const SOCKET_BUF_SIZE: usize = 625 * 1024;

pub fn listen_udp(addr: &str) -> io::Result<UdpSocket> {
    let addresses = addr.to_socket_addrs()?;
    let mut last_error = None;
    for address in addresses {
        let domain = if address.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
        let result = (|| {
            let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
            socket.set_reuse_address(true)?;
            socket.bind(&address.into())?;
            let _ = socket.set_recv_buffer_size(SOCKET_BUF_SIZE);
            let _ = socket.set_send_buffer_size(SOCKET_BUF_SIZE);
            socket.set_nonblocking(false)?;
            Ok(socket.into())
        })();
        match result {
            Ok(socket) => return Ok(socket),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::AddrNotAvailable, "no address resolved")
    }))
}
