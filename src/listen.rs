use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{SocketAddr, UdpSocket};

pub fn listen_udp(addr: &str) -> io::Result<UdpSocket> {
    let address: SocketAddr = addr.parse().map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let domain = if address.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.bind(&address.into())?;
    socket.set_nonblocking(false)?;
    Ok(socket.into())
}
