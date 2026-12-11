use nix::sys::socket::{
    accept, bind, listen, socket, AddressFamily, Backlog, SockFlag, SockType, UnixAddr,
};
use nix::sys::socket::{recvmsg, ControlMessageOwned, MsgFlags};
use std::fs::{self, File};
use std::io::{self, IoSliceMut};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;

struct UnixSocketPathCleanup(PathBuf);

impl Drop for UnixSocketPathCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub fn recv_tun_fd(sock_path: &str) -> io::Result<File> {
    crate::raw_diagf!("recvTunFD: listen unix {:?}", sock_path);

    if let Some(name) = sock_path.strip_prefix('@') {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let address = UnixAddr::new_abstract(name.as_bytes()).map_err(nix_error)?;
            let listener = socket(
                AddressFamily::Unix,
                SockType::Stream,
                SockFlag::empty(),
                None,
            )
            .map_err(nix_error)?;
            bind(listener.as_raw_fd(), &address).map_err(|error| {
                crate::raw_diagf!("recvTunFD: ListenUnix FAILED: {error}");
                nix_error(error)
            })?;
            listen(&listener, Backlog::MAXCONN).map_err(nix_error)?;
            crate::raw_diagf!("recvTunFD: listening, waiting for Android to connect...");
            let fd = accept(listener.as_raw_fd()).map_err(|error| {
                crate::raw_diagf!("recvTunFD: AcceptUnix FAILED: {error}");
                nix_error(error)
            })?;
            let stream = unsafe { UnixStream::from_raw_fd(fd) };
            return recv_tun_fd_from_stream(stream);
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = name;
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "abstract Unix sockets are only supported on Linux and Android",
            ));
        }
    }

    let listener = UnixListener::bind(sock_path).map_err(|error| {
        crate::raw_diagf!("recvTunFD: ListenUnix FAILED: {error}");
        io::Error::new(error.kind(), format!("tun-fd-sock listen: {error}"))
    })?;
    let _socket_path_cleanup = UnixSocketPathCleanup(PathBuf::from(sock_path));
    crate::raw_diagf!("recvTunFD: listening, waiting for Android to connect...");
    let (stream, _) = listener.accept().map_err(|error| {
        crate::raw_diagf!("recvTunFD: AcceptUnix FAILED: {error}");
        io::Error::new(error.kind(), format!("tun-fd-sock accept: {error}"))
    })?;
    recv_tun_fd_from_stream(stream)
}

fn nix_error(error: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(error as i32)
}

fn recv_tun_fd_from_stream(stream: UnixStream) -> io::Result<File> {
    crate::raw_diagf!("recvTunFD: accept OK, waiting for SCM_RIGHTS...");
    let mut payload = [0u8; 4];
    let mut iov = [IoSliceMut::new(&mut payload)];
    let mut control = nix::cmsg_space!([i32; 1]);
    let message = recvmsg::<()>(
        stream.as_raw_fd(),
        &mut iov,
        Some(&mut control),
        MsgFlags::empty(),
    )
    .map_err(|error| {
        crate::raw_diagf!("recvTunFD: ReadMsgUnix FAILED: {error}");
        io::Error::from_raw_os_error(error as i32)
    })?;

    crate::raw_diagf!("recvTunFD: ReadMsgUnix OK, oobn={}", message.bytes);
    let control_message = message
        .cmsgs()
        .map_err(|error| {
            crate::raw_diagf!("recvTunFD: ParseSocketControlMessage FAILED: {error}");
            io::Error::from_raw_os_error(error as i32)
        })?
        .next()
        .ok_or_else(|| {
            crate::raw_diagf!("recvTunFD: 0 control messages received");
            io::Error::new(
                io::ErrorKind::InvalidData,
                "tun-fd-sock: контрольное сообщение не получено",
            )
        })?;

    let fds = match control_message {
        ControlMessageOwned::ScmRights(fds) => fds,
        _ => {
            crate::raw_diagf!("recvTunFD: first control message is not SCM_RIGHTS");
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tun-fd-sock: первое контрольное сообщение не содержит fd",
            ));
        }
    };
    let mut received = None;
    for fd in fds {
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        if received.is_none() {
            received = Some(owned);
        }
    }

    let fd = received.ok_or_else(|| {
        crate::raw_diagf!("recvTunFD: 0 fds in rights message");
        io::Error::new(io::ErrorKind::InvalidData, "tun-fd-sock: fd не получен")
    })?;
    crate::raw_diagf!("recvTunFD: received fd={}", fd.as_raw_fd());
    Ok(File::from(fd))
}
