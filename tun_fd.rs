use nix::sys::socket::{recvmsg, ControlMessageOwned, MsgFlags};
use std::fs::File;
use std::io::{self, IoSliceMut};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixListener;

pub fn recv_tun_fd(sock_path: &str) -> io::Result<File> {
    crate::raw_diagf!("recvTunFD: listen unix {:?}", sock_path);
    let listener = UnixListener::bind(sock_path).map_err(|error| {
        crate::raw_diagf!("recvTunFD: ListenUnix FAILED: {error}");
        io::Error::new(error.kind(), format!("tun-fd-sock listen: {error}"))
    })?;

    crate::raw_diagf!("recvTunFD: listening, waiting for Android to connect...");
    let (stream, _) = listener.accept().map_err(|error| {
        crate::raw_diagf!("recvTunFD: AcceptUnix FAILED: {error}");
        io::Error::new(error.kind(), format!("tun-fd-sock accept: {error}"))
    })?;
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
    let mut received = None;
    for control_message in message.cmsgs().map_err(|error| {
        crate::raw_diagf!("recvTunFD: ParseSocketControlMessage FAILED: {error}");
        io::Error::from_raw_os_error(error as i32)
    })? {
        if let ControlMessageOwned::ScmRights(fds) = control_message {
            for fd in fds {
                let owned = unsafe { OwnedFd::from_raw_fd(fd) };
                if received.is_none() {
                    received = Some(owned);
                }
            }
        }
    }

    let fd = received.ok_or_else(|| {
        crate::raw_diagf!("recvTunFD: 0 fds in rights message");
        io::Error::new(io::ErrorKind::InvalidData, "tun-fd-sock: fd не получен")
    })?;
    crate::raw_diagf!("recvTunFD: received fd={}", fd.as_raw_fd());
    Ok(File::from(fd))
}
