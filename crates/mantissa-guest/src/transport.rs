use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, unix::AsyncFd},
    net::UnixStream,
};

use crate::PORT;

pub(crate) struct VsockListener(AsyncFd<OwnedFd>);

impl VsockListener {
    /// Binds guest control to vsock so it is separate from workload IP networking.
    pub(crate) fn bind(port: u32) -> Result<Self> {
        let raw = unsafe {
            libc::socket(
                libc::AF_VSOCK,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            )
        };
        ensure!(
            raw >= 0,
            "create guest vsock: {}",
            io::Error::last_os_error()
        );
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        let mut address: libc::sockaddr_vm = unsafe { mem::zeroed() };
        address.svm_family = libc::AF_VSOCK as _;
        address.svm_cid = libc::VMADDR_CID_ANY;
        address.svm_port = port;

        let result = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                &address as *const _ as *const libc::sockaddr,
                mem::size_of_val(&address) as _,
            )
        };
        ensure!(
            result == 0,
            "bind guest vsock: {}",
            io::Error::last_os_error()
        );
        ensure!(
            unsafe { libc::listen(fd.as_raw_fd(), 16) } == 0,
            "listen on guest vsock: {}",
            io::Error::last_os_error()
        );

        // This FD remains nonblocking and is only accessed through its registration.
        Ok(Self(unsafe { AsyncFd::register(fd)? }))
    }

    /// Accepts host connections and closes any connection from another vsock CID.
    pub(crate) async fn accept_host(&self) -> Result<UnixStream> {
        loop {
            let mut ready = self.0.readable().await?;
            let accepted = ready.try_io(|fd| {
                let mut address: libc::sockaddr_vm = unsafe { mem::zeroed() };
                let mut length = mem::size_of_val(&address) as libc::socklen_t;
                let raw = unsafe {
                    libc::accept4(
                        fd.as_raw_fd(),
                        &mut address as *mut _ as *mut libc::sockaddr,
                        &mut length,
                        libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                    )
                };
                if raw < 0 {
                    return Err(io::Error::last_os_error());
                }

                Ok((unsafe { OwnedFd::from_raw_fd(raw) }, address.svm_cid))
            });

            if let Ok(result) = accepted {
                let (fd, cid) = match result {
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    result => result?,
                };
                if cid != libc::VMADDR_CID_HOST {
                    continue;
                }

                // Tokio's UnixStream uses stream I/O without AF_UNIX-specific calls.
                // Keeping this owned FD in one wrapper preserves close-on-drop.
                return Ok(UnixStream::from_std(std::os::unix::net::UnixStream::from(
                    fd,
                ))?);
            }
        }
    }
}

/// Completes Firecracker's socket handshake before the host starts Cap'n Proto RPC.
pub(crate) async fn connect(path: &Path) -> Result<UnixStream> {
    let mut stream = UnixStream::connect(path)
        .await
        .context("connect Firecracker vsock socket")?;
    stream
        .write_all(format!("CONNECT {PORT}\n").as_bytes())
        .await?;

    let mut response = Vec::new();
    loop {
        let byte = stream
            .read_u8()
            .await
            .context("read Firecracker vsock response")?;
        if byte == b'\n' {
            break;
        }
        ensure!(
            response.len() < 64,
            "Firecracker vsock response exceeds 64 bytes"
        );
        response.push(byte);
    }

    let response = std::str::from_utf8(&response)?;
    let port = response
        .strip_prefix("OK ")
        .context("Firecracker rejected vsock connection")?;
    ensure!(
        port.parse::<u32>().is_ok(),
        "invalid Firecracker host-side vsock port"
    );

    Ok(stream)
}
