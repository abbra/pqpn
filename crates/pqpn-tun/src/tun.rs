//! Linux TUN device creation and async packet I/O.

#![allow(unsafe_code)]

use std::fs::OpenOptions;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;

use pqpn_transport::{Error, PacketDevice, Result};
use tokio::io::unix::AsyncFd;

/// `struct ifreq` as used by `TUNSETIFF` (40 bytes on all Linux ABIs).
#[repr(C)]
struct IfReq {
    name: [u8; libc::IFNAMSIZ],
    flags: libc::c_short,
    _pad: [u8; 22],
}

/// Open `/dev/net/tun` and attach a layer-3 (`IFF_TUN`, no packet-info) device
/// named `name`, returning the non-blocking fd and the kernel-assigned name.
///
/// Requires `CAP_NET_ADMIN` in the user namespace owning the current network
/// namespace — which an unprivileged process holds inside its own namespace.
///
/// # Errors
///
/// Fails if the name is too long, `/dev/net/tun` is unavailable, or the
/// caller lacks the capability.
pub fn open_tun(name: &str) -> io::Result<(OwnedFd, String)> {
    if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid TUN interface name",
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open("/dev/net/tun")?;
    let mut req = IfReq {
        name: [0; libc::IFNAMSIZ],
        #[allow(
            clippy::cast_possible_truncation,
            reason = "IFF_* flags fit in 16 bits"
        )]
        flags: (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short,
        _pad: [0; 22],
    };
    req.name[..name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: `req` is a correctly sized, initialised `ifreq` that lives for
    // the duration of the call; `TUNSETIFF` only reads/writes that struct.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF as _, &raw mut req) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let end = req
        .name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(req.name.len());
    let assigned = String::from_utf8_lossy(&req.name[..end]).into_owned();
    Ok((file.into(), assigned))
}

/// Async [`PacketDevice`] over a TUN file descriptor.
#[derive(Debug)]
pub struct TunDevice {
    fd: AsyncFd<OwnedFd>,
}

impl TunDevice {
    /// Wrap a non-blocking TUN fd. Must be called inside a Tokio runtime.
    ///
    /// # Errors
    ///
    /// Fails if the fd cannot be registered with the reactor.
    pub fn new(fd: OwnedFd) -> io::Result<Self> {
        // `AsyncFd::new` is only deprecated because it accepts raw-fd types;
        // an `OwnedFd` is I/O-safe, and avoiding the newer `register` API keeps
        // the workspace's `tokio = "1"` requirement satisfiable by older 1.x.
        #[allow(deprecated)]
        let fd = AsyncFd::new(fd)?;
        Ok(Self { fd })
    }
}

fn read_fd(fd: i32, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: `buf` is a valid writable region of `buf.len()` bytes.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    #[allow(clippy::cast_sign_loss, reason = "checked non-negative")]
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

fn write_fd(fd: i32, buf: &[u8]) -> io::Result<usize> {
    // SAFETY: `buf` is a valid readable region of `buf.len()` bytes.
    let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
    #[allow(clippy::cast_sign_loss, reason = "checked non-negative")]
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

impl PacketDevice for TunDevice {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<usize> {
        loop {
            let mut guard = self.fd.readable().await.map_err(Error::from)?;
            match guard.try_io(|fd| read_fd(fd.as_raw_fd(), buf)) {
                Ok(res) => return res.map_err(Error::from),
                Err(_would_block) => {}
            }
        }
    }

    fn try_read_packet(&self, buf: &mut [u8]) -> Option<Result<usize>> {
        match read_fd(self.fd.get_ref().as_raw_fd(), buf) {
            Ok(n) => Some(Ok(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
            Err(e) => Some(Err(Error::from(e))),
        }
    }

    async fn write_packet(&self, packet: &[u8]) -> Result<()> {
        loop {
            let mut guard = self.fd.writable().await.map_err(Error::from)?;
            match guard.try_io(|fd| write_fd(fd.as_raw_fd(), packet)) {
                Ok(Ok(_)) => return Ok(()),
                Ok(Err(e)) => return Err(Error::from(e)),
                Err(_would_block) => {}
            }
        }
    }
}
