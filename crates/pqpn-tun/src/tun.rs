//! Linux TUN device creation and async packet I/O.

#![allow(unsafe_code)]

use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Mutex;

use pqpn_transport::{Error, PacketDevice, Result};
use tokio::io::unix::AsyncFd;

use crate::gso::{VNET_HDR_LEN, ZERO_VNET_HDR, decode_vnet_frame};

// Linux `_IOC` direction bits and shifts differ on PowerPC, MIPS, and SPARC
// (`arch/{powerpc,mips,sparc}/include/uapi/asm/ioctl.h`) vs asm-generic.
#[cfg(any(
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "sparc",
    target_arch = "sparc64"
))]
const IOC_DIRSHIFT: u32 = 29;
#[cfg(not(any(
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "sparc",
    target_arch = "sparc64"
)))]
const IOC_DIRSHIFT: u32 = 30;

#[cfg(any(
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "sparc",
    target_arch = "sparc64"
))]
const IOC_WRITE: u32 = 4;
#[cfg(not(any(
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "sparc",
    target_arch = "sparc64"
)))]
const IOC_WRITE: u32 = 1;

const IOC_READ: u32 = 2;

const fn ioc(dir: u32, ty: u8, nr: u8, size: u32) -> u32 {
    (dir << IOC_DIRSHIFT) | (size << 16) | ((ty as u32) << 8) | (nr as u32)
}

const TUNSETOFFLOAD: u32 = ioc(IOC_WRITE, b'T', 208, 4);
const TUNGETIFF: u32 = ioc(IOC_READ, b'T', 210, 4);
const TUN_F_CSUM: libc::c_ulong = 0x01;
const TUN_F_TSO4: libc::c_ulong = 0x02;
const TUN_F_TSO6: libc::c_ulong = 0x04;

#[cfg(not(target_env = "musl"))]
fn ioctl_req(req: u32) -> libc::Ioctl {
    libc::Ioctl::from(req)
}

#[cfg(target_env = "musl")]
const fn ioctl_req(req: u32) -> libc::Ioctl {
    i32::from_ne_bytes(req.to_ne_bytes())
}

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
    let flags = libc::c_short::try_from(libc::IFF_TUN | libc::IFF_NO_PI)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "TUN flags overflow c_short"))?;
    open_tun_with_flags(name, flags)
}

/// Open `queues` multi-queue (`IFF_MULTI_QUEUE`) TUN file descriptors on `name`.
///
/// Falls back to a single-queue [`open_tun`] if `queues <= 1` or if the kernel
/// rejects `IFF_MULTI_QUEUE`.
///
/// # Errors
///
/// Fails if `name` is invalid, `/dev/net/tun` is unavailable, or the caller
/// lacks `CAP_NET_ADMIN`.
pub fn open_tun_queues(name: &str, queues: usize) -> io::Result<(Vec<OwnedFd>, String)> {
    if queues <= 1 {
        let (fd, actual) = open_tun(name)?;
        return Ok((vec![fd], actual));
    }
    let flags = libc::c_short::try_from(libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_MULTI_QUEUE)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "TUN flags overflow c_short"))?;
    let (first, actual) = match open_tun_with_flags(name, flags) {
        Ok(ok) => ok,
        Err(err) if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) => {
            let (fd, actual) = open_tun(name)?;
            return Ok((vec![fd], actual));
        }
        Err(err) => return Err(err),
    };
    let mut fds = Vec::with_capacity(queues);
    fds.push(first);
    for _ in 1..queues {
        let (fd, _) = open_tun_with_flags(&actual, flags)?;
        fds.push(fd);
    }
    Ok((fds, actual))
}

fn open_tun_with_flags(name: &str, flags: libc::c_short) -> io::Result<(OwnedFd, String)> {
    let vnet_flag = libc::c_short::try_from(libc::IFF_VNET_HDR).unwrap_or(0);
    if vnet_flag != 0
        && let Ok((fd, actual)) = open_tun_raw(name, flags | vnet_flag)
    {
        let offload = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6;
        // SAFETY: `fd` is a valid TUN fd; `TUNSETOFFLOAD` takes an unsigned int bitmask.
        let rc = unsafe { libc::ioctl(fd.as_raw_fd(), ioctl_req(TUNSETOFFLOAD), offload) };
        if rc >= 0 {
            return Ok((fd, actual));
        }
    }
    open_tun_raw(name, flags)
}

fn open_tun_raw(name: &str, flags: libc::c_short) -> io::Result<(OwnedFd, String)> {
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
        flags,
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
    vnet_hdr: bool,
    pending: Mutex<VecDeque<Vec<u8>>>,
    scratch: Mutex<Vec<u8>>,
}

impl TunDevice {
    /// Wrap a non-blocking TUN fd. Must be called inside a Tokio runtime.
    ///
    /// # Errors
    ///
    /// Fails if the fd cannot be registered with the reactor.
    pub fn new(fd: OwnedFd) -> io::Result<Self> {
        let mut req = IfReq {
            name: [0; libc::IFNAMSIZ],
            flags: 0,
            _pad: [0; 22],
        };
        // SAFETY: `fd` is a valid TUN fd and `req` is zero-initialized `ifreq`.
        let rc = unsafe { libc::ioctl(fd.as_raw_fd(), ioctl_req(TUNGETIFF), &raw mut req) };
        let vnet_flag = libc::c_short::try_from(libc::IFF_VNET_HDR).unwrap_or(0);
        let vnet_hdr = rc >= 0 && vnet_flag != 0 && (req.flags & vnet_flag) != 0;
        // `AsyncFd::new` is only deprecated because it accepts raw-fd types;
        // an `OwnedFd` is I/O-safe, and avoiding the newer `register` API keeps
        // the workspace's `tokio = "1"` requirement satisfiable by older 1.x.
        #[allow(deprecated)]
        let fd = AsyncFd::new(fd)?;
        Ok(Self {
            fd,
            vnet_hdr,
            pending: Mutex::new(VecDeque::new()),
            scratch: Mutex::new(if vnet_hdr {
                vec![0u8; VNET_HDR_LEN + 65_536]
            } else {
                Vec::new()
            }),
        })
    }

    fn pop_pending(&self, buf: &mut [u8]) -> Option<io::Result<usize>> {
        let mut q = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pkt = q.pop_front()?;
        if pkt.len() > buf.len() {
            return Some(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN packet exceeds read buffer",
            )));
        }
        buf[..pkt.len()].copy_from_slice(&pkt);
        Some(Ok(pkt.len()))
    }

    fn decode_read(&self, raw: &[u8], buf: &mut [u8]) -> io::Result<usize> {
        let mut q = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        decode_vnet_frame(raw, &mut q);
        let Some(first) = q.pop_front() else {
            return Ok(0);
        };
        if first.len() > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN packet exceeds read buffer",
            ));
        }
        buf[..first.len()].copy_from_slice(&first);
        Ok(first.len())
    }
}

fn read_fd(fd: i32, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: `buf` is a valid writable region of `buf.len()` bytes.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

fn write_fd(fd: i32, buf: &[u8]) -> io::Result<usize> {
    // SAFETY: `buf` is a valid readable region of `buf.len()` bytes.
    let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

fn write_vnet_fd(fd: i32, packet: &[u8]) -> io::Result<usize> {
    let iov = [
        libc::iovec {
            iov_base: ZERO_VNET_HDR.as_ptr().cast_mut().cast(),
            iov_len: VNET_HDR_LEN,
        },
        libc::iovec {
            iov_base: packet.as_ptr().cast_mut().cast(),
            iov_len: packet.len(),
        },
    ];
    // SAFETY: `iov` points to two valid readable buffers for the duration of `writev`.
    let n = unsafe { libc::writev(fd, iov.as_ptr(), 2) };
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

impl PacketDevice for TunDevice {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<usize> {
        if let Some(res) = self.pop_pending(buf) {
            return res.map_err(Error::from);
        }
        if !self.vnet_hdr {
            loop {
                let mut guard = self.fd.readable().await.map_err(Error::from)?;
                match guard.try_io(|fd| read_fd(fd.as_raw_fd(), buf)) {
                    Ok(res) => return res.map_err(Error::from),
                    Err(_would_block) => {}
                }
            }
        }
        loop {
            let mut guard = self.fd.readable().await.map_err(Error::from)?;
            let res = guard.try_io(|fd| {
                let mut raw = self
                    .scratch
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let n = read_fd(fd.as_raw_fd(), &mut raw)?;
                if n == 0 {
                    return Ok(Some(0));
                }
                let decoded = self.decode_read(&raw[..n], buf)?;
                Ok(if decoded == 0 { None } else { Some(decoded) })
            });
            match res {
                Ok(Ok(Some(n))) => return Ok(n),
                Ok(Ok(None)) => {}
                Ok(Err(e)) => return Err(Error::from(e)),
                Err(_would_block) => {}
            }
        }
    }

    fn try_read_packet(&self, buf: &mut [u8]) -> Option<Result<usize>> {
        if let Some(res) = self.pop_pending(buf) {
            return Some(res.map_err(Error::from));
        }
        if !self.vnet_hdr {
            return match read_fd(self.fd.get_ref().as_raw_fd(), buf) {
                Ok(n) => Some(Ok(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
                Err(e) => Some(Err(Error::from(e))),
            };
        }
        let mut raw = self
            .scratch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match read_fd(self.fd.get_ref().as_raw_fd(), &mut raw) {
            Ok(0) => Some(Ok(0)),
            Ok(n) => match self.decode_read(&raw[..n], buf) {
                Ok(0) => None,
                Ok(len) => Some(Ok(len)),
                Err(e) => Some(Err(Error::from(e))),
            },
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
            Err(e) => Some(Err(Error::from(e))),
        }
    }

    async fn write_packet(&self, packet: &[u8]) -> Result<()> {
        loop {
            let mut guard = self.fd.writable().await.map_err(Error::from)?;
            let res = if self.vnet_hdr {
                guard.try_io(|fd| write_vnet_fd(fd.as_raw_fd(), packet))
            } else {
                guard.try_io(|fd| write_fd(fd.as_raw_fd(), packet))
            };
            match res {
                Ok(Ok(_)) => return Ok(()),
                Ok(Err(e)) => return Err(Error::from(e)),
                Err(_would_block) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_constants_match_linux_abi() {
        #[cfg(any(
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))]
        {
            assert_eq!(TUNSETOFFLOAD, 0x8004_54d0);
            assert_eq!(TUNGETIFF, 0x4004_54d2);
        }
        #[cfg(not(any(
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        )))]
        {
            assert_eq!(TUNSETOFFLOAD, 0x4004_54d0);
            assert_eq!(TUNGETIFF, 0x8004_54d2);
        }
    }
}
