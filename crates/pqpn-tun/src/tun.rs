//! Linux TUN device creation and async packet I/O.

#![allow(unsafe_code)]

use std::fs::OpenOptions;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Mutex;

use pqpn_transport::{Error, PacketBatch, PacketDevice, Result};
use tokio::io::unix::AsyncFd;

use crate::gso::{VNET_HDR_LEN, ZERO_VNET_HDR, decode_vnet_read};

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
    queue: Mutex<Queue>,
}

/// Packets of the last read that were not asked for yet.
#[derive(Debug, Default)]
struct Queue {
    batch: PacketBatch,
    next: usize,
}

impl Queue {
    fn next(&mut self) -> Option<&[u8]> {
        let (data, packets) = self.batch.packets();
        let packet = packets.get(self.next)?.clone();
        self.next += 1;
        Some(&data[packet])
    }

    fn pop(&mut self, buf: &mut [u8]) -> Option<io::Result<usize>> {
        let packet = self.next()?;
        let Some(space) = buf.get_mut(..packet.len()) else {
            return Some(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN packet exceeds read buffer",
            )));
        };
        space.copy_from_slice(packet);
        Some(Ok(packet.len()))
    }

    /// Read again, from a device with `vnet_hdr`. Returns what the device did.
    fn fill(&mut self, fd: i32) -> io::Result<usize> {
        self.batch.clear();
        self.next = 0;
        read_batch(fd, true, false, &mut self.batch)
    }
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
            queue: Mutex::default(),
        })
    }

    /// Consume this [`TunDevice`] and return the underlying [`OwnedFd`].
    #[must_use]
    pub fn into_inner_fd(self) -> OwnedFd {
        self.fd.into_inner()
    }

    fn queue(&self) -> std::sync::MutexGuard<'_, Queue> {
        self.queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Read once from `fd`, straight into `batch`. Returns 0 at the end of the device; a
/// read without a usable packet adds nothing.
fn read_batch(
    fd: i32,
    vnet_hdr: bool,
    allow_gso: bool,
    batch: &mut PacketBatch,
) -> io::Result<usize> {
    let mut hdr = [0u8; VNET_HDR_LEN];
    let hdr_len = if vnet_hdr { VNET_HDR_LEN } else { 0 };
    let (data, packets) = batch.buffer();
    let start = data.len();
    let space = data.spare_capacity_mut();
    let iov = [
        libc::iovec {
            iov_base: hdr.as_mut_ptr().cast(),
            iov_len: hdr_len,
        },
        libc::iovec {
            iov_base: space.as_mut_ptr().cast(),
            iov_len: space.len().min(PacketBatch::READ_SIZE),
        },
    ];
    // SAFETY: `iov` points to two valid writable buffers for the duration of `readv`.
    let n = unsafe { libc::readv(fd, iov.as_ptr(), 2) };
    let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
    let end = start + n.saturating_sub(hdr_len);
    // SAFETY: the kernel has just written the bytes from `start` to `end`, which are
    // within the capacity.
    unsafe { data.set_len(end) };
    if vnet_hdr
        && allow_gso
        && end > start
        && crate::gso::is_passthrough_gso(&hdr, &data[start..end])
    {
        batch.push_gso(hdr, start..end);
        return Ok(n);
    }
    let before = packets.len();
    if vnet_hdr {
        decode_vnet_read(&hdr, data, start, packets);
    } else if end > start {
        packets.push(start..end);
    }
    if packets.len() == before {
        data.truncate(start);
    }
    Ok(n)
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
    write_vnet_with_hdr_fd(fd, &ZERO_VNET_HDR, packet)
}

fn write_vnet_with_hdr_fd(fd: i32, hdr: &[u8; VNET_HDR_LEN], packet: &[u8]) -> io::Result<usize> {
    let iov = [
        libc::iovec {
            iov_base: hdr.as_ptr().cast_mut().cast(),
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
        if let Some(res) = self.queue().pop(buf) {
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
                let mut queue = self.queue();
                if queue.fill(fd.as_raw_fd())? == 0 {
                    return Ok(Some(0));
                }
                queue.pop(buf).transpose()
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
        if let Some(res) = self.queue().pop(buf) {
            return Some(res.map_err(Error::from));
        }
        if !self.vnet_hdr {
            return match read_fd(self.fd.get_ref().as_raw_fd(), buf) {
                Ok(n) => Some(Ok(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
                Err(e) => Some(Err(Error::from(e))),
            };
        }
        let mut queue = self.queue();
        match queue.fill(self.fd.get_ref().as_raw_fd()) {
            Ok(0) => Some(Ok(0)),
            Ok(_) => queue.pop(buf).map(|res| res.map_err(Error::from)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
            Err(e) => Some(Err(Error::from(e))),
        }
    }

    fn supports_vnet_hdr(&self) -> bool {
        self.vnet_hdr
    }

    async fn read_packets(&self, batch: &mut PacketBatch) -> Result<()> {
        self.read_packets_with_gso(batch, false).await
    }

    async fn read_packets_with_gso(&self, batch: &mut PacketBatch, allow_gso: bool) -> Result<()> {
        // Left over if `read_packet` was used before.
        while let Some(packet) = self.queue().next() {
            let (data, packets) = batch.buffer();
            packets.push(data.len()..data.len() + packet.len());
            data.extend_from_slice(packet);
        }
        while batch.is_empty() {
            let mut guard = self.fd.readable().await.map_err(Error::from)?;
            match guard.try_io(|fd| read_batch(fd.as_raw_fd(), self.vnet_hdr, allow_gso, batch)) {
                Ok(Ok(0)) => return Ok(()),
                Ok(Ok(_)) | Err(_) => {}
                Ok(Err(e)) => return Err(Error::from(e)),
            }
        }
        // What else is waiting. An error is reported by the next call.
        let fd = self.fd.get_ref().as_raw_fd();
        while batch.has_room() && matches!(read_batch(fd, self.vnet_hdr, allow_gso, batch), Ok(1..))
        {
        }
        Ok(())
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

    async fn write_vnet_packet(&self, hdr: &[u8; 10], packet: &[u8]) -> Result<()> {
        if !self.vnet_hdr || !crate::gso::valid_vnet_hdr(hdr, packet) {
            return Ok(());
        }
        loop {
            let mut guard = self.fd.writable().await.map_err(Error::from)?;
            match guard.try_io(|fd| write_vnet_with_hdr_fd(fd.as_raw_fd(), hdr, packet)) {
                Ok(Ok(_)) => return Ok(()),
                Ok(Err(e)) => return Err(Error::from(e)),
                Err(_would_block) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use super::*;

    /// A device that is one end of a socket pair, which keeps packets apart like a TUN.
    fn device(vnet_hdr: bool) -> (UnixDatagram, TunDevice) {
        let (kernel, ours) = UnixDatagram::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        let mut device = TunDevice::new(ours.into()).unwrap();
        device.vnet_hdr = vnet_hdr;
        (kernel, device)
    }

    fn contents(batch: &mut PacketBatch) -> Vec<Vec<u8>> {
        let (data, packets) = batch.packets();
        let packets = packets.iter().map(|p| data[p.clone()].to_vec()).collect();
        batch.clear();
        packets
    }

    #[tokio::test]
    async fn a_batch_has_all_packets_that_wait() {
        for vnet_hdr in [false, true] {
            let (kernel, device) = device(vnet_hdr);
            let send = |packet: &[u8]| {
                let hdr: &[u8] = if vnet_hdr { &ZERO_VNET_HDR } else { &[] };
                kernel.send(&[hdr, packet].concat()).unwrap();
            };
            let mut batch = PacketBatch::new();
            for round in 0..3 {
                send(&[round]);
                send(&[round; 1400]);
                device.read_packets(&mut batch).await.unwrap();
                let expected = [vec![round], vec![round; 1400]];
                assert_eq!(contents(&mut batch), expected);
            }
            // Mixed with reads of one packet.
            send(b"one");
            send(b"two");
            let mut buf = [0u8; 9];
            assert_eq!(device.read_packet(&mut buf).await.unwrap(), 3);
            device.read_packets(&mut batch).await.unwrap();
            assert_eq!(contents(&mut batch), [b"two"]);
            assert!(device.try_read_packet(&mut buf).is_none());
        }
    }

    #[tokio::test]
    async fn a_segmented_packet_is_read_as_its_parts() {
        let (kernel, device) = device(true);
        let mut frame = vec![0u8; VNET_HDR_LEN + 40 + 2500];
        frame[1] = 1; // TCP over IPv4
        frame[4..6].copy_from_slice(&1000u16.to_le_bytes());
        frame[VNET_HDR_LEN] = 0x45;
        frame[VNET_HDR_LEN + 9] = 6;
        frame[VNET_HDR_LEN + 32] = 0x50;
        kernel.send(&frame).unwrap();
        let mut batch = PacketBatch::new();
        device.read_packets(&mut batch).await.unwrap();
        let lengths = contents(&mut batch)
            .iter()
            .map(Vec::len)
            .collect::<Vec<_>>();
        assert_eq!(lengths, [1040, 1040, 540]);

        kernel.send(&frame).unwrap();
        let mut buf = [0u8; 1500];
        assert_eq!(device.read_packet(&mut buf).await.unwrap(), 1040);
        assert_eq!(device.try_read_packet(&mut buf).unwrap().unwrap(), 1040);
        // The rest goes into the batch.
        device.read_packets(&mut batch).await.unwrap();
        assert_eq!(contents(&mut batch)[0].len(), 540);
    }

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
