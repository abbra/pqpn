//! `SCM_RIGHTS` file-descriptor passing over Unix sockets.

#![allow(unsafe_code)]

use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::ptr;

fn cmsg_space() -> usize {
    // SAFETY: `CMSG_SPACE` is a pure arithmetic helper.
    unsafe { libc::CMSG_SPACE(size_of::<RawFd>().try_into().unwrap()) as usize }
}

/// Send `fd` to the peer of `sock` as ancillary data.
pub(crate) fn send_fd(sock: &UnixStream, fd: RawFd) -> io::Result<()> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let space = cmsg_space();
    // u64 backing storage guarantees `cmsghdr` alignment.
    let mut cbuf = vec![0u64; space.div_ceil(8)];
    // SAFETY: `msghdr` is plain-old-data for which all-zero is valid.
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = space as _;
    // SAFETY: `msg_control` points at `space` bytes, large enough for one
    // `SCM_RIGHTS` header carrying a single `RawFd`; `CMSG_FIRSTHDR` therefore
    // returns a valid non-null header that we fully initialise.
    unsafe {
        let hdr = libc::CMSG_FIRSTHDR(&raw const msg);
        (*hdr).cmsg_level = libc::SOL_SOCKET;
        (*hdr).cmsg_type = libc::SCM_RIGHTS;
        (*hdr).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>().try_into().unwrap()) as _;
        ptr::copy_nonoverlapping(&raw const fd, libc::CMSG_DATA(hdr).cast::<RawFd>(), 1);
    }
    // SAFETY: `msg` and the buffers it references outlive the call.
    let n = unsafe { libc::sendmsg(sock.as_raw_fd(), &raw const msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Receive one file descriptor sent with [`send_fd`].
///
/// Returns [`io::ErrorKind::UnexpectedEof`] if the peer closed without
/// sending one (for example because namespace setup failed).
pub(crate) fn recv_fd(sock: &UnixStream) -> io::Result<OwnedFd> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let space = cmsg_space();
    let mut cbuf = vec![0u64; space.div_ceil(8)];
    // SAFETY: all-zero is a valid `msghdr`.
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = space as _;
    // SAFETY: `msg` and its buffers are valid for the duration of the call.
    let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "peer closed before sending a file descriptor",
        ));
    }
    // SAFETY: the kernel filled `msg_control`/`msg_controllen`; we only
    // dereference headers returned by `CMSG_FIRSTHDR`/`CMSG_NXTHDR` and read
    // the fd payload of an `SCM_RIGHTS` header, which the kernel has already
    // installed in our fd table (so we own it).
    unsafe {
        let mut hdr = libc::CMSG_FIRSTHDR(&raw const msg);
        while !hdr.is_null() {
            if (*hdr).cmsg_level == libc::SOL_SOCKET && (*hdr).cmsg_type == libc::SCM_RIGHTS {
                let fd = ptr::read_unaligned(libc::CMSG_DATA(hdr).cast::<RawFd>());
                return Ok(OwnedFd::from_raw_fd(fd));
            }
            hdr = libc::CMSG_NXTHDR(&raw const msg, hdr);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "message carried no file descriptor",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn fd_round_trip() {
        let (a, b) = UnixStream::pair().unwrap();
        let (mut pr, pw) = UnixStream::pair().unwrap();
        send_fd(&a, pw.as_raw_fd()).unwrap();
        drop(pw);
        let got = recv_fd(&b).unwrap();
        let mut w = UnixStream::from(got);
        w.write_all(b"hi").unwrap();
        drop(w);
        let mut s = String::new();
        pr.read_to_string(&mut s).unwrap();
        assert_eq!(s, "hi");
    }

    #[test]
    fn eof_without_fd() {
        let (a, b) = UnixStream::pair().unwrap();
        drop(a);
        let err = recv_fd(&b).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
