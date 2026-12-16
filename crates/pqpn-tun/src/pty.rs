//! Minimal POSIX pseudo-terminal (`openpty`) wrapper for driving interactive
//! child processes (such as `kuipa`) when no controlling terminal exists (for
//! example inside `nm-pqpn-service`).

#![allow(unsafe_code)]

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// A master/slave POSIX pseudo-terminal pair with `ECHO` disabled on the slave
/// so secrets written by the parent are never echoed back.
pub struct Pty {
    /// Parent-side master descriptor.
    pub master: OwnedFd,
    /// Child-side slave descriptor (to attach to child `stdin` / `stderr`).
    pub slave: OwnedFd,
}

/// Allocate a new pseudo-terminal pair with `FD_CLOEXEC` set on both
/// descriptors and `ECHO` cleared on the slave.
///
/// # Errors
///
/// Returns an [`io::Error`] if `openpty` or `termios` configuration fails.
pub fn open_pty() -> io::Result<Pty> {
    let mut master_raw: libc::c_int = -1;
    let mut slave_raw: libc::c_int = -1;
    // SAFETY: `openpty` writes valid file descriptors to `master_raw` and
    // `slave_raw` on success; NULL name/termp/winp are permitted by POSIX/Linux.
    let rc = unsafe {
        libc::openpty(
            &raw mut master_raw,
            &raw mut slave_raw,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both descriptors were freshly allocated by `openpty`.
    let master = unsafe { OwnedFd::from_raw_fd(master_raw) };
    let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };

    set_cloexec(master.as_raw_fd())?;
    set_cloexec(slave.as_raw_fd())?;
    disable_echo(slave.as_raw_fd())?;

    Ok(Pty { master, slave })
}

fn set_cloexec(fd: libc::c_int) -> io::Result<()> {
    // SAFETY: valid open fd; `F_GETFD`/`F_SETFD` take plain integer arguments.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn disable_echo(fd: libc::c_int) -> io::Result<()> {
    let mut term = std::mem::MaybeUninit::<libc::termios>::uninit();
    // SAFETY: `fd` is a valid PTY slave; `tcgetattr` initializes `term`.
    if unsafe { libc::tcgetattr(fd, term.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: initialized by `tcgetattr` above.
    let mut term = unsafe { term.assume_init() };
    term.c_lflag &= !libc::ECHO;
    // SAFETY: `term` is a valid `termios` struct for `fd`.
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw const term) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::*;

    #[test]
    fn pty_round_trip_without_echo() {
        let pty = open_pty().expect("open_pty");
        let mut master = std::fs::File::from(pty.master);
        let mut slave = std::fs::File::from(pty.slave);

        slave.write_all(b"Passphrase: ").expect("write prompt");
        let mut buf = [0u8; 32];
        let n = master.read(&mut buf).expect("read prompt");
        assert_eq!(&buf[..n], b"Passphrase: ");

        master.write_all(b"s3cr3t\n").expect("write answer");
        let mut ans = [0u8; 32];
        let m = slave.read(&mut ans).expect("read answer");
        assert_eq!(&ans[..m], b"s3cr3t\n");
    }
}
