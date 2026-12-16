//! Running a child process as another user.
//!
//! `nm-pqpn-service` runs as root, but a `kuipa`-sealed identity belongs to a
//! user: its device key, user-scoped TPM credential and runtime directory are
//! all that user's. The child is started with that user's credentials only.

#![allow(unsafe_code)]

use std::io;
use std::os::unix::process::CommandExt;
use std::process::Command;

/// The effective user ID of this process.
#[must_use]
pub fn effective_uid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Arrange for `cmd` to run as `uid`:`gid` with the owner's supplementary
/// groups, so it keeps the owner's group-based access (e.g. `video` for a
/// camera) without inheriting the caller's privileges. Needs
/// `CAP_SETUID`/`CAP_SETGID`.
pub fn run_as(cmd: &mut Command, uid: u32, gid: u32, groups: Vec<u32>) {
    // SAFETY: the closure runs between `fork` and `exec` and calls only
    // async-signal-safe libc functions (`setgroups`, `setgid`, `setuid`),
    // without allocating or touching shared state.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setgroups(groups.len(), groups.as_ptr().cast::<libc::gid_t>()) != 0
                || libc::setgid(gid) != 0
                || libc::setuid(uid) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}
