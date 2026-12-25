//! Running a child process as another user.
//!
//! `nm-pqpn-service` runs as root, but a `kuipa`-sealed identity belongs to a
//! user: its device key, user-scoped TPM credential and runtime directory are
//! all that user's. The child is started with that user's credentials only.

#![allow(unsafe_code)]

use std::io;
use std::os::unix::process::CommandExt;
use std::process::Command;

/// Permanently become `uid`:`gid` with the supplementary `groups`, in every
/// thread. All capabilities go with root, and the kernel marks the process
/// non-dumpable, so that user cannot trace it. Does nothing for `uid` 0.
///
/// # Errors
///
/// Fails without `CAP_SETUID`/`CAP_SETGID`. The credentials may then have
/// changed in part: do not go on serving requests.
pub fn become_user(uid: u32, gid: u32, groups: &[u32]) -> io::Result<()> {
    if uid == 0 {
        return Ok(());
    }
    // SAFETY: `groups` is valid for `groups.len()` IDs; the other calls take no
    // pointers. The libc wrappers (unlike the raw system calls) apply to all threads.
    let done = unsafe {
        libc::setgroups(groups.len(), groups.as_ptr()) == 0
            && libc::setresgid(gid, gid, gid) == 0
            && libc::setresuid(uid, uid, uid) == 0
    };
    if !done {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `setuid` takes no pointers. It must fail now: there is no way back.
    if unsafe { libc::setuid(0) } == 0 {
        return Err(io::Error::other("still able to become root"));
    }
    Ok(())
}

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
