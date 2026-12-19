//! Rootless user + network namespace setup (the Podman-style trick).

#![allow(unsafe_code)]

use std::ffi::{CString, OsString};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};

use crate::fdpass::{recv_fd, send_fd};
use crate::netlink::{Netlink, if_index};
use crate::tun::{TunDevice, open_tun_queues};

/// First argument that makes the `pqpn` binary act as the in-namespace helper.
pub const HELPER_ARG: &str = "__netns-exec";

/// Exit status used by the helper when namespace setup fails (as `podman`).
const SETUP_FAILED: i32 = 125;

/// Network configuration to apply inside the private namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetnsSpec {
    /// TUN interface name (e.g. `pqpn0`).
    pub ifname: String,
    /// Virtual addresses assigned by the gateway (configured as `/32` or
    /// `/128`); at least one.
    pub addrs: Vec<IpAddr>,
    /// Interface MTU.
    pub mtu: u16,
    /// Destinations routed through the tunnel as `(network, prefix)`. An empty
    /// list installs a default route for each address family in `addrs`.
    pub routes: Vec<(IpAddr, u8)>,
    /// Resolvers written to a private `/etc/resolv.conf` (mount namespace).
    pub dns: Vec<IpAddr>,
    /// Number of `IFF_MULTI_QUEUE` TUN queues to open (`<= 1` uses one fd).
    pub queues: usize,
}

/// A running namespaced command plus the TUN device queues carrying its traffic.
#[derive(Debug)]
pub struct NetnsChild {
    /// The user's command (already `exec`ed inside the namespace).
    pub child: Child,
    /// Packet device queues attached to the namespace's interface.
    pub devices: Vec<TunDevice>,
}

/// Re-execute the current binary as the namespace helper, wait for it to hand
/// back the TUN fd, and return both. Must be called from a Tokio runtime.
///
/// # Errors
///
/// Fails if the helper cannot be spawned, namespace setup fails (the helper
/// prints the reason on stderr), or the fd cannot be registered.
pub async fn spawn_netns(spec: &NetnsSpec, command: &[OsString]) -> io::Result<NetnsChild> {
    if command.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty command"));
    }
    let (ours, theirs) = UnixStream::pair()?;
    let sock_fd: RawFd = theirs.as_raw_fd();

    let join = |items: Vec<String>| {
        if items.is_empty() {
            "-".to_owned()
        } else {
            items.join(",")
        }
    };
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg(HELPER_ARG)
        .arg(sock_fd.to_string())
        .arg(&spec.ifname)
        .arg(join(spec.addrs.iter().map(ToString::to_string).collect()))
        .arg(spec.mtu.to_string())
        .arg(join(
            spec.routes
                .iter()
                .map(|(n, p)| format!("{n}/{p}"))
                .collect(),
        ))
        .arg(join(spec.dns.iter().map(ToString::to_string).collect()))
        .arg(spec.queues.max(1).to_string())
        .arg("--")
        .args(command);
    // SAFETY: the closure runs between fork and exec and only calls the
    // async-signal-safe `fcntl(2)` to clear CLOEXEC on the inherited socket.
    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(sock_fd, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn()?;
    drop(theirs); // so that a failing helper yields EOF rather than a hang

    let received = tokio::task::spawn_blocking(move || {
        let mut fds = Vec::new();
        loop {
            match recv_fd(&ours) {
                Ok(fd) => fds.push(fd),
                Err(err) if err.kind() == io::ErrorKind::UnexpectedEof && !fds.is_empty() => {
                    return Ok(fds);
                }
                Err(err) => return Err(err),
            }
        }
    })
    .await
    .map_err(io::Error::other)?;
    let tun_fds = match received {
        Ok(fds) => fds,
        Err(err) => {
            let _ = child.wait();
            return Err(io::Error::new(
                err.kind(),
                format!("rootless namespace setup failed ({err}); see helper output above"),
            ));
        }
    };
    let devices = tun_fds
        .into_iter()
        .map(TunDevice::new)
        .collect::<io::Result<Vec<_>>>()?;
    Ok(NetnsChild { child, devices })
}

/// Entry point of the helper process (`pqpn __netns-exec ...`).
///
/// Runs single-threaded (required by `unshare(CLONE_NEWUSER)`), builds the
/// namespace, passes the TUN fd to the parent and `exec`s the command. It
/// only returns — with a process exit code — if something failed.
#[must_use]
pub fn helper_main(args: &[OsString]) -> i32 {
    match helper(args) {
        Ok(never) => match never {},
        Err(err) => {
            eprintln!("pqpn: rootless network namespace: {err}");
            SETUP_FAILED
        }
    }
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.to_owned())
}

fn helper(args: &[OsString]) -> io::Result<std::convert::Infallible> {
    let text = |i: usize| -> io::Result<&str> {
        args.get(i)
            .and_then(|a| a.to_str())
            .ok_or_else(|| bad("malformed helper arguments"))
    };
    let sock_fd: RawFd = text(0)?.parse().map_err(|_| bad("bad socket fd"))?;
    let list = |s: &str| -> Vec<String> {
        if s == "-" {
            Vec::new()
        } else {
            s.split(',').map(str::to_owned).collect()
        }
    };
    let spec = NetnsSpec {
        ifname: text(1)?.to_owned(),
        addrs: list(text(2)?)
            .iter()
            .map(|a| a.parse().map_err(|_| bad("bad address")))
            .collect::<io::Result<_>>()?,
        mtu: text(3)?.parse().map_err(|_| bad("bad mtu"))?,
        routes: list(text(4)?)
            .iter()
            .map(|r| {
                let (n, p) = r.split_once('/').ok_or_else(|| bad("bad route"))?;
                Ok((
                    n.parse().map_err(|_| bad("bad route network"))?,
                    p.parse().map_err(|_| bad("bad route prefix"))?,
                ))
            })
            .collect::<io::Result<_>>()?,
        dns: list(text(5)?)
            .iter()
            .map(|d| d.parse().map_err(|_| bad("bad dns address")))
            .collect::<io::Result<_>>()?,
        queues: text(6)?.parse().map_err(|_| bad("bad queue count"))?,
    };
    if text(7)? != "--" || args.len() < 9 {
        return Err(bad("missing command"));
    }
    let command = &args[8..];

    // SAFETY: the parent passed this fd to us (CLOEXEC cleared) and nothing
    // else in this process owns it.
    let sock = unsafe { UnixStream::from_raw_fd(sock_fd) };

    let tuns = enter_and_configure(&spec)?;
    for tun in &tuns {
        send_fd(&sock, tun.as_raw_fd())?;
    }
    drop(tuns);
    drop(sock);

    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..]);
    let err = cmd.exec();
    Err(io::Error::new(
        err.kind(),
        format!("exec {}: {err}", command[0].display()),
    ))
}

/// Create the user/net(/mount) namespaces, then bring up loopback, the TUN
/// device, its address and routes. Returns the TUN fd.
fn enter_and_configure(spec: &NetnsSpec) -> io::Result<Vec<OwnedFd>> {
    // SAFETY: `getuid`/`getgid` are infallible.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let mut flags = libc::CLONE_NEWUSER | libc::CLONE_NEWNET;
    if !spec.dns.is_empty() {
        flags |= libc::CLONE_NEWNS;
    }
    // SAFETY: we are single-threaded (helper runs before any runtime starts),
    // which `CLONE_NEWUSER` requires; `unshare` has no memory-safety impact.
    if unsafe { libc::unshare(flags) } < 0 {
        return Err(annotate(
            &io::Error::last_os_error(),
            "unshare(user+net) — are unprivileged user namespaces enabled?",
        ));
    }
    // Map our own uid/gid to themselves: the command keeps its identity (and
    // file ownership) while this process holds full capabilities in the new
    // userns until `exec` drops them.
    std::fs::write("/proc/self/setgroups", "deny")?;
    std::fs::write("/proc/self/uid_map", format!("{uid} {uid} 1"))?;
    std::fs::write("/proc/self/gid_map", format!("{gid} {gid} 1"))?;

    if !spec.dns.is_empty()
        && let Err(err) = bind_resolv_conf(&spec.dns)
    {
        eprintln!("pqpn: warning: could not install DNS servers: {err}");
    }

    let mut nl = Netlink::open()?;
    nl.link_up(if_index("lo")?, None)?;

    let (tuns, name) = open_tun_queues(&spec.ifname, spec.queues.max(1))?;
    let idx = if_index(&name)?;
    for &addr in &spec.addrs {
        nl.addr_add(idx, addr, if addr.is_ipv4() { 32 } else { 128 })?;
    }
    nl.link_up(idx, Some(u32::from(spec.mtu)))?;
    if spec.routes.is_empty() {
        if spec.addrs.iter().any(IpAddr::is_ipv4) {
            nl.route_add_dev(idx, Ipv4Addr::UNSPECIFIED.into(), 0)?;
        }
        if spec.addrs.iter().any(IpAddr::is_ipv6) {
            nl.route_add_dev(idx, Ipv6Addr::UNSPECIFIED.into(), 0)?;
        }
    }
    for &(net, prefix) in &spec.routes {
        nl.route_add_dev(idx, net, prefix)?;
    }
    Ok(tuns)
}

fn annotate(err: &io::Error, ctx: &str) -> io::Error {
    io::Error::new(err.kind(), format!("{ctx}: {err}"))
}

/// Bind-mount a private resolv.conf over `/etc/resolv.conf` in our mount ns.
fn bind_resolv_conf(dns: &[IpAddr]) -> io::Result<()> {
    let contents = dns.iter().fold(String::new(), |mut acc, d| {
        use std::fmt::Write as _;
        let _ = writeln!(acc, "nameserver {d}");
        acc
    });
    let tmp = std::env::temp_dir().join(format!("pqpn-resolv-{}", std::process::id()));
    std::fs::write(&tmp, contents)?;
    let result = (|| {
        let root = CString::new("/").unwrap();
        // SAFETY: valid NUL-terminated strings, null optional pointers.
        if unsafe {
            libc::mount(
                std::ptr::null(),
                root.as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let src = CString::new(tmp.as_os_str().as_encoded_bytes())
            .map_err(|_| bad("temp path contains NUL"))?;
        let dst = CString::new("/etc/resolv.conf").unwrap();
        // SAFETY: as above.
        if unsafe {
            libc::mount(
                src.as_ptr(),
                dst.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    let _ = std::fs::remove_file(&tmp); // the bind mount keeps the inode alive
    result
}
