//! Rootless Linux L3 dataplane for PQPN, modelled on rootless Podman networking.
//!
//! An unprivileged user cannot create a TUN device in the host network
//! namespace. They *can*, however, create a private **user + network
//! namespace** in which they hold `CAP_NET_ADMIN`, create and configure a TUN
//! device there, and hand the TUN file descriptor back to an ordinary
//! unprivileged process outside the namespace (`SCM_RIGHTS`). That outside
//! process — `pqpn connect` — owns the post-quantum tunnel and shuttles raw IP
//! packets between the TUN fd and the gateway, exactly like `pasta` or
//! `slirp4netns` do for Podman.
//!
//! Inside the namespace the OS sees a perfectly normal interface, address and
//! routing table, so **any** program (TCP, UDP, ICMP, raw sockets, `ping`,
//! `ssh`, ...) is routed through the VPN without proxy awareness.
//!
//! ```text
//!   host netns (unprivileged)              private user+net namespace
//!  ┌───────────────────────────┐          ┌─────────────────────────────┐
//!  │ pqpn connect ── HTTPS/2 ──┼─► gw     │  pqpn0 10.100.0.2/32        │
//!  │   TunnelMux ⇄ TunDevice ◄─┼── fd ────┼─ routes: 10.100.0.0/16 dev  │
//!  └───────────────────────────┘          │  <command> (ssh, ping, ...) │
//!                                         └─────────────────────────────┘
//! ```
//!
//! The crate is Linux-only and is the single place in the workspace that needs
//! `unsafe` (raw syscalls); each block is documented with its safety argument.
#![cfg(target_os = "linux")]
#![deny(unsafe_op_in_unsafe_fn)]

mod creds;
mod fdpass;
mod gso;
mod netlink;
mod netns;
mod pty;
mod tun;

use std::net::IpAddr;

pub use creds::{effective_uid, run_as};
pub use netns::{HELPER_ARG, NetnsChild, NetnsSpec, helper_main, spawn_netns};
pub use pty::{Pty, open_pty};
pub use tun::{TunDevice, open_tun, open_tun_queues};

/// Install each `(network, prefix_len)` route via an existing interface,
/// ignoring routes that already exist. Used to pick up new site-to-site
/// subnets without recreating the TUN.
///
/// # Errors
///
/// Returns an [`std::io::Error`] if netlink fails (for example, lacking
/// `CAP_NET_ADMIN`).
pub fn add_routes(ifname: &str, routes: &[(IpAddr, u8)]) -> std::io::Result<()> {
    let ifindex = netlink::if_index(ifname)?;
    let mut nl = netlink::Netlink::open()?;
    for &(net, plen) in routes {
        if let Err(err) = nl.route_add_dev(ifindex, net, plen)
            && err.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(err);
        }
    }
    Ok(())
}

/// Configure an already-opened TUN interface in the current network namespace:
/// assign each `(address, prefix)` in `addrs` (IPv4 and/or IPv6), bring the
/// link up with `mtu`, and install each `(network, prefix_len)` route via the
/// interface (ignoring `EEXIST`).
///
/// # Errors
///
/// Returns an [`std::io::Error`] if netlink setup fails (for example, lacking
/// `CAP_NET_ADMIN`).
pub fn configure_tun(
    ifname: &str,
    addrs: &[(IpAddr, u8)],
    mtu: u16,
    routes: &[(IpAddr, u8)],
) -> std::io::Result<()> {
    let ifindex = netlink::if_index(ifname)?;
    let mut nl = netlink::Netlink::open()?;
    for &(addr, prefix) in addrs {
        if let Err(err) = nl.addr_add(ifindex, addr, prefix)
            && err.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(err);
        }
    }
    nl.link_up(ifindex, Some(u32::from(mtu)))?;
    for &(net, plen) in routes {
        if let Err(err) = nl.route_add_dev(ifindex, net, plen)
            && err.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(err);
        }
    }
    Ok(())
}
