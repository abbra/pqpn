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

mod fdpass;
mod netlink;
mod netns;
mod tun;

pub use netns::{HELPER_ARG, NetnsChild, NetnsSpec, helper_main, spawn_netns};
pub use tun::{TunDevice, open_tun};
