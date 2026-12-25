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

use std::net::{IpAddr, Ipv4Addr};

pub use creds::{become_user, effective_uid, run_as};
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

/// Route metric of the fail-closed `unreachable` routes: far above the
/// tunnel's own routes (metric 0), so those win while the tunnel is up.
pub const FAIL_CLOSED_METRIC: u32 = 8000;

/// Install `unreachable` routes for each prefix at [`FAIL_CLOSED_METRIC`], so
/// traffic that the tunnel's routes no longer capture is refused instead of
/// taking the physical default route. Existing identical routes are kept.
///
/// # Errors
///
/// Returns an [`std::io::Error`] if netlink fails (for example, lacking
/// `CAP_NET_ADMIN`).
pub fn block_routes(routes: &[(IpAddr, u8)]) -> std::io::Result<()> {
    let mut nl = netlink::Netlink::open()?;
    for &(net, plen) in routes {
        if let Err(err) = nl.route_add_unreachable(net, plen, FAIL_CLOSED_METRIC)
            && err.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(err);
        }
    }
    Ok(())
}

/// Name of the interface the kernel currently routes `dest` through.
///
/// # Errors
///
/// Returns an [`std::io::Error`] if the netlink route lookup fails.
pub fn route_interface(dest: IpAddr) -> std::io::Result<String> {
    let ifindex = netlink::Netlink::open()?.route_oif(dest)?;
    netlink::if_name(ifindex)
}

/// Remove routes installed by [`block_routes`]; routes that are absent are ignored.
///
/// # Errors
///
/// Returns an [`std::io::Error`] if netlink fails.
pub fn unblock_routes(routes: &[(IpAddr, u8)]) -> std::io::Result<()> {
    let mut nl = netlink::Netlink::open()?;
    for &(net, plen) in routes {
        if let Err(err) = nl.route_del_unreachable(net, plen, FAIL_CLOSED_METRIC)
            && err.raw_os_error() != Some(libc::ESRCH)
            && err.kind() != std::io::ErrorKind::NotFound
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

/// Removes a `/32` gateway bypass route when dropped.
pub struct BypassRouteGuard {
    ifindex: u32,
    dst: IpAddr,
    gateway: Option<IpAddr>,
}

impl Drop for BypassRouteGuard {
    fn drop(&mut self) {
        if let Ok(mut nl) = netlink::Netlink::open() {
            let _ = nl.route_del_via(self.ifindex, self.dst, 32, self.gateway);
        }
    }
}

/// Pin `gateway_ip/32` via the host's current IPv4 default route so enabling
/// exit-node (`0.0.0.0/1` + `128.0.0.0/1`) does not loop the outer HTTPS/2 tunnel.
///
/// Returns `Ok(None)` when `gateway_ip` is loopback or an identical host route
/// already exists; otherwise returns a guard that removes the route on drop.
///
/// # Errors
///
/// Returns an [`std::io::Error`] if `/proc/net/route` has no default IPv4 route
/// or netlink route installation fails.
pub fn pin_gateway_bypass(gateway_ip: Ipv4Addr) -> std::io::Result<Option<BypassRouteGuard>> {
    if gateway_ip.is_loopback() {
        return Ok(None);
    }
    let table = std::fs::read_to_string("/proc/net/route")?;
    let (ifname, gw) = parse_default_route_v4(&table).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no active IPv4 default route in /proc/net/route",
        )
    })?;
    let ifindex = netlink::if_index(&ifname)?;
    let dst = IpAddr::V4(gateway_ip);
    let gateway = gw.map(IpAddr::V4);
    let mut nl = netlink::Netlink::open()?;
    match nl.route_add_via(ifindex, dst, 32, gateway) {
        Ok(()) => Ok(Some(BypassRouteGuard {
            ifindex,
            dst,
            gateway,
        })),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(None),
        Err(err) => Err(err),
    }
}

/// Parse `/proc/net/route` and return `(iface, next_hop)` for the lowest-metric
/// active (`RTF_UP`) IPv4 default route (`00000000`).
fn parse_default_route_v4(proc_net_route: &str) -> Option<(String, Option<Ipv4Addr>)> {
    let mut best: Option<(u32, String, Option<Ipv4Addr>)> = None;
    for line in proc_net_route.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let Some(iface) = cols.next() else { continue };
        let Some(dest) = cols.next() else { continue };
        let Some(gw_hex) = cols.next() else { continue };
        let Some(flags_hex) = cols.next() else {
            continue;
        };
        let _refcnt = cols.next()?;
        let _use = cols.next()?;
        let Some(metric_str) = cols.next() else {
            continue;
        };
        if dest != "00000000" {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(flags_hex, 16) else {
            continue;
        };
        if flags & 0x1 == 0 {
            continue;
        }
        let Ok(gw_raw) = u32::from_str_radix(gw_hex, 16) else {
            continue;
        };
        let metric = metric_str.parse::<u32>().unwrap_or(u32::MAX);
        let gw = (gw_raw != 0).then(|| Ipv4Addr::from(gw_raw.to_ne_bytes()));
        if best.as_ref().is_none_or(|(m, _, _)| metric < *m) {
            best = Some((metric, iface.to_owned(), gw));
        }
    }
    best.map(|(_, iface, gw)| (iface, gw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_default_route_picks_lowest_metric_and_decodes_gateway() {
        let sample = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\t00000000\t0132A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
eth0\t0032A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";
        let (iface, gw) = parse_default_route_v4(sample).expect("default route");
        assert_eq!(iface, "eth0");
        assert_eq!(gw, Some(Ipv4Addr::from(0x0132_A8C0u32.to_ne_bytes())));
    }

    #[test]
    fn parse_default_route_handles_direct_on_link_and_empty_table() {
        let on_link = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
ppp0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0
";
        let (iface, gw) = parse_default_route_v4(on_link).expect("on-link default");
        assert_eq!(iface, "ppp0");
        assert_eq!(gw, None);
        assert!(parse_default_route_v4("Iface\tDestination\n").is_none());
    }
}
