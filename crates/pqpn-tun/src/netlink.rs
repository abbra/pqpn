//! Minimal `NETLINK_ROUTE` client: link up/MTU, IPv4/IPv6 address and route install.
//!
//! Netlink (rather than the legacy `SIOC*` ioctls) keeps the message layout
//! independent of the target architecture's `struct rtentry`/`ifreq` ABI.

#![allow(unsafe_code)]

use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;

const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;

const IFLA_MTU: u16 = 4;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;

const RT_TABLE_MAIN: u8 = 254;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RTN_UNICAST: u8 = 1;
const RTN_UNREACHABLE: u8 = 7;
const RTA_PRIORITY: u16 = 6;
const IFF_UP: u32 = 0x1;

/// A connected `AF_NETLINK`/`NETLINK_ROUTE` socket.
pub(crate) struct Netlink {
    fd: OwnedFd,
    seq: u32,
}

impl Netlink {
    pub(crate) fn open() -> io::Result<Self> {
        // SAFETY: plain `socket(2)` call with constant arguments.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a freshly created fd that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(Self { fd, seq: 0 })
    }

    fn request(
        &mut self,
        ty: u16,
        flags: u16,
        body: &[u8],
        attrs: &[(u16, Vec<u8>)],
    ) -> io::Result<()> {
        self.seq += 1;
        let msg = build_message(ty, flags | NLM_F_REQUEST | NLM_F_ACK, self.seq, body, attrs)?;
        // SAFETY: `msg` is a valid readable buffer of `msg.len()` bytes.
        let sent = unsafe { libc::send(self.fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = [0u8; 4096];
        // SAFETY: `buf` is a valid writable buffer of `buf.len()` bytes.
        let got = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        let got = usize::try_from(got).map_err(|_| io::Error::last_os_error())?;
        parse_ack(&buf[..got])
    }

    /// Set the link administratively up and optionally set its MTU.
    pub(crate) fn link_up(&mut self, ifindex: u32, mtu: Option<u32>) -> io::Result<()> {
        let mut body = vec![0u8; 16]; // struct ifinfomsg
        body[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        body[8..12].copy_from_slice(&IFF_UP.to_ne_bytes()); // ifi_flags
        body[12..16].copy_from_slice(&IFF_UP.to_ne_bytes()); // ifi_change
        let attrs: Vec<_> = mtu
            .map(|m| (IFLA_MTU, m.to_ne_bytes().to_vec()))
            .into_iter()
            .collect();
        self.request(RTM_NEWLINK, 0, &body, &attrs)
    }

    /// Assign `addr/prefix` to the interface.
    pub(crate) fn addr_add(&mut self, ifindex: u32, addr: IpAddr, prefix: u8) -> io::Result<()> {
        let mut body = vec![0u8; 8]; // struct ifaddrmsg
        body[0] = family(addr);
        body[1] = prefix;
        body[3] = RT_SCOPE_UNIVERSE;
        body[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        let a = octets(addr);
        self.request(
            RTM_NEWADDR,
            NLM_F_CREATE | NLM_F_EXCL,
            &body,
            &[(IFA_LOCAL, a.clone()), (IFA_ADDRESS, a)],
        )
    }

    /// Install `net/prefix` as an on-link route through the interface.
    pub(crate) fn route_add_dev(
        &mut self,
        ifindex: u32,
        net: IpAddr,
        prefix: u8,
    ) -> io::Result<()> {
        self.route_add_via(ifindex, net, prefix, None)
    }

    /// Install `net/prefix` through `ifindex` and optional next-hop `gateway`.
    pub(crate) fn route_add_via(
        &mut self,
        ifindex: u32,
        net: IpAddr,
        prefix: u8,
        gateway: Option<IpAddr>,
    ) -> io::Result<()> {
        let (body, attrs) = route_msg(ifindex, net, prefix, gateway);
        self.request(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &body, &attrs)
    }

    /// Install an `unreachable` route (packets get ICMP unreachable) at `metric`.
    pub(crate) fn route_add_unreachable(
        &mut self,
        net: IpAddr,
        prefix: u8,
        metric: u32,
    ) -> io::Result<()> {
        let (body, attrs) = unreachable_msg(net, prefix, metric);
        self.request(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &body, &attrs)
    }

    /// Remove an `unreachable` route installed by [`Self::route_add_unreachable`].
    pub(crate) fn route_del_unreachable(
        &mut self,
        net: IpAddr,
        prefix: u8,
        metric: u32,
    ) -> io::Result<()> {
        let (body, attrs) = unreachable_msg(net, prefix, metric);
        self.request(RTM_DELROUTE, 0, &body, &attrs)
    }

    /// Index of the interface the kernel currently routes `dest` through.
    pub(crate) fn route_oif(&mut self, dest: IpAddr) -> io::Result<u32> {
        self.seq += 1;
        let mut body = vec![0u8; 12]; // struct rtmsg
        body[0] = family(dest);
        body[1] = if dest.is_ipv4() { 32 } else { 128 };
        let msg = build_message(
            RTM_GETROUTE,
            NLM_F_REQUEST,
            self.seq,
            &body,
            &[(RTA_DST, octets(dest))],
        )?;
        // SAFETY: `msg` is a valid readable buffer of `msg.len()` bytes.
        let sent = unsafe { libc::send(self.fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = [0u8; 4096];
        // SAFETY: `buf` is a valid writable buffer of `buf.len()` bytes.
        let got = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        let got = usize::try_from(got).map_err(|_| io::Error::last_os_error())?;
        let reply = &buf[..got];
        if reply.len() >= 6 && u16::from_ne_bytes([reply[4], reply[5]]) == NLMSG_ERROR {
            parse_ack(reply)?;
        }
        // Walk the rtattrs after nlmsghdr (16) + rtmsg (12).
        let mut off = 16 + 12;
        while off + 4 <= reply.len() {
            let len = usize::from(u16::from_ne_bytes([reply[off], reply[off + 1]]));
            let ty = u16::from_ne_bytes([reply[off + 2], reply[off + 3]]);
            if len < 4 || off + len > reply.len() {
                break;
            }
            if ty == RTA_OIF && len == 8 {
                let v = &reply[off + 4..off + 8];
                return Ok(u32::from_ne_bytes([v[0], v[1], v[2], v[3]]));
            }
            off += (len + 3) & !3;
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "route reply has no output interface",
        ))
    }

    /// Remove `net/prefix` through `ifindex` and optional next-hop `gateway`.
    pub(crate) fn route_del_via(
        &mut self,
        ifindex: u32,
        net: IpAddr,
        prefix: u8,
        gateway: Option<IpAddr>,
    ) -> io::Result<()> {
        let (body, attrs) = route_msg(ifindex, net, prefix, gateway);
        self.request(RTM_DELROUTE, 0, &body, &attrs)
    }
}

fn route_msg(
    ifindex: u32,
    net: IpAddr,
    prefix: u8,
    gateway: Option<IpAddr>,
) -> (Vec<u8>, Vec<(u16, Vec<u8>)>) {
    let mut body = vec![0u8; 12]; // struct rtmsg
    body[0] = family(net);
    body[1] = prefix; // rtm_dst_len
    body[4] = RT_TABLE_MAIN;
    body[5] = RTPROT_BOOT;
    body[6] = if gateway.is_some() {
        RT_SCOPE_UNIVERSE
    } else {
        RT_SCOPE_LINK
    };
    body[7] = RTN_UNICAST;
    let mut attrs = Vec::new();
    if prefix > 0 {
        attrs.push((RTA_DST, octets(net)));
    }
    if let Some(gw) = gateway {
        attrs.push((RTA_GATEWAY, octets(gw)));
    }
    attrs.push((RTA_OIF, ifindex.to_ne_bytes().to_vec()));
    (body, attrs)
}

fn unreachable_msg(net: IpAddr, prefix: u8, metric: u32) -> (Vec<u8>, Vec<(u16, Vec<u8>)>) {
    let mut body = vec![0u8; 12];
    body[0] = family(net);
    body[1] = prefix;
    body[4] = RT_TABLE_MAIN;
    body[5] = RTPROT_BOOT;
    body[6] = RT_SCOPE_UNIVERSE;
    body[7] = RTN_UNREACHABLE;
    let mut attrs = Vec::new();
    if prefix > 0 {
        attrs.push((RTA_DST, octets(net)));
    }
    attrs.push((RTA_PRIORITY, metric.to_ne_bytes().to_vec()));
    (body, attrs)
}

const fn family(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    }
}

fn octets(addr: IpAddr) -> Vec<u8> {
    match addr {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

/// Resolve an interface name to its index.
pub(crate) fn if_index(name: &str) -> io::Result<u32> {
    let c = std::ffi::CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name contains NUL"))?;
    // SAFETY: `c` is a valid NUL-terminated string.
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    if idx == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(idx)
    }
}

/// Resolve an interface index to its name.
pub(crate) fn if_name(ifindex: u32) -> io::Result<String> {
    let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: `name` is IF_NAMESIZE bytes, as if_indextoname requires.
    if unsafe { libc::if_indextoname(ifindex, name.as_mut_ptr()) }.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a non-null return means `name` holds a NUL-terminated string.
    let name = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) };
    Ok(name.to_string_lossy().into_owned())
}

fn build_message(
    ty: u16,
    flags: u16,
    seq: u32,
    body: &[u8],
    attrs: &[(u16, Vec<u8>)],
) -> io::Result<Vec<u8>> {
    let mut m = vec![0u8; 16];
    m.extend_from_slice(body);
    for (kind, data) in attrs {
        let len = u16::try_from(4 + data.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "netlink attribute too large")
        })?;
        m.extend_from_slice(&len.to_ne_bytes());
        m.extend_from_slice(&kind.to_ne_bytes());
        m.extend_from_slice(data);
        while !m.len().is_multiple_of(4) {
            m.push(0);
        }
    }
    let total = u32::try_from(m.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "netlink message too large"))?;
    m[0..4].copy_from_slice(&total.to_ne_bytes());
    m[4..6].copy_from_slice(&ty.to_ne_bytes());
    m[6..8].copy_from_slice(&flags.to_ne_bytes());
    m[8..12].copy_from_slice(&seq.to_ne_bytes());
    Ok(m)
}

fn parse_ack(mut buf: &[u8]) -> io::Result<()> {
    while buf.len() >= 16 {
        let len = u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
        let ty = u16::from_ne_bytes(buf[4..6].try_into().unwrap());
        if len < 16 || len > buf.len() {
            break;
        }
        if ty == NLMSG_ERROR && len >= 20 {
            let code = i32::from_ne_bytes(buf[16..20].try_into().unwrap());
            return if code == 0 {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(-code))
            };
        }
        buf = &buf[len.next_multiple_of(4).min(buf.len())..];
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "missing netlink ack",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unreachable_route_has_type_metric_and_no_interface() {
        let (body, attrs) = unreachable_msg(IpAddr::V4([128, 0, 0, 0].into()), 1, 8000);
        assert_eq!(body[7], RTN_UNREACHABLE);
        assert_eq!(body[1], 1);
        assert!(attrs.contains(&(RTA_PRIORITY, 8000u32.to_ne_bytes().to_vec())));
        assert!(attrs.iter().all(|(k, _)| *k != RTA_OIF));
    }

    #[test]
    fn message_layout_is_aligned_and_sized() {
        let m = build_message(
            RTM_NEWADDR,
            1,
            7,
            &[0u8; 8],
            &[(IFA_LOCAL, vec![10, 0, 0, 1])],
        )
        .unwrap();
        assert_eq!(m.len(), 16 + 8 + 8);
        assert_eq!(u32::from_ne_bytes(m[0..4].try_into().unwrap()), 32);
        assert_eq!(u16::from_ne_bytes(m[4..6].try_into().unwrap()), RTM_NEWADDR);
    }

    #[test]
    fn ack_parsing() {
        let mut ok = vec![0u8; 36];
        ok[0..4].copy_from_slice(&36u32.to_ne_bytes());
        ok[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        assert!(parse_ack(&ok).is_ok());
        ok[16..20].copy_from_slice(&(-libc::EEXIST).to_ne_bytes());
        assert_eq!(
            parse_ack(&ok).unwrap_err().raw_os_error(),
            Some(libc::EEXIST)
        );
    }

    #[test]
    fn route_msg_includes_gateway_and_universe_scope() {
        let (body, attrs) = route_msg(
            3,
            IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 10)),
            32,
            Some(IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 50, 1))),
        );
        assert_eq!(body[1], 32);
        assert_eq!(body[6], RT_SCOPE_UNIVERSE);
        assert!(attrs.iter().any(|(k, _)| *k == RTA_DST));
        assert!(attrs.iter().any(|(k, _)| *k == RTA_GATEWAY));
        assert!(attrs.iter().any(|(k, _)| *k == RTA_OIF));
    }
}
