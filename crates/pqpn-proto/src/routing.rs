//! IPv4/IPv6 CIDR prefixes, longest-prefix-match routing tables, route
//! advertisement, L3 packet header inspection, split-tunneling, and ACLs.

use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::wire::{Reader, Writer};

/// Default VPN tunnel MTU (leaves room for HTTPS/2 + AEAD framing overhead).
pub const DEFAULT_MTU: u16 = 1380;

/// Validated IPv4 or IPv6 CIDR network prefix (host bits masked to zero).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpNet {
    /// IPv4 network prefix (`0..=32`).
    V4 {
        /// Masked network address.
        network: Ipv4Addr,
        /// Prefix length in bits (`0..=32`).
        prefix_len: u8,
    },
    /// IPv6 network prefix (`0..=128`).
    V6 {
        /// Masked network address.
        network: Ipv6Addr,
        /// Prefix length in bits (`0..=128`).
        prefix_len: u8,
    },
}

impl IpNet {
    /// Construct a validated CIDR prefix, masking off any host bits.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] if `prefix_len` exceeds `32` (IPv4) or
    /// `128` (IPv6).
    pub const fn new(addr: IpAddr, prefix_len: u8) -> Result<Self> {
        match addr {
            IpAddr::V4(v4) => {
                if prefix_len > 32 {
                    return Err(Error::Malformed("IPv4 prefix length"));
                }
                let mask = v4_mask(prefix_len);
                let masked = Ipv4Addr::from_bits(v4.to_bits() & mask);
                Ok(Self::V4 {
                    network: masked,
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                if prefix_len > 128 {
                    return Err(Error::Malformed("IPv6 prefix length"));
                }
                let mask = v6_mask(prefix_len);
                let masked = Ipv6Addr::from_bits(v6.to_bits() & mask);
                Ok(Self::V6 {
                    network: masked,
                    prefix_len,
                })
            }
        }
    }

    /// Construct a host `/32` or `/128` prefix for a single [`IpAddr`].
    #[must_use]
    pub const fn host(addr: IpAddr) -> Self {
        match addr {
            IpAddr::V4(network) => Self::V4 {
                network,
                prefix_len: 32,
            },
            IpAddr::V6(network) => Self::V6 {
                network,
                prefix_len: 128,
            },
        }
    }

    /// Prefix length in bits.
    #[must_use]
    pub const fn prefix_len(self) -> u8 {
        match self {
            Self::V4 { prefix_len, .. } | Self::V6 { prefix_len, .. } => prefix_len,
        }
    }

    /// Network address with host bits zeroed.
    #[must_use]
    pub const fn network(self) -> IpAddr {
        match self {
            Self::V4 { network, .. } => IpAddr::V4(network),
            Self::V6 { network, .. } => IpAddr::V6(network),
        }
    }

    /// The address, if this is a network of just one.
    #[must_use]
    pub const fn as_host(self) -> Option<IpAddr> {
        match self {
            Self::V4 {
                network,
                prefix_len: 32,
            } => Some(IpAddr::V4(network)),
            Self::V6 {
                network,
                prefix_len: 128,
            } => Some(IpAddr::V6(network)),
            _ => None,
        }
    }

    /// Returns `true` if `addr` falls within this CIDR prefix.
    #[must_use]
    pub const fn contains(self, addr: IpAddr) -> bool {
        match (self, addr) {
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V4(v4),
            ) => (v4.to_bits() & v4_mask(prefix_len)) == network.to_bits(),
            (
                Self::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(v6),
            ) => (v6.to_bits() & v6_mask(prefix_len)) == network.to_bits(),
            _ => false,
        }
    }

    /// Returns the intersection of two CIDR prefixes, or `None` if they do not
    /// overlap or belong to different address families.
    #[must_use]
    pub const fn intersect(self, other: Self) -> Option<Self> {
        match (self, other) {
            (
                Self::V4 {
                    network: n1,
                    prefix_len: p1,
                },
                Self::V4 {
                    network: n2,
                    prefix_len: p2,
                },
            ) => {
                if p1 <= p2 {
                    if self.contains(IpAddr::V4(n2)) {
                        Some(other)
                    } else {
                        None
                    }
                } else if other.contains(IpAddr::V4(n1)) {
                    Some(self)
                } else {
                    None
                }
            }
            (
                Self::V6 {
                    network: n1,
                    prefix_len: p1,
                },
                Self::V6 {
                    network: n2,
                    prefix_len: p2,
                },
            ) => {
                if p1 <= p2 {
                    if self.contains(IpAddr::V6(n2)) {
                        Some(other)
                    } else {
                        None
                    }
                } else if other.contains(IpAddr::V6(n1)) {
                    Some(self)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Returns `true` if the two CIDR prefixes share at least one address.
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        self.intersect(other).is_some()
    }

    pub(crate) fn write_to(&self, w: &mut Writer) {
        match *self {
            Self::V4 {
                network,
                prefix_len,
            } => {
                w.u8(4).u8(prefix_len).fixed(&network.octets());
            }
            Self::V6 {
                network,
                prefix_len,
            } => {
                w.u8(6).u8(prefix_len).fixed(&network.octets());
            }
        }
    }

    pub(crate) fn read_from(r: &mut Reader<'_>) -> Result<Self> {
        let family = r.u8()?;
        let prefix_len = r.u8()?;
        match family {
            4 => Self::new(IpAddr::V4(Ipv4Addr::from(r.fixed::<4>()?)), prefix_len),
            6 => Self::new(IpAddr::V6(Ipv6Addr::from(r.fixed::<16>()?)), prefix_len),
            _ => Err(Error::Malformed("CIDR address family")),
        }
    }
}

const fn v4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

const fn v6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 {
                network,
                prefix_len,
            } => write!(f, "{network}/{prefix_len}"),
            Self::V6 {
                network,
                prefix_len,
            } => write!(f, "{network}/{prefix_len}"),
        }
    }
}

impl fmt::Debug for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IpNet({self})")
    }
}

impl FromStr for IpNet {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let (addr_str, prefix_str) = s
            .trim()
            .split_once('/')
            .ok_or(Error::Malformed("CIDR missing '/'"))?;
        let addr: IpAddr = addr_str
            .parse()
            .map_err(|_| Error::Malformed("CIDR IP address"))?;
        let prefix_len: u8 = prefix_str
            .parse()
            .map_err(|_| Error::Malformed("CIDR prefix length"))?;
        Self::new(addr, prefix_len)
    }
}

impl Serialize for IpNet {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for IpNet {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Whether `d` is a lowercase LDH domain without leading or trailing dot, as
/// pushed in [`RouteConfig::dns_domains`].
#[must_use]
pub fn valid_dns_domain(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

// ── RouteConfig (gateway -> client pushed configuration) ────────────────────

/// Gateway-pushed virtual IP, DNS, MTU, and split-tunnel route advertisement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteConfig {
    /// Virtual IPv4 address assigned to this peer (if IPv4 is enabled).
    pub assigned_ipv4: Option<Ipv4Addr>,
    /// Virtual IPv6 address assigned to this peer (if IPv6 is enabled).
    pub assigned_ipv6: Option<Ipv6Addr>,
    /// Gateway-advertised CIDRs to route through the VPN tunnel.
    pub routes: Vec<IpNet>,
    /// DNS resolvers pushed by the gateway.
    pub dns_servers: Vec<IpAddr>,
    /// When non-empty, `dns_servers` are used only for names under these
    /// domains (split DNS); other names keep using the client's own resolvers.
    /// Lowercase LDH domains without leading or trailing dots.
    pub dns_domains: Vec<String>,
    /// Recommended L3 tunnel MTU.
    pub mtu: u16,
}

impl Default for RouteConfig {
    fn default() -> Self {
        Self {
            assigned_ipv4: None,
            assigned_ipv6: None,
            routes: Vec::new(),
            dns_servers: Vec::new(),
            dns_domains: Vec::new(),
            mtu: DEFAULT_MTU,
        }
    }
}

impl RouteConfig {
    /// Encode to canonical wire bytes for [`FrameKind::RouteConfig`](crate::FrameKind::RouteConfig).
    ///
    /// # Errors
    ///
    /// Returns [`Error::FrameTooLarge`] if route or DNS counts exceed `u8::MAX`.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut w = Writer::with_capacity(256);
        w.fixed(&self.mtu.to_be_bytes());
        match self.assigned_ipv4 {
            Some(v4) => {
                w.u8(1).fixed(&v4.octets());
            }
            None => {
                w.u8(0);
            }
        }
        match self.assigned_ipv6 {
            Some(v6) => {
                w.u8(1).fixed(&v6.octets());
            }
            None => {
                w.u8(0);
            }
        }
        let n_routes =
            u8::try_from(self.routes.len()).map_err(|_| Error::FrameTooLarge(self.routes.len()))?;
        w.u8(n_routes);
        for net in &self.routes {
            net.write_to(&mut w);
        }
        let n_dns = u8::try_from(self.dns_servers.len())
            .map_err(|_| Error::FrameTooLarge(self.dns_servers.len()))?;
        w.u8(n_dns);
        for dns in &self.dns_servers {
            match *dns {
                IpAddr::V4(v4) => {
                    w.u8(4).fixed(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    w.u8(6).fixed(&v6.octets());
                }
            }
        }
        // Optional trailer, absent when empty so older clients still decode.
        if !self.dns_domains.is_empty() {
            let n = u8::try_from(self.dns_domains.len())
                .map_err(|_| Error::FrameTooLarge(self.dns_domains.len()))?;
            w.u8(n);
            for d in &self.dns_domains {
                if !valid_dns_domain(d) {
                    return Err(Error::Malformed("DNS domain"));
                }
                // Validated above: at most 253 bytes.
                w.u8(u8::try_from(d.len()).map_err(|_| Error::Malformed("DNS domain"))?)
                    .fixed(d.as_bytes());
            }
        }
        Ok(w.finish())
    }

    /// Decode from canonical wire bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] for truncated or invalid encodings.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "RouteConfig");
        let mtu = u16::from_be_bytes(r.fixed::<2>()?);
        let assigned_ipv4 = match r.u8()? {
            0 => None,
            1 => Some(Ipv4Addr::from(r.fixed::<4>()?)),
            _ => return Err(Error::Malformed("assigned_ipv4 flag")),
        };
        let assigned_ipv6 = match r.u8()? {
            0 => None,
            1 => Some(Ipv6Addr::from(r.fixed::<16>()?)),
            _ => return Err(Error::Malformed("assigned_ipv6 flag")),
        };
        let n_routes = usize::from(r.u8()?);
        let mut routes = Vec::with_capacity(n_routes);
        for _ in 0..n_routes {
            routes.push(IpNet::read_from(&mut r)?);
        }
        let n_dns = usize::from(r.u8()?);
        let mut dns_servers = Vec::with_capacity(n_dns);
        for _ in 0..n_dns {
            match r.u8()? {
                4 => dns_servers.push(IpAddr::V4(Ipv4Addr::from(r.fixed::<4>()?))),
                6 => dns_servers.push(IpAddr::V6(Ipv6Addr::from(r.fixed::<16>()?))),
                _ => return Err(Error::Malformed("DNS address family")),
            }
        }
        let mut dns_domains = Vec::new();
        if r.remaining() > 0 {
            let n = usize::from(r.u8()?);
            if n == 0 {
                return Err(Error::Malformed("empty DNS domain list"));
            }
            for _ in 0..n {
                let len = usize::from(r.u8()?);
                let domain = String::from_utf8(r.slice(len)?.to_vec())
                    .map_err(|_| Error::Malformed("DNS domain"))?;
                if !valid_dns_domain(&domain) {
                    return Err(Error::Malformed("DNS domain"));
                }
                dns_domains.push(domain);
            }
        }
        r.finish()?;
        Ok(Self {
            assigned_ipv4,
            assigned_ipv6,
            routes,
            dns_servers,
            dns_domains,
            mtu,
        })
    }
}

// ── Longest-prefix-match RoutingTable ───────────────────────────────────────

/// Seeded fast hasher for trusted IPv4/IPv6 host keys.
#[derive(Clone, Debug)]
struct IpHashBuilder {
    seed: u64,
}

impl Default for IpHashBuilder {
    fn default() -> Self {
        Self {
            seed: RandomState::new().hash_one(0u64),
        }
    }
}

impl BuildHasher for IpHashBuilder {
    type Hasher = IpHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        IpHasher { state: self.seed }
    }
}

struct IpHasher {
    state: u64,
}

impl Hasher for IpHasher {
    #[inline]
    fn write_u32(&mut self, v: u32) {
        self.state = (self.state ^ u64::from(v)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }

    #[inline]
    #[expect(clippy::cast_possible_truncation)]
    fn write_u128(&mut self, v: u128) {
        let lo = v as u64;
        let hi = (v >> 64) as u64;
        self.state = (self.state ^ lo).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        self.state = (self.state ^ hi).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.state = (self.state ^ u64::from(b)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.state ^ (self.state >> 32)
    }
}

/// Longest-prefix-match CIDR routing table for IPv4 and IPv6.
///
/// Single addresses, such as those of connected devices, are hashed, so their
/// number does not matter. Wider networks are few and are searched in turn.
#[derive(Debug, Clone)]
pub struct RoutingTable<T> {
    hosts_v4: HashMap<u32, T, IpHashBuilder>,
    hosts_v6: HashMap<u128, T, IpHashBuilder>,
    nets: Vec<(IpNet, T)>,
}

impl<T> Default for RoutingTable<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> RoutingTable<T> {
    /// Create an empty routing table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            hosts_v4: HashMap::with_hasher(IpHashBuilder::default()),
            hosts_v6: HashMap::with_hasher(IpHashBuilder::default()),
            nets: Vec::new(),
        }
    }

    /// Insert or replace the route for `net`.
    pub fn insert(&mut self, net: IpNet, target: T) {
        match net.as_host() {
            Some(IpAddr::V4(v4)) => {
                self.hosts_v4.insert(v4.to_bits(), target);
            }
            Some(IpAddr::V6(v6)) => {
                self.hosts_v6.insert(v6.to_bits(), target);
            }
            None => {
                if let Some((_, existing)) = self.nets.iter_mut().find(|(n, _)| *n == net) {
                    *existing = target;
                } else {
                    self.nets.push((net, target));
                }
            }
        }
    }

    /// Exact-match lookup of the route installed for `net`.
    #[must_use]
    pub fn get(&self, net: IpNet) -> Option<&T> {
        match net.as_host() {
            Some(IpAddr::V4(v4)) => self.hosts_v4.get(&v4.to_bits()),
            Some(IpAddr::V6(v6)) => self.hosts_v6.get(&v6.to_bits()),
            None => self.nets.iter().find(|(n, _)| *n == net).map(|(_, t)| t),
        }
    }

    /// Remove the route for `net`, returning its previous target if present.
    pub fn remove(&mut self, net: IpNet) -> Option<T> {
        match net.as_host() {
            Some(IpAddr::V4(v4)) => self.hosts_v4.remove(&v4.to_bits()),
            Some(IpAddr::V6(v6)) => self.hosts_v6.remove(&v6.to_bits()),
            None => {
                let pos = self.nets.iter().position(|(n, _)| *n == net)?;
                Some(self.nets.swap_remove(pos).1)
            }
        }
    }

    /// Perform longest-prefix-match lookup for `addr`.
    #[inline]
    #[must_use]
    pub fn lookup(&self, addr: IpAddr) -> Option<(IpNet, &T)> {
        // No prefix is longer than that of a single address.
        match addr {
            IpAddr::V4(v4) => {
                if let Some(target) = self.hosts_v4.get(&v4.to_bits()) {
                    return Some((IpNet::host(addr), target));
                }
            }
            IpAddr::V6(v6) => {
                if !self.hosts_v6.is_empty()
                    && let Some(target) = self.hosts_v6.get(&v6.to_bits())
                {
                    return Some((IpNet::host(addr), target));
                }
            }
        }
        if self.nets.is_empty() {
            return None;
        }
        self.nets
            .iter()
            .filter(|(net, _)| net.contains(addr))
            .max_by_key(|(net, _)| net.prefix_len())
            .map(|(net, target)| (*net, target))
    }

    /// Number of installed routes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.hosts_v4.len() + self.hosts_v6.len() + self.nets.len()
    }

    /// Returns `true` if the table has no routes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hosts_v4.is_empty() && self.hosts_v6.is_empty() && self.nets.is_empty()
    }

    /// Iterate over every installed `(IpNet, &T)` entry (IPv4 hosts, IPv6
    /// hosts, and prefix routes).
    pub fn iter(&self) -> impl Iterator<Item = (IpNet, &T)> {
        let v4 = self
            .hosts_v4
            .iter()
            .map(|(&bits, target)| (IpNet::host(IpAddr::V4(Ipv4Addr::from_bits(bits))), target));
        let v6 = self
            .hosts_v6
            .iter()
            .map(|(&bits, target)| (IpNet::host(IpAddr::V6(Ipv6Addr::from_bits(bits))), target));
        let nets = self.nets.iter().map(|(net, target)| (*net, target));
        v4.chain(v6).chain(nets)
    }
}

// ── L3 IPv4/IPv6 packet header inspection ───────────────────────────────────

/// Parsed L3 metadata extracted from a raw IPv4 or IPv6 packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpPacketMeta {
    /// Source IP address.
    pub src: IpAddr,
    /// Destination IP address.
    pub dst: IpAddr,
    /// IPv4 protocol or IPv6 next-header number.
    pub protocol: u8,
}

/// Bounds-checked parser extracting source/destination IPs from a raw IPv4 or
/// IPv6 packet without `unsafe`.
///
/// # Errors
///
/// Returns [`Error::Malformed`] if the packet is truncated, has an invalid
/// IP version, or declares a length inconsistent with `packet.len()`.
pub fn inspect_ip_packet(packet: &[u8]) -> Result<IpPacketMeta> {
    let first = *packet.first().ok_or(Error::Malformed("empty IP packet"))?;
    match first >> 4 {
        4 => {
            if packet.len() < 20 {
                return Err(Error::Malformed("truncated IPv4 header"));
            }
            let ihl = usize::from(first & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if ihl < 20 || total_len < ihl || total_len > packet.len() {
                return Err(Error::Malformed("invalid IPv4 header length"));
            }
            let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            Ok(IpPacketMeta {
                src: IpAddr::V4(src),
                dst: IpAddr::V4(dst),
                protocol: packet[9],
            })
        }
        6 => {
            if packet.len() < 40 {
                return Err(Error::Malformed("truncated IPv6 header"));
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if 40 + payload_len > packet.len() {
                return Err(Error::Malformed("invalid IPv6 payload length"));
            }
            let src_bytes: [u8; 16] = packet[8..24]
                .try_into()
                .map_err(|_| Error::Malformed("IPv6 src"))?;
            let dst_bytes: [u8; 16] = packet[24..40]
                .try_into()
                .map_err(|_| Error::Malformed("IPv6 dst"))?;
            Ok(IpPacketMeta {
                src: IpAddr::V6(Ipv6Addr::from(src_bytes)),
                dst: IpAddr::V6(Ipv6Addr::from(dst_bytes)),
                protocol: packet[6],
            })
        }
        _ => Err(Error::Malformed("unknown IP version")),
    }
}

/// Stable per-flow hash (word-sized `SplitMix64` over addresses, protocol and,
/// for unfragmented TCP/UDP, the ports) used to pin every packet of a flow to
/// one tunnel shard so that a flow is never reordered by parallel connections.
///
/// Malformed packets hash to `0`.
#[must_use]
pub fn flow_hash(packet: &[u8]) -> u32 {
    #[inline]
    fn mix64(state: u64, word: u64) -> u64 {
        let mut x = state ^ word;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }
    #[inline]
    fn load_u64(bytes: &[u8]) -> u64 {
        u64::from_ne_bytes(bytes.try_into().unwrap_or([0; 8]))
    }

    let Ok(meta) = inspect_ip_packet(packet) else {
        return 0;
    };
    let (mut h, l4_off, fragmented) = if packet[0] >> 4 == 4 {
        let addrs = load_u64(&packet[12..20]);
        let frag = u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0;
        (
            mix64(0x9e37_79b9_7f4a_7c15, addrs),
            usize::from(packet[0] & 0x0f) * 4,
            frag,
        )
    } else {
        // Mix the four 64-bit IPv6 address words across two independent lanes
        // to shorten the serial dependency chain.
        let h0 = mix64(load_u64(&packet[8..16]), load_u64(&packet[16..24]));
        let h1 = mix64(load_u64(&packet[24..32]), load_u64(&packet[32..40]));
        (mix64(h0, h1), 40, false)
    };
    let ports = if matches!(meta.protocol, 6 | 17)
        && !fragmented
        && let Some(p) = packet.get(l4_off..l4_off + 4)
    {
        u32::from_ne_bytes(p.try_into().unwrap_or([0; 4]))
    } else {
        0
    };
    let tail = (u64::from(ports) << 8) | u64::from(meta.protocol);
    h = mix64(h, tail);
    let [b0, b1, b2, b3, b4, b5, b6, b7] = h.to_ne_bytes();
    u32::from_ne_bytes([b0 ^ b4, b1 ^ b5, b2 ^ b6, b3 ^ b7])
}

// ── Gateway Destination ACL & Client Split-Tunneling Policy ─────────────────

/// Access control decision for gateway destinations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteAction {
    /// Permit traffic to the destination.
    Allow,
    /// Reject traffic to the destination.
    Deny,
}

/// Client-side split-tunnel decision for a destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitAction {
    /// Forward through the post-quantum HTTPS/2 tunnel.
    Tunnel,
    /// Connect directly, bypassing the VPN tunnel.
    Direct,
    /// Block the destination locally.
    Block,
}

/// Destination access-control rule evaluated by [`DestinationAcl`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AclRule {
    /// Target CIDR prefix.
    pub net: IpNet,
    /// Optional inclusive TCP/UDP port range.
    pub port_range: Option<(u16, u16)>,
    /// Decision when matched.
    pub action: RouteAction,
}

#[derive(Debug, Clone, Copy)]
struct V4AclRule {
    network: u32,
    mask: u32,
    prefix_len: u8,
    port_range: Option<(u16, u16)>,
    action: RouteAction,
}

#[derive(Debug, Clone, Copy)]
struct V6AclRule {
    network: u128,
    mask: u128,
    prefix_len: u8,
    port_range: Option<(u16, u16)>,
    action: RouteAction,
}

#[inline]
fn port_matches(range: Option<(u16, u16)>, port: Option<u16>) -> bool {
    match (range, port) {
        (Some((lo, hi)), Some(p)) => p >= lo && p <= hi,
        (Some(_), None) => false,
        (None, _) => true,
    }
}

/// Gateway destination ACL preventing SSRF and enforcing per-CIDR egress rules.
#[derive(Debug, Clone)]
pub struct DestinationAcl {
    v4_rules: Vec<V4AclRule>,
    v6_rules: Vec<V6AclRule>,
    default_action: RouteAction,
}

impl DestinationAcl {
    /// Secure default ACL: blocks loopback (`127.0.0.0/8`, `::1/128`),
    /// unspecified addresses (`0.0.0.0/8`, `::/128`, which reach the local host
    /// on Linux), NAT64 (`64:ff9b::/96`) and cloud-metadata / link-local ranges
    /// (`169.254.0.0/16`, `fe80::/10`). IPv4-mapped IPv6 destinations are
    /// canonicalized to IPv4 before matching. Other destinations, including
    /// private RFC 1918 / ULA ranges, are allowed: add `--deny-cidr` rules for
    /// internal networks the gateway can reach.
    #[must_use]
    pub fn default_secure() -> Self {
        let deny_nets = [
            IpNet::V4 {
                network: Ipv4Addr::UNSPECIFIED,
                prefix_len: 8,
            },
            IpNet::V6 {
                network: Ipv6Addr::UNSPECIFIED,
                prefix_len: 128,
            },
            IpNet::V6 {
                network: Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0),
                prefix_len: 96,
            },
            IpNet::V4 {
                network: Ipv4Addr::new(127, 0, 0, 0),
                prefix_len: 8,
            },
            IpNet::V4 {
                network: Ipv4Addr::new(169, 254, 0, 0),
                prefix_len: 16,
            },
            IpNet::V6 {
                network: Ipv6Addr::LOCALHOST,
                prefix_len: 128,
            },
            IpNet::V6 {
                network: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
                prefix_len: 10,
            },
        ];
        let mut acl = Self::allow_all();
        for net in deny_nets {
            acl.add_rule(AclRule {
                net,
                port_range: None,
                action: RouteAction::Deny,
            });
        }
        acl
    }

    /// Permissive ACL allowing all destinations (intended for loopback tests).
    #[must_use]
    pub const fn allow_all() -> Self {
        Self {
            v4_rules: Vec::new(),
            v6_rules: Vec::new(),
            default_action: RouteAction::Allow,
        }
    }

    /// Add an [`AclRule`] to this policy.
    pub fn add_rule(&mut self, rule: AclRule) {
        let new_key = (rule.net.prefix_len(), u8::from(rule.port_range.is_some()));
        match rule.net {
            IpNet::V4 {
                network,
                prefix_len,
            } => {
                // Keep descending order by `(prefix_len, has_port)` and place newer
                // ties first to preserve `max_by_key` last-wins semantics.
                let pos = self
                    .v4_rules
                    .iter()
                    .position(|r| (r.prefix_len, u8::from(r.port_range.is_some())) <= new_key)
                    .unwrap_or(self.v4_rules.len());
                self.v4_rules.insert(
                    pos,
                    V4AclRule {
                        network: network.to_bits(),
                        mask: v4_mask(prefix_len),
                        prefix_len,
                        port_range: rule.port_range,
                        action: rule.action,
                    },
                );
            }
            IpNet::V6 {
                network,
                prefix_len,
            } => {
                let pos = self
                    .v6_rules
                    .iter()
                    .position(|r| (r.prefix_len, u8::from(r.port_range.is_some())) <= new_key)
                    .unwrap_or(self.v6_rules.len());
                self.v6_rules.insert(
                    pos,
                    V6AclRule {
                        network: network.to_bits(),
                        mask: v6_mask(prefix_len),
                        prefix_len,
                        port_range: rule.port_range,
                        action: rule.action,
                    },
                );
            }
        }
    }

    /// Evaluate the most specific matching rule for `(dst, port)`.
    #[inline]
    #[must_use]
    pub fn check(&self, dst: IpAddr, port: Option<u16>) -> RouteAction {
        // Map `::ffff:a.b.c.d` onto IPv4 so IPv4 rules cannot be bypassed via
        // IPv4-mapped IPv6 literals.
        match dst.to_canonical() {
            IpAddr::V4(v4) => {
                let bits = v4.to_bits();
                for r in &self.v4_rules {
                    if (bits & r.mask) == r.network && port_matches(r.port_range, port) {
                        return r.action;
                    }
                }
            }
            IpAddr::V6(v6) => {
                let bits = v6.to_bits();
                for r in &self.v6_rules {
                    if (bits & r.mask) == r.network && port_matches(r.port_range, port) {
                        return r.action;
                    }
                }
            }
        }
        self.default_action
    }

    /// Default action applied when no explicit rule matches.
    #[must_use]
    pub const fn default_action(&self) -> RouteAction {
        self.default_action
    }

    /// Project this ACL onto `targets`, returning only rules that overlap at
    /// least one target CIDR in evaluation precedence order (most specific
    /// first). Each returned rule's `net` is intersected with the matching
    /// target so unrelated ranges are never exposed.
    #[must_use]
    pub fn project_onto(&self, targets: &[IpNet]) -> Vec<AclRule> {
        let mut out = Vec::new();
        for r in &self.v4_rules {
            let rule_net = IpNet::V4 {
                network: Ipv4Addr::from_bits(r.network),
                prefix_len: r.prefix_len,
            };
            for &target in targets {
                if let Some(net) = rule_net.intersect(target) {
                    out.push(AclRule {
                        net,
                        port_range: r.port_range,
                        action: r.action,
                    });
                }
            }
        }
        for r in &self.v6_rules {
            let rule_net = IpNet::V6 {
                network: Ipv6Addr::from_bits(r.network),
                prefix_len: r.prefix_len,
            };
            for &target in targets {
                if let Some(net) = rule_net.intersect(target) {
                    out.push(AclRule {
                        net,
                        port_range: r.port_range,
                        action: r.action,
                    });
                }
            }
        }
        out
    }
}

/// Client-side split-tunnel routing policy evaluated by the local proxy.
#[derive(Debug, Clone)]
pub struct SplitTunnelPolicy {
    table: RoutingTable<SplitAction>,
    default_action: SplitAction,
}

impl SplitTunnelPolicy {
    /// Route all traffic through the VPN tunnel by default.
    #[must_use]
    pub fn tunnel_all() -> Self {
        Self {
            table: RoutingTable::new(),
            default_action: SplitAction::Tunnel,
        }
    }

    /// Build a split-tunnel policy from gateway-pushed routes and local
    /// bypass exclusions: pushed routes go via [`SplitAction::Tunnel`],
    /// excluded routes go [`SplitAction::Direct`], and unspecified traffic
    /// goes [`SplitAction::Direct`] unless a default route (`0.0.0.0/0` or
    /// `::/0`) was pushed.
    #[must_use]
    pub fn from_routes(pushed_routes: &[IpNet], excluded_routes: &[IpNet]) -> Self {
        let mut table = RoutingTable::new();
        for &net in pushed_routes {
            table.insert(net, SplitAction::Tunnel);
        }
        for &net in excluded_routes {
            table.insert(net, SplitAction::Direct);
        }
        let default_action = if pushed_routes.is_empty() {
            SplitAction::Tunnel
        } else {
            SplitAction::Direct
        };
        Self {
            table,
            default_action,
        }
    }

    /// Install an explicit split-tunnel rule for `net`.
    pub fn add_route(&mut self, net: IpNet, action: SplitAction) {
        self.table.insert(net, action);
    }

    /// Decide how to handle `dst` using longest-prefix-match.
    #[must_use]
    pub fn decide(&self, dst: IpAddr) -> SplitAction {
        self.table
            .lookup(dst)
            .map_or(self.default_action, |(_, action)| *action)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_and_networks_are_routed_alike() {
        let net = |s: &str| s.parse::<IpNet>().unwrap();
        let addr = |s: &str| s.parse::<IpAddr>().unwrap();
        let mut table = RoutingTable::new();
        for (n, target) in [
            ("10.0.0.0/8", 1),
            ("10.1.2.3/32", 2),
            ("fd00::/64", 3),
            ("fd00::5/128", 4),
        ] {
            table.insert(net(n), target);
        }
        assert_eq!(table.len(), 4);
        assert_eq!(
            table.lookup(addr("10.1.2.3")),
            Some((net("10.1.2.3/32"), &2))
        );
        assert_eq!(
            table.lookup(addr("10.1.2.4")),
            Some((net("10.0.0.0/8"), &1))
        );
        assert_eq!(
            table.lookup(addr("fd00::5")),
            Some((net("fd00::5/128"), &4))
        );
        assert_eq!(table.lookup(addr("fd00::6")), Some((net("fd00::/64"), &3)));
        assert_eq!(table.lookup(addr("::ffff:10.1.2.3")), None);
        table.insert(net("10.1.2.3/32"), 5);
        assert_eq!(table.get(net("10.1.2.3/32")), Some(&5));
        // Without its own route, an address falls back to the network.
        assert_eq!(table.remove(net("10.1.2.3/32")), Some(5));
        assert_eq!(
            table.lookup(addr("10.1.2.3")),
            Some((net("10.0.0.0/8"), &1))
        );
        assert_eq!(table.remove(net("10.0.0.0/8")), Some(1));
        assert_eq!(table.lookup(addr("10.1.2.3")), None);
        assert_eq!((table.len(), table.is_empty()), (2, false));
    }

    #[test]
    fn cidr_longest_prefix_match_and_masking() {
        let wide: IpNet = "10.0.0.5/8".parse().expect("wide");
        assert_eq!(wide.to_string(), "10.0.0.0/8");
        let narrow: IpNet = "10.100.0.0/16".parse().expect("narrow");
        let host: IpNet = "10.100.0.42/32".parse().expect("host");

        let mut table = RoutingTable::new();
        table.insert(wide, "wide");
        table.insert(narrow, "narrow");
        table.insert(host, "host");

        assert_eq!(
            table
                .lookup(IpAddr::V4(Ipv4Addr::new(10, 100, 0, 42)))
                .map(|(_, v)| *v),
            Some("host")
        );
        assert_eq!(
            table
                .lookup(IpAddr::V4(Ipv4Addr::new(10, 100, 1, 5)))
                .map(|(_, v)| *v),
            Some("narrow")
        );
        assert_eq!(
            table
                .lookup(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)))
                .map(|(_, v)| *v),
            Some("wide")
        );
        assert!(
            table
                .lookup(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))
                .is_none()
        );
    }

    #[test]
    fn route_config_wire_round_trip() {
        let cfg = RouteConfig {
            assigned_ipv4: Some(Ipv4Addr::new(10, 100, 0, 2)),
            assigned_ipv6: Some(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)),
            routes: vec![
                "10.100.0.0/16".parse().expect("v4"),
                "fd00::/48".parse().expect("v6"),
            ],
            dns_servers: vec![IpAddr::V4(Ipv4Addr::new(10, 100, 0, 1))],
            dns_domains: Vec::new(),
            mtu: 1380,
        };
        let wire = cfg.to_bytes().expect("encode");
        let decoded = RouteConfig::from_bytes(&wire).expect("decode");
        assert_eq!(decoded, cfg);

        let split = RouteConfig {
            dns_domains: vec!["pqpn.internal".into(), "ipa.test".into()],
            ..cfg.clone()
        };
        let wire = split.to_bytes().expect("encode");
        assert_eq!(
            &wire[..wire.len() - 24],
            &cfg.to_bytes().unwrap()[..],
            "trailer only"
        );
        assert_eq!(RouteConfig::from_bytes(&wire).expect("decode"), split);
        for bad in ["", ".", "A.b", "a..b", "-a.b", "a b"] {
            let cfg = RouteConfig {
                dns_domains: vec![bad.into()],
                ..cfg.clone()
            };
            assert!(cfg.to_bytes().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn inspect_ipv4_and_ipv6_packets() {
        // Minimal 20-byte IPv4 header: src=10.100.0.2, dst=10.100.0.3, proto=17 (UDP)
        let mut v4 = [0u8; 20];
        v4[0] = 0x45;
        v4[2..4].copy_from_slice(&20u16.to_be_bytes());
        v4[9] = 17;
        v4[12..16].copy_from_slice(&[10, 100, 0, 2]);
        v4[16..20].copy_from_slice(&[10, 100, 0, 3]);
        let meta = inspect_ip_packet(&v4).expect("v4");
        assert_eq!(meta.src, IpAddr::V4(Ipv4Addr::new(10, 100, 0, 2)));
        assert_eq!(meta.dst, IpAddr::V4(Ipv4Addr::new(10, 100, 0, 3)));
        assert_eq!(meta.protocol, 17);

        // Minimal 40-byte IPv6 header
        let mut v6 = [0u8; 40];
        v6[0] = 0x60;
        v6[6] = 6;
        v6[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        v6[24..40].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 9).octets());
        let meta6 = inspect_ip_packet(&v6).expect("v6");
        assert_eq!(meta6.src, IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(
            meta6.dst,
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 9))
        );
        assert_eq!(meta6.protocol, 6);
    }

    #[test]
    fn default_acl_blocks_ssrf_and_split_tunnel_prefers_specific_rule() {
        let acl = DestinationAcl::default_secure();
        assert_eq!(
            acl.check(IpAddr::V4(Ipv4Addr::LOCALHOST), Some(80)),
            RouteAction::Deny
        );
        assert_eq!(
            acl.check(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), Some(80)),
            RouteAction::Deny
        );
        assert_eq!(
            acl.check(IpAddr::V4(Ipv4Addr::new(10, 100, 0, 3)), Some(443)),
            RouteAction::Allow
        );
        for denied in [
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "0.0.0.0",
            "::",
            "::ffff:0.0.0.0",
            "64:ff9b::7f00:1",
        ] {
            let ip: IpAddr = denied.parse().expect("ip");
            assert_eq!(acl.check(ip, Some(80)), RouteAction::Deny, "{denied}");
        }

        let policy = SplitTunnelPolicy::from_routes(
            &["0.0.0.0/0".parse().expect("default")],
            &["192.168.1.0/24".parse().expect("lan")],
        );
        assert_eq!(
            policy.decide(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))),
            SplitAction::Direct
        );
        assert_eq!(
            policy.decide(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            SplitAction::Tunnel
        );
    }

    #[test]
    fn acl_tie_breaking_prefers_later_rule_and_canonicalizes_v4_mapped() {
        let mut acl = DestinationAcl::allow_all();
        let net: IpNet = "10.20.0.0/16".parse().expect("net");
        acl.add_rule(AclRule {
            net,
            port_range: None,
            action: RouteAction::Deny,
        });
        acl.add_rule(AclRule {
            net,
            port_range: None,
            action: RouteAction::Allow,
        });
        assert_eq!(
            acl.check("10.20.1.2".parse().expect("v4"), None),
            RouteAction::Allow
        );
        assert_eq!(
            acl.check("::ffff:10.20.1.2".parse().expect("v4-mapped"), None),
            RouteAction::Allow
        );
    }
}

#[cfg(test)]
mod flow_hash_tests {
    use super::*;

    fn tcp4(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[9] = 6;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p
    }

    #[test]
    fn same_flow_same_hash_different_flow_differs() {
        let a = tcp4([10, 0, 0, 2], [10, 0, 0, 3], 40000, 5201);
        let b = tcp4([10, 0, 0, 2], [10, 0, 0, 3], 40000, 5201);
        let c = tcp4([10, 0, 0, 2], [10, 0, 0, 3], 40001, 5201);
        assert_eq!(flow_hash(&a), flow_hash(&b));
        assert_ne!(flow_hash(&a), flow_hash(&c));
        assert_eq!(flow_hash(&[1, 2, 3]), 0);
    }

    #[test]
    fn flows_spread_across_shards() {
        let mut buckets = [0u32; 4];
        for port in 40000..40400u16 {
            let p = tcp4([10, 0, 0, 2], [10, 0, 0, 3], port, 5201);
            buckets[(flow_hash(&p) % 4) as usize] += 1;
        }
        assert!(buckets.iter().all(|&n| n > 50), "{buckets:?}");
    }

    #[test]
    fn ipv6_flow_hash_distinguishes_ports_and_is_stable() {
        let make_v6 = |sport: u16| {
            let mut p = vec![0u8; 60];
            p[0] = 0x60;
            p[4..6].copy_from_slice(&20u16.to_be_bytes());
            p[6] = 6;
            p[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
            p[24..40].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 9).octets());
            p[40..42].copy_from_slice(&sport.to_be_bytes());
            p[42..44].copy_from_slice(&443u16.to_be_bytes());
            p
        };
        assert_eq!(flow_hash(&make_v6(5000)), flow_hash(&make_v6(5000)));
        assert_ne!(flow_hash(&make_v6(5000)), flow_hash(&make_v6(5001)));
    }
}
