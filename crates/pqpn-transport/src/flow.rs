//! What a packet is, as far as access rules care, and the memory of which
//! connections were opened *to* a restricted device, so that it can answer.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use crate::access::Traffic;

/// Entries per generation; a session remembers up to twice as many flows.
const GENERATION: usize = 2048;
/// Longer than the usual two hours before the first TCP keepalive, so that an
/// idle connection survives.
const TCP_IDLE: Duration = Duration::from_secs(3 * 3600);
/// For UDP and ping.
const OTHER_IDLE: Duration = Duration::from_secs(180);

const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMP: u8 = 1;
const ICMPV6: u8 = 58;

/// A connection that a remote address opened to a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Flow {
    protocol: u8,
    remote: IpAddr,
    device: IpAddr,
    /// The identifier of a ping, for ICMP.
    remote_port: u16,
    device_port: u16,
}

impl Flow {
    const fn idle_limit(&self) -> Duration {
        if self.protocol == TCP {
            TCP_IDLE
        } else {
            OTHER_IDLE
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    /// `opens` is a connection request.
    Tcp {
        source: u16,
        dest: u16,
        opens: bool,
    },
    Udp {
        source: u16,
        dest: u16,
    },
    Ping(u16),
    Pong(u16),
    /// An error about this packet, which the sender of the error had received.
    IcmpError(Box<Flow>),
    Icmp,
    /// Another protocol, or a fragment without ports.
    Other,
}

/// The parts of a packet that decide about access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Packet {
    pub(crate) src: IpAddr,
    pub(crate) dst: IpAddr,
    kind: Kind,
}

#[inline]
fn port(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]))
}

impl Packet {
    /// Read the headers of a complete packet; `None` if it is malformed.
    #[inline]
    pub(crate) fn parse(packet: &[u8]) -> Option<Self> {
        let first = *packet.first()?;
        match first >> 4 {
            4 => {
                if packet.len() < 20 {
                    return None;
                }
                let ihl = usize::from(first & 0x0f) * 4;
                let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
                if ihl < 20 || (total_len != 0 && (total_len < ihl || total_len > packet.len())) {
                    return None;
                }
                let src = IpAddr::V4(Ipv4Addr::new(
                    packet[12], packet[13], packet[14], packet[15],
                ));
                let dst = IpAddr::V4(Ipv4Addr::new(
                    packet[16], packet[17], packet[18], packet[19],
                ));
                let fragment = u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff;
                let kind = if fragment != 0 {
                    None
                } else {
                    let payload = packet.get(ihl..).unwrap_or_default();
                    Kind::read(packet[9], true, payload, true)
                };
                Some(Self {
                    src,
                    dst,
                    kind: kind.unwrap_or(Kind::Other),
                })
            }
            6 => {
                if packet.len() < 40 {
                    return None;
                }
                let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
                if 40 + payload_len > packet.len() {
                    return None;
                }
                let src_bytes: [u8; 16] = packet[8..24].try_into().ok()?;
                let dst_bytes: [u8; 16] = packet[24..40].try_into().ok()?;
                let src = IpAddr::V6(Ipv6Addr::from(src_bytes));
                let dst = IpAddr::V6(Ipv6Addr::from(dst_bytes));
                let payload = packet.get(40..).unwrap_or_default();
                let kind = Kind::read(packet[6], false, payload, true);
                Some(Self {
                    src,
                    dst,
                    kind: kind.unwrap_or(Kind::Other),
                })
            }
            _ => None,
        }
    }

    /// The flow of the packet that an ICMP error quotes. It is cut short, so its
    /// length fields are not checked.
    fn quoted(packet: &[u8]) -> Option<Flow> {
        let (src, dst, protocol) = match packet.first()? >> 4 {
            4 => {
                let address = |at: usize| {
                    let octets: [u8; 4] = packet.get(at..at + 4)?.try_into().ok()?;
                    Some(IpAddr::V4(Ipv4Addr::from(octets)))
                };
                (address(12)?, address(16)?, packet[9])
            }
            6 => {
                let address = |at: usize| {
                    let octets: [u8; 16] = packet.get(at..at + 16)?.try_into().ok()?;
                    Some(IpAddr::V6(Ipv6Addr::from(octets)))
                };
                (address(8)?, address(24)?, packet[6])
            }
            _ => return None,
        };
        Self::with_ports(src, dst, protocol, packet, false).received()
    }

    /// `packet` has at least a complete fixed header. `quotes` allows ICMP errors
    /// to quote another packet.
    fn with_ports(src: IpAddr, dst: IpAddr, protocol: u8, packet: &[u8], quotes: bool) -> Self {
        let (header, later_fragment) = if src.is_ipv4() {
            let fragment = u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff;
            (usize::from(packet[0] & 0x0f) * 4, fragment != 0)
        } else {
            (40, false)
        };
        let payload = packet.get(header..).unwrap_or_default();
        let kind = if later_fragment {
            None
        } else {
            Kind::read(protocol, src.is_ipv4(), payload, quotes)
        };
        Self {
            src,
            dst,
            kind: kind.unwrap_or(Kind::Other),
        }
    }

    /// What the access rules must allow for this packet.
    pub(crate) const fn traffic(&self) -> Traffic {
        match self.kind {
            Kind::Tcp { dest, .. } => Traffic::Tcp(dest),
            Kind::Udp { dest, .. } => Traffic::Udp(dest),
            Kind::Ping(_) | Kind::Pong(_) | Kind::IcmpError(_) | Kind::Icmp => Traffic::Icmp,
            Kind::Other => Traffic::Other,
        }
    }

    /// What the access rules would have to allow for an answer to this packet.
    pub(crate) const fn answer_traffic(&self) -> Traffic {
        match self.kind {
            Kind::Tcp { source, .. } => Traffic::Tcp(source),
            Kind::Udp { source, .. } => Traffic::Udp(source),
            _ => Traffic::Icmp,
        }
    }

    /// The flow of a packet that a device receives, if it may answer.
    pub(crate) const fn received(&self) -> Option<Flow> {
        let (protocol, remote_port, device_port) = match self.kind {
            Kind::Tcp { source, dest, .. } => (TCP, source, dest),
            Kind::Udp { source, dest } => (UDP, source, dest),
            Kind::Ping(id) => (ICMP, id, 0),
            _ => return None,
        };
        Some(Flow {
            protocol,
            remote: self.src,
            device: self.dst,
            remote_port,
            device_port,
        })
    }

    /// The flow that a packet sent by a device answers. A request for a new TCP
    /// connection answers nothing, even between the same ports.
    pub(crate) fn answers(&self) -> Option<Flow> {
        let (protocol, remote_port, device_port) = match self.kind {
            Kind::Tcp {
                source,
                dest,
                opens: false,
            } => (TCP, dest, source),
            Kind::Udp { source, dest } => (UDP, dest, source),
            Kind::Pong(id) => (ICMP, id, 0),
            Kind::IcmpError(ref about) => {
                return (about.remote == self.dst).then_some(*about.as_ref());
            }
            _ => return None,
        };
        Some(Flow {
            protocol,
            remote: self.dst,
            device: self.src,
            remote_port,
            device_port,
        })
    }
}

impl Kind {
    fn read(protocol: u8, v4: bool, payload: &[u8], quotes: bool) -> Option<Self> {
        match (protocol, v4) {
            (TCP, _) => Some(Self::Tcp {
                source: port(payload, 0)?,
                dest: port(payload, 2)?,
                // SYN without ACK; also if the flags are missing.
                opens: payload.get(13).is_none_or(|flags| flags & 0x12 == 0x02),
            }),
            (UDP, _) => Some(Self::Udp {
                source: port(payload, 0)?,
                dest: port(payload, 2)?,
            }),
            (ICMP, true) | (ICMPV6, false) => Some(match (*payload.first()?, v4) {
                (8, true) | (128, false) => Self::Ping(port(payload, 4)?),
                (0, true) | (129, false) => Self::Pong(port(payload, 4)?),
                (3 | 11 | 12, true) | (1..=4, false) if quotes => {
                    match payload.get(8..).and_then(Packet::quoted) {
                        Some(flow) => Self::IcmpError(Box::new(flow)),
                        None => Self::Icmp,
                    }
                }
                _ => Self::Icmp,
            }),
            _ => None,
        }
    }
}

/// The time, read once at most.
#[derive(Debug, Default)]
pub(crate) struct Clock(Option<Instant>);

impl Clock {
    pub(crate) fn now(&mut self) -> Instant {
        *self.0.get_or_insert_with(Instant::now)
    }
}

/// The flows opened to one restricted session. Two generations bound the size
/// and forget what was not used recently, without searching for it.
#[derive(Debug, Default)]
pub(crate) struct Replies {
    recent: HashMap<Flow, Instant>,
    older: HashMap<Flow, Instant>,
}

impl Replies {
    pub(crate) fn note(&mut self, flow: Flow, now: Instant) {
        if self.recent.len() >= GENERATION && !self.recent.contains_key(&flow) {
            self.older = std::mem::take(&mut self.recent);
        }
        self.recent.insert(flow, now);
    }

    /// Whether `flow` was opened to the device and is still in use.
    pub(crate) fn allows(&mut self, flow: Flow, now: Instant) -> bool {
        let last = self.recent.get(&flow).or_else(|| self.older.get(&flow));
        let live = last.is_some_and(|t| now.duration_since(*t) < flow.idle_limit());
        if live {
            self.note(flow, now);
        }
        live
    }

    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn v4(protocol: u8, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&u16::try_from(20 + payload.len()).unwrap().to_be_bytes());
        p[9] = protocol;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p.extend_from_slice(payload);
        p
    }

    pub(crate) fn tcp(source: u16, dest: u16, flags: u8) -> Vec<u8> {
        let mut p = [source.to_be_bytes(), dest.to_be_bytes()].concat();
        p.resize(20, 0);
        p[13] = flags;
        p
    }

    const A: [u8; 4] = [10, 0, 0, 1];
    const B: [u8; 4] = [10, 0, 0, 2];
    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;

    fn parse(packet: &[u8]) -> Packet {
        Packet::parse(packet).unwrap()
    }

    #[test]
    fn only_answers_match_the_flow_they_belong_to() {
        let opened = parse(&v4(TCP, A, B, &tcp(4000, 22, SYN))).received();
        assert!(opened.is_some());
        let sent = |source, dest, flags| parse(&v4(TCP, B, A, &tcp(source, dest, flags))).answers();
        assert_eq!(sent(22, 4000, SYN | ACK), opened);
        assert_eq!(sent(22, 4000, ACK), opened);
        assert_eq!(sent(22, 4000, SYN), None, "a new connection");
        assert_ne!(sent(23, 4000, ACK), opened);
        assert_ne!(sent(22, 4001, ACK), opened);
        // Without the flags it could be a new connection.
        let cut = &tcp(22, 4000, ACK)[..8];
        assert_eq!(parse(&v4(TCP, B, A, cut)).answers(), None);
    }

    #[test]
    fn pings_and_errors_are_answers_too() {
        let request = parse(&v4(ICMP, A, B, &[8, 0, 0, 0, 0, 7, 0, 1]));
        let reply = parse(&v4(ICMP, B, A, &[0, 0, 0, 0, 0, 7, 0, 1]));
        assert_eq!(reply.answers(), request.received());
        assert!(reply.answers().is_some());
        assert_eq!(
            parse(&v4(ICMP, B, A, &[8, 0, 0, 0, 0, 7, 0, 1])).answers(),
            None
        );

        // "Port unreachable" quotes the header and 8 bytes of the packet.
        let sent = v4(UDP, A, B, &[0x10, 0, 0, 53, 0, 100, 0, 0]);
        let mut error = vec![3, 3, 0, 0, 0, 0, 0, 0];
        error.extend_from_slice(&sent);
        assert_eq!(
            parse(&v4(ICMP, B, A, &error)).answers(),
            parse(&sent).received()
        );
        // It must go to whom it is about.
        assert_eq!(parse(&v4(ICMP, B, [10, 0, 0, 3], &error)).answers(), None);
    }

    #[test]
    fn later_fragments_and_unknown_protocols_have_no_ports() {
        let mut fragment = v4(UDP, A, B, &[0, 1, 0, 53, 0, 0, 0, 0]);
        assert_eq!(parse(&fragment).traffic(), Traffic::Udp(53));
        fragment[6] = 0x20; // the first of several
        assert_eq!(parse(&fragment).traffic(), Traffic::Udp(53));
        fragment[7] = 1;
        assert_eq!(parse(&fragment).traffic(), Traffic::Other);
        assert_eq!(parse(&fragment).received(), None);
        assert_eq!(parse(&v4(TCP, A, B, &[0, 1])).traffic(), Traffic::Other);
        // ICMPv6 has no meaning inside IPv4.
        assert_eq!(
            parse(&v4(ICMPV6, A, B, &[128, 0, 0, 0, 0, 1, 0, 1])).traffic(),
            Traffic::Other
        );
        // A quoted packet that is cut inside its header is ignored.
        for len in 0..60 {
            let mut error = vec![3, 3, 0, 0, 0, 0, 0, 0];
            error.extend_from_slice(&vec![0x45; len]);
            assert_eq!(parse(&v4(ICMP, B, A, &error)).answers(), None);
            error[8..].fill(0x60);
            assert_eq!(parse(&v4(ICMP, B, A, &error)).answers(), None);
        }
        assert_eq!(Packet::parse(&[]), None);
        assert_eq!(Packet::parse(&[0x45; 12]), None);
        assert_eq!(Packet::parse(&[0x60; 39]), None);
    }

    #[test]
    fn old_and_unused_flows_are_forgotten() {
        let flow = |n: u16| {
            parse(&v4(UDP, A, B, &[n.to_be_bytes(), [0, 53]].concat()))
                .received()
                .unwrap()
        };
        let start = Instant::now();
        let mut replies = Replies::default();
        assert!(!replies.allows(flow(0), start));
        replies.note(flow(0), start);
        // Use keeps it alive.
        assert!(replies.allows(flow(0), start + OTHER_IDLE / 2));
        assert!(replies.allows(flow(0), start + OTHER_IDLE));
        assert!(!replies.allows(flow(0), start + OTHER_IDLE * 3));

        replies.note(flow(0), start);
        replies.note(flow(1), start);
        for n in 2..6000 {
            assert!(
                replies.allows(flow(0), start),
                "in use while {n} others arrive"
            );
            replies.note(flow(n), start);
        }
        assert!(!replies.allows(flow(1), start));
        assert!(replies.recent.len() + replies.older.len() <= 2 * GENERATION);
    }
}
