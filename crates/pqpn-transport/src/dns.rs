//! Gateway DNS stub for device-wide (TUN) clients.
//!
//! When enabled, the gateway answers UDP/53 queries sent to its own virtual
//! address inside the tunnel. A name is handled by the first matching rule:
//!
//! 1. the private suffix: service aliases and device names, answered locally
//!    (and `NXDOMAIN` for anything else under the suffix, never forwarded);
//! 2. a configured zone: forwarded to that zone's resolvers (e.g. `FreeIPA`);
//! 3. the upstream resolvers, or `REFUSED` when none are configured.
//!
//! The same decision backs `TcpOpen` name rewriting and the `dns.resolve`
//! management call, so "which resolver handles this name" has one answer.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use pqpn_crypto::PeerId;
use tokio::net::UdpSocket;

use crate::directory::{DeviceName, NameConfig, pick_device};
use crate::gateway::SessionTable;
use crate::router::L3Router;

/// Seconds a local answer may be cached: short, so address reuse shows up fast.
const LOCAL_TTL: u32 = 5;
const FORWARD_TIMEOUT: Duration = Duration::from_secs(2);
const RCODE_SERVFAIL: u8 = 2;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_REFUSED: u8 = 5;

/// Gateway DNS stub settings.
#[derive(Debug, Clone, Default)]
pub struct DnsConfig {
    /// Answer queries sent to the gateway's virtual address and push it as the
    /// clients' only DNS server.
    pub stub: bool,
    /// Resolvers for names no other rule claims (port 53).
    pub upstream: Vec<IpAddr>,
    /// Zone -> resolvers (port 53), e.g. `ipa.test` -> the `FreeIPA` servers.
    /// The longest matching zone wins.
    pub zones: HashMap<String, Vec<IpAddr>>,
}

/// How a name is handled.
#[derive(Debug)]
pub(crate) enum Decision {
    /// Answered by the gateway.
    Local {
        handler: &'static str,
        detail: String,
        rcode: u8,
        addrs: Vec<IpAddr>,
    },
    /// Sent to other resolvers.
    Forward {
        handler: &'static str,
        detail: String,
        resolvers: Vec<IpAddr>,
    },
}

/// A private host's resolution.
#[derive(Debug)]
pub(crate) enum PrivateHost {
    Alias(String),
    Device(Ipv4Addr),
    Missing,
}

/// Name resolution shared by the DNS stub, `TcpOpen` rewriting and management.
pub(crate) struct DnsResolver {
    pub(crate) names: NameConfig,
    cfg: DnsConfig,
    sessions: Arc<SessionTable>,
    router: Arc<L3Router>,
    labels: Arc<RwLock<HashMap<PeerId, String>>>,
    owners: Arc<RwLock<HashMap<PeerId, String>>>,
    mtu: usize,
}

impl DnsResolver {
    pub(crate) fn new(
        names: NameConfig,
        mut cfg: DnsConfig,
        sessions: Arc<SessionTable>,
        router: Arc<L3Router>,
        labels: Arc<RwLock<HashMap<PeerId, String>>>,
        owners: Arc<RwLock<HashMap<PeerId, String>>>,
        mtu: u16,
    ) -> Self {
        cfg.zones = cfg
            .zones
            .into_iter()
            .map(|(z, r)| (z.trim_matches('.').to_lowercase(), r))
            .collect();
        Self {
            names,
            cfg,
            sessions,
            router,
            labels,
            owners,
            mtu: usize::from(mtu),
        }
    }

    /// Domains clients should send to the stub (split DNS). Empty when the stub
    /// has an upstream, so every name goes through it.
    ///
    /// # Errors
    ///
    /// Returns the offending domain when it is not a valid DNS domain.
    pub(crate) fn split_domains(&self) -> std::result::Result<Vec<String>, String> {
        if !self.cfg.stub || !self.cfg.upstream.is_empty() {
            return Ok(Vec::new());
        }
        let mut domains: Vec<String> = self
            .cfg
            .zones
            .keys()
            .cloned()
            .chain(
                self.names
                    .suffix
                    .iter()
                    .map(|s| s.trim_matches('.').to_lowercase()),
            )
            .collect();
        domains.sort();
        domains.dedup();
        match domains.iter().find(|d| !pqpn_proto::valid_dns_domain(d)) {
            Some(bad) => Err(bad.clone()),
            None => Ok(domains),
        }
    }

    /// The address queries go to, when the stub is enabled.
    pub(crate) fn stub_addr(&self) -> Option<Ipv4Addr> {
        self.cfg.stub.then(|| self.router.gateway_ip())
    }

    /// Resolve the private device or alias `label`. Only devices `caller` may
    /// see in the directory resolve.
    pub(crate) async fn private_host(
        &self,
        caller: PeerId,
        see_all: bool,
        label: &str,
    ) -> PrivateHost {
        if let Some(alias) = self.names.aliases.get(label) {
            return PrivateHost::Alias(alias.clone());
        }
        let live = self.sessions.snapshot().await;
        let (Ok(labels), Ok(owners)) = (self.labels.read(), self.owners.read()) else {
            return PrivateHost::Missing;
        };
        let caller_owner = owners.get(&caller);
        let mut devices: Vec<(String, Option<String>)> = labels
            .iter()
            .filter(|(peer, _)| {
                see_all
                    || **peer == caller
                    || caller_owner.is_some_and(|o| owners.get(*peer) == Some(o))
            })
            .map(|(_, name)| (name.clone(), None))
            .collect();
        for (_, info) in live {
            if let Some(name) = labels.get(&info.peer_id)
                && let Some(slot) = devices.iter_mut().find(|d| d.0 == *name && d.1.is_none())
            {
                slot.1 = Some(info.assigned_ipv4.to_string());
            }
        }
        match pick_device(label, &devices) {
            DeviceName::Address(addr) => addr
                .parse()
                .map_or(PrivateHost::Missing, PrivateHost::Device),
            DeviceName::Offline | DeviceName::Ambiguous | DeviceName::Unknown => {
                PrivateHost::Missing
            }
        }
    }

    fn zone_for(&self, name: &str) -> Option<(&str, &[IpAddr])> {
        self.cfg
            .zones
            .iter()
            .filter(|(zone, _)| {
                name == zone.as_str()
                    || name
                        .strip_suffix(zone.as_str())
                        .is_some_and(|p| p.ends_with('.'))
            })
            .max_by_key(|(zone, _)| zone.len())
            .map(|(zone, r)| (zone.as_str(), r.as_slice()))
    }

    /// Decide how `name` is handled for `caller`.
    pub(crate) async fn decide(&self, caller: PeerId, see_all: bool, name: &str) -> Decision {
        let name = name.trim_end_matches('.').to_lowercase();
        if let Some(suffix) = self.names.suffix.as_deref().map(|s| s.trim_matches('.')) {
            let suffix = suffix.to_lowercase();
            if name == suffix || name.ends_with(&format!(".{suffix}")) {
                return self.decide_private(caller, see_all, &name, &suffix).await;
            }
        }
        if let Some((zone, resolvers)) = self.zone_for(&name) {
            return Decision::Forward {
                handler: "zone",
                detail: format!("zone {zone}: {}", join_ips(resolvers)),
                resolvers: resolvers.to_vec(),
            };
        }
        if self.cfg.upstream.is_empty() {
            return Decision::Local {
                handler: "refused",
                detail: "no upstream resolver configured".into(),
                rcode: RCODE_REFUSED,
                addrs: Vec::new(),
            };
        }
        Decision::Forward {
            handler: "upstream",
            detail: join_ips(&self.cfg.upstream),
            resolvers: self.cfg.upstream.clone(),
        }
    }

    async fn decide_private(
        &self,
        caller: PeerId,
        see_all: bool,
        name: &str,
        suffix: &str,
    ) -> Decision {
        let missing = |detail: String| Decision::Local {
            handler: "private",
            detail,
            rcode: RCODE_NXDOMAIN,
            addrs: Vec::new(),
        };
        let Some(label) = self.names.private_label(name) else {
            return missing(format!("no such name under {suffix}"));
        };
        match self.private_host(caller, see_all, &label).await {
            PrivateHost::Alias(target) => {
                let addrs = match target.parse::<IpAddr>() {
                    Ok(ip) => vec![ip],
                    Err(_) => resolve_host(&target).await,
                };
                Decision::Local {
                    handler: "alias",
                    detail: format!("service alias for {target}"),
                    rcode: if addrs.is_empty() { RCODE_SERVFAIL } else { 0 },
                    addrs,
                }
            }
            PrivateHost::Device(v4) => {
                let mut addrs = vec![IpAddr::V4(v4)];
                addrs.extend(self.router.v6_of(v4).map(IpAddr::V6));
                Decision::Local {
                    handler: "device",
                    detail: format!("online device {label}"),
                    rcode: 0,
                    addrs,
                }
            }
            PrivateHost::Missing => missing(format!(
                "no online device or alias {label} visible to the caller"
            )),
        }
    }

    /// Answer one DNS query message, or `None` to drop it.
    pub(crate) async fn answer(
        &self,
        caller: PeerId,
        see_all: bool,
        msg: &[u8],
    ) -> Option<Vec<u8>> {
        let q = parse_question(msg)?;
        if q.qclass != 1 {
            return Some(reply(msg, &q, 4, &[]));
        }
        match self.decide(caller, see_all, &q.name).await {
            Decision::Local { rcode, addrs, .. } => {
                let wanted: Vec<IpAddr> = addrs
                    .into_iter()
                    .filter(|a| matches!((q.qtype, a), (1, IpAddr::V4(_)) | (28, IpAddr::V6(_))))
                    .collect();
                Some(reply(msg, &q, rcode, &wanted))
            }
            Decision::Forward { resolvers, .. } => match forward(msg, &resolvers).await {
                Some(r) if r.len() + 28 <= self.mtu => Some(r),
                Some(_) => Some(truncated(msg, &q)),
                None => Some(reply(msg, &q, RCODE_SERVFAIL, &[])),
            },
        }
    }
}

fn join_ips(ips: &[IpAddr]) -> String {
    ips.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

async fn resolve_host(host: &str) -> Vec<IpAddr> {
    let lookup = tokio::net::lookup_host((host, 0));
    match tokio::time::timeout(FORWARD_TIMEOUT, lookup).await {
        Ok(Ok(addrs)) => {
            let mut out: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
            out.dedup();
            out
        }
        _ => Vec::new(),
    }
}

/// Relay `msg` to the first resolver that answers.
async fn forward(msg: &[u8], resolvers: &[IpAddr]) -> Option<Vec<u8>> {
    for ip in resolvers {
        let bind = if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let Ok(sock) = UdpSocket::bind(bind).await else {
            continue;
        };
        if sock.connect((*ip, 53)).await.is_err() || sock.send(msg).await.is_err() {
            continue;
        }
        let mut buf = vec![0u8; 4096];
        if let Ok(Ok(n)) = tokio::time::timeout(FORWARD_TIMEOUT, sock.recv(&mut buf)).await
            && n >= 12
            && buf[..2] == msg[..2]
        {
            buf.truncate(n);
            return Some(buf);
        }
    }
    None
}

/// The one question of a standard query.
#[derive(Debug)]
pub(crate) struct Question {
    pub(crate) name: String,
    pub(crate) qtype: u16,
    pub(crate) qclass: u16,
    /// Offset just past the question section.
    end: usize,
}

/// Parse a standard query with exactly one question; anything else is `None`.
pub(crate) fn parse_question(msg: &[u8]) -> Option<Question> {
    if msg.len() < 17 || msg[2] & 0xf8 != 0 || u16::from_be_bytes([msg[4], msg[5]]) != 1 {
        return None; // a response, a non-QUERY opcode, or not one question
    }
    let mut pos = 12;
    let mut name = String::new();
    loop {
        let len = usize::from(*msg.get(pos)?);
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            return None; // compression pointers do not occur in a question
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(msg.get(pos..pos + len)?).to_lowercase());
        pos += len;
    }
    let tail = msg.get(pos..pos + 4)?;
    Some(Question {
        name,
        qtype: u16::from_be_bytes([tail[0], tail[1]]),
        qclass: u16::from_be_bytes([tail[2], tail[3]]),
        end: pos + 4,
    })
}

fn header(msg: &[u8], rcode: u8, answers: usize, extra_flags: u16) -> Vec<u8> {
    let aa = if matches!(rcode, 0 | RCODE_NXDOMAIN) {
        0x0400
    } else {
        0
    };
    let rd = u16::from_be_bytes([msg[2], msg[3]]) & 0x0100;
    let flags = 0x8000 | aa | rd | 0x0080 | extra_flags | u16::from(rcode);
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&msg[..2]);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&u16::try_from(answers).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&[0; 4]);
    out
}

/// A response to `msg` carrying `answers` (A/AAAA records for the question).
pub(crate) fn reply(msg: &[u8], q: &Question, rcode: u8, answers: &[IpAddr]) -> Vec<u8> {
    let mut out = header(msg, rcode, answers.len(), 0);
    out.extend_from_slice(&msg[12..q.end]);
    for ip in answers {
        out.extend_from_slice(&[0xc0, 0x0c]);
        let (qtype, octets): (u16, Vec<u8>) = match ip {
            IpAddr::V4(a) => (1, a.octets().to_vec()),
            IpAddr::V6(a) => (28, a.octets().to_vec()),
        };
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&LOCAL_TTL.to_be_bytes());
        out.extend_from_slice(&u16::try_from(octets.len()).unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&octets);
    }
    out
}

/// An empty response with the TC bit set, for answers too big for the tunnel.
fn truncated(msg: &[u8], q: &Question) -> Vec<u8> {
    let mut out = header(msg, 0, 0, 0x0200);
    out.extend_from_slice(&msg[12..q.end]);
    out
}

/// A UDP/53 query to `stub` found in an IPv4 packet.
pub(crate) struct UdpQuery<'a> {
    pub(crate) src: Ipv4Addr,
    pub(crate) sport: u16,
    pub(crate) payload: &'a [u8],
}

/// `packet` as an unfragmented IPv4/UDP datagram to `stub`:53.
pub(crate) fn udp_query(packet: &[u8], stub: Ipv4Addr) -> Option<UdpQuery<'_>> {
    if packet.len() < 28 || packet[0] >> 4 != 4 || packet[9] != 17 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if ihl < 20 || total > packet.len() || total < ihl + 8 {
        return None;
    }
    if packet[6] & 0x3f != 0 || packet[7] != 0 {
        return None; // fragment
    }
    if Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]) != stub {
        return None;
    }
    let udp = &packet[ihl..total];
    let len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if u16::from_be_bytes([udp[2], udp[3]]) != 53 || len < 8 || len > udp.len() {
        return None;
    }
    Some(UdpQuery {
        src: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        sport: u16::from_be_bytes([udp[0], udp[1]]),
        payload: &udp[8..len],
    })
}

/// An IPv4/UDP packet from `from`:53 to `to`:`dport` carrying `payload`.
pub(crate) fn udp_reply(from: Ipv4Addr, to: Ipv4Addr, dport: u16, payload: &[u8]) -> Vec<u8> {
    let total = u16::try_from(28 + payload.len()).unwrap_or(u16::MAX);
    let mut p = Vec::with_capacity(usize::from(total));
    p.extend_from_slice(&[0x45, 0]);
    p.extend_from_slice(&total.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]);
    p.extend_from_slice(&from.octets());
    p.extend_from_slice(&to.octets());
    let sum = ip_checksum(&p);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p.extend_from_slice(&53u16.to_be_bytes());
    p.extend_from_slice(&dport.to_be_bytes());
    p.extend_from_slice(&(total - 20).to_be_bytes());
    p.extend_from_slice(&[0, 0]); // UDP checksum is optional over IPv4
    p.extend_from_slice(payload);
    p
}

fn ip_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = header
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqpn_proto::DestinationAcl;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut m = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            m.push(u8::try_from(label.len()).unwrap());
            m.extend_from_slice(label.as_bytes());
        }
        m.push(0);
        m.extend_from_slice(&qtype.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        m
    }

    fn resolver(cfg: DnsConfig) -> DnsResolver {
        let names = NameConfig {
            suffix: Some("pqpn.internal".into()),
            aliases: HashMap::from([("db".to_owned(), "10.0.0.5".to_owned())]),
        };
        let router = L3Router::new(
            "10.100.0.0/16".parse().unwrap(),
            DestinationAcl::default_secure(),
        );
        DnsResolver::new(
            names,
            cfg,
            Arc::new(SessionTable::new()),
            Arc::new(router),
            Arc::default(),
            Arc::default(),
            1380,
        )
    }

    fn peer() -> PeerId {
        PeerId::from_bytes([1; 32])
    }

    #[tokio::test]
    async fn names_are_routed_to_the_right_handler() {
        let r = resolver(DnsConfig {
            stub: true,
            upstream: vec!["9.9.9.9".parse().unwrap()],
            zones: HashMap::from([
                ("ipa.test".to_owned(), vec!["10.0.0.2".parse().unwrap()]),
                ("lab.ipa.test".to_owned(), vec!["10.0.0.3".parse().unwrap()]),
            ]),
        });
        let handler = |d: Decision| match d {
            Decision::Local { handler, .. } | Decision::Forward { handler, .. } => handler,
        };
        let h = |n: &'static str| {
            let r = &r;
            async move { handler(r.decide(peer(), false, n).await) }
        };
        assert_eq!(h("db.pqpn.internal").await, "alias");
        assert_eq!(
            h("laptop.pqpn.internal").await,
            "private",
            "offline or unknown"
        );
        assert_eq!(h("a.b.pqpn.internal").await, "private", "never forwarded");
        assert_eq!(h("host.ipa.test.").await, "zone");
        assert_eq!(h("example.com").await, "upstream");
        let Decision::Forward { resolvers, .. } = r.decide(peer(), false, "x.lab.ipa.test").await
        else {
            panic!("zone expected");
        };
        assert_eq!(
            resolvers,
            vec!["10.0.0.3".parse::<IpAddr>().unwrap()],
            "longest zone wins"
        );
        let Decision::Forward { handler, .. } = r.decide(peer(), false, "notipa.test").await else {
            panic!("upstream expected");
        };
        assert_eq!(handler, "upstream", "zone match is label-aligned");
        let bare = resolver(DnsConfig::default());
        assert_eq!(
            handler_of(&bare.decide(peer(), false, "example.com").await),
            "refused"
        );
    }

    fn handler_of(d: &Decision) -> &'static str {
        match d {
            Decision::Local { handler, .. } | Decision::Forward { handler, .. } => handler,
        }
    }

    #[tokio::test]
    async fn alias_answers_a_queries_and_is_empty_for_aaaa() {
        let r = resolver(DnsConfig::default());
        let a = r
            .answer(peer(), false, &query("db.pqpn.internal", 1))
            .await
            .unwrap();
        assert_eq!(&a[..2], &[0xab, 0xcd]);
        assert_eq!(
            u16::from_be_bytes([a[2], a[3]]) & 0x800f,
            0x8000,
            "response, NOERROR"
        );
        assert_eq!(u16::from_be_bytes([a[6], a[7]]), 1);
        assert_eq!(&a[a.len() - 4..], &[10, 0, 0, 5]);
        let aaaa = r
            .answer(peer(), false, &query("db.pqpn.internal", 28))
            .await
            .unwrap();
        assert_eq!(u16::from_be_bytes([aaaa[6], aaaa[7]]), 0);
        let nx = r
            .answer(peer(), false, &query("nobody.pqpn.internal", 1))
            .await
            .unwrap();
        assert_eq!(nx[3] & 0x0f, 3, "NXDOMAIN");
        assert!(
            r.answer(peer(), false, &a).await.is_none(),
            "responses are dropped"
        );
    }

    #[test]
    fn udp_packets_round_trip_with_a_valid_header_checksum() {
        let stub = Ipv4Addr::new(10, 100, 0, 1);
        let client = Ipv4Addr::new(10, 100, 0, 2);
        let mut pkt = udp_reply(client, stub, 53, b"hello"); // a datagram to stub:53
        pkt[20..22].copy_from_slice(&40000u16.to_be_bytes());
        let q = udp_query(&pkt, stub).expect("query");
        assert_eq!((q.src, q.sport, q.payload), (client, 40000, &b"hello"[..]));
        assert_eq!(ip_checksum(&pkt[..20]), 0, "checksum verifies");
        assert!(udp_query(&pkt, client).is_none(), "other destination");
        pkt[6] = 0x20; // more-fragments
        assert!(udp_query(&pkt, stub).is_none());
    }
}
