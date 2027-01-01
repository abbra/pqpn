//! Direct peer-to-peer path grants, policy rules, and in-band control framing
//! (`pqpn-direct/v1`).
//!
//! The gateway remains the sole Policy Decision Point (PDP): it projects the
//! effective pairwise policy into a short-lived, ML-DSA-signed
//! [`DirectPathGrant`]. Peers verify the signature against the pinned gateway
//! identity to construct a [`VerifiedDirectGrant`] before accepting or
//! forwarding any direct packets.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::str::FromStr;
use std::time::{Duration, Instant};

use pqpn_crypto::{IdentityKeyPair, IdentityPublicKey, PeerId};

use crate::error::{Error, Result};
use crate::frame::MAX_FRAME_PAYLOAD;
use crate::routing::{AclRule, IpNet, RouteAction};
use crate::wire::{Reader, Writer};

/// Wire format version for [`DirectPathGrant`] and [`DirectControl`].
pub const DIRECT_GRANT_VERSION: u8 = 0x01;

/// Domain-separated ML-DSA signing context for [`DirectPathGrant`].
pub const DIRECT_GRANT_CONTEXT: &[u8] = b"pqpn-direct/v1/path-grant";

/// Maximum permitted lifetime of a direct path grant in seconds (5 minutes).
pub const MAX_GRANT_TTL_SECS: u32 = 300;

/// Maximum number of CIDR addresses per peer in a grant.
const MAX_GRANT_ADDRS: usize = 64;
/// Maximum number of policy rules or deny entries per direction in a grant.
const MAX_POLICY_ENTRIES: usize = 256;
/// Maximum number of port ranges per policy rule.
const MAX_PORTS_PER_RULE: usize = 64;
/// Maximum number of candidate underlay endpoints advertised in signaling.
const MAX_CANDIDATE_ENDPOINTS: usize = 16;
/// Maximum number of transport advertisements in `DirectCaps`.
const MAX_TRANSPORTS: usize = 8;
/// Upper bound on an ML-DSA signature in a grant (ML-DSA-87 is 4627 bytes).
const MAX_GRANT_SIG_LEN: usize = 8192;

// ── Domain newtypes ─────────────────────────────────────────────────────────

/// Unique 128-bit identifier for a gateway-issued [`DirectPathGrant`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GrantId([u8; 16]);

impl GrantId {
    /// Construct from 16 raw bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Raw 16-byte identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for GrantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for GrantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GrantId({self})")
    }
}

/// One-time 128-bit bearer token sent as a pre-handshake preamble on a direct
/// TCP connection so responders drop unsolicited scanners before touching
/// ML-KEM or ML-DSA.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RendezvousToken([u8; 16]);

impl RendezvousToken {
    /// Construct from 16 raw random bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Raw 16-byte token.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Debug for RendezvousToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RendezvousToken([REDACTED])")
    }
}

/// Validated grant lifetime in seconds (`1..=MAX_GRANT_TTL_SECS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GrantTtl(u32);

impl GrantTtl {
    /// Construct a validated grant TTL (`1..=MAX_GRANT_TTL_SECS`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] if `secs` is `0` or exceeds
    /// [`MAX_GRANT_TTL_SECS`].
    pub const fn try_new(secs: u32) -> Result<Self> {
        if secs == 0 || secs > MAX_GRANT_TTL_SECS {
            return Err(Error::Malformed("direct grant TTL"));
        }
        Ok(Self(secs))
    }

    /// Lifetime in whole seconds.
    #[must_use]
    pub const fn as_secs(self) -> u32 {
        self.0
    }

    /// Lifetime as a [`Duration`].
    #[must_use]
    pub const fn as_duration(self) -> Duration {
        Duration::from_secs(self.0 as u64)
    }
}

/// Opt-in underlay scoping for direct peer paths, the strictest first. Where
/// direct paths are off, there is no scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum DirectScope {
    /// Only private/LAN candidates (RFC 1918, ULA, link-local) are advertised.
    Lan = 1,
    /// Any reachable underlay candidate address may be advertised.
    Any = 2,
}

impl DirectScope {
    const fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::Lan),
            2 => Ok(Self::Any),
            _ => Err(Error::Malformed("direct scope")),
        }
    }
}

/// Supported direct peer-to-peer transport carrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u8)]
pub enum DirectTransport {
    /// Length-prefixed `pqpn/v1` frames directly over TCP (Tier 1).
    TcpDirect = 1,
}

impl DirectTransport {
    const fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::TcpDirect),
            _ => Err(Error::Malformed("direct transport")),
        }
    }
}

/// Role assigned by the gateway when initiating a direct peer connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectRole {
    /// Connects out to the counterparty and sends `ClientHello`.
    Initiator {
        /// Filtered candidate endpoints of the counterparty; at least one.
        peer_endpoints: Vec<SocketAddr>,
    },
    /// Listens for the counterparty's `RendezvousToken` + `ClientHello`.
    Responder,
}

impl DirectRole {
    fn write_to(&self, w: &mut Writer) -> Result<()> {
        match self {
            Self::Initiator { peer_endpoints } => {
                if peer_endpoints.is_empty() {
                    return Err(Error::Malformed("direct initiator without endpoints"));
                }
                w.u8(1);
                write_endpoints(w, peer_endpoints)?;
            }
            Self::Responder => {
                w.u8(2);
            }
        }
        Ok(())
    }

    fn read_from(r: &mut Reader<'_>) -> Result<Self> {
        match r.u8()? {
            1 => {
                let peer_endpoints = read_endpoints(r)?;
                if peer_endpoints.is_empty() {
                    return Err(Error::Malformed("direct initiator without endpoints"));
                }
                Ok(Self::Initiator { peer_endpoints })
            }
            2 => Ok(Self::Responder),
            _ => Err(Error::Malformed("direct role")),
        }
    }
}

/// What a [`DirectControl::Revoke`] message invalidates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DirectRevokeTarget {
    /// Revoke one specific grant.
    Grant(GrantId),
    /// Revoke all direct paths to a given counterparty peer.
    Peer(PeerId),
    /// Revoke all grants whose `policy_epoch` is strictly less than this value.
    MinPolicyEpoch(u64),
}

/// Reason a gateway revoked a direct path grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u8)]
pub enum DirectRevokeReason {
    /// Gateway `[access]` or peer policy changed on reload.
    PolicyChanged = 1,
    /// One of the peers was suspended.
    PeerSuspended = 2,
    /// One of the peers reached its `expires=` deadline.
    PeerExpired = 3,
    /// The counterparty disconnected from the gateway.
    PeerDisconnected = 4,
    /// Explicitly revoked by an administrator.
    AdminRevoked = 5,
    /// A renewal request was denied.
    RenewalDenied = 6,
}

impl DirectRevokeReason {
    const fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::PolicyChanged),
            2 => Ok(Self::PeerSuspended),
            3 => Ok(Self::PeerExpired),
            4 => Ok(Self::PeerDisconnected),
            5 => Ok(Self::AdminRevoked),
            6 => Ok(Self::RenewalDenied),
            _ => Err(Error::Malformed("direct revoke reason")),
        }
    }
}

/// Reason a peer closed a direct path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u8)]
pub enum DirectCloseReason {
    /// Normal idle or graceful teardown.
    Normal = 1,
    /// Monotonic grant TTL expired before renewal.
    Expired = 2,
    /// Gateway pushed a revocation.
    Revoked = 3,
    /// Primary gateway tunnel lost liveness (dead-man's switch).
    GatewayLost = 4,
    /// Direct socket or protocol error.
    TransportError = 5,
}

impl DirectCloseReason {
    const fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::Normal),
            2 => Ok(Self::Expired),
            3 => Ok(Self::Revoked),
            4 => Ok(Self::GatewayLost),
            5 => Ok(Self::TransportError),
            _ => Err(Error::Malformed("direct close reason")),
        }
    }
}

/// Advisory per-grant byte, packet, and policy-drop counters reported to the
/// gateway on renewal or teardown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DirectCounters {
    /// Bytes transmitted over the direct path.
    pub tx_bytes: u64,
    /// Bytes received over the direct path.
    pub rx_bytes: u64,
    /// L3 packets transmitted over the direct path.
    pub tx_packets: u64,
    /// L3 packets received over the direct path.
    pub rx_packets: u64,
    /// Inbound packets dropped for violating the grant's policy or anti-spoofing rules.
    pub policy_drops: u64,
}

// ── Shared Traffic, PortRange & DirectionalPolicy ───────────────────────────

/// What is sent to a destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Traffic {
    /// To this TCP port.
    Tcp(u16),
    /// To this UDP port.
    Udp(u16),
    /// ICMP. Allowed for every address of a resource whatever its ports, so
    /// that `ping` and path MTU discovery work.
    Icmp,
    /// Anything whose port is unknown.
    Other,
}

impl fmt::Display for Traffic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp(port) => write!(f, "tcp/{port}"),
            Self::Udp(port) => write!(f, "udp/{port}"),
            Self::Icmp => f.write_str("icmp"),
            Self::Other => f.write_str("other"),
        }
    }
}

/// Ports of a resource: `tcp/5432` or `udp/10000-20000`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PortRange {
    udp: bool,
    first: u16,
    last: u16,
}

impl PortRange {
    /// Construct a validated inclusive TCP port range (`1 <= first <= last`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] if `first == 0` or `first > last`.
    pub const fn tcp(first: u16, last: u16) -> Result<Self> {
        Self::new_inner(false, first, last)
    }

    /// Construct a validated inclusive UDP port range (`1 <= first <= last`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] if `first == 0` or `first > last`.
    pub const fn udp(first: u16, last: u16) -> Result<Self> {
        Self::new_inner(true, first, last)
    }

    const fn new_inner(udp: bool, first: u16, last: u16) -> Result<Self> {
        if first == 0 || first > last {
            return Err(Error::Malformed("port range"));
        }
        Ok(Self { udp, first, last })
    }

    /// Returns `true` if this range applies to UDP rather than TCP.
    #[must_use]
    pub const fn is_udp(self) -> bool {
        self.udp
    }

    /// First inclusive port in the range.
    #[must_use]
    pub const fn first(self) -> u16 {
        self.first
    }

    /// Last inclusive port in the range.
    #[must_use]
    pub const fn last(self) -> u16 {
        self.last
    }

    /// Whether `traffic` is permitted by this port range.
    #[must_use]
    pub const fn contains(self, traffic: Traffic) -> bool {
        let (udp, port) = match traffic {
            Traffic::Tcp(port) => (false, port),
            Traffic::Udp(port) => (true, port),
            Traffic::Icmp => return true,
            Traffic::Other => return false,
        };
        self.udp == udp && self.first <= port && port <= self.last
    }
}

impl FromStr for PortRange {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, String> {
        let parse = || {
            let (protocol, ports) = s.split_once('/')?;
            let udp = match protocol {
                "tcp" => false,
                "udp" => true,
                _ => return None,
            };
            let (first, last) = ports.split_once('-').unwrap_or((ports, ports));
            let (first, last) = (first.parse().ok()?, last.parse().ok()?);
            if udp {
                Self::udp(first, last).ok()
            } else {
                Self::tcp(first, last).ok()
            }
        };
        parse().ok_or_else(|| {
            format!("`{s}` is not a port; write tcp/5432, udp/53 or udp/10000-20000")
        })
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let protocol = if self.udp { "udp" } else { "tcp" };
        write!(f, "{protocol}/{}", self.first)?;
        if self.last > self.first {
            write!(f, "-{}", self.last)?;
        }
        Ok(())
    }
}

/// One permitted destination CIDR and optional port list inside a
/// [`DirectionalPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRule {
    /// Permitted destination network (intersected with counterparty addresses).
    pub net: IpNet,
    /// Permitted ports; empty means all protocols and ports.
    pub ports: Vec<PortRange>,
}

impl PolicyRule {
    /// Whether this rule permits `traffic` to `dst`.
    #[must_use]
    pub fn covers(&self, dst: IpAddr, traffic: Traffic) -> bool {
        self.net.contains(dst)
            && (self.ports.is_empty() || self.ports.iter().any(|p| p.contains(traffic)))
    }
}

/// Effective pairwise destination policy for one direction (`A -> B` or
/// `B -> A`), projected by the gateway from global `DestinationAcl`,
/// `PeerPolicy`, and `[access]` group rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectionalPolicy {
    /// Global ACL rules overlapping the target peer's addresses (most specific first).
    pub acl_rules: Vec<AclRule>,
    /// Global ACL default action.
    pub acl_default: RouteAction,
    /// Peer-specific `deny_cidrs` overlapping the target peer's addresses (wins over `allow`).
    pub deny: Vec<IpNet>,
    /// Permitted destination CIDRs and ports.
    pub allow: Vec<PolicyRule>,
}

impl Default for DirectionalPolicy {
    /// Fail-closed empty policy that permits nothing.
    fn default() -> Self {
        Self {
            acl_rules: Vec::new(),
            acl_default: RouteAction::Allow,
            deny: Vec::new(),
            allow: Vec::new(),
        }
    }
}

impl DirectionalPolicy {
    /// Returns `true` if no traffic can be initiated in this direction.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.allow.is_empty()
    }

    /// Whether `dst` is blocked by the global ACL or per-peer `deny_cidrs`
    /// (which also blocks stateful replies, matching `L3Router`).
    ///
    /// `L3Router` does not look at ports in the global ACL. A direct path must
    /// not allow more than it does, so both readings of the ACL must allow.
    #[must_use]
    pub fn is_explicitly_denied(&self, dst: IpAddr, traffic: Traffic) -> bool {
        let dst = dst.to_canonical();
        let port = match traffic {
            Traffic::Tcp(p) | Traffic::Udp(p) => Some(p),
            Traffic::Icmp | Traffic::Other => None,
        };
        if self.check_acl(dst, port) == RouteAction::Deny
            || self.check_acl(dst, None) == RouteAction::Deny
        {
            return true;
        }
        self.deny.iter().any(|net| net.contains(dst))
    }

    /// Whether opening a connection with `traffic` to `dst` is allowed.
    #[must_use]
    pub fn check(&self, dst: IpAddr, traffic: Traffic) -> bool {
        let dst = dst.to_canonical();
        if self.is_explicitly_denied(dst, traffic) {
            return false;
        }
        self.allow.iter().any(|rule| rule.covers(dst, traffic))
    }

    fn check_acl(&self, dst: IpAddr, port: Option<u16>) -> RouteAction {
        for r in &self.acl_rules {
            let port_ok = match (r.port_range, port) {
                (Some((lo, hi)), Some(p)) => p >= lo && p <= hi,
                (Some(_), None) => false,
                (None, _) => true,
            };
            if r.net.contains(dst) && port_ok {
                return r.action;
            }
        }
        self.acl_default
    }
}

// ── DirectPathGrant & VerifiedDirectGrant ───────────────────────────────────

/// Unsigned body of a gateway-issued direct path grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectPathGrantBody {
    /// Unique identifier for audit and revocation.
    pub grant_id: GrantId,
    /// Pinned [`PeerId`] of the issuing gateway.
    pub gateway_peer_id: PeerId,
    /// Monotonic gateway policy/reload counter at issuance.
    pub policy_epoch: u64,
    /// Gateway Unix timestamp (seconds) at issuance, for audit.
    pub issued_at: u64,
    /// Bounded grant lifetime anchored to monotonic `Instant` on receipt.
    pub ttl: GrantTtl,
    /// First peer identity.
    pub peer_a: PeerId,
    /// Assigned virtual IPs and approved `routes=` of `peer_a`.
    pub peer_a_addrs: Vec<IpNet>,
    /// Second peer identity.
    pub peer_b: PeerId,
    /// Assigned virtual IPs and approved `routes=` of `peer_b`.
    pub peer_b_addrs: Vec<IpNet>,
    /// Policy governing packets from `peer_a` to `peer_b`.
    pub a_to_b: DirectionalPolicy,
    /// Policy governing packets from `peer_b` to `peer_a`.
    pub b_to_a: DirectionalPolicy,
}

impl DirectPathGrantBody {
    /// Serialize the canonical signable body bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] if any list exceeds protocol bounds.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut w = Writer::with_capacity(256);
        self.write_to(&mut w)?;
        Ok(w.finish())
    }

    fn write_to(&self, w: &mut Writer) -> Result<()> {
        w.u8(DIRECT_GRANT_VERSION)
            .fixed(self.grant_id.as_bytes())
            .fixed(self.gateway_peer_id.as_bytes())
            .u64(self.policy_epoch)
            .u64(self.issued_at)
            .u32(self.ttl.as_secs())
            .fixed(self.peer_a.as_bytes());
        write_ipnet_list(w, &self.peer_a_addrs, MAX_GRANT_ADDRS)?;
        w.fixed(self.peer_b.as_bytes());
        write_ipnet_list(w, &self.peer_b_addrs, MAX_GRANT_ADDRS)?;
        write_directional_policy(w, &self.a_to_b)?;
        write_directional_policy(w, &self.b_to_a)?;
        Ok(())
    }

    fn read_from(r: &mut Reader<'_>) -> Result<Self> {
        let version = r.u8()?;
        if version != DIRECT_GRANT_VERSION {
            return Err(Error::UnsupportedVersion(version));
        }
        let grant_id = GrantId::from_bytes(r.fixed::<16>()?);
        let gateway_peer_id = PeerId::from_bytes(r.fixed::<32>()?);
        let policy_epoch = r.u64()?;
        let issued_at = r.u64()?;
        let ttl = GrantTtl::try_new(r.u32()?)?;
        let peer_a = PeerId::from_bytes(r.fixed::<32>()?);
        let first_addrs = read_ipnet_list(r, MAX_GRANT_ADDRS)?;
        let peer_b = PeerId::from_bytes(r.fixed::<32>()?);
        let second_addrs = read_ipnet_list(r, MAX_GRANT_ADDRS)?;
        let a_to_b = read_directional_policy(r)?;
        let b_to_a = read_directional_policy(r)?;
        Ok(Self {
            grant_id,
            gateway_peer_id,
            policy_epoch,
            issued_at,
            ttl,
            peer_a,
            peer_a_addrs: first_addrs,
            peer_b,
            peer_b_addrs: second_addrs,
            a_to_b,
            b_to_a,
        })
    }
}

/// Gateway-signed direct peer path capability grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectPathGrant {
    /// Canonical grant body.
    pub body: DirectPathGrantBody,
    /// ML-DSA signature over `body.to_bytes()` with [`DIRECT_GRANT_CONTEXT`].
    pub signature: Vec<u8>,
}

impl DirectPathGrant {
    /// Sign a [`DirectPathGrantBody`] with the gateway's ML-DSA identity key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::WrongGateway`] if `body.gateway_peer_id` does not match
    /// `gateway_key.peer_id()`, [`Error::Malformed`] if `body` is invalid, or
    /// [`Error::Crypto`] if signing fails.
    pub fn sign(body: DirectPathGrantBody, gateway_key: &IdentityKeyPair) -> Result<Self> {
        if body.gateway_peer_id != gateway_key.peer_id() {
            return Err(Error::WrongGateway(body.gateway_peer_id));
        }
        if body.peer_a == body.peer_b {
            return Err(Error::Malformed("direct grant self-peer"));
        }
        let encoded = body.to_bytes()?;
        let signature = gateway_key.sign_with_context(&encoded, DIRECT_GRANT_CONTEXT)?;
        Ok(Self { body, signature })
    }

    /// Encode this signed grant to canonical wire bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] or [`Error::FrameTooLarge`] if bounds are exceeded.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut w = Writer::with_capacity(512);
        self.write_to(&mut w)?;
        Ok(w.finish())
    }

    /// Decode a signed grant from wire bytes (does **not** verify the signature).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`], [`Error::UnsupportedVersion`], or
    /// [`Error::FrameTooLarge`] on invalid input.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "DirectPathGrant");
        let grant = Self::read_from(&mut r)?;
        r.finish()?;
        Ok(grant)
    }

    fn write_to(&self, w: &mut Writer) -> Result<()> {
        if self.signature.is_empty() || self.signature.len() > MAX_GRANT_SIG_LEN {
            return Err(Error::Malformed("direct grant signature length"));
        }
        self.body.write_to(w)?;
        w.bytes_u32(&self.signature)?;
        Ok(())
    }

    fn read_from(r: &mut Reader<'_>) -> Result<Self> {
        let body = DirectPathGrantBody::read_from(r)?;
        let signature = r.bytes_u32(MAX_GRANT_SIG_LEN)?.to_vec();
        if signature.is_empty() {
            return Err(Error::Malformed("empty direct grant signature"));
        }
        Ok(Self { body, signature })
    }
}

/// Cryptographically verified, peer-oriented direct path grant.
///
/// Constructible **only** via [`VerifiedDirectGrant::verify`], which verifies
/// the gateway's ML-DSA signature against the pinned gateway identity, confirms
/// `local_peer_id` is one of the two named peers, and anchors expiration to a
/// monotonic [`Instant`].
#[derive(Debug, Clone)]
pub struct VerifiedDirectGrant {
    grant_id: GrantId,
    gateway_peer_id: PeerId,
    policy_epoch: u64,
    ttl: GrantTtl,
    expires_at: Instant,
    local_peer_id: PeerId,
    local_addrs: Vec<IpNet>,
    remote_peer_id: PeerId,
    remote_addrs: Vec<IpNet>,
    outbound_policy: DirectionalPolicy,
    inbound_policy: DirectionalPolicy,
}

impl VerifiedDirectGrant {
    /// Verify `grant` against the pinned `gateway_pk` for `local_peer_id` and
    /// anchor its monotonic expiration at `now + grant.body.ttl`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::WrongGateway`] if `gateway_pk` does not match the
    /// grant's `gateway_peer_id`, [`Error::UnauthorizedPeer`] if `local_peer_id`
    /// is neither `peer_a` nor `peer_b`, [`Error::Malformed`] if `peer_a == peer_b`,
    /// or [`Error::Crypto`] if the ML-DSA signature check fails.
    pub fn verify(
        grant: &DirectPathGrant,
        gateway_pk: &IdentityPublicKey,
        local_peer_id: PeerId,
        now: Instant,
    ) -> Result<Self> {
        if grant.body.gateway_peer_id != gateway_pk.peer_id() {
            return Err(Error::WrongGateway(grant.body.gateway_peer_id));
        }
        if grant.body.peer_a == grant.body.peer_b {
            return Err(Error::Malformed("direct grant self-peer"));
        }
        let body_bytes = grant.body.to_bytes()?;
        gateway_pk.verify_with_context(&body_bytes, DIRECT_GRANT_CONTEXT, &grant.signature)?;

        let (local_addrs, remote_peer_id, remote_addrs, outbound_policy, inbound_policy) =
            if local_peer_id == grant.body.peer_a {
                (
                    grant.body.peer_a_addrs.clone(),
                    grant.body.peer_b,
                    grant.body.peer_b_addrs.clone(),
                    grant.body.a_to_b.clone(),
                    grant.body.b_to_a.clone(),
                )
            } else if local_peer_id == grant.body.peer_b {
                (
                    grant.body.peer_b_addrs.clone(),
                    grant.body.peer_a,
                    grant.body.peer_a_addrs.clone(),
                    grant.body.b_to_a.clone(),
                    grant.body.a_to_b.clone(),
                )
            } else {
                return Err(Error::UnauthorizedPeer(local_peer_id));
            };

        Ok(Self {
            grant_id: grant.body.grant_id,
            gateway_peer_id: grant.body.gateway_peer_id,
            policy_epoch: grant.body.policy_epoch,
            ttl: grant.body.ttl,
            expires_at: now + grant.body.ttl.as_duration(),
            local_peer_id,
            local_addrs,
            remote_peer_id,
            remote_addrs,
            outbound_policy,
            inbound_policy,
        })
    }

    /// Unique grant identifier.
    #[must_use]
    pub const fn grant_id(&self) -> GrantId {
        self.grant_id
    }

    /// Issuing gateway peer ID.
    #[must_use]
    pub const fn gateway_peer_id(&self) -> PeerId {
        self.gateway_peer_id
    }

    /// Gateway policy epoch at issuance.
    #[must_use]
    pub const fn policy_epoch(&self) -> u64 {
        self.policy_epoch
    }

    /// Grant TTL.
    #[must_use]
    pub const fn ttl(&self) -> GrantTtl {
        self.ttl
    }

    /// Monotonic deadline after which this grant must not be used.
    #[must_use]
    pub const fn expires_at(&self) -> Instant {
        self.expires_at
    }

    /// Returns `true` if `now` is at or past the monotonic deadline.
    #[must_use]
    pub fn is_expired(&self, now: Instant) -> bool {
        now >= self.expires_at
    }

    /// Local peer identity verified against this grant.
    #[must_use]
    pub const fn local_peer_id(&self) -> PeerId {
        self.local_peer_id
    }

    /// Local peer's assigned virtual IPs and approved `routes=`.
    #[must_use]
    pub fn local_addrs(&self) -> &[IpNet] {
        &self.local_addrs
    }

    /// Counterparty peer identity authorized by this grant.
    #[must_use]
    pub const fn remote_peer_id(&self) -> PeerId {
        self.remote_peer_id
    }

    /// Counterparty peer's assigned virtual IPs and approved `routes=`.
    #[must_use]
    pub fn remote_addrs(&self) -> &[IpNet] {
        &self.remote_addrs
    }

    /// Policy governing packets sent from local peer to remote peer.
    #[must_use]
    pub const fn outbound_policy(&self) -> &DirectionalPolicy {
        &self.outbound_policy
    }

    /// Policy governing packets received from remote peer to local peer.
    #[must_use]
    pub const fn inbound_policy(&self) -> &DirectionalPolicy {
        &self.inbound_policy
    }

    /// Returns `true` if `addr` belongs to `local_addrs`.
    #[must_use]
    pub fn owns_local_addr(&self, addr: IpAddr) -> bool {
        let addr = addr.to_canonical();
        self.local_addrs.iter().any(|net| net.contains(addr))
    }

    /// Returns `true` if `addr` belongs to `remote_addrs`.
    #[must_use]
    pub fn owns_remote_addr(&self, addr: IpAddr) -> bool {
        let addr = addr.to_canonical();
        self.remote_addrs.iter().any(|net| net.contains(addr))
    }
}

// ── DirectControl framing (FrameKind::DirectControl = 0x11) ─────────────────

/// Sub-messages carried inside [`crate::FrameKind::DirectControl`] frames on
/// the primary client↔gateway tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DirectControl {
    /// Client → Gateway capability and candidate endpoint advertisement.
    Caps {
        /// Opt-in direct path scope.
        scope: DirectScope,
        /// Supported direct transport carriers.
        transports: Vec<DirectTransport>,
        /// Candidate underlay listen endpoints.
        endpoints: Vec<SocketAddr>,
    },
    /// Gateway → Peer offer to establish a direct path.
    Offer {
        /// Gateway-signed pairwise grant.
        grant: Box<DirectPathGrant>,
        /// One-time pre-handshake bearer token.
        rendezvous_token: RendezvousToken,
        /// Deterministic connection role assigned by the gateway.
        role: DirectRole,
    },
    /// Gateway → Peer answer to [`Renew`](Self::Renew): a replacement grant for
    /// an established path. It cannot establish one.
    Renewed {
        /// Gateway-signed grant with the same `grant_id`.
        grant: Box<DirectPathGrant>,
    },
    /// Client → Gateway renewal request with advisory counters.
    Renew {
        /// Grant to renew.
        grant_id: GrantId,
        /// Advisory counters observed so far.
        counters: DirectCounters,
    },
    /// Gateway → Peer immediate revocation push.
    Revoke {
        /// Scope of revocation.
        target: DirectRevokeTarget,
        /// Why the gateway revoked the path.
        reason: DirectRevokeReason,
    },
    /// Client → Gateway teardown notification with final advisory counters.
    Closed {
        /// Grant that was torn down.
        grant_id: GrantId,
        /// Why the peer closed the direct path.
        reason: DirectCloseReason,
        /// Final advisory counters.
        counters: DirectCounters,
    },
}

impl DirectControl {
    /// Encode to canonical wire bytes for a [`crate::FrameKind::DirectControl`] payload.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] if bounds are exceeded, or
    /// [`Error::FrameTooLarge`] if the message does not fit one frame.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut w = Writer::with_capacity(256);
        match self {
            Self::Caps {
                scope,
                transports,
                endpoints,
            } => {
                w.u8(0x01).u8(*scope as u8);
                if transports.len() > MAX_TRANSPORTS {
                    return Err(Error::Malformed("too many direct transports"));
                }
                w.u8(u8::try_from(transports.len()).map_err(|_| Error::Malformed("transports"))?);
                for &t in transports {
                    w.u8(t as u8);
                }
                write_endpoints(&mut w, endpoints)?;
            }
            Self::Offer {
                grant,
                rendezvous_token,
                role,
            } => {
                w.u8(0x02);
                grant.write_to(&mut w)?;
                w.fixed(rendezvous_token.as_bytes());
                role.write_to(&mut w)?;
            }
            Self::Renewed { grant } => {
                w.u8(0x06);
                grant.write_to(&mut w)?;
            }
            Self::Renew { grant_id, counters } => {
                w.u8(0x03).fixed(grant_id.as_bytes());
                write_counters(&mut w, *counters);
            }
            Self::Revoke { target, reason } => {
                w.u8(0x04).u8(*reason as u8);
                match *target {
                    DirectRevokeTarget::Grant(id) => {
                        w.u8(1).fixed(id.as_bytes());
                    }
                    DirectRevokeTarget::Peer(peer) => {
                        w.u8(2).fixed(peer.as_bytes());
                    }
                    DirectRevokeTarget::MinPolicyEpoch(epoch) => {
                        w.u8(3).u64(epoch);
                    }
                }
            }
            Self::Closed {
                grant_id,
                reason,
                counters,
            } => {
                w.u8(0x05).fixed(grant_id.as_bytes()).u8(*reason as u8);
                write_counters(&mut w, *counters);
            }
        }
        let bytes = w.finish();
        if bytes.len() > MAX_FRAME_PAYLOAD {
            return Err(Error::FrameTooLarge(bytes.len()));
        }
        Ok(bytes)
    }

    /// Decode a [`DirectControl`] payload.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`], [`Error::UnsupportedVersion`], or
    /// [`Error::FrameTooLarge`] on invalid input.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "DirectControl");
        let msg = match r.u8()? {
            0x01 => {
                let scope = DirectScope::from_u8(r.u8()?)?;
                let t_count = usize::from(r.u8()?);
                if t_count > MAX_TRANSPORTS {
                    return Err(Error::Malformed("too many direct transports"));
                }
                let mut transports = Vec::with_capacity(t_count);
                for _ in 0..t_count {
                    transports.push(DirectTransport::from_u8(r.u8()?)?);
                }
                let endpoints = read_endpoints(&mut r)?;
                Self::Caps {
                    scope,
                    transports,
                    endpoints,
                }
            }
            0x02 => {
                let grant = Box::new(DirectPathGrant::read_from(&mut r)?);
                let rendezvous_token = RendezvousToken::from_bytes(r.fixed::<16>()?);
                let role = DirectRole::read_from(&mut r)?;
                Self::Offer {
                    grant,
                    rendezvous_token,
                    role,
                }
            }
            0x03 => {
                let grant_id = GrantId::from_bytes(r.fixed::<16>()?);
                let counters = read_counters(&mut r)?;
                Self::Renew { grant_id, counters }
            }
            0x04 => {
                let reason = DirectRevokeReason::from_u8(r.u8()?)?;
                let target = match r.u8()? {
                    1 => DirectRevokeTarget::Grant(GrantId::from_bytes(r.fixed::<16>()?)),
                    2 => DirectRevokeTarget::Peer(PeerId::from_bytes(r.fixed::<32>()?)),
                    3 => DirectRevokeTarget::MinPolicyEpoch(r.u64()?),
                    _ => return Err(Error::Malformed("direct revoke target")),
                };
                Self::Revoke { target, reason }
            }
            0x05 => {
                let grant_id = GrantId::from_bytes(r.fixed::<16>()?);
                let reason = DirectCloseReason::from_u8(r.u8()?)?;
                let counters = read_counters(&mut r)?;
                Self::Closed {
                    grant_id,
                    reason,
                    counters,
                }
            }
            0x06 => Self::Renewed {
                grant: Box::new(DirectPathGrant::read_from(&mut r)?),
            },
            _ => return Err(Error::Malformed("direct control subtype")),
        };
        r.finish()?;
        Ok(msg)
    }
}

// ── Wire helpers ────────────────────────────────────────────────────────────

fn write_ipnet_list(w: &mut Writer, nets: &[IpNet], max: usize) -> Result<()> {
    if nets.len() > max {
        return Err(Error::Malformed("too many CIDR entries"));
    }
    let count = u16::try_from(nets.len()).map_err(|_| Error::Malformed("CIDR count"))?;
    w.u16(count);
    for net in nets {
        net.write_to(w);
    }
    Ok(())
}

fn read_ipnet_list(r: &mut Reader<'_>, max: usize) -> Result<Vec<IpNet>> {
    let count = usize::from(r.u16()?);
    if count > max {
        return Err(Error::Malformed("too many CIDR entries"));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(IpNet::read_from(r)?);
    }
    Ok(out)
}

fn write_directional_policy(w: &mut Writer, policy: &DirectionalPolicy) -> Result<()> {
    if policy.acl_rules.len() > MAX_POLICY_ENTRIES
        || policy.deny.len() > MAX_POLICY_ENTRIES
        || policy.allow.len() > MAX_POLICY_ENTRIES
    {
        return Err(Error::Malformed("too many directional policy entries"));
    }
    w.u8(match policy.acl_default {
        RouteAction::Allow => 1,
        RouteAction::Deny => 0,
    });
    let acl_count =
        u16::try_from(policy.acl_rules.len()).map_err(|_| Error::Malformed("acl rule count"))?;
    w.u16(acl_count);
    for rule in &policy.acl_rules {
        rule.net.write_to(w);
        w.u8(match rule.action {
            RouteAction::Allow => 1,
            RouteAction::Deny => 0,
        });
        match rule.port_range {
            Some((lo, hi)) => {
                w.u8(1).u16(lo).u16(hi);
            }
            None => {
                w.u8(0);
            }
        }
    }
    write_ipnet_list(w, &policy.deny, MAX_POLICY_ENTRIES)?;
    let allow_count =
        u16::try_from(policy.allow.len()).map_err(|_| Error::Malformed("allow rule count"))?;
    w.u16(allow_count);
    for rule in &policy.allow {
        rule.net.write_to(w);
        if rule.ports.len() > MAX_PORTS_PER_RULE {
            return Err(Error::Malformed("too many port ranges"));
        }
        let port_count =
            u16::try_from(rule.ports.len()).map_err(|_| Error::Malformed("port range count"))?;
        w.u16(port_count);
        for p in &rule.ports {
            w.u8(u8::from(p.is_udp())).u16(p.first()).u16(p.last());
        }
    }
    Ok(())
}

fn read_directional_policy(r: &mut Reader<'_>) -> Result<DirectionalPolicy> {
    let acl_default = match r.u8()? {
        0 => RouteAction::Deny,
        1 => RouteAction::Allow,
        _ => return Err(Error::Malformed("acl default action")),
    };
    let acl_count = usize::from(r.u16()?);
    if acl_count > MAX_POLICY_ENTRIES {
        return Err(Error::Malformed("too many acl rules"));
    }
    let mut acl_rules = Vec::with_capacity(acl_count);
    for _ in 0..acl_count {
        let net = IpNet::read_from(r)?;
        let action = match r.u8()? {
            0 => RouteAction::Deny,
            1 => RouteAction::Allow,
            _ => return Err(Error::Malformed("acl rule action")),
        };
        let port_range = match r.u8()? {
            0 => None,
            1 => {
                let lo = r.u16()?;
                let hi = r.u16()?;
                if lo == 0 || lo > hi {
                    return Err(Error::Malformed("acl port range"));
                }
                Some((lo, hi))
            }
            _ => return Err(Error::Malformed("acl port presence")),
        };
        acl_rules.push(AclRule {
            net,
            port_range,
            action,
        });
    }
    let deny = read_ipnet_list(r, MAX_POLICY_ENTRIES)?;
    let allow_count = usize::from(r.u16()?);
    if allow_count > MAX_POLICY_ENTRIES {
        return Err(Error::Malformed("too many allow rules"));
    }
    let mut allow = Vec::with_capacity(allow_count);
    for _ in 0..allow_count {
        let net = IpNet::read_from(r)?;
        let port_count = usize::from(r.u16()?);
        if port_count > MAX_PORTS_PER_RULE {
            return Err(Error::Malformed("too many port ranges"));
        }
        let mut ports = Vec::with_capacity(port_count);
        for _ in 0..port_count {
            let udp = match r.u8()? {
                0 => false,
                1 => true,
                _ => return Err(Error::Malformed("port range protocol")),
            };
            let first = r.u16()?;
            let last = r.u16()?;
            ports.push(if udp {
                PortRange::udp(first, last)?
            } else {
                PortRange::tcp(first, last)?
            });
        }
        allow.push(PolicyRule { net, ports });
    }
    Ok(DirectionalPolicy {
        acl_rules,
        acl_default,
        deny,
        allow,
    })
}

fn write_endpoints(w: &mut Writer, endpoints: &[SocketAddr]) -> Result<()> {
    if endpoints.len() > MAX_CANDIDATE_ENDPOINTS {
        return Err(Error::Malformed("too many candidate endpoints"));
    }
    let count = u8::try_from(endpoints.len()).map_err(|_| Error::Malformed("endpoint count"))?;
    w.u8(count);
    for &ep in endpoints {
        match ep {
            SocketAddr::V4(v4) => {
                w.u8(4).fixed(&v4.ip().octets()).u16(v4.port());
            }
            SocketAddr::V6(v6) => {
                w.u8(6).fixed(&v6.ip().octets()).u16(v6.port());
            }
        }
    }
    Ok(())
}

fn read_endpoints(r: &mut Reader<'_>) -> Result<Vec<SocketAddr>> {
    let count = usize::from(r.u8()?);
    if count > MAX_CANDIDATE_ENDPOINTS {
        return Err(Error::Malformed("too many candidate endpoints"));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        match r.u8()? {
            4 => {
                let ip = Ipv4Addr::from(r.fixed::<4>()?);
                let port = r.u16()?;
                out.push(SocketAddr::V4(SocketAddrV4::new(ip, port)));
            }
            6 => {
                let ip = Ipv6Addr::from(r.fixed::<16>()?);
                let port = r.u16()?;
                out.push(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)));
            }
            _ => return Err(Error::Malformed("endpoint address family")),
        }
    }
    Ok(out)
}

fn write_counters(w: &mut Writer, c: DirectCounters) {
    w.u64(c.tx_bytes)
        .u64(c.rx_bytes)
        .u64(c.tx_packets)
        .u64(c.rx_packets)
        .u64(c.policy_drops);
}

fn read_counters(r: &mut Reader<'_>) -> Result<DirectCounters> {
    Ok(DirectCounters {
        tx_bytes: r.u64()?,
        rx_bytes: r.u64()?,
        tx_packets: r.u64()?,
        rx_packets: r.u64()?,
        policy_drops: r.u64()?,
    })
}

#[cfg(test)]
mod tests {
    use pqpn_crypto::CipherSuite;

    use super::*;

    fn sample_body(gw: PeerId, peer_a: PeerId, peer_b: PeerId) -> DirectPathGrantBody {
        DirectPathGrantBody {
            grant_id: GrantId::from_bytes([0x11; 16]),
            gateway_peer_id: gw,
            policy_epoch: 7,
            issued_at: 1_700_000_000,
            ttl: GrantTtl::try_new(180).expect("valid ttl"),
            peer_a,
            peer_a_addrs: vec!["10.100.0.2/32".parse().unwrap()],
            peer_b,
            peer_b_addrs: vec![
                "10.100.0.3/32".parse().unwrap(),
                "10.0.5.0/24".parse().unwrap(),
            ],
            a_to_b: DirectionalPolicy {
                acl_rules: vec![AclRule {
                    net: "10.0.5.10/32".parse().unwrap(),
                    port_range: Some((22, 22)),
                    action: RouteAction::Deny,
                }],
                acl_default: RouteAction::Allow,
                deny: vec!["10.0.5.99/32".parse().unwrap()],
                allow: vec![PolicyRule {
                    net: "10.0.5.0/24".parse().unwrap(),
                    ports: vec!["tcp/5432".parse().unwrap()],
                }],
            },
            b_to_a: DirectionalPolicy::default(),
        }
    }

    #[test]
    fn grant_sign_roundtrip_verify_and_tamper_rejection() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let gw_key = IdentityKeyPair::generate(suite.sig()).expect("gw key");
        let other_gw = IdentityKeyPair::generate(suite.sig()).expect("other gw");
        let peer_a = IdentityKeyPair::generate(suite.sig()).expect("a").peer_id();
        let peer_b = IdentityKeyPair::generate(suite.sig()).expect("b").peer_id();
        let peer_c = IdentityKeyPair::generate(suite.sig()).expect("c").peer_id();

        let body = sample_body(gw_key.peer_id(), peer_a, peer_b);
        let grant = DirectPathGrant::sign(body, &gw_key).expect("sign");
        let wire = grant.to_bytes().expect("encode");
        let decoded = DirectPathGrant::from_bytes(&wire).expect("decode");
        assert_eq!(decoded, grant);

        let now = Instant::now();
        let va = VerifiedDirectGrant::verify(&decoded, gw_key.public(), peer_a, now)
            .expect("verify for peer A");
        assert_eq!(va.remote_peer_id(), peer_b);
        assert!(
            va.outbound_policy()
                .check("10.0.5.10".parse().unwrap(), Traffic::Tcp(5432))
        );
        assert!(
            !va.outbound_policy()
                .check("10.0.5.10".parse().unwrap(), Traffic::Tcp(22))
        );
        assert!(
            !va.outbound_policy()
                .check("10.0.5.99".parse().unwrap(), Traffic::Tcp(5432))
        );
        assert!(va.inbound_policy().is_empty());
        assert!(!va.is_expired(now));
        assert!(va.is_expired(now + Duration::from_secs(180)));

        // Symmetric view for peer B
        let vb = VerifiedDirectGrant::verify(&decoded, gw_key.public(), peer_b, now)
            .expect("verify for peer B");
        assert_eq!(vb.remote_peer_id(), peer_a);
        assert!(vb.outbound_policy().is_empty());
        assert!(
            vb.inbound_policy()
                .check("10.0.5.10".parse().unwrap(), Traffic::Tcp(5432))
        );

        // Wrong gateway key fails closed
        assert!(matches!(
            VerifiedDirectGrant::verify(&decoded, other_gw.public(), peer_a, now),
            Err(Error::WrongGateway(_))
        ));

        // Third peer cannot adopt someone else's grant
        assert!(matches!(
            VerifiedDirectGrant::verify(&decoded, gw_key.public(), peer_c, now),
            Err(Error::UnauthorizedPeer(_))
        ));

        // Tampering with body breaks ML-DSA verification
        let mut tampered = decoded;
        tampered.body.policy_epoch += 1;
        assert!(VerifiedDirectGrant::verify(&tampered, gw_key.public(), peer_a, now).is_err());
    }

    #[test]
    fn direct_control_roundtrips_all_variants() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let gw_key = IdentityKeyPair::generate(suite.sig()).expect("gw");
        let peer_a = IdentityKeyPair::generate(suite.sig()).expect("a").peer_id();
        let peer_b = IdentityKeyPair::generate(suite.sig()).expect("b").peer_id();
        let grant = DirectPathGrant::sign(sample_body(gw_key.peer_id(), peer_a, peer_b), &gw_key)
            .expect("sign");

        let msgs = vec![
            DirectControl::Caps {
                scope: DirectScope::Lan,
                transports: vec![DirectTransport::TcpDirect],
                endpoints: vec![
                    "192.168.1.10:41234".parse().unwrap(),
                    "[fd00::1]:41234".parse().unwrap(),
                ],
            },
            DirectControl::Offer {
                grant: Box::new(grant.clone()),
                rendezvous_token: RendezvousToken::from_bytes([0xAB; 16]),
                role: DirectRole::Initiator {
                    peer_endpoints: vec!["192.168.1.20:41235".parse().unwrap()],
                },
            },
            DirectControl::Offer {
                grant: Box::new(grant.clone()),
                rendezvous_token: RendezvousToken::from_bytes([0xAB; 16]),
                role: DirectRole::Responder,
            },
            DirectControl::Renewed {
                grant: Box::new(grant),
            },
            DirectControl::Renew {
                grant_id: GrantId::from_bytes([0x22; 16]),
                counters: DirectCounters {
                    tx_bytes: 100,
                    rx_bytes: 200,
                    tx_packets: 10,
                    rx_packets: 20,
                    policy_drops: 1,
                },
            },
            DirectControl::Revoke {
                target: DirectRevokeTarget::MinPolicyEpoch(42),
                reason: DirectRevokeReason::PolicyChanged,
            },
            DirectControl::Closed {
                grant_id: GrantId::from_bytes([0x22; 16]),
                reason: DirectCloseReason::GatewayLost,
                counters: DirectCounters::default(),
            },
        ];

        for msg in msgs {
            let wire = msg.to_bytes().expect("encode");
            let dec = DirectControl::from_bytes(&wire).expect("decode");
            assert_eq!(dec, msg);
            // Trailing byte must be rejected
            let mut extra = wire;
            extra.push(0);
            assert!(DirectControl::from_bytes(&extra).is_err());
        }
    }

    #[test]
    fn port_scoped_global_rules_never_allow_more_than_the_router() {
        let host: IpAddr = "10.0.0.1".parse().unwrap();
        let rule = |action| AclRule {
            net: IpNet::host(host),
            port_range: Some((443, 443)),
            action,
        };
        let policy = |acl_default, action| DirectionalPolicy {
            acl_rules: vec![rule(action)],
            acl_default,
            deny: Vec::new(),
            allow: vec![PolicyRule {
                net: IpNet::host(host),
                ports: Vec::new(),
            }],
        };
        // The router ignores the port, so its default denies all of this.
        let allow_one = policy(RouteAction::Deny, RouteAction::Allow);
        assert!(!allow_one.check(host, Traffic::Tcp(443)));
        assert!(allow_one.is_explicitly_denied(host, Traffic::Tcp(443)));
        // A rule against one port still counts.
        let deny_one = policy(RouteAction::Allow, RouteAction::Deny);
        assert!(!deny_one.check(host, Traffic::Tcp(443)));
        assert!(deny_one.check(host, Traffic::Tcp(80)));
    }

    #[test]
    fn an_initiator_has_somewhere_to_dial() {
        let mut w = Writer::with_capacity(8);
        let nowhere = DirectRole::Initiator {
            peer_endpoints: Vec::new(),
        };
        assert!(nowhere.write_to(&mut w).is_err());
        w.u8(1);
        write_endpoints(&mut w, &[]).unwrap();
        let wire = w.finish();
        assert!(DirectRole::read_from(&mut Reader::new(&wire, "role")).is_err());
    }

    #[test]
    fn an_offer_that_does_not_fit_a_frame_is_an_error() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let gateway = IdentityKeyPair::generate(suite.sig()).unwrap();
        let (a, b) = (PeerId::from_bytes([1; 32]), PeerId::from_bytes([2; 32]));
        let mut body = sample_body(gateway.peer_id(), a, b);
        body.a_to_b.allow = vec![
            PolicyRule {
                net: "10.0.0.0/8".parse().unwrap(),
                ports: vec!["tcp/1-2".parse().unwrap(); MAX_PORTS_PER_RULE],
            };
            MAX_POLICY_ENTRIES
        ];
        let offer = DirectControl::Offer {
            grant: Box::new(DirectPathGrant::sign(body, &gateway).unwrap()),
            rendezvous_token: RendezvousToken::from_bytes([3; 16]),
            role: DirectRole::Responder,
        };
        assert!(matches!(offer.to_bytes(), Err(Error::FrameTooLarge(_))));
    }

    #[test]
    fn malformed_control_messages_are_errors() {
        let revoke = DirectControl::Revoke {
            target: DirectRevokeTarget::MinPolicyEpoch(7),
            reason: DirectRevokeReason::PolicyChanged,
        }
        .to_bytes()
        .unwrap();
        for len in 0..revoke.len() {
            assert!(DirectControl::from_bytes(&revoke[..len]).is_err(), "{len}");
        }
        for (at, what) in ["subtype", "reason", "target"].into_iter().enumerate() {
            let mut bad = revoke.clone();
            bad[at] = 0xEE;
            assert!(DirectControl::from_bytes(&bad).is_err(), "{what}");
        }
        // Caps with more transports, then more endpoints, than allowed.
        assert!(DirectControl::from_bytes(&[1, 1, 0xFF]).is_err());
        assert!(DirectControl::from_bytes(&[1, 1, 0, 0xFF, 0xFF]).is_err());
    }

    #[test]
    fn grant_ttl_enforces_bounds() {
        assert!(GrantTtl::try_new(0).is_err());
        assert!(GrantTtl::try_new(MAX_GRANT_TTL_SECS + 1).is_err());
        assert_eq!(
            GrantTtl::try_new(MAX_GRANT_TTL_SECS)
                .expect("max")
                .as_secs(),
            MAX_GRANT_TTL_SECS
        );
    }
}
