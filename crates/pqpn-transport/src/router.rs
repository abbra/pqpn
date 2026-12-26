//! Virtual IP address pool and L3 longest-prefix-match peer-to-peer router.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use crate::access::{AccessRules, Identity, Limits, Traffic, Verdict};
use crate::denial::{Denial, DenialLog};
use crate::flow::{Clock, Packet, Replies};
use bytes::Bytes;
use pqpn_crypto::PeerId;
use pqpn_proto::{DestinationAcl, IpNet, RouteAction, RoutingTable, SessionId, flow_hash};
use tokio::sync::{RwLock, mpsc};

/// Thread-safe virtual IPv4 address pool backed by a CIDR subnet.
///
/// Reserves the network address (`.0`), gateway address (`.1`), and broadcast
/// address of the configured subnet.
///
/// Internal mutexes are recovered if a panicking task poisoned them, so the
/// methods never panic on lock poisoning.
#[derive(Debug)]
pub struct IpPool {
    subnet: IpNet,
    first_host: u32,
    last_host: u32,
    state: Mutex<PoolState>,
    shared: Option<SharedLeases>,
}

/// A lease is reclaimable once its file has not been refreshed for this long.
pub const LEASE_TTL: Duration = Duration::from_secs(30);
/// How often a gateway refreshes the leases it holds.
pub const LEASE_REFRESH: Duration = Duration::from_secs(10);

/// File-per-address leases in a directory shared by several gateways that
/// serve the same `subnet`. A lease file is created with `O_EXCL`, holds the
/// owner token, and is kept alive by touching its mtime.
#[derive(Debug)]
struct SharedLeases {
    dir: PathBuf,
    owner: String,
}

impl SharedLeases {
    fn path(&self, bits: u32) -> PathBuf {
        self.dir.join(Ipv4Addr::from_bits(bits).to_string())
    }

    fn create(&self, path: &std::path::Path) -> std::io::Result<()> {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        f.write_all(self.owner.as_bytes())
    }

    fn acquire(&self, bits: u32) -> bool {
        let path = self.path(bits);
        match self.create(&path) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let stale = std::fs::metadata(&path)
                    .and_then(|m| m.modified())
                    .is_ok_and(|t| t.elapsed().unwrap_or_default() > LEASE_TTL);
                // shortcut: remove-then-create can race with another gateway's
                // reclaim of the same stale lease; the loser's create fails.
                stale && std::fs::remove_file(&path).is_ok() && self.create(&path).is_ok()
            }
            Err(e) => {
                tracing::warn!(error = %e, "cannot create shared pool lease");
                false
            }
        }
    }

    fn owned(&self, path: &std::path::Path) -> bool {
        std::fs::read_to_string(path).is_ok_and(|s| s == self.owner)
    }

    fn release(&self, bits: u32) {
        let path = self.path(bits);
        if self.owned(&path) {
            let _ = std::fs::remove_file(path);
        }
    }

    fn refresh(&self, bits: u32) {
        let path = self.path(bits);
        if !self.owned(&path) {
            tracing::warn!(ip = %Ipv4Addr::from_bits(bits), "shared pool lease lost to another gateway");
            return;
        }
        if let Ok(f) = std::fs::File::options().write(true).open(&path) {
            let _ = f.set_modified(SystemTime::now());
        }
    }
}

#[derive(Debug)]
struct PoolState {
    next: u32,
    in_use: HashSet<u32>,
    /// Addresses pinned to a device; never handed out dynamically.
    reserved: HashSet<u32>,
}

impl IpPool {
    /// Create a virtual IPv4 pool for `subnet` (must be an IPv4 CIDR with
    /// prefix length `<= 29`).
    ///
    /// # Panics
    ///
    /// Panics if `subnet` is not an IPv4 CIDR with at least 4 usable host
    /// addresses (prefix length `<= 29`).
    #[must_use]
    pub fn new_v4(subnet: IpNet) -> Self {
        let IpNet::V4 {
            network,
            prefix_len,
        } = subnet
        else {
            panic!("IpPool::new_v4 requires an IPv4 CIDR, got {subnet}");
        };
        assert!(
            prefix_len <= 29,
            "IPv4 pool subnet {subnet} must have prefix_len <= 29"
        );
        let base = network.to_bits();
        let host_mask = if prefix_len == 0 {
            u32::MAX
        } else {
            (1u32 << (32 - prefix_len)) - 1
        };
        // Reserve .0 (network), .1 (gateway), and broadcast.
        let first_host = base + 2;
        let last_host = (base | host_mask) - 1;
        Self {
            subnet,
            first_host,
            last_host,
            state: Mutex::new(PoolState {
                next: first_host,
                in_use: HashSet::new(),
                reserved: HashSet::new(),
            }),
            shared: None,
        }
    }

    /// Coordinate allocation with other gateways through lease files in `dir`
    /// (a directory on storage all of them can reach). Every gateway must use
    /// the same `subnet`.
    ///
    /// # Errors
    ///
    /// Returns an error if `dir` cannot be created.
    pub fn share_leases(mut self, dir: PathBuf) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        self.shared = Some(SharedLeases {
            dir,
            owner: format!("{}-{nanos:x}", std::process::id()),
        });
        Ok(self)
    }

    /// Touch the lease of every address this pool holds; call every
    /// [`LEASE_REFRESH`]. No-op without a shared directory.
    pub fn refresh_leases(&self) {
        let Some(shared) = &self.shared else { return };
        let held: Vec<u32> = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .in_use
            .iter()
            .copied()
            .collect();
        for bits in held {
            shared.refresh(bits);
        }
    }

    fn lease(&self, bits: u32) -> bool {
        self.shared.as_ref().is_none_or(|s| s.acquire(bits))
    }

    /// Default virtual subnet (`10.100.0.0/16`).
    #[must_use]
    pub fn default_subnet() -> IpNet {
        IpNet::V4 {
            network: Ipv4Addr::new(10, 100, 0, 0),
            prefix_len: 16,
        }
    }

    /// Configured subnet CIDR.
    #[must_use]
    pub const fn subnet(&self) -> IpNet {
        self.subnet
    }

    /// Gateway's own virtual IP (`.1` inside the subnet).
    #[must_use]
    pub const fn gateway_ip(&self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.first_host - 1)
    }

    /// Allocate the next available virtual IPv4 address, or `None` if exhausted.
    #[must_use]
    pub fn allocate(&self) -> Option<Ipv4Addr> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let total = self.last_host.saturating_sub(self.first_host) + 1;
        for _ in 0..total {
            let candidate = guard.next;
            guard.next = if candidate >= self.last_host {
                self.first_host
            } else {
                candidate + 1
            };
            if !guard.reserved.contains(&candidate)
                && !guard.in_use.contains(&candidate)
                && self.lease(candidate)
            {
                guard.in_use.insert(candidate);
                return Some(Ipv4Addr::from_bits(candidate));
            }
        }
        None
    }

    /// Take a specific address that was pinned to a device. Returns `false`
    /// if it lies outside the pool's host range or is currently in use.
    #[must_use]
    pub fn allocate_specific(&self, ip: Ipv4Addr) -> bool {
        let bits = ip.to_bits();
        if bits < self.first_host || bits > self.last_host {
            return false;
        }
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.in_use.contains(&bits) || !self.lease(bits) {
            return false;
        }
        guard.in_use.insert(bits)
    }

    /// Replace the set of pinned addresses that dynamic allocation must skip.
    pub fn set_reserved(&self, ips: impl IntoIterator<Item = Ipv4Addr>) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .reserved = ips.into_iter().map(Ipv4Addr::to_bits).collect();
    }

    /// Return a previously allocated virtual IPv4 address to the pool.
    pub fn release(&self, ip: Ipv4Addr) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.in_use.remove(&ip.to_bits())
            && let Some(shared) = &self.shared
        {
            shared.release(ip.to_bits());
        }
    }

    /// Total number of allocatable host addresses in this pool.
    #[must_use]
    pub const fn capacity(&self) -> u64 {
        (self.last_host as u64) - (self.first_host as u64) + 1
    }
}

/// Active peer registration in [`L3Router`].
#[derive(Debug, Clone)]
pub struct PeerRouteHandle {
    /// Peer's session identifier.
    pub session_id: SessionId,
    /// Peer's ML-DSA identity thumbprint.
    pub peer_id: PeerId,
    /// Assigned virtual IPv4 address.
    pub assigned_ip: Ipv4Addr,
    /// Assigned virtual IPv6 address, when the gateway has an IPv6 prefix.
    pub assigned_ip6: Option<Ipv6Addr>,
    /// Channel delivering plaintext L3 packets to be encrypted and sent to this peer.
    pub packet_tx: mpsc::Sender<Bytes>,
    /// Additional connections ("shards") of the same peer. When non-empty,
    /// packets are spread over `packet_tx` and these by [`flow_hash`], so each
    /// flow stays on one connection while flows proceed in parallel.
    pub shards: Arc<Vec<mpsc::Sender<Bytes>>>,
    /// Additional client-side subnets routed through this peer (site-to-site /
    /// legacy subnet gateway mode). Source IPs inside these CIDRs are accepted
    /// from this peer and return traffic for them is forwarded back to it.
    pub routed_subnets: Vec<IpNet>,
    access: Arc<SessionAccess>,
}

impl PeerRouteHandle {
    /// Hand `packet` to the peer's connection without waiting. Call
    /// [`SessionAccess::will_receive`] first.
    fn deliver(&self, packet: Bytes) -> bool {
        self.sender_for(&packet).try_send(packet).is_ok()
    }

    fn sender_for(&self, packet: &[u8]) -> &mpsc::Sender<Bytes> {
        if self.shards.is_empty() {
            return &self.packet_tx;
        }
        let n = self.shards.len() + 1;
        match flow_hash(packet) as usize % n {
            0 => &self.packet_tx,
            i => &self.shards[i - 1],
        }
    }
}

/// Maximum additional shard connections per peer.
pub const MAX_SHARDS: usize = 15;

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Per-peer policy from an `authorized_peers` line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerPolicy {
    /// If non-empty, the peer may only reach destinations inside these nets.
    pub allow_cidrs: Vec<IpNet>,
    /// Destinations the peer may never reach (wins over `allow_cidrs`).
    pub deny_cidrs: Vec<IpNet>,
    /// Pinned virtual IP for this device.
    pub ip: Option<Ipv4Addr>,
    /// Unix time (seconds) after which the device is no longer admitted.
    pub expires_at: Option<u64>,
    /// The IPA principal the device is bound to; it decides the device's groups.
    pub principal: Option<String>,
}

/// What a live session may send. Shared by its routes.
#[derive(Debug)]
struct SessionAccess {
    peer_id: PeerId,
    state: std::sync::RwLock<SessionLimits>,
    /// Connections opened to the device, if it is limited.
    replies: Mutex<Replies>,
    denials: Mutex<DenialLog>,
}

#[derive(Debug)]
struct SessionLimits {
    /// Names verified at admission; `None` for an allowlisted device, whose
    /// principal may change with a reload.
    identity: Option<Identity>,
    limits: Limits,
}

impl SessionAccess {
    fn state(&self) -> std::sync::RwLockReadGuard<'_, SessionLimits> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn state_mut(&self) -> std::sync::RwLockWriteGuard<'_, SessionLimits> {
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn replies(&self) -> std::sync::MutexGuard<'_, Replies> {
        self.replies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether the device may open a connection.
    fn may_open(&self, dst: IpAddr, traffic: Traffic) -> bool {
        self.state().limits.check(dst, traffic).allowed()
    }

    /// Whether the device may send `packet`: it may open the connection, or it
    /// answers one. Its own `deny_cidrs` stop answers too.
    fn may_send(&self, packet: &Packet, clock: &mut Clock) -> bool {
        let state = self.state();
        if state.limits.unlimited() {
            return true;
        }
        match state.limits.check(packet.dst, packet.traffic()) {
            Verdict::OutsideDevice | Verdict::NotGranted(_) => packet
                .answers()
                .is_some_and(|flow| self.replies().allows(flow, clock.now())),
            verdict => verdict.allowed(),
        }
    }

    /// Remember what the device receives, if its limits do not let it answer.
    fn will_receive(&self, packet: &Packet, clock: &mut Clock) {
        let state = self.state();
        if state.limits.unlimited() {
            return;
        }
        if let Some(flow) = packet.received()
            && !state
                .limits
                .check(packet.src, packet.answer_traffic())
                .allowed()
        {
            self.replies().note(flow, clock.now());
        }
    }

    /// Use new limits. Connections to the device stay answerable unless the
    /// limits changed, because every new device reloads all of them.
    fn set_limits(&self, limits: Limits) {
        let mut state = self.state_mut();
        if state.limits != limits {
            state.limits = limits;
            self.replies().clear();
        }
    }
}

/// Why [`L3Router::register_peer_with_subnets`] refused a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterError {
    /// The peer's pinned virtual IP is outside the pool or still in use.
    PinnedIpUnavailable(Ipv4Addr),
    /// No free virtual IP.
    PoolExhausted,
    /// Another peer already routes this subnet.
    SubnetConflict(IpNet),
}

/// Outcome of routing an L3 IP packet through [`L3Router`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteOutcome {
    /// Delivered to another connected peer's session.
    DeliveredToPeer(SessionId),
    /// Delivered to the gateway's L3 egress TUN interface.
    DeliveredToEgress,
    /// Packet header was malformed.
    Malformed,
    /// Packet source IP did not match the sender's assigned virtual IP.
    SpoofedSource,
    /// Destination IP was rejected by the gateway [`DestinationAcl`].
    DeniedByAcl,
    /// No matching route exists in the routing table.
    NoRoute,
}

/// Gateway L3 router managing virtual IP allocation, anti-spoofing, ACL
/// checks, and longest-prefix-match peer-to-peer packet forwarding.
///
/// Internal mutexes are recovered if a panicking task poisoned them, so the
/// methods never panic on lock poisoning.
pub struct L3Router {
    pool: IpPool,
    acl: DestinationAcl,
    table: RwLock<RoutingTable<PeerRouteHandle>>,
    by_session: Mutex<HashMap<SessionId, Ipv4Addr>>,
    policies: std::sync::RwLock<HashMap<PeerId, PeerPolicy>>,
    rules: AccessRules,
    sessions: std::sync::RwLock<HashMap<SessionId, Arc<SessionAccess>>>,
    egress_tx: RwLock<Option<mpsc::Sender<Bytes>>>,
    /// Optional IPv6 prefix (length <= 96): a peer with IPv4 address `a` also
    /// owns the IPv6 address whose low 32 bits are `a`.
    ipv6: Option<IpNet>,
}

impl L3Router {
    /// Create a new L3 router backed by `subnet` and `acl`.
    #[must_use]
    pub fn new(subnet: IpNet, acl: DestinationAcl) -> Self {
        Self {
            pool: IpPool::new_v4(subnet),
            acl,
            table: RwLock::new(RoutingTable::new()),
            by_session: Mutex::new(HashMap::new()),
            policies: std::sync::RwLock::new(HashMap::new()),
            egress_tx: RwLock::new(None),
            rules: AccessRules::default(),
            sessions: std::sync::RwLock::new(HashMap::new()),
            ipv6: None,
        }
    }

    /// Give every peer (and the gateway) an IPv6 address inside `prefix`,
    /// derived from its IPv4 address: the prefix with the IPv4 bits in the low
    /// 32 bits. Being derived, it needs no pool, lease or pinning of its own.
    ///
    /// # Errors
    ///
    /// Returns a message if `prefix` is not an IPv6 CIDR of length `<= 96`.
    pub fn with_ipv6_prefix(mut self, prefix: IpNet) -> Result<Self, &'static str> {
        match prefix {
            IpNet::V6 { prefix_len, .. } if prefix_len <= 96 => {
                self.ipv6 = Some(prefix);
                Ok(self)
            }
            _ => Err("ipv6_subnet must be an IPv6 CIDR with prefix length <= 96"),
        }
    }

    /// Number of currently active peer leases.
    #[must_use]
    pub fn active_lease_count(&self) -> usize {
        self.by_session.lock().map_or(0, |g| g.len())
    }

    /// Total number of allocatable virtual IPv4 addresses in the pool.
    #[must_use]
    pub const fn pool_capacity(&self) -> u64 {
        self.pool.capacity()
    }

    /// The IPv6 prefix, if enabled.
    #[must_use]
    pub const fn ipv6_prefix(&self) -> Option<IpNet> {
        self.ipv6
    }

    /// IPv6 address derived from the IPv4 address `ip`, if IPv6 is enabled.
    #[must_use]
    pub fn v6_of(&self, ip: Ipv4Addr) -> Option<Ipv6Addr> {
        match self.ipv6? {
            IpNet::V6 { network, .. } => Some(Ipv6Addr::from_bits(
                (network.to_bits() & !u128::from(u32::MAX)) | u128::from(ip.to_bits()),
            )),
            IpNet::V4 { .. } => None,
        }
    }

    /// Insert `handle` under its IPv4 and (if any) IPv6 host routes.
    fn install(table: &mut RoutingTable<PeerRouteHandle>, handle: &PeerRouteHandle) {
        table.insert(IpNet::host(IpAddr::V4(handle.assigned_ip)), handle.clone());
        if let Some(v6) = handle.assigned_ip6 {
            table.insert(IpNet::host(IpAddr::V6(v6)), handle.clone());
        }
    }

    /// Share the virtual-IP pool with other gateways through lease files in
    /// `dir` (see [`IpPool::share_leases`]).
    ///
    /// # Errors
    ///
    /// Returns an error if `dir` cannot be created.
    pub fn share_pool(mut self, dir: PathBuf) -> std::io::Result<Self> {
        self.pool = self.pool.share_leases(dir)?;
        Ok(self)
    }

    /// Refresh the shared-pool leases this router holds.
    pub fn refresh_leases(&self) {
        self.pool.refresh_leases();
    }

    /// Attach an L3 egress packet sink (such as a gateway TUN interface) for
    /// packets destined outside the connected-peer table.
    pub async fn set_egress(&self, tx: mpsc::Sender<Bytes>) {
        *self.egress_tx.write().await = Some(tx);
    }

    /// The virtual IP pool's CIDR subnet.
    #[must_use]
    pub const fn subnet(&self) -> IpNet {
        self.pool.subnet()
    }

    /// The gateway's own virtual IP (`.1` in the subnet).
    #[must_use]
    pub const fn gateway_ip(&self) -> Ipv4Addr {
        self.pool.gateway_ip()
    }

    /// Borrow the gateway destination ACL.
    #[must_use]
    pub const fn acl(&self) -> &DestinationAcl {
        &self.acl
    }

    /// Use the group rules of `[access]`.
    #[must_use]
    pub fn with_access_rules(mut self, rules: AccessRules) -> Self {
        self.rules = rules;
        self
    }

    /// The group rules of `[access]`.
    #[must_use]
    pub const fn access_rules(&self) -> &AccessRules {
        &self.rules
    }

    fn limits_of(&self, peer: PeerId, identity: Option<&Identity>) -> Limits {
        let policies = self
            .policies
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let policy = policies.get(&peer).cloned().unwrap_or_default();
        let listed = Identity {
            principals: policy.principal.iter().cloned().collect(),
            cert: None,
        };
        self.rules
            .device_limits(&policy, identity.unwrap_or(&listed))
    }

    /// Apply the limits of `identity`, whose names were verified when the
    /// registered `session` was admitted, instead of those of the device's
    /// allowlist entry.
    pub fn identify(&self, session: SessionId, identity: Identity) {
        // Kept locked, so that a reload in between cannot be undone.
        let sessions = self.sessions();
        if let Some(access) = sessions.get(&session) {
            let limits = self.limits_of(access.peer_id, Some(&identity));
            access.state_mut().identity = Some(identity);
            access.set_limits(limits);
        }
    }

    /// Replace all per-peer policies (applies to live sessions immediately) and
    /// the pool's pinned addresses.
    pub fn set_peer_policies(&self, policies: HashMap<PeerId, PeerPolicy>) {
        self.pool
            .set_reserved(policies.values().filter_map(|p| p.ip));
        *self
            .policies
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = policies;
        for access in self.sessions_mut().values() {
            let limits = self.limits_of(access.peer_id, access.state().identity.as_ref());
            access.set_limits(limits);
        }
    }

    /// Whether `dst` is permitted by the global gateway ACL (for un-peered
    /// browser proxy `CONNECT` streams).
    #[must_use]
    pub fn global_dest_allowed(&self, dst: IpAddr, port: Option<u16>) -> bool {
        self.acl.check(dst, port) == RouteAction::Allow
    }

    /// When `peer`'s access ends (Unix seconds), if it is time-limited.
    #[must_use]
    pub fn peer_expiry(&self, peer: PeerId) -> Option<u64> {
        self.policies
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&peer)
            .and_then(|p| p.expires_at)
    }

    /// Whether `peer`'s time-limited access has ended.
    #[must_use]
    pub fn peer_expired(&self, peer: PeerId) -> bool {
        self.peer_expiry(peer).is_some_and(|t| unix_now() >= t)
    }

    fn sessions(&self) -> std::sync::RwLockReadGuard<'_, HashMap<SessionId, Arc<SessionAccess>>> {
        self.sessions
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn sessions_mut(
        &self,
    ) -> std::sync::RwLockWriteGuard<'_, HashMap<SessionId, Arc<SessionAccess>>> {
        self.sessions
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether `session` may open a TCP connection to `target`: the global ACL
    /// and the session's limits must both allow it. A session that has ended may
    /// reach nothing.
    #[must_use]
    pub fn tcp_allowed(&self, session: SessionId, target: SocketAddr) -> bool {
        let (ip, port) = (target.ip(), target.port());
        self.global_dest_allowed(ip, Some(port))
            && self
                .sessions()
                .get(&session)
                .is_some_and(|s| s.may_open(ip, Traffic::Tcp(port)))
    }

    /// Why `session` was refused `traffic` to `dst`, if it is time to log that.
    pub(crate) fn denial(
        &self,
        session: SessionId,
        dst: IpAddr,
        traffic: Traffic,
    ) -> Option<Denial> {
        let access = Arc::clone(self.sessions().get(&session)?);
        let repeated = access
            .denials
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .note(dst, traffic, Instant::now())?;
        let port = match traffic {
            Traffic::Tcp(port) | Traffic::Udp(port) => Some(port),
            _ => None,
        };
        let state = access.state();
        let user = match &state.identity {
            Some(identity) => identity.name().map(str::to_owned),
            None => self
                .policies
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&access.peer_id)
                .and_then(|p| p.principal.clone()),
        };
        Some(Denial {
            peer_id: access.peer_id,
            user,
            reason: if self.global_dest_allowed(dst, port) {
                state.limits.check(dst, traffic).to_string()
            } else {
                "gateway-wide deny_cidrs".to_owned()
            },
            repeated,
        })
    }

    /// Whether a live session of `peer` may reach `dst`, at least on some port.
    #[must_use]
    pub fn peer_reaches(&self, peer: PeerId, dst: IpAddr) -> bool {
        self.global_dest_allowed(dst, None)
            && self
                .sessions()
                .values()
                .any(|s| s.peer_id == peer && s.may_open(dst, Traffic::Icmp))
    }

    /// Allocate a virtual IP for a newly authenticated peer and install its
    /// `/32` host route in the routing table.
    pub async fn register_peer(
        &self,
        session_id: SessionId,
        peer_id: PeerId,
        packet_tx: mpsc::Sender<Bytes>,
    ) -> Option<Ipv4Addr> {
        self.register_peer_with_subnets(session_id, peer_id, packet_tx, Vec::new())
            .await
            .ok()
    }

    /// Allocate a virtual IP for a newly authenticated peer, install its `/32`
    /// host route, and additionally install each CIDR in `routed_subnets`
    /// (enabling bidirectional site-to-site routing for legacy hosts behind
    /// this peer without NAT).
    ///
    /// # Errors
    ///
    /// [`RegisterError::SubnetConflict`] if a *different* peer already routes
    /// one of `routed_subnets` (the same peer reconnecting takes over its
    /// routes); [`RegisterError::PoolExhausted`] if no virtual IP is free.
    pub async fn register_peer_with_subnets(
        &self,
        session_id: SessionId,
        peer_id: PeerId,
        packet_tx: mpsc::Sender<Bytes>,
        routed_subnets: Vec<IpNet>,
    ) -> Result<Ipv4Addr, RegisterError> {
        let mut table = self.table.write().await;
        if let Some(net) = routed_subnets
            .iter()
            .find(|net| table.get(**net).is_some_and(|h| h.peer_id != peer_id))
        {
            return Err(RegisterError::SubnetConflict(*net));
        }
        let pinned = self
            .policies
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&peer_id)
            .and_then(|p| p.ip);
        let assigned_ip = match pinned {
            Some(ip) if self.pool.allocate_specific(ip) => ip,
            Some(ip) => return Err(RegisterError::PinnedIpUnavailable(ip)),
            None => self.pool.allocate().ok_or(RegisterError::PoolExhausted)?,
        };
        // Kept locked until the session is listed, so that a reload in between
        // cannot leave old limits here.
        let mut sessions = self.sessions_mut();
        let access = Arc::new(SessionAccess {
            peer_id,
            state: std::sync::RwLock::new(SessionLimits {
                identity: None,
                limits: self.limits_of(peer_id, None),
            }),
            replies: Mutex::default(),
            denials: Mutex::default(),
        });
        sessions.insert(session_id, Arc::clone(&access));
        drop(sessions);
        let handle = PeerRouteHandle {
            session_id,
            peer_id,
            assigned_ip,
            assigned_ip6: self.v6_of(assigned_ip),
            packet_tx,
            shards: Arc::new(Vec::new()),
            routed_subnets: routed_subnets.clone(),
            access,
        };
        Self::install(&mut table, &handle);
        for net in routed_subnets {
            table.insert(net, handle.clone());
        }
        self.by_session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(session_id, assigned_ip);
        Ok(assigned_ip)
    }

    /// Bind an additional connection (`tx`) of the same authenticated peer to
    /// the route of its `primary` session. Returns the primary's virtual IP,
    /// or `None` if the primary is unknown, belongs to a different peer, or
    /// already has [`MAX_SHARDS`] shards.
    pub async fn attach_shard(
        &self,
        primary: SessionId,
        peer_id: PeerId,
        tx: mpsc::Sender<Bytes>,
    ) -> Option<Ipv4Addr> {
        let ip = *self
            .by_session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&primary)?;
        let net = IpNet::host(IpAddr::V4(ip));
        let mut table = self.table.write().await;
        let mut handle = table.remove(net)?;
        let ok = handle.peer_id == peer_id && handle.shards.len() < MAX_SHARDS;
        if ok {
            let mut shards = (*handle.shards).clone();
            shards.push(tx);
            handle.shards = Arc::new(shards);
        }
        let subnets = handle.routed_subnets.clone();
        Self::install(&mut table, &handle);
        if ok {
            for sub in subnets {
                table.insert(sub, handle.clone());
            }
        }
        ok.then_some(ip)
    }

    /// Remove a shard connection previously added with [`attach_shard`](Self::attach_shard).
    pub async fn detach_shard(&self, ip: Ipv4Addr, tx: &mpsc::Sender<Bytes>) {
        let net = IpNet::host(IpAddr::V4(ip));
        let mut table = self.table.write().await;
        if let Some(mut handle) = table.remove(net) {
            let shards: Vec<_> = handle
                .shards
                .iter()
                .filter(|s| !s.same_channel(tx))
                .cloned()
                .collect();
            handle.shards = Arc::new(shards);
            let subnets = handle.routed_subnets.clone();
            Self::install(&mut table, &handle);
            for sub in subnets {
                table.insert(sub, handle.clone());
            }
        }
    }

    /// Remove a disconnecting peer's route (and any routed subnets) and release
    /// its virtual IP.
    pub async fn unregister_peer(&self, assigned_ip: Ipv4Addr) {
        {
            let mut table = self.table.write().await;
            if let Some(handle) = table.remove(IpNet::host(IpAddr::V4(assigned_ip))) {
                self.sessions_mut().remove(&handle.session_id);
                if let Some(v6) = handle.assigned_ip6 {
                    let _ = table.remove(IpNet::host(IpAddr::V6(v6)));
                }
                for sub in handle.routed_subnets {
                    // A reconnect of the same peer may already own the subnet.
                    if table
                        .get(sub)
                        .is_some_and(|h| h.session_id == handle.session_id)
                    {
                        let _ = table.remove(sub);
                    }
                }
            }
        }
        self.by_session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, ip| *ip != assigned_ip);
        self.pool.release(assigned_ip);
    }

    /// Whether the peer behind `handle` may send from `src`.
    fn owns(&self, handle: &PeerRouteHandle, src: IpAddr) -> bool {
        src == IpAddr::V4(handle.assigned_ip)
            || self.v6_of(handle.assigned_ip).map(IpAddr::V6) == Some(src)
            || handle.routed_subnets.iter().any(|net| net.contains(src))
    }

    /// Whether the global ACL and the sender's limits allow `packet`.
    fn may_forward(&self, from: &PeerRouteHandle, packet: &Packet, clock: &mut Clock) -> bool {
        self.global_dest_allowed(packet.dst, None) && from.access.may_send(packet, clock)
    }

    /// Validate and forward a plaintext L3 IP packet originating from `sender_ip`
    /// (or from one of that peer's registered `routed_subnets`). `sender` is the
    /// session that was assigned the address, for a data shard its primary: a shard
    /// may outlive it, and the address may then belong to another device.
    pub async fn route_packet(
        &self,
        sender: SessionId,
        sender_ip: Ipv4Addr,
        raw_packet: impl Into<Bytes>,
    ) -> RouteOutcome {
        let raw_packet = raw_packet.into();
        let Some(packet) = Packet::parse(&raw_packet) else {
            return RouteOutcome::Malformed;
        };
        let table = self.table.read().await;
        let Some((_, from)) = table
            .lookup(IpAddr::V4(sender_ip))
            .filter(|(_, h)| h.session_id == sender && self.owns(h, packet.src))
        else {
            return RouteOutcome::SpoofedSource;
        };
        let mut clock = Clock::default();
        if !self.may_forward(from, &packet, &mut clock) {
            return RouteOutcome::DeniedByAcl;
        }

        if let Some((_, to)) = table.lookup(packet.dst) {
            to.access.will_receive(&packet, &mut clock);
            if to.deliver(raw_packet) {
                RouteOutcome::DeliveredToPeer(to.session_id)
            } else {
                RouteOutcome::NoRoute
            }
        } else if let Some(tx) = self.egress_tx.read().await.as_ref() {
            if tx.try_send(raw_packet).is_ok() {
                RouteOutcome::DeliveredToEgress
            } else {
                RouteOutcome::NoRoute
            }
        } else {
            RouteOutcome::NoRoute
        }
    }

    /// Validate and forward a batch of L3 packets sliced zero-copy from
    /// `backing` under a single routing-table read lock.
    ///
    /// Returns `(packet_index, outcome)` only for packets that were not
    /// delivered (`SpoofedSource`, `DeniedByAcl`, or `NoRoute`).
    pub async fn route_batch(
        &self,
        sender: SessionId,
        sender_ip: Ipv4Addr,
        backing: &Bytes,
        packets: &[&[u8]],
    ) -> Vec<(usize, RouteOutcome)> {
        let mut issues = Vec::new();
        let table = self.table.read().await;
        let sender_handle = table
            .lookup(IpAddr::V4(sender_ip))
            .map(|(_, h)| h)
            .filter(|h| h.session_id == sender);
        let mut clock = Clock::default();
        // Packets of a connection come in a row and are all decided alike. A
        // request for a new TCP connection differs from the packets after it.
        let mut last: Option<(Packet, Option<&PeerRouteHandle>)> = None;
        let mut egress_guard: Option<
            tokio::sync::RwLockReadGuard<'_, Option<mpsc::Sender<Bytes>>>,
        > = None;

        for (idx, pkt) in packets.iter().enumerate() {
            let Some(packet) = Packet::parse(pkt) else {
                issues.push((idx, RouteOutcome::Malformed));
                continue;
            };
            let dst_handle = match last {
                Some((allowed, handle)) if allowed == packet => handle,
                _ => {
                    let Some(from) = sender_handle.filter(|h| self.owns(h, packet.src)) else {
                        issues.push((idx, RouteOutcome::SpoofedSource));
                        continue;
                    };
                    if !self.may_forward(from, &packet, &mut clock) {
                        issues.push((idx, RouteOutcome::DeniedByAcl));
                        continue;
                    }
                    let handle = match last {
                        Some((previous, handle)) if previous.dst == packet.dst => handle,
                        _ => table.lookup(packet.dst).map(|(_, h)| h),
                    };
                    if let Some(to) = handle {
                        to.access.will_receive(&packet, &mut clock);
                    }
                    last = Some((packet, handle));
                    handle
                }
            };

            if let Some(h) = dst_handle {
                if !h.deliver(backing.slice_ref(pkt)) {
                    issues.push((idx, RouteOutcome::NoRoute));
                }
            } else {
                if egress_guard.is_none() {
                    egress_guard = Some(self.egress_tx.read().await);
                }
                if let Some(tx) = egress_guard.as_ref().and_then(|g| g.as_ref()) {
                    if tx.try_send(backing.slice_ref(pkt)).is_err() {
                        issues.push((idx, RouteOutcome::NoRoute));
                    }
                } else {
                    issues.push((idx, RouteOutcome::NoRoute));
                }
            }
        }
        issues
    }

    /// Deliver an inbound L3 packet from the gateway's egress TUN interface to
    /// the destination peer whose assigned virtual IP matches `meta.dst`.
    pub async fn deliver_from_egress(&self, raw_packet: impl Into<Bytes>) -> RouteOutcome {
        let raw_packet = raw_packet.into();
        let Some(packet) = Packet::parse(&raw_packet) else {
            return RouteOutcome::Malformed;
        };
        let table = self.table.read().await;
        let Some((_, to)) = table.lookup(packet.dst) else {
            return RouteOutcome::NoRoute;
        };
        to.access.will_receive(&packet, &mut Clock::default());
        if to.deliver(raw_packet) {
            RouteOutcome::DeliveredToPeer(to.session_id)
        } else {
            RouteOutcome::NoRoute
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_pools_never_hand_out_the_same_address_and_reclaim_stale_leases() {
        let dir = std::env::temp_dir().join(format!("pqpn-pool-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let subnet: IpNet = "10.9.0.0/29".parse().unwrap(); // 5 usable hosts: .2-.6
        let a = IpPool::new_v4(subnet).share_leases(dir.clone()).unwrap();
        let b = IpPool::new_v4(subnet).share_leases(dir.clone()).unwrap();
        let mut got = HashSet::new();
        for _ in 0..3 {
            assert!(got.insert(a.allocate().unwrap()));
        }
        for _ in 0..2 {
            assert!(got.insert(b.allocate().unwrap()));
        }
        assert!(a.allocate().is_none() && b.allocate().is_none());
        // A releases one; B can then take exactly that address.
        let freed = *got.iter().next().unwrap();
        assert!(
            !a.allocate_specific(freed),
            "held address must not be re-leasable"
        );
        // Whoever holds `freed` releases it; the other pool gets it.
        a.release(freed);
        b.release(freed);
        assert_eq!(b.allocate(), Some(freed));
        // A stale lease (holder crashed) is reclaimed.
        let stale = dir.join(freed.to_string());
        let f = std::fs::File::options().write(true).open(&stale).unwrap();
        f.set_modified(SystemTime::now() - LEASE_TTL - Duration::from_secs(5))
            .unwrap();
        assert!(a.allocate_specific(freed));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn pid(n: u8) -> PeerId {
        PeerId::from_bytes([n; 32])
    }

    fn sid(n: u8) -> SessionId {
        SessionId::from_bytes([n; 16])
    }

    fn tcp4(src: Ipv4Addr, dst: Ipv4Addr, sport: u16) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[9] = 6;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&5201u16.to_be_bytes());
        p
    }

    fn router() -> L3Router {
        L3Router::new(IpPool::default_subnet(), DestinationAcl::allow_all())
    }

    #[tokio::test]
    async fn shards_share_one_ip_and_only_for_same_peer() {
        let r = router();
        let (a_tx, _a_rx) = mpsc::channel(8);
        let (b_tx, mut b_rx) = mpsc::channel(256);
        let (b2_tx, mut b2_rx) = mpsc::channel(256);
        let a_ip = r.register_peer(sid(1), pid(1), a_tx).await.unwrap();
        let b_ip = r.register_peer(sid(2), pid(2), b_tx).await.unwrap();

        // A different peer may not join B's session; unknown sessions fail.
        let (evil_tx, _evil_rx) = mpsc::channel(8);
        assert!(
            r.attach_shard(sid(2), pid(1), evil_tx.clone())
                .await
                .is_none()
        );
        assert!(r.attach_shard(sid(9), pid(2), evil_tx).await.is_none());

        assert_eq!(
            r.attach_shard(sid(2), pid(2), b2_tx.clone()).await,
            Some(b_ip)
        );

        // Flows to B are pinned per flow, and both connections get traffic.
        let mut per_flow = std::collections::HashMap::new();
        for sport in 40000..40200u16 {
            let pkt = tcp4(a_ip, b_ip, sport);
            assert!(matches!(
                r.route_packet(sid(1), a_ip, pkt.clone()).await,
                RouteOutcome::DeliveredToPeer(_)
            ));
            assert!(matches!(
                r.route_packet(sid(1), a_ip, pkt).await,
                RouteOutcome::DeliveredToPeer(_)
            ));
            let on_primary = b_rx.try_recv().is_ok();
            let on_shard = b2_rx.try_recv().is_ok();
            assert_ne!(on_primary, on_shard, "each packet goes to exactly one conn");
            // second packet of the flow lands on the same connection
            assert_eq!(on_primary, b_rx.try_recv().is_ok());
            if !on_primary {
                assert!(b2_rx.try_recv().is_ok());
            }
            per_flow.insert(sport, on_primary);
        }
        assert!(per_flow.values().any(|&p| p) && per_flow.values().any(|&p| !p));

        // After detaching, everything goes to the primary again.
        r.detach_shard(b_ip, &b2_tx).await;
        assert!(matches!(
            r.route_packet(sid(1), a_ip, tcp4(a_ip, b_ip, 40001)).await,
            RouteOutcome::DeliveredToPeer(_)
        ));
        assert!(b_rx.try_recv().is_ok());
        assert!(b2_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn shard_count_is_capped() {
        let r = router();
        let (tx, _rx) = mpsc::channel(8);
        r.register_peer(sid(1), pid(1), tx).await.unwrap();
        for _ in 0..MAX_SHARDS {
            let (s, _r) = mpsc::channel(8);
            assert!(r.attach_shard(sid(1), pid(1), s).await.is_some());
        }
        let (s, _r) = mpsc::channel(8);
        assert!(r.attach_shard(sid(1), pid(1), s).await.is_none());
    }

    #[tokio::test]
    async fn routed_subnet_claimed_by_another_peer_is_refused() {
        let r = router();
        let net: IpNet = "192.168.50.0/24".parse().expect("cidr");
        let (tx1, _rx1) = mpsc::channel(8);
        r.register_peer_with_subnets(sid(1), pid(1), tx1, vec![net])
            .await
            .expect("first claim");

        let (tx2, _rx2) = mpsc::channel(8);
        assert_eq!(
            r.register_peer_with_subnets(sid(2), pid(2), tx2, vec![net])
                .await,
            Err(RegisterError::SubnetConflict(net))
        );

        // The same peer reconnecting takes the subnet over; the stale session
        // going away afterwards must not remove the new session's route.
        let (tx3, _rx3) = mpsc::channel(8);
        r.register_peer_with_subnets(sid(3), pid(1), tx3, vec![net])
            .await
            .expect("same peer takes over");
        let old_ip = *r.by_session.lock().unwrap().get(&sid(1)).expect("old ip");
        r.unregister_peer(old_ip).await;
        assert_eq!(
            r.deliver_from_egress(tcp4(
                Ipv4Addr::new(192, 168, 100, 10),
                Ipv4Addr::new(192, 168, 50, 10),
                389
            ))
            .await,
            RouteOutcome::DeliveredToPeer(sid(3))
        );
    }

    #[test]
    fn expired_peers_are_reported_until_the_deadline_moves() {
        let r = router();
        let past = unix_now() - 5;
        let policy = |t| PeerPolicy {
            expires_at: Some(t),
            ..Default::default()
        };
        r.set_peer_policies(HashMap::from([(pid(1), policy(past))]));
        assert!(r.peer_expired(pid(1)));
        assert!(!r.peer_expired(pid(2)));
        r.set_peer_policies(HashMap::from([(pid(1), policy(unix_now() + 3600))]));
        assert!(!r.peer_expired(pid(1)));
    }

    #[tokio::test]
    async fn peer_policy_limits_destinations_and_pins_ip() {
        let r = router();
        let pinned = Ipv4Addr::new(10, 100, 0, 77);
        r.set_peer_policies(HashMap::from([(
            pid(1),
            PeerPolicy {
                allow_cidrs: vec!["192.168.100.0/24".parse().expect("cidr")],
                deny_cidrs: vec!["192.168.100.66/32".parse().expect("cidr")],
                ip: Some(pinned),
                ..Default::default()
            },
        )]));
        let (egress_tx, mut egress_rx) = mpsc::channel(8);
        r.set_egress(egress_tx).await;

        let (tx1, _rx1) = mpsc::channel(8);
        let ip1 = r
            .register_peer(sid(1), pid(1), tx1)
            .await
            .expect("register");
        assert_eq!(ip1, pinned);
        // A different peer is never handed the pinned address.
        for n in 2..200u8 {
            let (tx, _rx) = mpsc::channel(1);
            let ip = r.register_peer(sid(n), pid(n), tx).await.expect("dyn");
            assert_ne!(ip, pinned);
        }
        // The pinned address is refused while its session is still alive.
        let (tx, _rx) = mpsc::channel(1);
        assert_eq!(
            r.register_peer_with_subnets(sid(250), pid(1), tx, Vec::new())
                .await,
            Err(RegisterError::PinnedIpUnavailable(pinned))
        );

        let pkt = |dst| tcp4(pinned, dst, 5000);
        assert_eq!(
            r.route_packet(sid(1), pinned, pkt(Ipv4Addr::new(192, 168, 100, 10)))
                .await,
            RouteOutcome::DeliveredToEgress
        );
        assert!(egress_rx.try_recv().is_ok());
        for dst in [Ipv4Addr::new(192, 168, 100, 66), Ipv4Addr::new(8, 8, 8, 8)] {
            assert_eq!(
                r.route_packet(sid(1), pinned, pkt(dst)).await,
                RouteOutcome::DeniedByAcl,
                "{dst}"
            );
        }
        // Peers without a policy keep the global ACL only.
        let other = Ipv4Addr::new(10, 100, 0, 2);
        assert_eq!(
            r.route_packet(sid(2), other, tcp4(other, Ipv4Addr::new(8, 8, 8, 8), 1))
                .await,
            RouteOutcome::DeliveredToEgress
        );
    }

    #[tokio::test]
    async fn site_to_site_routed_subnets_and_anti_spoofing() {
        let r = router();
        let (egress_tx, mut egress_rx) = mpsc::channel(8);
        r.set_egress(egress_tx).await;

        let legacy_net: IpNet = "192.168.50.0/24".parse().expect("cidr");
        let (gw_tx, mut gw_rx) = mpsc::channel(8);
        let gw_ip = r
            .register_peer_with_subnets(sid(1), pid(1), gw_tx, vec![legacy_net])
            .await
            .expect("register");

        // Packet sourced from a legacy RHEL 7/8 host behind peer 1 passes anti-spoofing
        // and exits through the gateway egress TUN toward master1 (192.168.100.10).
        let rhel7_ip = Ipv4Addr::new(192, 168, 50, 10);
        let ipa_ip = Ipv4Addr::new(192, 168, 100, 10);
        assert_eq!(
            r.route_packet(sid(1), gw_ip, tcp4(rhel7_ip, ipa_ip, 50000))
                .await,
            RouteOutcome::DeliveredToEgress
        );
        assert!(egress_rx.try_recv().is_ok());

        // Spoofed source outside peer 1's assigned IP and routed_subnets is still blocked.
        let spoof_ip = Ipv4Addr::new(192, 168, 99, 10);
        assert_eq!(
            r.route_packet(sid(1), gw_ip, tcp4(spoof_ip, ipa_ip, 50001))
                .await,
            RouteOutcome::SpoofedSource
        );

        // Return packet from master1 destined for 192.168.50.10 routes back to peer 1!
        assert_eq!(
            r.deliver_from_egress(tcp4(ipa_ip, rhel7_ip, 389)).await,
            RouteOutcome::DeliveredToPeer(sid(1))
        );
        assert!(gw_rx.try_recv().is_ok());

        // After peer disconnects, the subnet route is removed too.
        r.unregister_peer(gw_ip).await;
        assert_eq!(
            r.deliver_from_egress(tcp4(ipa_ip, rhel7_ip, 389)).await,
            RouteOutcome::NoRoute
        );
    }

    fn tcp6(src: Ipv6Addr, dst: Ipv6Addr) -> Vec<u8> {
        let mut p = vec![0u8; 60];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&20u16.to_be_bytes());
        p[6] = 6;
        p[7] = 64;
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&dst.octets());
        p
    }

    #[tokio::test]
    async fn group_rules_follow_the_verified_name_of_each_session() {
        let group = |member: &str, net: &str| crate::access::AccessGroup {
            members: vec![member.into()],
            allow: vec![crate::access::Grant {
                group: String::new(),
                resource: "r".into(),
                net: net.parse().unwrap(),
                ports: Vec::new(),
            }],
        };
        let r = router().with_access_rules(AccessRules {
            groups: [
                ("a".to_owned(), group("alice@X", "192.0.2.0/25")),
                ("b".to_owned(), group("bob@X", "192.0.2.128/25")),
            ]
            .into(),
            default_allow: false,
        });
        let reach = |s| {
            ["192.0.2.1", "192.0.2.200"]
                .map(|d| r.tcp_allowed(sid(s), SocketAddr::new(d.parse().unwrap(), 1)))
        };
        // Two sessions of one device, used by different people.
        for s in [1, 2] {
            let (tx, _rx) = mpsc::channel(1);
            r.register_peer(sid(s), pid(1), tx).await.unwrap();
            assert_eq!(reach(s), [false, false], "nobody is known yet");
        }
        r.identify(sid(1), Identity::principal("alice@X"));
        r.identify(sid(2), Identity::principal("bob@X"));
        assert_eq!((reach(1), reach(2)), ([true, false], [false, true]));

        // A reload rebinds allowlisted devices only, and keeps verified names.
        let (tx, _rx) = mpsc::channel(1);
        r.register_peer(sid(3), pid(3), tx).await.unwrap();
        let bound = |principal: &str| PeerPolicy {
            principal: Some(principal.into()),
            ..Default::default()
        };
        r.set_peer_policies(HashMap::from([
            (pid(1), bound("bob@X")),
            (pid(3), bound("bob@X")),
        ]));
        assert_eq!((reach(1), reach(3)), ([true, false], [false, true]));
        assert_eq!(reach(9), [false, false], "no such session");

        let denial = |s| r.denial(sid(s), "192.0.2.200".parse().unwrap(), Traffic::Tcp(22));
        let first = denial(1).unwrap();
        assert_eq!(first.user.as_deref(), Some("alice@X"));
        assert_eq!(first.reason, "not allowed for access group a");
        assert_eq!((denial(1), denial(9)), (None, None));
        assert_eq!(denial(3).unwrap().user.as_deref(), Some("bob@X"));
    }

    #[tokio::test]
    async fn a_shard_cannot_use_the_address_after_its_primary_has_ended() {
        let r = router();
        let (tx, _rx) = mpsc::channel(8);
        let ip = r.register_peer(sid(1), pid(1), tx).await.unwrap();
        let (shard, _shard_rx) = mpsc::channel(8);
        assert_eq!(r.attach_shard(sid(1), pid(1), shard).await, Some(ip));
        r.unregister_peer(ip).await;
        // The address goes to another device.
        let pinned = PeerPolicy {
            ip: Some(ip),
            ..Default::default()
        };
        r.set_peer_policies(HashMap::from([(pid(2), pinned)]));
        let (tx, _rx) = mpsc::channel(8);
        assert_eq!(r.register_peer(sid(2), pid(2), tx).await, Some(ip));
        let packet = Bytes::from(tcp4(ip, Ipv4Addr::new(192, 0, 2, 1), 1));
        assert_eq!(
            r.route_packet(sid(1), ip, packet.clone()).await,
            RouteOutcome::SpoofedSource
        );
        let batch = r.route_batch(sid(1), ip, &packet, &[&packet]).await;
        assert_eq!(batch, [(0, RouteOutcome::SpoofedSource)]);
        assert!(!r.tcp_allowed(sid(1), "192.0.2.1:1".parse().unwrap()));
        assert_eq!(
            r.route_packet(sid(2), ip, packet).await,
            RouteOutcome::NoRoute
        );
    }

    #[tokio::test]
    async fn a_limited_device_answers_connections_but_opens_none() {
        use crate::flow::tests::{tcp, v4};
        const SYN: u8 = 0x02;
        const ACK: u8 = 0x10;
        let r = router();
        let limit = |net: &str| {
            let policy = PeerPolicy {
                allow_cidrs: vec!["192.0.2.0/24".parse().unwrap()],
                deny_cidrs: vec![net.parse().unwrap()],
                ..Default::default()
            };
            r.set_peer_policies(HashMap::from([(pid(2), policy)]));
        };
        limit("203.0.113.0/24");
        let (a_tx, _a_rx) = mpsc::channel(64);
        let (b_tx, _b_rx) = mpsc::channel(64);
        let a = r.register_peer(sid(1), pid(1), a_tx).await.unwrap();
        let b = r.register_peer(sid(2), pid(2), b_tx).await.unwrap();
        let to_b = |port, flags| v4(6, a.octets(), b.octets(), &tcp(4000, port, flags));
        let to_a = |port, flags| v4(6, b.octets(), a.octets(), &tcp(port, 4000, flags));
        let (reaches_a, reaches_b) = (
            RouteOutcome::DeliveredToPeer(sid(1)),
            RouteOutcome::DeliveredToPeer(sid(2)),
        );
        let from_b = async |packet: Vec<u8>| {
            let packet = Bytes::from(packet);
            let one = r.route_packet(sid(2), b, packet.clone()).await;
            let batch = r.route_batch(sid(2), b, &packet, &[&packet]).await;
            assert_eq!(batch.is_empty(), one == reaches_a, "both paths agree");
            one
        };

        assert_eq!(from_b(to_a(22, ACK)).await, RouteOutcome::DeniedByAcl);
        assert_eq!(r.route_packet(sid(1), a, to_b(22, SYN)).await, reaches_b);
        assert_eq!(from_b(to_a(22, SYN | ACK)).await, reaches_a);
        assert_eq!(from_b(to_a(22, SYN)).await, RouteOutcome::DeniedByAcl);
        assert_eq!(from_b(to_a(23, ACK)).await, RouteOutcome::DeniedByAcl);

        // A reload that does not change the limits keeps the connection.
        limit("203.0.113.0/24");
        assert_eq!(from_b(to_a(22, ACK)).await, reaches_a);
        // One that does ends it, until the other side sends again.
        limit("198.51.100.0/24");
        assert_eq!(from_b(to_a(22, ACK)).await, RouteOutcome::DeniedByAcl);
        assert_eq!(r.route_packet(sid(1), a, to_b(22, ACK)).await, reaches_b);
        assert_eq!(from_b(to_a(22, ACK)).await, reaches_a);
        // deny_cidrs stop answers too.
        limit("10.100.0.0/16");
        assert_eq!(r.route_packet(sid(1), a, to_b(22, ACK)).await, reaches_b);
        assert_eq!(from_b(to_a(22, ACK)).await, RouteOutcome::DeniedByAcl);

        // It answers a ping, but may not send one.
        let echo = |kind| [kind, 0, 0, 0, 0, 7, 0, 1];
        limit("203.0.113.0/24");
        let request_a = v4(1, b.octets(), a.octets(), &echo(8));
        let answer_a = v4(1, b.octets(), a.octets(), &echo(0));
        assert_eq!(from_b(answer_a.clone()).await, RouteOutcome::DeniedByAcl);
        let request_b = v4(1, a.octets(), b.octets(), &echo(8));
        assert_eq!(r.route_packet(sid(1), a, request_b).await, reaches_b);
        assert_eq!(from_b(answer_a).await, reaches_a);
        assert_eq!(from_b(request_a).await, RouteOutcome::DeniedByAcl);

        // Hosts behind the gateway are answered as well.
        limit("203.0.113.0/24");
        let host = [198, 51, 100, 7];
        let query = v4(17, host, b.octets(), &[0x20, 0, 0, 53, 0, 8, 0, 0]);
        let answer = v4(17, b.octets(), host, &[0, 53, 0x20, 0, 0, 8, 0, 0]);
        assert_eq!(from_b(answer.clone()).await, RouteOutcome::DeniedByAcl);
        assert_eq!(r.deliver_from_egress(query).await, reaches_b);
        let (egress, _egress_rx) = mpsc::channel(8);
        r.set_egress(egress).await;
        assert_eq!(
            r.route_packet(sid(2), b, answer).await,
            RouteOutcome::DeliveredToEgress
        );
    }

    #[tokio::test]
    async fn every_packet_of_a_mixed_batch_is_decided_by_itself() {
        use crate::flow::tests::{tcp, v4};
        let r = router();
        let limited = PeerPolicy {
            allow_cidrs: vec!["192.0.2.0/24".parse().unwrap()],
            ..Default::default()
        };
        r.set_peer_policies(HashMap::from([(pid(2), limited)]));
        let (a_tx, mut a_rx) = mpsc::channel(64);
        let (b_tx, _b_rx) = mpsc::channel(64);
        let a = r.register_peer(sid(1), pid(1), a_tx).await.unwrap();
        let b = r.register_peer(sid(2), pid(2), b_tx).await.unwrap();
        // One batch opens two connections; both can be answered.
        let open = |port| v4(6, a.octets(), b.octets(), &tcp(4000, port, 0x02));
        let backing = Bytes::from([open(22), open(22), open(80)].concat());
        let packets: Vec<&[u8]> = backing.chunks(40).collect();
        assert_eq!(r.route_batch(sid(1), a, &backing, &packets).await, []);

        let send =
            |src: Ipv4Addr, port, flags| v4(6, src.octets(), a.octets(), &tcp(port, 4000, flags));
        let batch = [
            send(b, 22, 0x10),
            send(b, 22, 0x10),
            send(b, 22, 0x02), // a new connection between the same ports
            send(b, 22, 0x10),
            send(b, 23, 0x10), // nobody asked
            send(b, 80, 0x10),
            send(a, 80, 0x10), // not its address
            vec![0; 40],
            send(b, 80, 0x10),
        ];
        let backing = Bytes::from(batch.concat());
        let packets: Vec<&[u8]> = backing.chunks(40).collect();
        assert_eq!(
            r.route_batch(sid(2), b, &backing, &packets).await,
            [
                (2, RouteOutcome::DeniedByAcl),
                (4, RouteOutcome::DeniedByAcl),
                (6, RouteOutcome::SpoofedSource),
                (7, RouteOutcome::Malformed),
            ]
        );
        let mut received = Vec::new();
        while let Ok(packet) = a_rx.try_recv() {
            received.push(packet);
        }
        assert_eq!(received, [0, 1, 3, 5, 8].map(|n: usize| batch[n].clone()));
    }

    #[tokio::test]
    async fn dual_stack_peers_route_over_derived_ipv6_and_release_it() {
        let prefix: IpNet = "fd64:100::/64".parse().unwrap();
        let r = router().with_ipv6_prefix(prefix).unwrap();
        assert!(
            router()
                .with_ipv6_prefix("10.0.0.0/8".parse().unwrap())
                .is_err()
        );
        assert!(
            router()
                .with_ipv6_prefix("fd00::/112".parse().unwrap())
                .is_err()
        );
        let (a_tx, _a_rx) = mpsc::channel(8);
        let (b_tx, mut b_rx) = mpsc::channel(8);
        let a = r.register_peer(sid(1), pid(1), a_tx).await.unwrap();
        let b = r.register_peer(sid(2), pid(2), b_tx).await.unwrap();
        let (a6, b6) = (r.v6_of(a).unwrap(), r.v6_of(b).unwrap());
        assert_eq!(a6.to_bits() & u128::from(u32::MAX), u128::from(a.to_bits()));
        assert!(prefix.contains(IpAddr::V6(a6)) && a6 != b6);

        assert_eq!(
            r.route_packet(sid(1), a, tcp6(a6, b6)).await,
            RouteOutcome::DeliveredToPeer(sid(2))
        );
        assert!(b_rx.try_recv().is_ok());
        // A peer cannot source another peer's IPv6 address.
        assert_eq!(
            r.route_packet(sid(1), a, tcp6(b6, a6)).await,
            RouteOutcome::SpoofedSource
        );
        // Without a prefix there is no IPv6 identity at all.
        let plain = router();
        let (p_tx, _p_rx) = mpsc::channel(8);
        let p = plain.register_peer(sid(1), pid(1), p_tx).await.unwrap();
        assert_eq!(
            plain.route_packet(sid(1), p, tcp6(a6, b6)).await,
            RouteOutcome::SpoofedSource
        );

        r.unregister_peer(b).await;
        assert_eq!(
            r.route_packet(sid(1), a, tcp6(a6, b6)).await,
            RouteOutcome::NoRoute
        );
    }
}
