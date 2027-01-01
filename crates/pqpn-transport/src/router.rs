//! Virtual IP address pool and L3 longest-prefix-match peer-to-peer router.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Range;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use crate::access::{AccessRules, Identity, Limits, Traffic, Verdict};
use crate::buffers::BufferRing;
use crate::denial::{Denial, DenialLog};
use crate::flow::{Clock, Packet, Replies};
use bytes::{Bytes, BytesMut};
use pqpn_crypto::PeerId;
use pqpn_proto::{
    DestinationAcl, DirectionalPolicy, FRAME_HEADER_LEN, IpNet, RouteAction, RoutingTable,
    SessionId, flow_hash,
};
use tokio::sync::mpsc;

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

/// One L3 IP packet, or a run of packets sliced from a single buffer.
#[derive(Debug)]
pub enum L3Packets {
    /// A single L3 packet.
    One(Bytes),
    /// Multiple L3 packets located at `(offset, len)` spans inside `data`.
    Batch {
        /// Shared backing buffer containing all packets in this run.
        data: Bytes,
        /// `(start, len)` byte spans within `data`.
        spans: Vec<(u32, u16)>,
    },
    /// A single unsegmented GSO super-packet with its 10-byte `virtio_net_hdr`.
    Gso {
        /// 10-byte `virtio_net_hdr` describing segmentation/checksum offload.
        hdr: [u8; 10],
        /// Raw IPv4/IPv6 super-packet payload.
        data: Bytes,
    },
    /// A GSO super-packet pre-laid out for in-place sealing:
    /// `[4B H2 len][FRAME_HEADER_LEN][10B virtio_net_hdr][packet][TAG_LEN]`.
    GsoFramed(BytesMut),
}

impl From<Bytes> for L3Packets {
    fn from(packet: Bytes) -> Self {
        Self::One(packet)
    }
}

impl L3Packets {
    /// Number of packets in this item.
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::One(_) | Self::Gso { .. } | Self::GsoFramed(_) => 1,
            Self::Batch { spans, .. } => spans.len(),
        }
    }

    /// Returns `true` if this item contains no packets.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Return the packet at `idx`, if in bounds.
    #[must_use]
    pub fn packet(&self, idx: usize) -> Option<&[u8]> {
        match self {
            Self::One(b) | Self::Gso { data: b, .. } => (idx == 0).then_some(b.as_ref()),
            Self::GsoFramed(b) => {
                let start = 4 + FRAME_HEADER_LEN + 10;
                let end = b.len().saturating_sub(pqpn_crypto::TAG_LEN);
                (idx == 0 && start <= end).then(|| &b[start..end])
            }
            Self::Batch { data, spans } => {
                let &(start, len) = spans.get(idx)?;
                let start = start as usize;
                let end = start + usize::from(len);
                Some(&data[start..end])
            }
        }
    }

    /// Iterate over the packets in order.
    pub fn iter(&self) -> L3PacketsIter<'_> {
        L3PacketsIter {
            packets: self,
            idx: 0,
        }
    }
}

impl<'a> IntoIterator for &'a L3Packets {
    type Item = &'a [u8];
    type IntoIter = L3PacketsIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Iterator over the packets in [`L3Packets`].
pub struct L3PacketsIter<'a> {
    packets: &'a L3Packets,
    idx: usize,
}

impl<'a> Iterator for L3PacketsIter<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        let pkt = self.packets.packet(self.idx)?;
        self.idx += 1;
        Some(pkt)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = self.packets.len().saturating_sub(self.idx);
        (rem, Some(rem))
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
    pub packet_tx: mpsc::Sender<L3Packets>,
    /// Additional connections ("shards") of the same peer. When non-empty,
    /// packets are spread over `packet_tx` and these by [`flow_hash`], so each
    /// flow stays on one connection while flows proceed in parallel.
    pub shards: Arc<Vec<mpsc::Sender<L3Packets>>>,
    /// Additional client-side subnets routed through this peer (site-to-site /
    /// legacy subnet gateway mode). Source IPs inside these CIDRs are accepted
    /// from this peer and return traffic for them is forwarded back to it.
    pub routed_subnets: Vec<IpNet>,
    vnet_gso: Arc<AtomicBool>,
    access: Arc<SessionAccess>,
}

fn flush_egress_run(
    sender: &mpsc::Sender<L3Packets>,
    data: &[u8],
    packets: &[Range<usize>],
    run: Range<usize>,
    ring: &mut BufferRing,
    issues: &mut Vec<(usize, RouteOutcome)>,
) {
    if run.is_empty() {
        return;
    }
    if run.len() == 1 {
        let pkt = Bytes::copy_from_slice(&data[packets[run.start].clone()]);
        if sender.try_send(L3Packets::One(pkt)).is_err() {
            issues.push((run.start, RouteOutcome::NoRoute));
        }
        return;
    }
    let head = &packets[run.start];
    let tail = &packets[run.end - 1];
    let slice = &data[head.start..tail.end];
    let mut buf = ring.take(slice.len());
    buf.extend_from_slice(slice);
    let copy = buf.split().freeze();
    ring.put(buf);
    let mut spans = Vec::with_capacity(run.len());
    for range in &packets[run.clone()] {
        let start = u32::try_from(range.start - head.start).unwrap_or(0);
        let len = u16::try_from(range.len()).unwrap_or(u16::MAX);
        spans.push((start, len));
    }
    if sender
        .try_send(L3Packets::Batch { data: copy, spans })
        .is_err()
    {
        for idx in run {
            issues.push((idx, RouteOutcome::NoRoute));
        }
    }
}

fn flush_backing_run(
    sender: &mpsc::Sender<L3Packets>,
    backing: &Bytes,
    run: &[(usize, &[u8])],
    issues: &mut Vec<(usize, RouteOutcome)>,
) {
    if run.is_empty() {
        return;
    }
    if run.len() == 1 {
        let (idx, pkt) = run[0];
        if sender
            .try_send(L3Packets::One(backing.slice_ref(pkt)))
            .is_err()
        {
            issues.push((idx, RouteOutcome::NoRoute));
        }
        return;
    }
    let base = backing.as_ptr().addr();
    let head_start = run[0].1.as_ptr().addr().saturating_sub(base);
    let tail_pkt = run[run.len() - 1].1;
    let tail_end = tail_pkt.as_ptr().addr().saturating_sub(base) + tail_pkt.len();
    if tail_end <= backing.len() && head_start <= tail_end {
        let data = backing.slice(head_start..tail_end);
        let mut spans = Vec::with_capacity(run.len());
        let mut monotonic = true;
        for &(_, pkt) in run {
            let start = pkt.as_ptr().addr().saturating_sub(base);
            if start < head_start || start + pkt.len() > tail_end {
                monotonic = false;
                break;
            }
            let rel = u32::try_from(start - head_start).unwrap_or(0);
            let len = u16::try_from(pkt.len()).unwrap_or(u16::MAX);
            spans.push((rel, len));
        }
        if monotonic {
            if sender.try_send(L3Packets::Batch { data, spans }).is_err() {
                for &(idx, _) in run {
                    issues.push((idx, RouteOutcome::NoRoute));
                }
            }
            return;
        }
    }
    for &(idx, pkt) in run {
        if sender
            .try_send(L3Packets::One(backing.slice_ref(pkt)))
            .is_err()
        {
            issues.push((idx, RouteOutcome::NoRoute));
        }
    }
}

impl PeerRouteHandle {
    /// Hand `packet` to the peer's connection without waiting. Call
    /// [`SessionAccess::will_receive`] first.
    fn deliver(&self, packet: Bytes) -> bool {
        self.sender_for(&packet)
            .try_send(L3Packets::One(packet))
            .is_ok()
    }

    /// Queue the packets `run` of `packets`, which are at these places in `data`.
    fn deliver_run(
        &self,
        data: &[u8],
        packets: &[Range<usize>],
        run: Range<usize>,
        ring: &mut BufferRing,
        issues: &mut Vec<(usize, RouteOutcome)>,
    ) {
        if run.is_empty() {
            return;
        }
        if self.shards.is_empty() {
            flush_egress_run(&self.packet_tx, data, packets, run, ring, issues);
            return;
        }
        let mut sub_start = run.start;
        let mut prev_sender = self.sender_for(&data[packets[sub_start].clone()]);
        for idx in (run.start + 1)..run.end {
            let sender = self.sender_for(&data[packets[idx].clone()]);
            if !std::ptr::eq(sender, prev_sender) {
                flush_egress_run(prev_sender, data, packets, sub_start..idx, ring, issues);
                sub_start = idx;
                prev_sender = sender;
            }
        }
        flush_egress_run(prev_sender, data, packets, sub_start..run.end, ring, issues);
    }

    #[inline]
    fn sender_for(&self, packet: &[u8]) -> &mpsc::Sender<L3Packets> {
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

/// With fewer packets than this, a read is delivered packet by packet. That was up to
/// 12 % faster in tests with an MTU of 9000, where a read has 7 packets. With an MTU of
/// 1380 it has 49, and delivering them together was 7 % faster.
const BATCH_MIN: usize = 16;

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
    unlimited: AtomicBool,
    state: RwLock<SessionLimits>,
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

    #[inline]
    fn is_unlimited(&self) -> bool {
        self.unlimited.load(Ordering::Acquire)
    }

    /// Whether the device may open a connection.
    fn may_open(&self, dst: IpAddr, traffic: Traffic) -> bool {
        self.state().limits.check(dst, traffic).allowed()
    }

    /// Whether the device may send `packet`: it may open the connection, or it
    /// answers one. Its own `deny_cidrs` stop answers too.
    #[inline]
    fn may_send(&self, packet: &Packet, clock: &mut Clock) -> bool {
        if self.is_unlimited() {
            return true;
        }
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
    #[inline]
    fn will_receive(&self, packet: &Packet, clock: &mut Clock) {
        if self.is_unlimited() {
            return;
        }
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
            self.unlimited.store(limits.unlimited(), Ordering::Release);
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

/// Projected pairwise policy for a direct path between two live sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairDirectPolicy {
    /// First peer's identity.
    pub peer_a: PeerId,
    /// First peer's virtual IPs and approved `routes=`.
    pub peer_a_addrs: Vec<IpNet>,
    /// Second peer's identity.
    pub peer_b: PeerId,
    /// Second peer's virtual IPs and approved `routes=`.
    pub peer_b_addrs: Vec<IpNet>,
    /// Effective policy for packets from `peer_a` to `peer_b`.
    pub a_to_b: DirectionalPolicy,
    /// Effective policy for packets from `peer_b` to `peer_a`.
    pub b_to_a: DirectionalPolicy,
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

/// Read-mostly snapshot paired with a monotonic generation counter so readers
/// can cache an `Arc<T>` and check for updates with a single `Acquire` load.
struct VersionedSnapshot<T> {
    version: AtomicU64,
    current: RwLock<Arc<T>>,
}

impl<T> VersionedSnapshot<T> {
    fn new(value: T) -> Self {
        Self {
            version: AtomicU64::new(1),
            current: RwLock::new(Arc::new(value)),
        }
    }

    fn publish(&self, value: T) {
        let mut guard = self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Arc::new(value);
        self.version.fetch_add(1, Ordering::Release);
    }

    fn load_arc(&self) -> Arc<T> {
        Arc::clone(
            &self
                .current
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    fn cache(&self) -> SnapshotCache<T> {
        let guard = self
            .current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let version = self.version.load(Ordering::Acquire);
        SnapshotCache {
            version,
            value: Arc::clone(&guard),
        }
    }
}

/// Per-task cached handle to a [`VersionedSnapshot`], avoiding lock
/// acquisitions and atomic RMWs on steady-state reads.
pub(crate) struct SnapshotCache<T> {
    version: u64,
    value: Arc<T>,
}

impl<T> SnapshotCache<T> {
    #[inline]
    fn get(&mut self, snap: &VersionedSnapshot<T>) -> &T {
        let v = snap.version.load(Ordering::Acquire);
        if v != self.version {
            self.refresh(snap);
        }
        &self.value
    }

    #[cold]
    fn refresh(&mut self, snap: &VersionedSnapshot<T>) {
        let guard = snap
            .current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.version = snap.version.load(Ordering::Acquire);
        self.value = Arc::clone(&guard);
    }
}

pub(crate) type TableCache = SnapshotCache<RoutingTable<PeerRouteHandle>>;
pub(crate) type EgressCache = SnapshotCache<Vec<mpsc::Sender<L3Packets>>>;

#[inline]
fn egress_for<'a>(
    egress: &'a [mpsc::Sender<L3Packets>],
    packet: &[u8],
) -> Option<&'a mpsc::Sender<L3Packets>> {
    match egress.len() {
        0 => None,
        1 => Some(&egress[0]),
        n => Some(&egress[flow_hash(packet) as usize % n]),
    }
}

std::thread_local! {
    static FALLBACK_RING: std::cell::RefCell<BufferRing> = std::cell::RefCell::new(BufferRing::default());
}

/// Gateway L3 router managing virtual IP allocation, anti-spoofing, ACL
/// checks, and longest-prefix-match peer-to-peer packet forwarding.
///
/// Internal mutexes are recovered if a panicking task poisoned them, so the
/// methods never panic on lock poisoning.
pub struct L3Router {
    pool: IpPool,
    acl: DestinationAcl,
    table_write: tokio::sync::Mutex<()>,
    table_snap: VersionedSnapshot<RoutingTable<PeerRouteHandle>>,
    by_session: Mutex<HashMap<SessionId, Ipv4Addr>>,
    policies: RwLock<HashMap<PeerId, PeerPolicy>>,
    rules: AccessRules,
    sessions: RwLock<HashMap<SessionId, Arc<SessionAccess>>>,
    egress_snap: VersionedSnapshot<Vec<mpsc::Sender<L3Packets>>>,
    gso_peers: AtomicUsize,
    total_peers: AtomicUsize,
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
            table_write: tokio::sync::Mutex::new(()),
            table_snap: VersionedSnapshot::new(RoutingTable::new()),
            by_session: Mutex::new(HashMap::new()),
            policies: std::sync::RwLock::new(HashMap::new()),
            egress_snap: VersionedSnapshot::new(Vec::new()),
            rules: AccessRules::default(),
            sessions: std::sync::RwLock::new(HashMap::new()),
            gso_peers: AtomicUsize::new(0),
            total_peers: AtomicUsize::new(0),
            ipv6: None,
        }
    }

    pub(crate) fn table_cache(&self) -> TableCache {
        self.table_snap.cache()
    }

    pub(crate) fn egress_cache(&self) -> EgressCache {
        self.egress_snap.cache()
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
    pub async fn set_egress(&self, tx: mpsc::Sender<L3Packets>) {
        self.set_egress_queues(vec![tx]).await;
    }

    /// Attach multiple L3 egress packet sinks (such as multi-queue TUN writers)
    /// for packets destined outside the connected-peer table.
    #[expect(clippy::unused_async)]
    pub async fn set_egress_queues(&self, txs: Vec<mpsc::Sender<L3Packets>>) {
        self.egress_snap.publish(txs);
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

    /// Access groups currently matched for `session`.
    #[must_use]
    pub(crate) fn session_groups(&self, session: SessionId) -> Vec<String> {
        self.sessions()
            .get(&session)
            .map(|access| access.state().limits.groups().to_vec())
            .unwrap_or_default()
    }

    /// Verified Kerberos principals attached to `session` at admission (if any).
    #[must_use]
    pub(crate) fn session_principals(&self, session: SessionId) -> Vec<String> {
        self.sessions()
            .get(&session)
            .and_then(|access| {
                access
                    .state()
                    .identity
                    .as_ref()
                    .map(|id| id.principals.clone())
            })
            .unwrap_or_default()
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

    /// Look up the destination [`SessionId`] for `dst` in the current routing
    /// table, if `dst` routes to a live peer.
    #[must_use]
    pub(crate) fn peer_session_for(&self, dst: IpAddr) -> Option<SessionId> {
        let table = self
            .table_snap
            .current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        table.lookup(dst).map(|(_, handle)| handle.session_id)
    }

    /// Whether `ip` is in the range that this gateway assigns to peers.
    pub(crate) fn is_virtual_addr(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.subnet().contains(ip) || self.ipv6.is_some_and(|net| net.contains(ip))
    }

    /// Return all virtual IPs and routed subnets currently registered to
    /// `session`, in deterministic sorted order.
    #[must_use]
    pub fn session_addrs(&self, session: SessionId) -> Vec<IpNet> {
        let table = self
            .table_snap
            .current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut addrs: Vec<IpNet> = table
            .iter()
            .filter_map(|(net, handle)| (handle.session_id == session).then_some(net))
            .collect();
        addrs.sort();
        addrs.dedup();
        addrs
    }

    /// Project the effective pairwise direct-path policy for two live sessions.
    ///
    /// Returns `None` if either session is missing, both belong to the same
    /// peer, either peer is expired, either peer has no registered addresses,
    /// or neither direction permits any traffic.
    #[must_use]
    pub fn project_pair_policy(
        &self,
        session_a: SessionId,
        session_b: SessionId,
    ) -> Option<PairDirectPolicy> {
        let (access_a, access_b) = {
            let sessions = self.sessions();
            (
                Arc::clone(sessions.get(&session_a)?),
                Arc::clone(sessions.get(&session_b)?),
            )
        };
        if access_a.peer_id == access_b.peer_id {
            return None;
        }
        if self.peer_expired(access_a.peer_id) || self.peer_expired(access_b.peer_id) {
            return None;
        }

        let first_addrs = self.session_addrs(session_a);
        let second_addrs = self.session_addrs(session_b);
        if first_addrs.is_empty() || second_addrs.is_empty() {
            return None;
        }

        let a_to_b = access_a
            .state()
            .limits
            .project_onto(&second_addrs, &self.acl);
        let b_to_a = access_b
            .state()
            .limits
            .project_onto(&first_addrs, &self.acl);
        if a_to_b.is_empty() && b_to_a.is_empty() {
            return None;
        }

        Some(PairDirectPolicy {
            peer_a: access_a.peer_id,
            peer_a_addrs: first_addrs,
            peer_b: access_b.peer_id,
            peer_b_addrs: second_addrs,
            a_to_b,
            b_to_a,
        })
    }

    /// Allocate a virtual IP for a newly authenticated peer and install its
    /// `/32` host route in the routing table.
    pub async fn register_peer(
        &self,
        session_id: SessionId,
        peer_id: PeerId,
        packet_tx: mpsc::Sender<L3Packets>,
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
        packet_tx: mpsc::Sender<L3Packets>,
        routed_subnets: Vec<IpNet>,
    ) -> Result<Ipv4Addr, RegisterError> {
        let _write_guard = self.table_write.lock().await;
        let mut table = (*self.table_snap.load_arc()).clone();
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
        let limits = self.limits_of(peer_id, None);
        let access = Arc::new(SessionAccess {
            peer_id,
            unlimited: AtomicBool::new(limits.unlimited()),
            state: RwLock::new(SessionLimits {
                identity: None,
                limits,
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
            vnet_gso: Arc::new(AtomicBool::new(false)),
            access,
        };
        Self::install(&mut table, &handle);
        for net in routed_subnets {
            table.insert(net, handle.clone());
        }
        self.table_snap.publish(table);
        self.total_peers.fetch_add(1, Ordering::AcqRel);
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
        tx: mpsc::Sender<L3Packets>,
    ) -> Option<Ipv4Addr> {
        let ip = *self
            .by_session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&primary)?;
        let net = IpNet::host(IpAddr::V4(ip));
        let _write_guard = self.table_write.lock().await;
        let mut table = (*self.table_snap.load_arc()).clone();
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
            self.table_snap.publish(table);
        }
        ok.then_some(ip)
    }

    /// Remove a shard connection previously added with [`attach_shard`](Self::attach_shard).
    pub async fn detach_shard(&self, ip: Ipv4Addr, tx: &mpsc::Sender<L3Packets>) {
        let net = IpNet::host(IpAddr::V4(ip));
        let _write_guard = self.table_write.lock().await;
        let mut table = (*self.table_snap.load_arc()).clone();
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
            self.table_snap.publish(table);
        }
    }

    /// Remove a disconnecting peer's route (and any routed subnets) and release
    /// its virtual IP.
    pub async fn unregister_peer(&self, assigned_ip: Ipv4Addr) {
        {
            let _write_guard = self.table_write.lock().await;
            let mut table = (*self.table_snap.load_arc()).clone();
            if let Some(handle) = table.remove(IpNet::host(IpAddr::V4(assigned_ip))) {
                self.total_peers.fetch_sub(1, Ordering::AcqRel);
                if handle.vnet_gso.load(Ordering::Acquire) {
                    self.gso_peers.fetch_sub(1, Ordering::AcqRel);
                }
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
                self.table_snap.publish(table);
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
    #[expect(clippy::unused_async, clippy::unused_async_trait_impl)]
    pub async fn route_packet(
        &self,
        sender: SessionId,
        sender_ip: Ipv4Addr,
        raw_packet: impl Into<Bytes>,
    ) -> RouteOutcome {
        let table = self.table_snap.load_arc();
        let egress = self.egress_snap.load_arc();
        self.route_packet_in_table(&table, &egress, sender, sender_ip, raw_packet.into())
    }

    pub(crate) fn route_packet_cached(
        &self,
        sender: SessionId,
        sender_ip: Ipv4Addr,
        raw_packet: Bytes,
        table_cache: &mut TableCache,
        egress_cache: &mut EgressCache,
    ) -> RouteOutcome {
        let table = table_cache.get(&self.table_snap);
        let egress = egress_cache.get(&self.egress_snap);
        self.route_packet_in_table(table, egress, sender, sender_ip, raw_packet)
    }

    fn route_packet_in_table(
        &self,
        table: &RoutingTable<PeerRouteHandle>,
        egress: &[mpsc::Sender<L3Packets>],
        sender: SessionId,
        sender_ip: Ipv4Addr,
        raw_packet: Bytes,
    ) -> RouteOutcome {
        let Some(packet) = Packet::parse(&raw_packet) else {
            return RouteOutcome::Malformed;
        };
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
        } else if let Some(tx) = egress_for(egress, &raw_packet) {
            if tx.try_send(L3Packets::One(raw_packet)).is_ok() {
                RouteOutcome::DeliveredToEgress
            } else {
                RouteOutcome::NoRoute
            }
        } else {
            RouteOutcome::NoRoute
        }
    }

    /// Validate and forward a batch of L3 packets sliced zero-copy from
    /// `backing` under a single routing-table snapshot.
    ///
    /// Returns `(packet_index, outcome)` only for packets that were not
    /// delivered (`SpoofedSource`, `DeniedByAcl`, or `NoRoute`).
    #[expect(clippy::unused_async, clippy::unused_async_trait_impl)]
    pub async fn route_batch(
        &self,
        sender: SessionId,
        sender_ip: Ipv4Addr,
        backing: &Bytes,
        packets: &[&[u8]],
    ) -> Vec<(usize, RouteOutcome)> {
        let table = self.table_snap.load_arc();
        let egress = self.egress_snap.load_arc();
        self.route_batch_in_table(&table, &egress, sender, sender_ip, backing, packets)
    }

    pub(crate) fn route_batch_cached(
        &self,
        sender: SessionId,
        sender_ip: Ipv4Addr,
        backing: &Bytes,
        packets: &[&[u8]],
        table_cache: &mut TableCache,
        egress_cache: &mut EgressCache,
    ) -> Vec<(usize, RouteOutcome)> {
        let table = table_cache.get(&self.table_snap);
        let egress = egress_cache.get(&self.egress_snap);
        self.route_batch_in_table(table, egress, sender, sender_ip, backing, packets)
    }

    fn route_batch_in_table(
        &self,
        table: &RoutingTable<PeerRouteHandle>,
        egress: &[mpsc::Sender<L3Packets>],
        sender: SessionId,
        sender_ip: Ipv4Addr,
        backing: &Bytes,
        packets: &[&[u8]],
    ) -> Vec<(usize, RouteOutcome)> {
        let mut issues = Vec::new();
        let sender_handle = table
            .lookup(IpAddr::V4(sender_ip))
            .map(|(_, h)| h)
            .filter(|h| h.session_id == sender);
        let from_unlimited = sender_handle.is_some_and(|h| h.access.is_unlimited());
        let mut clock = Clock::default();
        let mut last_packet: Option<Packet> = None;
        let mut last_dst_allowed: Option<IpAddr> = None;
        let mut last_handle: Option<(IpAddr, Option<&PeerRouteHandle>)> = None;
        let mut last_both_unlimited = false;
        let mut run_sender: Option<&mpsc::Sender<L3Packets>> = None;
        let mut run: Vec<(usize, &[u8])> = Vec::new();

        for (idx, &pkt) in packets.iter().enumerate() {
            let Some(packet) = Packet::parse(pkt) else {
                issues.push((idx, RouteOutcome::Malformed));
                continue;
            };
            let dst_handle = if let Some(prev) = &last_packet
                && (*prev == packet
                    || (last_both_unlimited && prev.src == packet.src && prev.dst == packet.dst))
            {
                last_handle.and_then(|(_, h)| h)
            } else {
                let src_ok = last_packet.as_ref().is_some_and(|p| p.src == packet.src);
                let Some(from) = sender_handle.filter(|h| src_ok || self.owns(h, packet.src))
                else {
                    issues.push((idx, RouteOutcome::SpoofedSource));
                    continue;
                };
                let dst_allowed = last_dst_allowed == Some(packet.dst)
                    || self.global_dest_allowed(packet.dst, None);
                if !dst_allowed || !from.access.may_send(&packet, &mut clock) {
                    issues.push((idx, RouteOutcome::DeniedByAcl));
                    continue;
                }
                last_dst_allowed = Some(packet.dst);
                let handle = match last_handle {
                    Some((dst, h)) if dst == packet.dst => h,
                    _ => table.lookup(packet.dst).map(|(_, h)| h),
                };
                if let Some(to) = handle {
                    to.access.will_receive(&packet, &mut clock);
                }
                last_both_unlimited =
                    from_unlimited && handle.is_none_or(|h| h.access.is_unlimited());
                last_handle = Some((packet.dst, handle));
                last_packet = Some(packet);
                handle
            };

            let target = if let Some(h) = dst_handle {
                Some(h.sender_for(pkt))
            } else {
                egress_for(egress, pkt)
            };

            if let Some(sender_tx) = target {
                if let Some(prev_tx) = run_sender
                    && !std::ptr::eq(sender_tx, prev_tx)
                {
                    flush_backing_run(prev_tx, backing, &run, &mut issues);
                    run.clear();
                }
                run_sender = Some(sender_tx);
                run.push((idx, pkt));
            } else {
                if let Some(prev_tx) = run_sender.take() {
                    flush_backing_run(prev_tx, backing, &run, &mut issues);
                    run.clear();
                }
                issues.push((idx, RouteOutcome::NoRoute));
            }
        }
        if let Some(prev_tx) = run_sender {
            flush_backing_run(prev_tx, backing, &run, &mut issues);
        }
        issues
    }

    /// Deliver packets from the gateway's egress TUN interface, which are at these
    /// places in `data`, to the devices they are addressed to. Returns
    /// `(packet_index, outcome)` for those that were not delivered.
    #[expect(clippy::unused_async, clippy::unused_async_trait_impl)]
    pub async fn deliver_batch_from_egress(
        &self,
        data: &[u8],
        packets: &[Range<usize>],
    ) -> Vec<(usize, RouteOutcome)> {
        let table = self.table_snap.load_arc();
        FALLBACK_RING.with(|cell| {
            let mut ring = cell.borrow_mut();
            Self::deliver_batch_from_egress_in_table(&table, data, packets, &mut ring)
        })
    }

    pub(crate) fn deliver_batch_from_egress_cached(
        &self,
        data: &[u8],
        packets: &[Range<usize>],
        ring: &mut BufferRing,
        table_cache: &mut TableCache,
    ) -> Vec<(usize, RouteOutcome)> {
        let table = table_cache.get(&self.table_snap);
        Self::deliver_batch_from_egress_in_table(table, data, packets, ring)
    }

    fn deliver_batch_from_egress_in_table(
        table: &RoutingTable<PeerRouteHandle>,
        data: &[u8],
        packets: &[Range<usize>],
        ring: &mut BufferRing,
    ) -> Vec<(usize, RouteOutcome)> {
        let mut issues = Vec::new();
        let mut clock = Clock::default();
        if packets.len() < BATCH_MIN {
            for (idx, range) in packets.iter().enumerate() {
                let raw_packet = Bytes::copy_from_slice(&data[range.clone()]);
                let Some(packet) = Packet::parse(&raw_packet) else {
                    issues.push((idx, RouteOutcome::Malformed));
                    continue;
                };
                let Some((_, to)) = table.lookup(packet.dst) else {
                    issues.push((idx, RouteOutcome::NoRoute));
                    continue;
                };
                to.access.will_receive(&packet, &mut clock);
                if !to.deliver(raw_packet) {
                    issues.push((idx, RouteOutcome::NoRoute));
                }
            }
            return issues;
        }
        // Where the packets for one device in a row begin, and the last of them.
        // Packets of a connection (or to an unlimited device) are all decided alike.
        let mut run: Option<(usize, &PeerRouteHandle)> = None;
        let mut last: Option<Packet> = None;
        let mut last_to_unlimited = false;
        for (idx, range) in packets.iter().enumerate() {
            let Some(packet) = Packet::parse(&data[range.clone()]) else {
                if let Some((first, before)) = run.take() {
                    before.deliver_run(data, packets, first..idx, ring, &mut issues);
                }
                issues.push((idx, RouteOutcome::Malformed));
                continue;
            };
            let to = if let (Some(prev), Some((_, to))) = (&last, run)
                && (*prev == packet || (last_to_unlimited && prev.dst == packet.dst))
            {
                Some(to)
            } else {
                let to = if let (Some(prev), Some((_, to))) = (&last, run)
                    && packet.dst == prev.dst
                {
                    Some(to)
                } else {
                    table.lookup(packet.dst).map(|(_, to)| to)
                };
                if let Some(to) = to {
                    to.access.will_receive(&packet, &mut clock);
                    last_to_unlimited = to.access.is_unlimited();
                } else {
                    last_to_unlimited = false;
                    issues.push((idx, RouteOutcome::NoRoute));
                }
                to
            };
            if let Some((first, before)) = run
                && !to.is_some_and(|to| std::ptr::eq(to, before))
            {
                before.deliver_run(data, packets, first..idx, ring, &mut issues);
                run = None;
            }
            run = run.or_else(|| to.map(|to| (idx, to)));
            last = to.map(|_| packet);
        }
        if let Some((first, to)) = run {
            to.deliver_run(data, packets, first..packets.len(), ring, &mut issues);
        }
        issues
    }

    /// Deliver an inbound L3 packet from the gateway's egress TUN interface to
    /// the destination peer whose assigned virtual IP matches `meta.dst`.
    #[expect(clippy::unused_async, clippy::unused_async_trait_impl)]
    pub async fn deliver_from_egress(&self, raw_packet: impl Into<Bytes>) -> RouteOutcome {
        let raw_packet = raw_packet.into();
        let Some(packet) = Packet::parse(&raw_packet) else {
            return RouteOutcome::Malformed;
        };
        let table = self.table_snap.load_arc();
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

    /// Record that the peer at `assigned_ip` supports `FrameKind::IpGsoPacket`.
    #[expect(clippy::unused_async, clippy::unused_async_trait_impl)]
    pub async fn enable_peer_gso(&self, assigned_ip: Ipv4Addr) {
        let table = self.table_snap.load_arc();
        if let Some((_, handle)) = table.lookup(IpAddr::V4(assigned_ip))
            && !handle.vnet_gso.swap(true, Ordering::AcqRel)
        {
            self.gso_peers.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Whether at least one peer is connected and every connected peer
    /// supports `FrameKind::IpGsoPacket`.
    #[must_use]
    pub fn all_peers_support_gso(&self) -> bool {
        let total = self.total_peers.load(Ordering::Acquire);
        total > 0 && self.gso_peers.load(Ordering::Acquire) == total
    }

    /// Validate and forward a passthrough GSO super-packet from a peer.
    #[expect(clippy::unused_async, clippy::unused_async_trait_impl)]
    pub async fn route_gso_packet(
        &self,
        sender: SessionId,
        sender_ip: Ipv4Addr,
        hdr: [u8; 10],
        raw_packet: impl Into<Bytes>,
    ) -> RouteOutcome {
        let table = self.table_snap.load_arc();
        let egress = self.egress_snap.load_arc();
        self.route_gso_packet_in_table(&table, &egress, sender, sender_ip, hdr, raw_packet.into())
    }

    pub(crate) fn route_gso_packet_cached(
        &self,
        sender: SessionId,
        sender_ip: Ipv4Addr,
        hdr: [u8; 10],
        raw_packet: Bytes,
        table_cache: &mut TableCache,
        egress_cache: &mut EgressCache,
    ) -> RouteOutcome {
        let table = table_cache.get(&self.table_snap);
        let egress = egress_cache.get(&self.egress_snap);
        self.route_gso_packet_in_table(table, egress, sender, sender_ip, hdr, raw_packet)
    }

    fn route_gso_packet_in_table(
        &self,
        table: &RoutingTable<PeerRouteHandle>,
        egress: &[mpsc::Sender<L3Packets>],
        sender: SessionId,
        sender_ip: Ipv4Addr,
        hdr: [u8; 10],
        raw_packet: Bytes,
    ) -> RouteOutcome {
        let Some(packet) = Packet::parse(&raw_packet) else {
            return RouteOutcome::Malformed;
        };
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
            let msg = if to.vnet_gso.load(Ordering::Acquire) {
                L3Packets::Gso {
                    hdr,
                    data: raw_packet,
                }
            } else {
                // Only peers with VnetCaps receive GSO frames; if another peer
                // lacks GSO, drop rather than injecting an unsegmented frame.
                return RouteOutcome::NoRoute;
            };
            if to
                .sender_for(msg.packet(0).unwrap_or_default())
                .try_send(msg)
                .is_ok()
            {
                RouteOutcome::DeliveredToPeer(to.session_id)
            } else {
                RouteOutcome::NoRoute
            }
        } else if let Some(tx) = egress_for(egress, &raw_packet) {
            if tx
                .try_send(L3Packets::Gso {
                    hdr,
                    data: raw_packet,
                })
                .is_ok()
            {
                RouteOutcome::DeliveredToEgress
            } else {
                RouteOutcome::NoRoute
            }
        } else {
            RouteOutcome::NoRoute
        }
    }

    /// Deliver unsegmented GSO super-packets from the gateway's egress TUN to
    /// peers that advertised `VnetCaps`.
    #[expect(clippy::unused_async)]
    pub async fn deliver_gso_from_egress(
        &self,
        data: &[u8],
        gso_packets: &[([u8; 10], Range<usize>)],
    ) {
        let table = self.table_snap.load_arc();
        FALLBACK_RING.with(|cell| {
            let mut ring = cell.borrow_mut();
            Self::deliver_gso_from_egress_in_table(&table, data, gso_packets, &mut ring);
        });
    }

    pub(crate) fn deliver_gso_from_egress_cached(
        &self,
        data: &[u8],
        gso_packets: &[([u8; 10], Range<usize>)],
        ring: &mut BufferRing,
        table_cache: &mut TableCache,
    ) {
        let table = table_cache.get(&self.table_snap);
        Self::deliver_gso_from_egress_in_table(table, data, gso_packets, ring);
    }

    fn deliver_gso_from_egress_in_table(
        table: &RoutingTable<PeerRouteHandle>,
        data: &[u8],
        gso_packets: &[([u8; 10], Range<usize>)],
        ring: &mut BufferRing,
    ) {
        let mut clock = Clock::default();
        for (hdr, range) in gso_packets {
            let slice = &data[range.clone()];
            let Some(packet) = Packet::parse(slice) else {
                continue;
            };
            let Some((_, to)) = table.lookup(packet.dst) else {
                continue;
            };
            if !to.vnet_gso.load(Ordering::Acquire) {
                continue;
            }
            to.access.will_receive(&packet, &mut clock);
            let total = 4 + FRAME_HEADER_LEN + 10 + slice.len() + pqpn_crypto::TAG_LEN;
            let mut buf = ring.take(total);
            buf.resize(4 + FRAME_HEADER_LEN, 0);
            buf.extend_from_slice(hdr);
            buf.extend_from_slice(slice);
            buf.resize(total, 0);
            let framed = buf.split();
            ring.put(buf);
            let _ = to.sender_for(slice).try_send(L3Packets::GsoFramed(framed));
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

    fn drain_packets(rx: &mut mpsc::Receiver<L3Packets>) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Ok(item) = rx.try_recv() {
            out.extend(item.iter().map(<[u8]>::to_vec));
        }
        out
    }

    #[tokio::test]
    async fn a_batch_from_egress_reaches_each_device_in_order() {
        let r = router();
        let outside = Ipv4Addr::new(192, 0, 2, 9);
        let (tx_a, mut rx_a) = mpsc::channel(64);
        let (tx_b, mut rx_b) = mpsc::channel(1);
        let a = r.register_peer(sid(1), pid(1), tx_a).await.expect("a");
        let b = r.register_peer(sid(2), pid(2), tx_b).await.expect("b");
        let mut data = Vec::new();
        let mut places = Vec::new();
        let mut add = |packet: &[u8]| {
            places.push(data.len()..data.len() + packet.len());
            data.extend_from_slice(packet);
        };
        let nobody = Ipv4Addr::new(10, 100, 9, 9);
        // Two separate runs to `b`: capacity 1 takes the first run and drops the second.
        let to = [a, a, nobody, nobody, a, b, b, a, b, a];
        for (port, dst) in (1..).zip(to) {
            add(&tcp4(outside, dst, port));
        }
        add(b"junk");
        for port in 90..99 {
            add(&tcp4(outside, a, port));
        }
        let mut issues = r.deliver_batch_from_egress(&data, &places).await;
        issues.sort_by_key(|(idx, _)| *idx);
        let expected = [
            (2, RouteOutcome::NoRoute),
            (3, RouteOutcome::NoRoute),
            (8, RouteOutcome::NoRoute), // the queue is full
            (10, RouteOutcome::Malformed),
        ];
        assert_eq!(issues, expected);
        let got_a = drain_packets(&mut rx_a);
        let want_a: Vec<Vec<u8>> = [0, 1, 4, 7, 9]
            .into_iter()
            .chain(11..places.len())
            .map(|idx| data[places[idx].clone()].to_vec())
            .collect();
        assert_eq!(got_a, want_a);
        let got_b = drain_packets(&mut rx_b);
        let want_b: Vec<Vec<u8>> = [5, 6]
            .into_iter()
            .map(|idx| data[places[idx].clone()].to_vec())
            .collect();
        assert_eq!(got_b, want_b);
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
        let received = drain_packets(&mut a_rx);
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

    #[tokio::test]
    async fn set_egress_queues_spreads_flows_across_queues() {
        let r = router();
        let (a_tx, _a_rx) = mpsc::channel(8);
        let a = r.register_peer(sid(1), pid(1), a_tx).await.unwrap();
        let mut txs = Vec::new();
        let mut rxs = Vec::new();
        for _ in 0..4 {
            let (tx, rx) = mpsc::channel(64);
            txs.push(tx);
            rxs.push(rx);
        }
        r.set_egress_queues(txs).await;

        let outside = Ipv4Addr::new(198, 51, 100, 10);
        for sport in 40_000..40_032u16 {
            let pkt = tcp4(a, outside, sport);
            assert_eq!(
                r.route_packet(sid(1), a, pkt).await,
                RouteOutcome::DeliveredToEgress
            );
        }

        let mut hit_queues = 0usize;
        for rx in &mut rxs {
            if rx.try_recv().is_ok() {
                hit_queues += 1;
            }
        }
        assert!(
            hit_queues >= 2,
            "expected flows to spread across queues, hit {hit_queues}"
        );

        // Same flow must consistently land on the same queue.
        for rx in &mut rxs {
            while rx.try_recv().is_ok() {}
        }
        for _ in 0..8 {
            assert_eq!(
                r.route_packet(sid(1), a, tcp4(a, outside, 55_555)).await,
                RouteOutcome::DeliveredToEgress
            );
        }
        let non_empty: Vec<usize> = rxs
            .iter_mut()
            .enumerate()
            .filter_map(|(i, rx)| {
                let mut count = 0;
                while rx.try_recv().is_ok() {
                    count += 1;
                }
                (count > 0).then_some((i, count))
            })
            .map(|(i, count)| {
                assert_eq!(count, 8);
                i
            })
            .collect();
        assert_eq!(non_empty.len(), 1);
    }

    #[tokio::test]
    async fn table_cache_observes_route_updates() {
        let r = router();
        let mut cache = r.table_cache();
        let mut egress_cache = r.egress_cache();

        let (a_tx, _a_rx) = mpsc::channel(8);
        let a = r.register_peer(sid(1), pid(1), a_tx).await.unwrap();
        let b_ip = Ipv4Addr::new(10, 100, 0, 99);
        assert_eq!(
            r.route_packet_cached(
                sid(1),
                a,
                Bytes::from(tcp4(a, b_ip, 4000)),
                &mut cache,
                &mut egress_cache
            ),
            RouteOutcome::NoRoute
        );

        let (b_tx, mut b_rx) = mpsc::channel(8);
        let b = r.register_peer(sid(2), pid(2), b_tx).await.unwrap();
        assert_eq!(
            r.route_packet_cached(
                sid(1),
                a,
                Bytes::from(tcp4(a, b, 4000)),
                &mut cache,
                &mut egress_cache
            ),
            RouteOutcome::DeliveredToPeer(sid(2))
        );
        assert!(b_rx.try_recv().is_ok());

        r.unregister_peer(b).await;
        assert_eq!(
            r.route_packet_cached(
                sid(1),
                a,
                Bytes::from(tcp4(a, b, 4000)),
                &mut cache,
                &mut egress_cache
            ),
            RouteOutcome::NoRoute
        );
    }
}
