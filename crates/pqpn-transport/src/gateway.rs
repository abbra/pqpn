//! Scalable HTTPS/2 PQPN VPN gateway with a sharded session table and ML-DSA
//! peer allowlist.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use http::{Method, Response, StatusCode};
use pqpn_crypto::{ClientCertVerifier, IdentityKeyPair, KemKeyPair, PeerId};
use pqpn_proto::{
    ClientFinish, ClientHello, DEFAULT_MTU, DestinationAcl, DirectControl, DirectRevokeReason,
    FRAME_HEADER_LEN, FrameHeader, FrameKind, IpNet, MAX_FRAME_PAYLOAD, OpenFailure,
    PeerAuthorizer, PlainFrame, RouteConfig, Session, SessionId, unpack_ip_batch,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::sync::{Mutex, RwLock, Semaphore, mpsc};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::access::{AccessRules, Identity, Traffic};
use crate::blocklist::BlockList;
use crate::browser_proxy::{self, BrowserProxyConfig, BrowserProxyState, PROXY_STATUS_PATH};
use crate::buffers::BufferRing;
use crate::dataplane::{PacketBatch, PacketDevice};
use crate::direct::{DirectBrokerConfig, DirectPathBroker};
use crate::error::{Error, Result};
use crate::file_drop::{FileDropConfig, FileDropRegistry};
use crate::flow::Packet;
use crate::framing::{H2FrameReader, H2FrameWriter};
use crate::join::{self, JOIN_PATH, JoinAuthority};
use crate::kuipa_relay::{KUIPA_RELAY_PREFIX, KuipaRelay, KuipaRelayConfig, UnlockedPrincipals};
use crate::mgmt::{
    Admin, MGMT_TARGET, Member, MgmtConfig, MgmtContext, MgmtStreamParams, Observer, Peer,
    spawn_mgmt_stream,
};
use crate::proxy_protocol;
use crate::router::{
    EgressCache, IpPool, L3Packets, L3Router, PeerPolicy, RegisterError, RouteOutcome, TableCache,
};
use crate::screenshare::{ScreenshareConfig, ScreenshareRegistry, SpliceEndpoint};
use crate::tunnel::TUNNEL_PATH;
use crate::worker::WorkerPool;
use crate::ws::WS_TUNNEL_PATH;

/// Number of independent shards in [`SessionTable`] to avoid global lock contention.
const SESSION_SHARDS: usize = 16;

/// Maximum number of queued frames coalesced into a single HTTP/2 write.
const WRITE_BATCH: usize = 32;

/// No more frames are added to a write of this size. Larger ones are not faster, and
/// their buffers would take a lot of memory.
const WRITE_BYTES: usize = 200_000;

/// A connection that had nothing to send for this long frees its buffers.
const BUFFERS_IDLE: Duration = Duration::from_secs(1);

/// Outgoing tunnel frame queued for HTTP/2 transmission.
pub(crate) enum OutFrame {
    /// Control or TCP stream wire frame without an HTTP/2 length prefix.
    Wire(Vec<u8>),
    /// L3 data frame already prefixed with its 4-byte big-endian HTTP/2 length.
    Preframed(Bytes),
}

impl OutFrame {
    fn len(&self) -> usize {
        match self {
            Self::Wire(v) => v.len(),
            Self::Preframed(b) => b.len().saturating_sub(4),
        }
    }
}

impl From<Vec<u8>> for OutFrame {
    fn from(wire: Vec<u8>) -> Self {
        Self::Wire(wire)
    }
}

/// DNS stub queries being answered at once, across all clients; excess queries
/// are dropped (clients retry).
const DNS_STUB_MAX_INFLIGHT: usize = 256;

use crate::tunnel::{IP_BATCH_BYTES, IP_BATCH_MAX};

/// Maximum concurrent TCP connections accepted by [`Gateway::serve_listener`].
const MAX_CONNECTIONS: usize = 1024;

/// Deadline for the TLS and HTTP/2 handshakes of a new connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Deadline for the PQPN handshake once an HTTP/2 tunnel stream is open.
const PQ_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum time an HTTP/2 connection may sit with no open stream before it
/// is closed, so idle pre-auth connections cannot pin connection slots.
/// Default for [`GatewayConfig::dead_peer_timeout`].
pub const DEFAULT_DEAD_PEER_TIMEOUT: Duration = Duration::from_secs(90);
const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);

/// Stream bookkeeping for one HTTP/2 connection, used to decide when it is idle.
struct ConnActivity {
    idle_timeout: Duration,
    live: AtomicUsize,
    /// When the stream count last changed.
    last_change: std::sync::Mutex<Instant>,
}

impl ConnActivity {
    fn new(idle_timeout: Duration) -> Arc<Self> {
        Arc::new(Self {
            idle_timeout,
            live: AtomicUsize::new(0),
            last_change: std::sync::Mutex::new(Instant::now()),
        })
    }

    fn touch(&self) {
        *self
            .last_change
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
    }

    /// Time left before the connection counts as idle; `None` while streams are live.
    fn idle_remaining(&self) -> Option<Duration> {
        if self.live.load(Ordering::Acquire) != 0 {
            return None;
        }
        let last = *self
            .last_change
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Some(self.idle_timeout.saturating_sub(last.elapsed()))
    }
}

/// Counts a connection's live streams; the idle clock restarts on every change.
struct StreamGuard(Arc<ConnActivity>);

impl StreamGuard {
    fn new(activity: &Arc<ConnActivity>) -> Self {
        activity.live.fetch_add(1, Ordering::AcqRel);
        activity.touch();
        Self(Arc::clone(activity))
    }
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.0.live.fetch_sub(1, Ordering::AcqRel);
        self.0.touch();
    }
}

/// Maximum concurrent HTTP/2 streams per connection.
const MAX_H2_STREAMS: u32 = 32;

/// Maximum concurrent (or pending) proxied TCP streams per session.
const MAX_TCP_STREAMS_PER_SESSION: usize = 256;

/// Deadline for resolving and connecting an outbound `TcpOpen` target.
const OUTBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) type StreamMap = Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>;
pub(crate) type SharedServerSession =
    Arc<RwLock<Session<pqpn_proto::Server, pqpn_proto::Established>>>;

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Send a sealed `Keepalive` every `every`; a live client answers with one,
/// which resets the gateway's dead-peer deadline.
fn spawn_keepalive_probes(
    session: SharedServerSession,
    out_tx: mpsc::Sender<OutFrame>,
    every: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        tick.tick().await;
        loop {
            tick.tick().await;
            let wire = {
                let guard = session.read().await;
                guard
                    .seal_frame(&PlainFrame {
                        kind: FrameKind::Keepalive,
                        stream_id: 0,
                        payload: Vec::new(),
                    })
                    .and_then(|m| m.to_bytes())
            };
            match wire {
                Ok(w) => {
                    if out_tx.send(OutFrame::Wire(w)).await.is_err() {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    })
}

/// What a session needs to tell its peer about the services shared with it.
struct SharesPush {
    peer_id: PeerId,
    see_all: bool,
    shares: Arc<crate::shares::ShareRegistry>,
    sessions: Arc<SessionTable>,
    peer_labels: Arc<std::sync::RwLock<HashMap<PeerId, String>>>,
    session: SharedServerSession,
    out_tx: mpsc::Sender<OutFrame>,
    /// Notified by the connection's writer after each write.
    wrote: Arc<tokio::sync::Notify>,
}

impl SharesPush {
    /// Send the list now, then again after it changed. A new list waits for the next
    /// frame sent to the peer anyway and follows it, so an idle device is not woken up;
    /// keepalives bound the wait.
    async fn run(self) {
        let mut changes = self.shares.subscribe();
        let mut sent = None;
        loop {
            let rows = crate::mgmt::visible_shares(
                self.peer_id,
                self.see_all,
                &self.shares,
                &self.sessions,
                &self.peer_labels,
            )
            .await;
            if sent.as_ref() != Some(&rows) {
                let wire = {
                    let guard = self.session.read().await;
                    guard.seal_frame_wire(&PlainFrame {
                        kind: FrameKind::Shares,
                        stream_id: 0,
                        payload: crate::mgmt::shares_json(&rows, MAX_FRAME_PAYLOAD).into_bytes(),
                    })
                };
                let Ok(wire) = wire else { return };
                if self.out_tx.send(OutFrame::Wire(wire)).await.is_err() {
                    return;
                }
                sent = Some(rows);
            }
            if changes.changed().await.is_err() {
                return;
            }
            self.wrote.notified().await;
            // The list is read after the wait, so changes up to here are in it.
            changes.mark_unchanged();
        }
    }
}

/// Maximum concurrent screenshare control + splice streams per tunnel session.
const MAX_SCREENSHARE_STREAMS_PER_SESSION: usize = 16;

struct TunnelSessionInit {
    session_id: SessionId,
    peer_id: PeerId,
    client_ip: IpAddr,
    assigned_ip: Ipv4Addr,
    assigned_ipv6: Option<std::net::Ipv6Addr>,
    connected_at: Instant,
    kick: Arc<tokio::sync::Notify>,
    counters: Arc<SessionCounters>,
    counter_shard: usize,
    tcp_budget: Arc<AtomicUsize>,
    unlocked_seals: Vec<[u8; 16]>,
    l3_tx: mpsc::Sender<L3Packets>,
    l3_rx: mpsc::Receiver<L3Packets>,
}

/// Per-stream runtime context for an authenticated gateway tunnel session.
struct TunnelSessionCtx {
    session_id: SessionId,
    peer_id: PeerId,
    /// Where the connection came from, or the proxy it came through.
    client_ip: IpAddr,
    assigned_ip: Ipv4Addr,
    assigned_ipv6: Option<std::net::Ipv6Addr>,
    connected_at: Instant,
    kick: Arc<tokio::sync::Notify>,
    counters: Arc<SessionCounters>,
    counter_shard: usize,
    table_cache: TableCache,
    egress_cache: EgressCache,
    /// The primary session, on a data shard. Its address and limits apply here.
    shard_of: Option<SessionId>,
    l3_tx: mpsc::Sender<L3Packets>,
    session: SharedServerSession,
    out_tx: mpsc::Sender<OutFrame>,
    tcp_streams: StreamMap,
    tcp_budget: Arc<AtomicUsize>,
    screenshare_budget: Arc<AtomicUsize>,
    unlocked_seals: Vec<[u8; 16]>,
    /// Pushes the share list; none on a data shard.
    shares_push: Option<AbortOnDrop>,
}

impl TunnelSessionCtx {
    /// The session that holds the address and the limits.
    fn sender(&self) -> SessionId {
        self.shard_of.unwrap_or(self.session_id)
    }
}

/// Peer authorization policy for the gateway.
#[derive(Debug, Clone)]
pub enum PeerAllowlist {
    /// Only peers whose ML-DSA [`PeerId`] is in this static set may connect.
    AllowSet(HashSet<PeerId>),
    /// Live-reloadable peer allowlist updated in-place via [`Gateway::reload_peers`].
    Dynamic(Arc<std::sync::RwLock<HashSet<PeerId>>>),
    /// Allow any cryptographically valid ML-DSA peer (intended for lab/dev use).
    AllowAny,
}

impl PeerAuthorizer for PeerAllowlist {
    fn is_authorized(&self, peer_id: PeerId) -> bool {
        match self {
            Self::AllowSet(set) => set.contains(&peer_id),
            Self::Dynamic(lock) => lock.read().is_ok_and(|set| set.contains(&peer_id)),
            Self::AllowAny => true,
        }
    }
}

/// X.509 client certificate authorization policy (e.g. `FreeIPA` ML-DSA-65 CA).
#[derive(Debug, Clone)]
pub struct ClientCertPolicy {
    /// PEM bundle of trusted CA certificates (e.g. `/etc/ipa/ca.crt`).
    pub ca_pem: Vec<u8>,
    /// Optional DNS SAN / CN suffix filters (e.g. `[".ipa.test"]`). When empty,
    /// any valid non-expired leaf certificate signed by `ca_pem` is accepted.
    pub allowed_san_suffixes: Vec<String>,
    /// When `kuipa` fresh-unlock is required, also assert that the unlocked
    /// Kerberos principal matches the verified certificate's SAN/CN.
    pub require_kuipa_match: bool,
    /// PEM or DER CRL issued by the CA, re-read when its mtime changes. When
    /// set, a certificate is refused if it is listed, or if the CRL is missing,
    /// unreadable at startup, expired, or from another issuer (fail closed).
    pub crl_file: Option<std::path::PathBuf>,
}

#[repr(align(64))]
#[derive(Debug, Default)]
struct SessionRxCounters {
    rx_bytes: AtomicU64,
    rx_packets: AtomicU64,
}

#[repr(align(64))]
#[derive(Debug, Default)]
struct SessionTxCounters {
    tx_bytes: AtomicU64,
    tx_packets: AtomicU64,
}

/// Lock-free per-session traffic and rekey counters, with RX and TX on
/// separate cache lines so concurrent reader and writer tasks do not contend.
#[derive(Debug, Default)]
pub(crate) struct SessionCounters {
    rx: SessionRxCounters,
    tx: SessionTxCounters,
    pub(crate) rekeys: AtomicU64,
}

impl SessionCounters {
    #[inline]
    pub(crate) fn add_rx(&self, packets: u64, bytes: u64) {
        if packets > 0 {
            self.rx.rx_packets.fetch_add(packets, Ordering::Relaxed);
        }
        self.rx.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn add_tx(&self, packets: u64, bytes: u64) {
        if packets > 0 {
            self.tx.tx_packets.fetch_add(packets, Ordering::Relaxed);
        }
        self.tx.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub(crate) fn rx_bytes(&self) -> u64 {
        self.rx.rx_bytes.load(Ordering::Relaxed)
    }

    pub(crate) fn tx_bytes(&self) -> u64 {
        self.tx.tx_bytes.load(Ordering::Relaxed)
    }

    pub(crate) fn rx_packets(&self) -> u64 {
        self.rx.rx_packets.load(Ordering::Relaxed)
    }

    pub(crate) fn tx_packets(&self) -> u64 {
        self.tx.tx_packets.load(Ordering::Relaxed)
    }
}

const COUNTER_SHARDS: usize = 16;

#[repr(align(64))]
#[derive(Debug, Default)]
pub(crate) struct CounterShard {
    pub(crate) rx_bytes: AtomicU64,
    pub(crate) tx_bytes: AtomicU64,
    pub(crate) rx_packets: AtomicU64,
    pub(crate) tx_packets: AtomicU64,
    pub(crate) dropped_packets: AtomicU64,
}

/// Lock-free gateway-wide traffic, handshake, and drop counters.
#[derive(Debug, Default)]
pub(crate) struct GatewayCounters {
    shards: [CounterShard; COUNTER_SHARDS],
    next_shard: AtomicUsize,
    pub(crate) handshakes_ok: AtomicU64,
    pub(crate) handshakes_failed: AtomicU64,
    pub(crate) rekeys: AtomicU64,
}

impl GatewayCounters {
    pub(crate) fn alloc_shard(&self) -> usize {
        self.next_shard.fetch_add(1, Ordering::Relaxed) % COUNTER_SHARDS
    }

    #[inline]
    pub(crate) fn shard(&self, idx: usize) -> &CounterShard {
        &self.shards[idx % COUNTER_SHARDS]
    }

    pub(crate) fn rx_bytes(&self) -> u64 {
        self.shards
            .iter()
            .map(|s| s.rx_bytes.load(Ordering::Relaxed))
            .sum()
    }

    pub(crate) fn tx_bytes(&self) -> u64 {
        self.shards
            .iter()
            .map(|s| s.tx_bytes.load(Ordering::Relaxed))
            .sum()
    }

    pub(crate) fn rx_packets(&self) -> u64 {
        self.shards
            .iter()
            .map(|s| s.rx_packets.load(Ordering::Relaxed))
            .sum()
    }

    pub(crate) fn tx_packets(&self) -> u64 {
        self.shards
            .iter()
            .map(|s| s.tx_packets.load(Ordering::Relaxed))
            .sum()
    }

    pub(crate) fn dropped_packets(&self) -> u64 {
        self.shards
            .iter()
            .map(|s| s.dropped_packets.load(Ordering::Relaxed))
            .sum()
    }
}

/// Metadata tracked per active session in the sharded [`SessionTable`].
#[derive(Debug, Clone)]
pub struct SessionInfo {
    /// Authenticated client [`PeerId`].
    pub peer_id: PeerId,
    /// Current key epoch.
    pub epoch: u32,
    /// Assigned virtual IPv4 address.
    pub assigned_ipv4: Ipv4Addr,
    /// Derived virtual IPv6 address, if IPv6 is enabled.
    pub assigned_ipv6: Option<std::net::Ipv6Addr>,
    /// Timestamp when the session completed handshake.
    pub connected_at: Instant,
    pub(crate) kick: Arc<tokio::sync::Notify>,
    pub(crate) counters: Arc<SessionCounters>,
    pub(crate) tcp_budget: Arc<AtomicUsize>,
}

/// Sharded concurrent table of active VPN sessions keyed by [`SessionId`].
pub struct SessionTable {
    shards: Vec<RwLock<HashMap<SessionId, SessionInfo>>>,
}

impl SessionTable {
    /// Create an empty sharded session table.
    #[must_use]
    pub fn new() -> Self {
        let mut shards = Vec::with_capacity(SESSION_SHARDS);
        for _ in 0..SESSION_SHARDS {
            shards.push(RwLock::new(HashMap::new()));
        }
        Self { shards }
    }

    fn shard_for(&self, id: SessionId) -> &RwLock<HashMap<SessionId, SessionInfo>> {
        let idx = usize::from(id.as_bytes()[0]) % self.shards.len();
        &self.shards[idx]
    }

    /// Insert or update an active session entry.
    pub async fn insert(&self, id: SessionId, info: SessionInfo) {
        let mut shard = self.shard_for(id).write().await;
        shard.insert(id, info);
    }

    /// Remove a session entry when it disconnects.
    pub async fn remove(&self, id: SessionId) {
        let mut shard = self.shard_for(id).write().await;
        let _ = shard.remove(&id);
    }

    /// Count active sessions across all shards.
    pub async fn len(&self) -> usize {
        let mut total = 0;
        for shard in &self.shards {
            total += shard.read().await.len();
        }
        total
    }

    /// Returns `true` if no sessions are currently active.
    pub async fn is_empty(&self) -> bool {
        self.len().await == 0
    }

    /// Snapshot all active sessions for observability.
    pub async fn snapshot(&self) -> Vec<(SessionId, SessionInfo)> {
        let mut out = Vec::new();
        for shard in &self.shards {
            let guard = shard.read().await;
            for (sid, info) in guard.iter() {
                out.push((*sid, info.clone()));
            }
        }
        out
    }

    /// Signal a specific session to disconnect.
    pub async fn kick_session(&self, id: SessionId) -> bool {
        let guard = self.shard_for(id).read().await;
        if let Some(info) = guard.get(&id) {
            info.kick.notify_waiters();
            true
        } else {
            false
        }
    }

    /// Signal all sessions belonging to `peer_id` to disconnect.
    pub async fn kick_peer(&self, peer_id: PeerId) -> usize {
        let mut count = 0;
        for shard in &self.shards {
            let guard = shard.read().await;
            for info in guard.values() {
                if info.peer_id == peer_id {
                    info.kick.notify_waiters();
                    count += 1;
                }
            }
        }
        count
    }
}

impl Default for SessionTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Routing and access-control configuration for [`Gateway`].
#[derive(Debug, Clone)]
pub struct GatewayConfig {
    /// Virtual IPv4 subnet allocated to connected peers (default `10.100.0.0/16`).
    pub subnet: IpNet,
    /// Optional IPv6 prefix (length <= 96). Each peer also gets the address
    /// whose low 32 bits are its IPv4 address (tunnel mode only; it adds
    /// no pool of its own). Include it in `pushed_routes` to route it.
    pub ipv6_subnet: Option<IpNet>,
    /// CIDR routes advertised to clients via [`FrameKind::RouteConfig`].
    pub pushed_routes: Vec<IpNet>,
    /// DNS servers advertised to clients.
    pub dns_servers: Vec<IpAddr>,
    /// Tunnel MTU advertised to clients.
    pub mtu: u16,
    /// Destination ACL enforced on both L3 `IpPacket` and L4 `TcpOpen` traffic.
    pub acl: DestinationAcl,
    /// Optional pre-authentication `kuipa` recovery relay configuration.
    pub kuipa_relay: Option<KuipaRelayConfig>,
    /// Redeems one-time invites at `POST /pqpn/v1/join`; `None` disables the route.
    pub join: Option<Arc<dyn JoinAuthority>>,
    /// Directory shared with other gateways serving the same `subnet`, so
    /// they never hand out the same virtual IP.
    pub shared_pool_dir: Option<std::path::PathBuf>,
    /// Optional X.509 client certificate policy for zero-restart CA-based
    /// authorization (e.g. `FreeIPA` ML-DSA-65 host/user certificates).
    pub client_cert: Option<ClientCertPolicy>,
    /// Optional per-peer routed subnets (site-to-site / legacy subnet gateway
    /// mode): packets sourced from these CIDRs are accepted from the peer and
    /// return traffic for them is routed back to that peer.
    pub peer_routes: HashMap<PeerId, Vec<IpNet>>,
    /// Optional per-peer destination limits and pinned virtual IPs.
    pub peer_policies: HashMap<PeerId, PeerPolicy>,
    /// The group rules of `[access]`.
    pub access: AccessRules,
    /// Expect a `HAProxy` PROXY protocol v1/v2 header on every accepted TCP
    /// connection and use its address as the client address (rate limiting).
    /// Enable only when the listener is reachable solely through the proxy.
    pub proxy_protocol: bool,
    /// With `proxy_protocol`, read the header only from these sources; any
    /// other source is served as a direct client, so it cannot spoof an
    /// address. Empty means every source is expected to send one.
    pub proxy_protocol_from: Vec<IpNet>,
    /// Trust the last `X-Forwarded-For` address as the client address on
    /// connections from these sources (a TLS-terminating proxy that sets the
    /// header itself, overwriting any client-supplied value). Unix-socket
    /// connections are always trusted. Used for logs and the kuipa limiter.
    pub forwarded_from: Vec<IpNet>,
    /// Close a tunnel (freeing its virtual IP and routes) when the client has
    /// sent nothing, not even an answer to the gateway's keepalive probes, for
    /// this long.
    pub dead_peer_timeout: Duration,
    /// Optional authenticated HTTPS/2 `CONNECT` proxy configuration for the
    /// self-contained browser extension.
    pub browser_proxy: Option<BrowserProxyConfig>,
    /// Access control for the in-band `pqpn-mgmt/v1` management & observability
    /// protocol (`@pqpn-mgmt`).
    pub mgmt: MgmtConfig,
    /// File persisting device last-seen times across restarts (in-memory only
    /// when unset).
    pub directory_file: Option<std::path::PathBuf>,
    /// File persisting suspended devices across restarts (suspensions last only
    /// until the gateway restarts when unset).
    pub suspended_file: Option<std::path::PathBuf>,
    /// File keeping revoked devices. Without it no device can be revoked, as a
    /// restart would undo that.
    pub revoked_file: Option<std::path::PathBuf>,
    /// File keeping the administrative event log across restarts.
    pub events_file: Option<std::path::PathBuf>,
    /// How many administrative events to keep (newest win); 0 means 1000.
    pub events_keep: usize,
    /// Private DNS suffix and service aliases resolved on the gateway.
    pub names: crate::directory::NameConfig,
    /// DNS stub for device-wide clients (see [`crate::DnsConfig`]).
    pub dns: crate::dns::DnsConfig,
    /// Interactive remote graphics (`pqpn screenshare`) policy and limits.
    pub screenshare: ScreenshareConfig,
    /// Standalone peer-to-peer file drop (`pqpn send` / `pqpn receive`) policy and limits.
    pub file_drop: FileDropConfig,
    /// Direct peer-to-peer path broker configuration (`pqpn-direct/v1`, off by default).
    pub direct_paths: DirectBrokerConfig,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        let subnet = IpPool::default_subnet();
        Self {
            subnet,
            ipv6_subnet: None,
            pushed_routes: vec![subnet],
            dns_servers: Vec::new(),
            mtu: DEFAULT_MTU,
            acl: DestinationAcl::default_secure(),
            kuipa_relay: None,
            join: None,
            shared_pool_dir: None,
            client_cert: None,
            peer_routes: HashMap::new(),
            peer_policies: HashMap::new(),
            access: AccessRules::default(),
            proxy_protocol: false,
            proxy_protocol_from: Vec::new(),
            forwarded_from: Vec::new(),
            dead_peer_timeout: DEFAULT_DEAD_PEER_TIMEOUT,
            browser_proxy: None,
            mgmt: MgmtConfig::default(),
            directory_file: None,
            suspended_file: None,
            revoked_file: None,
            events_file: None,
            events_keep: 0,
            names: crate::directory::NameConfig::default(),
            dns: crate::dns::DnsConfig::default(),
            screenshare: ScreenshareConfig::default(),
            file_drop: FileDropConfig::default(),
            direct_paths: DirectBrokerConfig::default(),
        }
    }
}

struct ActiveClientCertPolicy {
    verifier: ClientCertVerifier,
    allowed_san_suffixes: Vec<String>,
    require_kuipa_match: bool,
    crl_file: Option<std::path::PathBuf>,
    crl_mtime: std::sync::Mutex<Option<std::time::SystemTime>>,
}

impl ActiveClientCertPolicy {
    /// Load the CRL if the file changed since the last load. Returns an error
    /// string on a read or parse failure (the previous CRL stays in force).
    fn reload_crl(&self) -> std::result::Result<bool, String> {
        let Some(path) = &self.crl_file else {
            return Ok(false);
        };
        let mtime = std::fs::metadata(path)
            .and_then(|m| m.modified())
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let mut last = self
            .crl_mtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *last == Some(mtime) {
            return Ok(false);
        }
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        self.verifier
            .set_crl(&bytes)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        *last = Some(mtime);
        Ok(true)
    }
}

/// Live primary session senders used to push gateway-initiated [`DirectControl`] frames.
///
/// Holds weak senders so this registry can never keep a session's frame writer
/// alive after the session loop exits.
type DirectSenderMap =
    std::sync::RwLock<HashMap<SessionId, (SharedServerSession, mpsc::WeakSender<OutFrame>)>>;

/// Scalable HTTPS/2 post-quantum VPN gateway.
pub struct Gateway {
    identity: Arc<IdentityKeyPair>,
    kem: Arc<KemKeyPair>,
    allowlist: Arc<PeerAllowlist>,
    sessions: Arc<SessionTable>,
    router: Arc<L3Router>,
    pushed_routes: Vec<IpNet>,
    dns_servers: Vec<IpAddr>,
    dns_domains: Vec<String>,
    mtu: u16,
    kuipa_relay: Option<Arc<KuipaRelay>>,
    join: Option<Arc<dyn JoinAuthority>>,
    client_cert: Option<Arc<ActiveClientCertPolicy>>,
    peer_routes: Arc<std::sync::RwLock<HashMap<PeerId, Vec<IpNet>>>>,
    peer_labels: Arc<std::sync::RwLock<HashMap<PeerId, String>>>,
    peer_owners: Arc<std::sync::RwLock<HashMap<PeerId, String>>>,
    directory: Arc<crate::directory::DeviceDirectory>,
    dns: Arc<crate::dns::DnsResolver>,
    dns_slots: Arc<tokio::sync::Semaphore>,
    proxy_protocol: bool,
    proxy_protocol_from: Vec<IpNet>,
    forwarded_from: Vec<IpNet>,
    dead_peer_timeout: Duration,
    /// Bumped on every allowlist reload so live sessions re-check admission.
    peers_generation: tokio::sync::watch::Sender<u64>,
    /// Peers whose `principal=` binding arrived by reload on a gateway that
    /// has no kuipa relay to verify it; they are refused (fail closed).
    unverifiable_peers: Arc<std::sync::RwLock<HashSet<PeerId>>>,
    suspended: Arc<BlockList>,
    revoked: Arc<BlockList>,
    shares: Arc<crate::shares::ShareRegistry>,
    screenshare: Arc<ScreenshareRegistry>,
    file_drop: Arc<FileDropRegistry>,
    direct: Arc<DirectPathBroker>,
    direct_senders: Arc<DirectSenderMap>,
    events: Arc<crate::events::EventLog>,
    /// `notAfter` of the gateway's TLS certificate (Unix seconds); 0 if unknown.
    tls_not_after: Arc<AtomicU64>,
    browser_proxy: Option<Arc<BrowserProxyState>>,
    mgmt: MgmtConfig,
    tls_cert_resolver: std::sync::RwLock<Option<Arc<crate::tls::DynamicServerCertResolver>>>,
    join_ca_pem: std::sync::RwLock<Option<Vec<u8>>>,
    counters: Arc<GatewayCounters>,
    started_at: Instant,
}

struct ConnectionAuthorizer<'a> {
    allowlist: &'a PeerAllowlist,
    unverifiable: &'a std::sync::RwLock<HashSet<PeerId>>,
    suspended: &'a BlockList,
    revoked: &'a BlockList,
    router: &'a L3Router,
    kuipa_relay: Option<&'a KuipaRelay>,
    client_cert: Option<&'a ActiveClientCertPolicy>,
    unlocked: &'a UnlockedPrincipals,
    /// Who was admitted, unless by the allowlist.
    identity: std::cell::RefCell<Option<Identity>>,
}

impl PeerAuthorizer for ConnectionAuthorizer<'_> {
    fn is_authorized(&self, peer_id: PeerId) -> bool {
        if self.revoked.contains(peer_id)
            || self.suspended.contains(peer_id)
            || self.router.peer_expired(peer_id)
            || !self.allowlist_admits(peer_id)
        {
            return false;
        }
        if let Some(relay) = self.kuipa_relay
            && !relay.check_fresh_unlock(peer_id, self.unlocked)
        {
            tracing::warn!(
                %peer_id,
                "rejected peer: fresh kuipa seal unlock required on this connection"
            );
            return false;
        }
        true
    }

    fn authorize_hello(&self, hello: &ClientHello, peer_id: PeerId) -> bool {
        if self.revoked.contains(peer_id) {
            tracing::warn!(%peer_id, "rejected revoked peer");
            return false;
        }
        if self.suspended.contains(peer_id) {
            tracing::warn!(%peer_id, "rejected suspended peer");
            return false;
        }
        if self.router.peer_expired(peer_id) {
            tracing::warn!(%peer_id, "rejected peer: time-limited access has ended");
            return false;
        }
        // 1. Static or live-reloaded PeerId allowlist (with optional kuipa
        //    principal fresh-unlock binding).
        if self.allowlist_admits(peer_id) {
            if let Some(relay) = self.kuipa_relay
                && !relay.check_fresh_unlock(peer_id, self.unlocked)
            {
                tracing::warn!(
                    %peer_id,
                    "rejected peer: fresh kuipa seal unlock required on this connection"
                );
                return false;
            }
            return true;
        }

        // 2. FreeIPA / CA-signed ML-DSA X.509 client certificate chain.
        if !hello.client_cert_chain.is_empty()
            && let Some(policy) = self.client_cert
        {
            return self.authorize_via_cert(policy, hello, peer_id);
        }

        // 3. Dynamic kuipa seal / realm admission (same-connection fresh 200 OK
        //    unlock matching allow_seals / allow_realms / require_device / min_ipeq_version).
        if let Some(relay) = self.kuipa_relay
            && let Some(rec) = relay.matching_dynamic_unlock(self.unlocked)
        {
            tracing::info!(
                %peer_id,
                principal = %rec.principal,
                ipeq_version = rec.version,
                has_device = rec.device_id.is_some(),
                "client authorized dynamically via kuipa seal unlock"
            );
            self.identity
                .replace(Some(Identity::principal(rec.principal)));
            return true;
        }

        // 4. Dynamic kuipa bootstrap enrollment admission (same-connection
        //    fresh 200 OK `POST /ipa/ku/join/{kid}` matching
        //    allow_enrollment_realms / allow_enrollment_suffixes).
        if let Some(relay) = self.kuipa_relay
            && let Some(rec) = relay.matching_enrollment(self.unlocked)
        {
            tracing::info!(
                %peer_id,
                realm = %rec.realm,
                fqdn = %rec.fqdn,
                auth_type = rec.auth_type.as_str(),
                "client authorized dynamically via kuipa host enrollment"
            );
            self.identity.replace(Some(Identity::principal(format!(
                "host/{}@{}",
                rec.fqdn, rec.realm
            ))));
            return true;
        }

        false
    }
}

impl ConnectionAuthorizer<'_> {
    fn allowlist_admits(&self, peer_id: PeerId) -> bool {
        if !self.allowlist.is_authorized(peer_id) {
            return false;
        }
        if self.unverifiable.read().is_ok_and(|s| s.contains(&peer_id)) {
            tracing::warn!(
                %peer_id,
                "rejected peer: authorized_peers binds a principal but this gateway has no kuipa relay to verify it (restart with kuipa configured)"
            );
            return false;
        }
        true
    }

    fn authorize_via_cert(
        &self,
        policy: &ActiveClientCertPolicy,
        hello: &ClientHello,
        peer_id: PeerId,
    ) -> bool {
        let verified = match policy.verifier.verify_chain(
            hello.suite.sig(),
            &hello.client_identity_pk,
            &hello.client_cert_chain,
        ) {
            Ok(v) => v,
            Err(err) => {
                tracing::warn!(%peer_id, error = %err, "client certificate verification failed");
                return false;
            }
        };
        let san_ok = policy.allowed_san_suffixes.is_empty()
            || policy
                .allowed_san_suffixes
                .iter()
                .any(|s| verified.matches_san_suffix(s));
        if !san_ok {
            tracing::warn!(
                %peer_id,
                cn = ?verified.subject_cn,
                dns = ?verified.dns_names,
                "rejected client certificate: SAN/CN does not match allowed_san_suffixes"
            );
            return false;
        }
        let mut identity = Identity::default();
        if let Some(relay) = self.kuipa_relay
            && (relay.requires_fresh_unlock() || policy.require_kuipa_match)
        {
            let Some(principal) =
                relay.check_cert_fresh_unlock(self.unlocked, &verified, policy.require_kuipa_match)
            else {
                tracing::warn!(
                    %peer_id,
                    cn = ?verified.subject_cn,
                    "rejected client certificate: matching fresh kuipa unlock required"
                );
                return false;
            };
            identity.principals.push(principal);
        }
        tracing::info!(
            %peer_id,
            cn = ?verified.subject_cn,
            dns = ?verified.dns_names,
            "client authorized via CA-signed ML-DSA certificate"
        );
        identity.cert = Some(verified);
        self.identity.replace(Some(identity));
        true
    }
}

impl Gateway {
    /// Create a new gateway with default routing (`10.100.0.0/16`) and
    /// anti-SSRF [`DestinationAcl::default_secure`].
    #[must_use]
    pub fn new(identity: IdentityKeyPair, kem: KemKeyPair, allowlist: PeerAllowlist) -> Self {
        Self::with_config(identity, kem, allowlist, GatewayConfig::default())
    }

    /// Create a new gateway with an explicit [`GatewayConfig`].
    ///
    /// # Panics
    ///
    /// Panics if `config.kuipa_relay` contains an invalid server name or URL.
    /// Prefer [`try_with_config`](Self::try_with_config) when configuring a
    /// `kuipa` relay.
    #[must_use]
    pub fn with_config(
        identity: IdentityKeyPair,
        kem: KemKeyPair,
        allowlist: PeerAllowlist,
        config: GatewayConfig,
    ) -> Self {
        Self::try_with_config(identity, kem, allowlist, config).expect("valid gateway config")
    }

    fn load_blocked(file: Option<std::path::PathBuf>) -> Result<Arc<BlockList>> {
        BlockList::load(file).map(Arc::new).map_err(|e| {
            tracing::error!(error = %e, "cannot load blocked devices");
            Error::Protocol("invalid or unreadable suspended_file or revoked_file")
        })
    }

    fn client_cert_policy(c: ClientCertPolicy) -> Result<Arc<ActiveClientCertPolicy>> {
        let policy = ActiveClientCertPolicy {
            verifier: ClientCertVerifier::from_ca_pem(&c.ca_pem)
                .map_err(|_| Error::Protocol("invalid client_ca PEM"))?,
            allowed_san_suffixes: c.allowed_san_suffixes,
            require_kuipa_match: c.require_kuipa_match,
            crl_file: c.crl_file,
            crl_mtime: std::sync::Mutex::new(None),
        };
        policy.reload_crl().map_err(|e| {
            tracing::error!(error = %e, "cannot load client certificate CRL");
            Error::Protocol("invalid or unreadable client_crl")
        })?;
        Ok(Arc::new(policy))
    }

    /// Create a new gateway with an explicit [`GatewayConfig`], returning an
    /// error if `config.kuipa_relay` has invalid upstream endpoints.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] if a `kuipa` relay server name or URL is malformed.
    pub fn try_with_config(
        identity: IdentityKeyPair,
        kem: KemKeyPair,
        allowlist: PeerAllowlist,
        config: GatewayConfig,
    ) -> Result<Self> {
        let kuipa_relay = config
            .kuipa_relay
            .map(KuipaRelay::new)
            .transpose()?
            .map(Arc::new);
        let client_cert = config
            .client_cert
            .map(Self::client_cert_policy)
            .transpose()?;
        let suspended = Self::load_blocked(config.suspended_file)?;
        let revoked = Self::load_blocked(config.revoked_file)?;
        let mut router = L3Router::new(config.subnet, config.acl).with_access_rules(config.access);
        if let Some(prefix) = config.ipv6_subnet {
            router = router.with_ipv6_prefix(prefix).map_err(Error::Protocol)?;
        }
        if let Some(dir) = config.shared_pool_dir {
            router = router.share_pool(dir)?;
        }
        let router = Arc::new(router);
        router.set_peer_policies(config.peer_policies);
        let sessions = Arc::new(SessionTable::new());
        let peer_labels = Arc::default();
        let peer_owners = Arc::default();
        let mut dns_servers = config.dns_servers;
        if config.dns.stub {
            // The stub is the clients' only resolver, so no name bypasses its rules.
            dns_servers = vec![IpAddr::V4(router.gateway_ip())];
        }
        let dns = Arc::new(crate::dns::DnsResolver::new(
            config.names,
            config.dns,
            Arc::clone(&sessions),
            Arc::clone(&router),
            Arc::clone(&peer_labels),
            Arc::clone(&peer_owners),
            config.mtu,
        ));
        let dns_domains = dns
            .split_domains()
            .map_err(|_| Error::Protocol("dns suffix or zone is not a valid DNS domain"))?;
        let browser_proxy = config
            .browser_proxy
            .map(BrowserProxyState::new)
            .map(Arc::new);
        if let (Some(proxy), Some(join)) = (&browser_proxy, &config.join) {
            for digest in join
                .browser_digests()
                .map_err(|_| Error::Protocol("cannot load browser invite tokens"))?
            {
                proxy.add_invite_digest(digest);
            }
        }
        Ok(Self {
            identity: Arc::new(identity),
            kem: Arc::new(kem),
            allowlist: Arc::new(allowlist),
            sessions,
            router,
            pushed_routes: config.pushed_routes,
            dns_servers,
            dns_domains,
            mtu: config.mtu,
            kuipa_relay,
            join: config.join,
            client_cert,
            peer_routes: Arc::new(std::sync::RwLock::new(config.peer_routes)),
            peer_labels,
            peer_owners,
            directory: Arc::new(crate::directory::DeviceDirectory::load(
                config.directory_file,
            )),
            dns,
            dns_slots: Arc::new(tokio::sync::Semaphore::new(DNS_STUB_MAX_INFLIGHT)),
            proxy_protocol: config.proxy_protocol,
            proxy_protocol_from: config.proxy_protocol_from,
            forwarded_from: config.forwarded_from,
            dead_peer_timeout: config.dead_peer_timeout,
            peers_generation: tokio::sync::watch::channel(0).0,
            unverifiable_peers: Arc::default(),
            suspended,
            revoked,
            shares: Arc::default(),
            screenshare: Arc::new(ScreenshareRegistry::new(config.screenshare)),
            file_drop: Arc::new(FileDropRegistry::new(config.file_drop)),
            direct: Arc::new(DirectPathBroker::new(config.direct_paths)),
            direct_senders: Arc::default(),
            events: load_event_log(config.events_file, config.events_keep),
            tls_not_after: Arc::new(AtomicU64::new(0)),
            browser_proxy,
            mgmt: config.mgmt,
            tls_cert_resolver: std::sync::RwLock::new(None),
            join_ca_pem: std::sync::RwLock::new(None),
            counters: Arc::new(GatewayCounters::default()),
            started_at: Instant::now(),
        })
    }

    /// Replace the accepted browser-proxy token digests in place (e.g. on `SIGHUP`).
    /// Tokens without an entry in `groups` are in no group.
    pub fn reload_browser_proxy_tokens(
        &self,
        hashes: Vec<[u8; 32]>,
        groups: HashMap<[u8; 32], Vec<String>>,
    ) {
        if let Some(bp) = &self.browser_proxy {
            bp.reload(hashes, groups);
        }
    }

    /// Hot-reload the outer TLS certificate and private key for new connections
    /// without dropping existing tunnels.
    ///
    /// # Errors
    ///
    /// Returns an error if the new PEM files are invalid or do not match.
    pub fn reload_tls_cert(&self, tls_cert_pem: &[u8], tls_key_pem: &[u8]) -> Result<()> {
        if let Ok(guard) = self.tls_cert_resolver.read()
            && let Some(resolver) = guard.as_ref()
        {
            resolver.reload(tls_cert_pem, tls_key_pem)?;
        }
        self.record_tls_expiry(tls_cert_pem);
        if let Ok(mut guard) = self.join_ca_pem.write() {
            *guard = Some(tls_cert_pem.to_vec());
        }
        Ok(())
    }

    /// Replace the dynamic peer allowlist and `kuipa` principal bindings in
    /// place (used by `SIGHUP` and file-watch reloads). Tunnels of peers that
    /// were admitted through the allowlist and are no longer in it are closed;
    /// all other tunnels stay up.
    pub fn reload_peers(&self, peers: HashSet<PeerId>, peer_principals: HashMap<PeerId, String>) {
        if let PeerAllowlist::Dynamic(lock) = self.allowlist.as_ref()
            && let Ok(mut guard) = lock.write()
        {
            *guard = peers;
        }
        self.reload_peer_owners(peer_principals.clone());
        if let Some(relay) = &self.kuipa_relay {
            relay.update_peer_principals(peer_principals);
        } else if let Ok(mut guard) = self.unverifiable_peers.write() {
            *guard = peer_principals.into_keys().collect();
        }
        self.peers_generation.send_modify(|g| *g += 1);
    }

    /// Replace the human-readable peer labels shown in management RPCs.
    pub fn reload_peer_labels(&self, labels: HashMap<PeerId, String>) {
        if let Ok(mut guard) = self.peer_labels.write() {
            *guard = labels;
        }
        self.shares.labels_changed();
    }

    /// Replace the device owners (the `principal=` of each peer) shown by the
    /// device directory.
    pub fn reload_peer_owners(&self, owners: HashMap<PeerId, String>) {
        if let Ok(mut guard) = self.peer_owners.write() {
            *guard = owners;
        }
    }

    fn write_device_metrics(&self, live: &[(SessionId, SessionInfo)], out: &mut String) {
        use std::fmt::Write as _;
        let mut peers: HashSet<PeerId> = self.directory.known().into_iter().collect();
        peers.extend(live.iter().map(|(_, i)| i.peer_id));
        let _ = writeln!(
            out,
            "# TYPE pqpn_device_rx_bytes_total counter\n# TYPE pqpn_device_tx_bytes_total counter\n# TYPE pqpn_device_online gauge"
        );
        for p in peers {
            let (mut rx, mut tx) = self.directory.usage_of(p);
            let mut n = 0;
            for (_, i) in live.iter().filter(|(_, i)| i.peer_id == p) {
                rx += i.counters.rx_bytes();
                tx += i.counters.tx_bytes();
                n += 1;
            }
            let _ = write!(
                out,
                "pqpn_device_rx_bytes_total{{peer=\"{p}\"}} {rx}\npqpn_device_tx_bytes_total{{peer=\"{p}\"}} {tx}\npqpn_device_online{{peer=\"{p}\"}} {}\n",
                u8::from(n > 0)
            );
        }
    }

    /// Prometheus text exposition of the gateway's counters and per-device usage.
    pub async fn metrics_text(&self) -> String {
        use std::fmt::Write as _;
        let c = &self.counters;
        let load = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let live = self.sessions.snapshot().await;
        let mut out = String::new();
        let mut gauge = |name: &str, help: &str, kind: &str, v: u64| {
            let _ = write!(
                out,
                "# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {v}\n"
            );
        };
        for (name, help, kind, v) in [
            (
                "pqpn_uptime_seconds",
                "Seconds since the gateway started.",
                "gauge",
                self.started_at.elapsed().as_secs(),
            ),
            (
                "pqpn_active_sessions",
                "Connected sessions.",
                "gauge",
                live.len() as u64,
            ),
            (
                "pqpn_active_leases",
                "Virtual IPs in use.",
                "gauge",
                self.router.active_lease_count() as u64,
            ),
            (
                "pqpn_pool_capacity",
                "Virtual IPs the pool can hold.",
                "gauge",
                self.router.pool_capacity(),
            ),
            (
                "pqpn_rx_bytes_total",
                "Bytes received from clients.",
                "counter",
                c.rx_bytes(),
            ),
            (
                "pqpn_tx_bytes_total",
                "Bytes sent to clients.",
                "counter",
                c.tx_bytes(),
            ),
            (
                "pqpn_rx_packets_total",
                "Packets received from clients.",
                "counter",
                c.rx_packets(),
            ),
            (
                "pqpn_tx_packets_total",
                "Packets sent to clients.",
                "counter",
                c.tx_packets(),
            ),
            (
                "pqpn_dropped_packets_total",
                "Packets dropped by policy.",
                "counter",
                c.dropped_packets(),
            ),
            (
                "pqpn_handshakes_ok_total",
                "Accepted handshakes.",
                "counter",
                load(&c.handshakes_ok),
            ),
            (
                "pqpn_handshakes_failed_total",
                "Refused handshakes.",
                "counter",
                load(&c.handshakes_failed),
            ),
            (
                "pqpn_rekeys_total",
                "Session rekeys.",
                "counter",
                load(&c.rekeys),
            ),
        ] {
            gauge(name, help, kind, v);
        }
        let tls = self.tls_not_after.load(Ordering::Relaxed);
        if tls != 0 {
            gauge(
                "pqpn_tls_cert_not_after_seconds",
                "Unix time the TLS certificate expires.",
                "gauge",
                tls,
            );
        }
        self.write_device_metrics(&live, &mut out);
        out
    }

    /// Serve [`metrics_text`](Self::metrics_text) as `GET /metrics` on `listener`
    /// (plain HTTP: bind it to loopback only).
    pub async fn serve_metrics(self: Arc<Self>, listener: TcpListener) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                continue;
            };
            let gw = Arc::clone(&self);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = tokio::time::timeout(Duration::from_secs(5), sock.read(&mut buf))
                    .await
                    .ok()
                    .and_then(std::result::Result::ok)
                    .unwrap_or(0);
                let (status, body) = if buf[..n].starts_with(b"GET /metrics ") {
                    ("200 OK", gw.metrics_text().await)
                } else {
                    ("404 Not Found", String::from("not found\n"))
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    }

    fn record_tls_expiry(&self, pem: &[u8]) {
        let t = native_ossl::x509::X509::from_pem(pem)
            .ok()
            .and_then(|c| c.not_after_tm())
            .and_then(|t| u64::try_from(t.as_unix()).ok())
            .unwrap_or(0);
        self.tls_not_after.store(t, Ordering::Relaxed);
    }

    /// Resolves once `peer_id`'s time-limited access has ended; follows reloads
    /// that move the deadline.
    async fn wait_expired(&self, peer_id: PeerId) {
        let mut rx = self.peers_generation.subscribe();
        loop {
            let wait = match self.router.peer_expiry(peer_id) {
                Some(t) => {
                    let now = crate::router::unix_now();
                    if now >= t {
                        return;
                    }
                    Duration::from_secs(t - now)
                }
                None => Duration::MAX,
            };
            tokio::select! {
                () = tokio::time::sleep(wait.min(Duration::from_secs(86_400))) => {}
                r = rx.changed() => {
                    if r.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            }
        }
    }

    /// Resolves once `peer_id` is suspended or revoked. Also catches a session that
    /// was admitted just before and registered just after its device was cut off.
    async fn wait_blocked(&self, peer_id: PeerId) {
        let mut rx = self.peers_generation.subscribe();
        while !self.revoked.contains(peer_id) && !self.suspended.contains(peer_id) {
            if rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }

    /// Resolves once `peer_id` is no longer in the allowlist after a reload.
    async fn wait_revoked(&self, peer_id: PeerId) {
        let mut rx = self.peers_generation.subscribe();
        loop {
            let unverifiable = self
                .unverifiable_peers
                .read()
                .is_ok_and(|s| s.contains(&peer_id));
            if unverifiable || !self.allowlist.is_authorized(peer_id) {
                return;
            }
            if rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }

    /// Replace the per-peer routed subnet map in place (used by `SIGHUP` and
    /// file-watch reloads of `authorized_peers`).
    pub fn reload_peer_routes(&self, routes: HashMap<PeerId, Vec<IpNet>>) {
        if let Ok(mut guard) = self.peer_routes.write() {
            *guard = routes;
        }
    }

    /// Replace per-peer destination limits and pinned IPs. Limits apply to live
    /// tunnels at once; a changed pinned IP applies at the peer's next connect.
    /// Also bumps the direct-path `policy_epoch` and pushes revocations to any
    /// affected active direct paths.
    pub fn reload_peer_policies(&self, policies: HashMap<PeerId, PeerPolicy>) {
        self.router.set_peer_policies(policies);
        if let Ok(revokes) = self.direct.bump_policy_epoch() {
            push_direct_controls(&self.direct_senders, revokes);
        }
    }

    /// Access the gateway's direct peer-to-peer path broker.
    #[must_use]
    pub fn direct_broker(&self) -> &DirectPathBroker {
        &self.direct
    }

    /// Offer a gateway-signed direct peer path between two live sessions if
    /// direct paths are enabled, both peers opted in, and policy permits at
    /// least one direction. Returns `Ok(true)` when offers are on their way to
    /// both peers.
    ///
    /// # Errors
    ///
    /// Returns an error if the broker lock is poisoned or grant signing fails.
    pub fn offer_direct_pair(&self, session_a: SessionId, session_b: SessionId) -> Result<bool> {
        let Some((offer_a, offer_b)) =
            self.direct
                .offer_for_pair(&self.router, &self.identity, session_a, session_b)?
        else {
            return Ok(false);
        };
        if let DirectControl::Offer { ref grant, .. } = offer_a {
            self.record_direct_event(
                "direct.grant",
                &grant.body.grant_id.to_string(),
                &format!(
                    "peer_a={} peer_b={} epoch={} ttl={}s",
                    grant.body.peer_a,
                    grant.body.peer_b,
                    grant.body.policy_epoch,
                    grant.body.ttl.as_secs()
                ),
                true,
            );
        }
        push_direct_controls(
            &self.direct_senders,
            vec![(session_a, offer_a), (session_b, offer_b)],
        );
        Ok(true)
    }

    fn spawn_lazy_direct_offer(&self, session_a: SessionId, session_b: SessionId) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let direct = Arc::clone(&self.direct);
        let router = Arc::clone(&self.router);
        let identity = Arc::clone(&self.identity);
        let senders = Arc::clone(&self.direct_senders);
        let events = Arc::clone(&self.events);
        handle.spawn(async move {
            let (offer_a, offer_b) =
                match direct.offer_for_pair(&router, &identity, session_a, session_b) {
                    Ok(Some(offers)) => offers,
                    Ok(None) => return,
                    Err(err) => {
                        tracing::warn!(error = %err, "cannot offer a direct path");
                        return;
                    }
                };
            if let DirectControl::Offer { ref grant, .. } = offer_a {
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                events.record(crate::events::Event {
                    ts,
                    actor: identity.peer_id().to_string(),
                    action: "direct.grant".to_owned(),
                    ok: true,
                    target: grant.body.grant_id.to_string(),
                    detail: format!(
                        "lazy peer_a={} peer_b={} epoch={} ttl={}s",
                        grant.body.peer_a,
                        grant.body.peer_b,
                        grant.body.policy_epoch,
                        grant.body.ttl.as_secs()
                    ),
                });
            }
            push_direct_controls(&senders, vec![(session_a, offer_a), (session_b, offer_b)]);
        });
    }

    fn record_direct_event(&self, action: &str, target: &str, detail: &str, ok: bool) {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.events.record(crate::events::Event {
            ts,
            actor: self.identity.peer_id().to_string(),
            action: action.to_owned(),
            ok,
            target: target.to_owned(),
            detail: detail.to_owned(),
        });
    }

    fn revoke_peer_direct_paths(&self, peer_id: PeerId) {
        if let Ok(revokes) = self
            .direct
            .revoke_peer(peer_id, DirectRevokeReason::PeerSuspended)
            && !revokes.is_empty()
        {
            self.record_direct_event(
                "direct.revoke",
                &peer_id.to_string(),
                "peer_access_ended",
                true,
            );
            push_direct_controls(&self.direct_senders, revokes);
        }
    }

    fn cleanup_session_direct_paths(&self, session_id: SessionId) {
        if let Ok(mut guard) = self.direct_senders.write() {
            guard.remove(&session_id);
        }
        if let Ok(revokes) = self.direct.remove_session(session_id) {
            push_direct_controls(&self.direct_senders, revokes);
        }
    }

    /// Count traffic between two devices, and offer them a direct path once
    /// there is enough.
    fn note_direct_traffic(&self, ctx: &TunnelSessionCtx, outcome: RouteOutcome, bytes: usize) {
        if let RouteOutcome::DeliveredToPeer(dst_sid) = outcome
            && self
                .direct
                .note_pair_traffic(ctx.sender(), dst_sid, bytes as u64, Instant::now())
        {
            self.spawn_lazy_direct_offer(ctx.sender(), dst_sid);
        }
    }

    async fn handle_direct_control(&self, ctx: &TunnelSessionCtx, payload: &[u8]) {
        let Ok(ctrl) = DirectControl::from_bytes(payload) else {
            tracing::debug!(session_id = %ctx.session_id, "ignoring malformed DirectControl frame");
            return;
        };
        match ctrl {
            DirectControl::Caps {
                scope,
                transports,
                endpoints,
            } => {
                if let Err(err) = self.direct.register_caps(
                    ctx.session_id,
                    ctx.peer_id,
                    scope,
                    transports,
                    endpoints,
                    ctx.client_ip,
                ) {
                    tracing::error!(
                        session_id = %ctx.session_id,
                        error = %err,
                        "direct path broker failed to register caps"
                    );
                }
            }
            DirectControl::Renew { grant_id, counters } => {
                if let Ok(reply) = self.direct.handle_renew(
                    &self.router,
                    &self.identity,
                    ctx.session_id,
                    grant_id,
                    counters,
                ) {
                    let (action, ok) = match &reply {
                        DirectControl::Renewed { .. } => ("direct.renew", true),
                        _ => ("direct.revoke", false),
                    };
                    self.record_direct_event(
                        action,
                        &grant_id.to_string(),
                        &format!(
                            "peer={} tx_bytes={} rx_bytes={} policy_drops={}",
                            ctx.peer_id,
                            counters.tx_bytes,
                            counters.rx_bytes,
                            counters.policy_drops
                        ),
                        ok,
                    );
                    if let Ok(bytes) = reply.to_bytes() {
                        send_tcp_frame(
                            &ctx.session,
                            FrameKind::DirectControl,
                            0,
                            bytes,
                            &ctx.out_tx,
                        )
                        .await;
                    }
                }
            }
            DirectControl::Closed {
                grant_id,
                reason,
                counters,
            } => {
                self.direct
                    .handle_closed(ctx.session_id, grant_id, reason, counters);
                self.record_direct_event(
                    "direct.close",
                    &grant_id.to_string(),
                    &format!(
                        "peer={} reason={reason:?} tx_bytes={} rx_bytes={} policy_drops={}",
                        ctx.peer_id, counters.tx_bytes, counters.rx_bytes, counters.policy_drops
                    ),
                    true,
                );
            }
            DirectControl::Offer { .. }
            | DirectControl::Renewed { .. }
            | DirectControl::Revoke { .. }
            | _ => {
                // Gateway-only or unrecognized future message kinds; ignore if sent by a peer.
            }
        }
    }

    /// Gateway's ML-DSA [`PeerId`] that clients pin.
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        self.identity.peer_id()
    }

    /// Access the sharded active [`SessionTable`].
    #[must_use]
    pub fn sessions(&self) -> &Arc<SessionTable> {
        &self.sessions
    }

    /// Access the gateway's L3 router and virtual IP pool.
    #[must_use]
    pub fn router(&self) -> &Arc<L3Router> {
        &self.router
    }

    /// Attach a host-side L3 egress packet device (such as a gateway TUN
    /// interface) so packets destined outside the connected-peer table are
    /// handed to the gateway kernel and reply packets are routed back to peers.
    ///
    /// # Panics
    ///
    /// Panics outside a Tokio runtime.
    pub fn attach_egress_device<D: PacketDevice + 'static>(&self, device: D) {
        self.attach_egress_devices(vec![device]);
    }

    /// Attach one or more multi-queue host-side L3 egress packet devices
    /// (such as `IFF_MULTI_QUEUE` TUN queues) so kernel TUN reads and writes
    /// scale across queues and cores.
    ///
    /// # Panics
    ///
    /// Panics outside a Tokio runtime.
    pub fn attach_egress_devices<D: PacketDevice + 'static>(&self, devices: Vec<D>) {
        if devices.is_empty() {
            return;
        }
        let devs: Vec<Arc<D>> = devices.into_iter().map(Arc::new).collect();
        let mut txs = Vec::with_capacity(devs.len());
        for dev_w in &devs {
            let (tx, mut rx) = mpsc::channel::<L3Packets>(1024);
            txs.push(tx);
            let dev_w = Arc::clone(dev_w);
            tokio::spawn(async move {
                while let Some(pkts) = rx.recv().await {
                    match &pkts {
                        L3Packets::Gso { hdr, data } => {
                            if let Err(err) = dev_w.write_vnet_packet(hdr, data).await {
                                tracing::debug!(error = %err, "gateway egress TUN GSO write failed");
                            }
                        }
                        L3Packets::GsoFramed(buf) => {
                            let hdr_start = 4 + FRAME_HEADER_LEN;
                            let data_start = hdr_start + 10;
                            let data_end = buf.len().saturating_sub(pqpn_crypto::TAG_LEN);
                            if data_start <= data_end
                                && let Ok(hdr) = <[u8; 10]>::try_from(&buf[hdr_start..data_start])
                                && let Err(err) = dev_w
                                    .write_vnet_packet(&hdr, &buf[data_start..data_end])
                                    .await
                            {
                                tracing::debug!(error = %err, "gateway egress TUN GSO write failed");
                            }
                        }
                        L3Packets::One(_) | L3Packets::Batch { .. } => {
                            for pkt in &pkts {
                                if let Err(err) = dev_w.write_packet(pkt).await {
                                    tracing::debug!(error = %err, "gateway egress TUN write failed");
                                }
                            }
                        }
                    }
                }
            });
        }
        self.router.set_egress_queues(txs);

        for dev in devs {
            let router = Arc::clone(&self.router);
            tokio::spawn(async move {
                let mut batch = PacketBatch::new();
                let mut ring = BufferRing::default();
                let mut table_cache = router.table_cache();
                loop {
                    let allow_gso = router.all_peers_support_gso();
                    match dev.read_packets_with_gso(&mut batch, allow_gso).await {
                        Ok(()) if batch.is_empty() => break,
                        Ok(()) => {
                            let (data, gso) = batch.gso_packets();
                            if !gso.is_empty() {
                                router.deliver_gso_from_egress_cached(
                                    data,
                                    gso,
                                    &mut ring,
                                    &mut table_cache,
                                );
                            }
                            let (data, packets) = batch.packets();
                            if !packets.is_empty() {
                                router.deliver_batch_from_egress_cached(
                                    data,
                                    packets,
                                    &mut ring,
                                    &mut table_cache,
                                );
                            }
                            batch.clear();
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "gateway egress TUN read failed");
                            break;
                        }
                    }
                }
            });
        }
    }

    /// Bind and serve HTTPS/2 VPN connections using OpenSSL-backed TLS 1.3.
    ///
    /// Can be run completely unprivileged on any port >= 1024 (or behind a
    /// reverse proxy / systemd socket activation on port 443).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] or [`Error::Tls`].
    pub async fn serve_https(
        self: Arc<Self>,
        bind_addr: &str,
        tls_cert_pem: &[u8],
        tls_key_pem: &[u8],
    ) -> Result<()> {
        if let Some(bp) = &self.browser_proxy {
            use rustls_pki_types::CertificateDer;
            use rustls_pki_types::pem::PemObject as _;
            if let Some(Ok(leaf)) = CertificateDer::pem_slice_iter(tls_cert_pem).next()
                && let Ok(digest) = browser_proxy::cert_der_sha256(&leaf)
            {
                bp.set_tls_cert_sha256_if_unset(digest);
            }
        }
        let (tls_cfg, resolver) = crate::tls::server_config_dynamic(tls_cert_pem, tls_key_pem)?;
        if let Ok(mut guard) = self.tls_cert_resolver.write() {
            *guard = Some(resolver);
        }
        if let Ok(mut guard) = self.join_ca_pem.write() {
            *guard = Some(tls_cert_pem.to_vec());
        }
        self.record_tls_expiry(tls_cert_pem);
        let acceptor = TlsAcceptor::from(tls_cfg);
        let listener = TcpListener::bind(bind_addr).await?;
        let local: SocketAddr = listener.local_addr()?;
        tracing::info!(
            %local,
            gateway_peer_id = %self.identity.peer_id(),
            "PQPN HTTPS/2 gateway listening"
        );
        self.serve_listener(listener, acceptor).await
    }

    /// Periodic lease refresh and CRL reload; stops when the guard drops.
    fn spawn_housekeeping(self: &Arc<Self>) -> AbortOnDrop {
        let housekeeper = Arc::clone(self);
        AbortOnDrop(tokio::spawn(async move {
            let mut tick = tokio::time::interval(crate::router::LEASE_REFRESH);
            loop {
                tick.tick().await;
                housekeeper.router.refresh_leases();
                if let Some(policy) = &housekeeper.client_cert {
                    match policy.reload_crl() {
                        Ok(true) => tracing::info!("client certificate CRL reloaded"),
                        Ok(false) => {}
                        Err(e) => {
                            tracing::warn!(error = %e, "CRL reload failed; keeping the previous CRL");
                        }
                    }
                }
            }
        }))
    }

    /// Serve plain HTTP/2 (h2c) on a Unix socket at `path` for a local
    /// TLS-terminating reverse proxy. Filesystem permissions are the only
    /// access control: the socket is created `0660`, so restrict the parent
    /// directory to the proxy's group. Peers are treated as `127.0.0.1`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] if binding or accepting fails.
    pub async fn serve_unix(self: Arc<Self>, path: &str) -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        // A stale socket from a previous run would make bind fail.
        if std::fs::symlink_metadata(path)
            .is_ok_and(|m| std::os::unix::fs::FileTypeExt::is_socket(&m.file_type()))
        {
            std::fs::remove_file(path)?;
        }
        let listener = tokio::net::UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
        tracing::info!(
            %path,
            gateway_peer_id = %self.identity.peer_id(),
            "PQPN HTTP/2 gateway listening on Unix socket (no TLS)"
        );
        let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let workers = WorkerPool::new(WorkerPool::default_server_workers())?;
        let _housekeeping = self.spawn_housekeeping();
        loop {
            let (stream, _) = listener.accept().await?;
            let Ok(permit) = Arc::clone(&limit).try_acquire_owned() else {
                tracing::warn!("connection limit reached; dropping connection");
                continue;
            };
            let Ok(std_stream) = stream.into_std() else {
                tracing::debug!("failed to detach accepted Unix socket stream");
                continue;
            };
            let gw = Arc::clone(&self);
            workers.spawn_rr(async move {
                let _permit = permit;
                let Ok(stream) = tokio::net::UnixStream::from_std(std_stream) else {
                    tracing::debug!("failed to attach Unix socket stream to worker");
                    return;
                };
                if let Err(err) = gw
                    .serve_h2_io_with_remote(stream, IpAddr::V4(Ipv4Addr::LOCALHOST), true)
                    .await
                {
                    tracing::debug!(error = %err, "h2 connection closed");
                }
            });
        }
    }

    /// Serve connections from an already-bound [`TcpListener`] and [`TlsAcceptor`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] if accepting fails.
    pub async fn serve_listener(
        self: Arc<Self>,
        listener: TcpListener,
        acceptor: TlsAcceptor,
    ) -> Result<()> {
        let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let workers = WorkerPool::new(WorkerPool::default_server_workers())?;
        let _housekeeping = self.spawn_housekeeping();
        loop {
            let (tcp, mut remote) = listener.accept().await?;
            let Ok(permit) = Arc::clone(&limit).try_acquire_owned() else {
                tracing::warn!(%remote, "connection limit reached; dropping connection");
                continue;
            };
            let _ = tcp.set_nodelay(true);
            let Ok(std_tcp) = tcp.into_std() else {
                tracing::debug!(%remote, "failed to detach accepted TCP stream");
                continue;
            };
            let acceptor = acceptor.clone();
            let gw = Arc::clone(&self);
            workers.spawn_rr(async move {
                let _permit = permit;
                let Ok(mut tcp) = TcpStream::from_std(std_tcp) else {
                    tracing::debug!(%remote, "failed to attach TCP stream to worker");
                    return;
                };
                let trust_forwarded = ip_in(&gw.forwarded_from, remote.ip());
                if gw.proxy_protocol && header_expected_from(&gw.proxy_protocol_from, remote.ip()) {
                    match timeout(CONNECT_TIMEOUT, proxy_protocol::read_header(&mut tcp)).await {
                        Ok(Ok(Some(client))) => remote = client,
                        Ok(Ok(None)) => {}
                        Ok(Err(err)) => {
                            tracing::debug!(%remote, error = %err, "bad PROXY protocol header");
                            return;
                        }
                        Err(_) => {
                            tracing::debug!(%remote, "PROXY protocol header timed out");
                            return;
                        }
                    }
                }
                match timeout(CONNECT_TIMEOUT, acceptor.accept(tcp)).await {
                    Ok(Ok(tls)) => {
                        if let Err(err) = gw
                            .serve_h2_io_with_remote(tls, remote.ip(), trust_forwarded)
                            .await
                        {
                            tracing::debug!(%remote, error = %err, "h2 connection closed");
                        }
                    }
                    Ok(Err(err)) => {
                        tracing::debug!(%remote, error = %err, "TLS handshake failed");
                    }
                    Err(_) => {
                        tracing::debug!(%remote, "TLS handshake timed out");
                    }
                }
            });
        }
    }

    /// Serve HTTP/2 VPN streams over any async transport `IO` (TLS stream or
    /// in-memory duplex for testing).
    ///
    /// # Errors
    ///
    /// Returns [`Error::H2`] on HTTP/2 connection failure.
    pub async fn serve_h2_io<IO>(self: Arc<Self>, io: IO) -> Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.serve_h2_io_with_remote(io, IpAddr::V4(Ipv4Addr::LOCALHOST), false)
            .await
    }

    fn serve_join_ca_pem(&self, mut respond: h2::server::SendResponse<Bytes>) {
        let pem = self.join_ca_pem.read().ok().and_then(|g| g.clone());
        let Some(pem) = pem else {
            if let Ok(resp) = Response::builder().status(StatusCode::NOT_FOUND).body(()) {
                let _ = respond.send_response(resp, true);
            }
            return;
        };
        if let Ok(resp) = Response::builder()
            .status(StatusCode::OK)
            .header(http::header::CONTENT_TYPE, "application/x-pem-file")
            .body(())
            && let Ok(mut stream) = respond.send_response(resp, false)
        {
            let _ = stream.send_data(Bytes::from(pem), true);
        }
    }

    /// Spawn the join, scope or browser-join handler for `req` if it is one.
    /// Returns the request and responder untouched when it is not.
    fn dispatch_join(
        &self,
        req: http::Request<h2::RecvStream>,
        respond: h2::server::SendResponse<Bytes>,
        activity: &Arc<ConnActivity>,
    ) -> Option<(
        http::Request<h2::RecvStream>,
        h2::server::SendResponse<Bytes>,
    )> {
        if req.method() == Method::GET
            && req.uri().path() == crate::join::CA_PEM_PATH
            && self.join.is_some()
        {
            self.serve_join_ca_pem(respond);
            return None;
        }
        if req.method() == Method::POST
            && req.uri().path() == join::SCOPE_PATH
            && self.join.is_some()
        {
            let identity = Arc::clone(&self.identity);
            let scope = join::JoinScope {
                routes: self.pushed_routes.clone(),
                dns_servers: self.dns_servers.clone(),
            };
            let guard = StreamGuard::new(activity);
            tokio::spawn(async move {
                let _guard = guard;
                join::handle_scope(identity, scope, req, respond).await;
            });
            return None;
        }
        if req.method() == Method::POST
            && req.uri().path() == join::BROWSER_JOIN_PATH
            && let (Some(authority), Some(proxy)) = (&self.join, &self.browser_proxy)
        {
            let authority = Arc::clone(authority);
            let proxy = Arc::clone(proxy);
            let guard = StreamGuard::new(activity);
            tokio::spawn(async move {
                let _guard = guard;
                join::handle_browser(authority, proxy, req, respond).await;
            });
            return None;
        }
        if req.method() == Method::POST
            && req.uri().path() == JOIN_PATH
            && let Some(authority) = &self.join
        {
            let authority = Arc::clone(authority);
            let sessions = Arc::clone(&self.sessions);
            let guard = StreamGuard::new(activity);
            let revoked = Arc::clone(&self.revoked);
            tokio::spawn(async move {
                let _guard = guard;
                join::handle(authority, sessions, revoked, req, respond).await;
            });
            return None;
        }
        Some((req, respond))
    }

    async fn serve_h2_io_with_remote<IO>(
        self: Arc<Self>,
        io: IO,
        remote_ip: IpAddr,
        trust_forwarded: bool,
    ) -> Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut builder = h2::server::Builder::new();
        builder
            .initial_window_size(16 * 1024 * 1024)
            .initial_connection_window_size(32 * 1024 * 1024)
            .max_frame_size(131_072)
            .max_concurrent_streams(MAX_H2_STREAMS)
            .enable_connect_protocol();
        let mut conn = timeout(CONNECT_TIMEOUT, builder.handshake(io))
            .await
            .map_err(|_| Error::Protocol("HTTP/2 handshake timed out"))??;
        let unlocked = Arc::new(UnlockedPrincipals::default());
        let activity = ConnActivity::new(IDLE_CONNECTION_TIMEOUT);
        loop {
            // Wait for the next stream; with none live, only until the idle
            // deadline measured from the last stream start or end.
            // Accepted-and-rejected requests (404s) never touch the clock.
            let wait = activity.idle_remaining().unwrap_or(IDLE_CONNECTION_TIMEOUT);
            let accepted = match timeout(wait, conn.accept()).await {
                Ok(Some(res)) => res,
                Ok(None) => break,
                Err(_) if activity.idle_remaining() == Some(Duration::ZERO) => {
                    return Err(Error::Protocol("idle HTTP/2 connection timed out"));
                }
                Err(_) => continue,
            };
            let (req, respond) = accepted?;
            let remote_ip = trust_forwarded
                .then(|| forwarded_client_ip(req.headers()))
                .flatten()
                .unwrap_or(remote_ip);
            if req.uri().path().starts_with(KUIPA_RELAY_PREFIX)
                && let Some(relay) = &self.kuipa_relay
            {
                let relay = Arc::clone(relay);
                let unlocked = Arc::clone(&unlocked);
                let guard = StreamGuard::new(&activity);
                tokio::spawn(async move {
                    let _guard = guard;
                    relay
                        .handle_h2_request(req, respond, remote_ip, unlocked)
                        .await;
                });
                continue;
            }
            let Some((req, mut respond)) = self.dispatch_join(req, respond, &activity) else {
                continue;
            };
            if req.method() == Method::CONNECT
                && req
                    .extensions()
                    .get::<h2::ext::Protocol>()
                    .is_some_and(|p| p.as_str() == "websocket")
                && req.uri().path() == WS_TUNNEL_PATH
            {
                self.spawn_websocket_tunnel(req, respond, &unlocked, &activity, remote_ip)?;
                continue;
            }
            if req.method() == Method::CONNECT
                || (req.method() == Method::GET && req.uri().path() == PROXY_STATUS_PATH)
            {
                self.dispatch_browser_proxy(req, respond, &activity)?;
                continue;
            }
            if req.method() != Method::POST || req.uri().path() != TUNNEL_PATH {
                let resp = Response::builder().status(StatusCode::NOT_FOUND).body(())?;
                let _ = respond.send_response(resp, true);
                continue;
            }
            let resp = Response::builder().status(StatusCode::OK).body(())?;
            let send_stream = respond.send_response(resp, false)?;
            let recv_stream = req.into_body();
            let gw = Arc::clone(&self);
            let unlocked = Arc::clone(&unlocked);
            let guard = StreamGuard::new(&activity);
            tokio::spawn(async move {
                let _guard = guard;
                if let Err(err) = gw
                    .handle_tunnel_stream(recv_stream, send_stream, unlocked, remote_ip)
                    .await
                {
                    tracing::debug!(error = %err, "gateway tunnel stream ended");
                }
            });
        }
        Ok(())
    }

    fn spawn_websocket_tunnel(
        self: &Arc<Self>,
        req: http::Request<h2::RecvStream>,
        mut respond: h2::server::SendResponse<bytes::Bytes>,
        unlocked: &Arc<UnlockedPrincipals>,
        activity: &Arc<ConnActivity>,
        client_ip: IpAddr,
    ) -> Result<()> {
        let resp = Response::builder().status(StatusCode::OK).body(())?;
        let send_stream = respond.send_response(resp, false)?;
        let recv_stream = req.into_body();
        let gw = Arc::clone(self);
        let unlocked = Arc::clone(unlocked);
        let guard = StreamGuard::new(activity);
        tokio::spawn(async move {
            let _guard = guard;
            if let Err(err) = gw
                .handle_tunnel_frames(
                    H2FrameReader::new_websocket(recv_stream),
                    H2FrameWriter::new_websocket(send_stream),
                    unlocked,
                    client_ip,
                )
                .await
            {
                tracing::debug!(error = %err, "gateway websocket tunnel stream ended");
            }
        });
        Ok(())
    }

    fn dispatch_browser_proxy(
        &self,
        req: http::Request<h2::RecvStream>,
        mut respond: h2::server::SendResponse<bytes::Bytes>,
        activity: &Arc<ConnActivity>,
    ) -> Result<()> {
        let is_connect = req.method() == Method::CONNECT;
        let Some(bp) = &self.browser_proxy else {
            let status = if is_connect {
                StatusCode::METHOD_NOT_ALLOWED
            } else {
                StatusCode::NOT_FOUND
            };
            let resp = Response::builder().status(status).body(())?;
            let _ = respond.send_response(resp, true);
            return Ok(());
        };
        let bp = Arc::clone(bp);
        let guard = StreamGuard::new(activity);
        if is_connect {
            let router = Arc::clone(&self.router);
            tokio::spawn(async move {
                let _guard = guard;
                browser_proxy::handle_connect(bp, router, req, respond).await;
            });
        } else {
            let gw_peer_id = self.identity.peer_id();
            let proxy_protocol = self.proxy_protocol;
            tokio::spawn(async move {
                let _guard = guard;
                browser_proxy::handle_status(bp, gw_peer_id, proxy_protocol, req, respond).await;
            });
        }
        Ok(())
    }

    async fn handshake_tunnel(
        &self,
        reader: &mut H2FrameReader,
        writer: &mut H2FrameWriter,
        unlocked: &UnlockedPrincipals,
    ) -> Result<(
        Session<pqpn_proto::Server, pqpn_proto::Established>,
        Option<Identity>,
    )> {
        let hello_bytes = reader
            .read_message()
            .await?
            .ok_or(Error::Protocol("EOF before ClientHello"))?;
        let client_hello = ClientHello::from_bytes(&hello_bytes)?;
        let suite = client_hello.suite;

        let authorizer = ConnectionAuthorizer {
            allowlist: self.allowlist.as_ref(),
            unverifiable: &self.unverifiable_peers,
            suspended: &self.suspended,
            revoked: &self.revoked,
            router: &self.router,
            kuipa_relay: self.kuipa_relay.as_deref(),
            client_cert: self.client_cert.as_deref(),
            unlocked,
            identity: std::cell::RefCell::default(),
        };
        let (awaiting, server_hello) = Session::new_server().accept_client_hello(
            &self.identity,
            &self.kem,
            &authorizer,
            &client_hello,
        )?;
        let identity = authorizer.identity.take();
        writer.write_message(&server_hello.to_bytes()?).await?;

        let finish_bytes = reader
            .read_message()
            .await?
            .ok_or(Error::Protocol("EOF before ClientFinish"))?;
        let client_finish = ClientFinish::from_bytes(&finish_bytes, suite)?;
        Ok((
            awaiting.handle_client_finish(&self.kem, &client_finish)?,
            identity,
        ))
    }

    async fn handle_tunnel_stream(
        self: Arc<Self>,
        recv_stream: h2::RecvStream,
        send_stream: h2::SendStream<bytes::Bytes>,
        unlocked: Arc<UnlockedPrincipals>,
        client_ip: IpAddr,
    ) -> Result<()> {
        self.handle_tunnel_frames(
            H2FrameReader::new(recv_stream),
            H2FrameWriter::new(send_stream),
            unlocked,
            client_ip,
        )
        .await
    }

    async fn handle_tunnel_frames(
        self: Arc<Self>,
        mut reader: H2FrameReader,
        mut writer: H2FrameWriter,
        unlocked: Arc<UnlockedPrincipals>,
        client_ip: IpAddr,
    ) -> Result<()> {
        let (established, identity) = timeout(
            PQ_HANDSHAKE_TIMEOUT,
            self.handshake_tunnel(&mut reader, &mut writer, &unlocked),
        )
        .await
        .map_err(|_| Error::Protocol("PQPN handshake timed out"))
        .and_then(|r| r)
        .inspect_err(|err| {
            self.counters
                .handshakes_failed
                .fetch_add(1, Ordering::Relaxed);
            tracing::info!(%client_ip, error = %err, "client handshake refused");
        })?;
        self.counters.handshakes_ok.fetch_add(1, Ordering::Relaxed);

        let session_id = established.session_id();
        let peer_id = established.peer_id();
        // Certificate- or kuipa-admitted peers are not in the allowlist and
        // must not be closed by an allowlist reload.
        let admitted_by_allowlist = identity.is_none();
        let (l3_tx, l3_rx) = mpsc::channel::<L3Packets>(1024);
        let routed_subnets = self
            .peer_routes
            .read()
            .ok()
            .and_then(|map| map.get(&peer_id).cloned())
            .unwrap_or_default();
        let assigned_ip = self
            .router
            .register_peer_with_subnets(session_id, peer_id, l3_tx.clone(), routed_subnets.clone())
            .await
            .map_err(|err| match err {
                RegisterError::PoolExhausted => Error::Protocol("virtual IP pool exhausted"),
                RegisterError::PinnedIpUnavailable(ip) => {
                    tracing::warn!(%session_id, %peer_id, %ip, "pinned virtual IP is outside the pool or still in use");
                    Error::Protocol("pinned virtual IP unavailable")
                }
                RegisterError::SubnetConflict(net) => {
                    tracing::warn!(%session_id, %peer_id, %net, "routed subnet already claimed by another peer");
                    Error::Protocol("routed subnet already claimed by another peer")
                }
            })?;

        if let Some(identity) = identity {
            self.router.identify(session_id, identity);
        }
        let assigned_ipv6 = self.router.v6_of(assigned_ip);
        let connected_at = Instant::now();
        let kick = Arc::new(tokio::sync::Notify::new());
        let counters = Arc::new(SessionCounters::default());
        let tcp_budget = Arc::new(AtomicUsize::new(0));
        let session_info = SessionInfo {
            peer_id,
            epoch: established.epoch(),
            assigned_ipv4: assigned_ip,
            assigned_ipv6,
            connected_at,
            kick: Arc::clone(&kick),
            counters: Arc::clone(&counters),
            tcp_budget: Arc::clone(&tcp_budget),
        };
        self.sessions.insert(session_id, session_info).await;
        self.directory.touch(peer_id);
        tracing::info!(
            %session_id, %peer_id, %assigned_ip, %client_ip,
            suite = ?established.suite(),
            "client authenticated"
        );
        let counter_shard = self.counters.alloc_shard();
        let unlocked_seals: Vec<[u8; 16]> = self
            .kuipa_relay
            .as_ref()
            .map(|relay| relay.fresh_host_seals(&unlocked))
            .unwrap_or_default();
        self.run_authenticated_session(
            established,
            admitted_by_allowlist,
            reader,
            writer,
            TunnelSessionInit {
                session_id,
                peer_id,
                client_ip,
                assigned_ip,
                assigned_ipv6,
                connected_at,
                kick,
                counters,
                counter_shard,
                tcp_budget,
                unlocked_seals,
                l3_tx,
                l3_rx,
            },
        )
        .await
    }

    async fn wait_peer_access_ended(&self, peer_id: PeerId, admitted_by_allowlist: bool) {
        tokio::select! {
            () = async {
                if admitted_by_allowlist {
                    self.wait_revoked(peer_id).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            () = self.wait_blocked(peer_id) => {
                tracing::info!(%peer_id, "device suspended or revoked");
            }
            () = self.wait_expired(peer_id) => {
                tracing::info!(%peer_id, "time-limited access ended");
            }
        }
    }

    async fn run_authenticated_session(
        self: Arc<Self>,
        established: Session<pqpn_proto::Server, pqpn_proto::Established>,
        admitted_by_allowlist: bool,
        mut reader: H2FrameReader,
        writer: H2FrameWriter,
        init: TunnelSessionInit,
    ) -> Result<()> {
        let session: SharedServerSession = Arc::new(RwLock::new(established));
        let (out_tx, out_rx) = mpsc::channel::<OutFrame>(1024);
        let wrote = Arc::new(tokio::sync::Notify::new());
        let write_task = spawn_frame_writer(writer, out_rx, Arc::clone(&wrote));
        self.push_route_config(init.assigned_ip, &session, &out_tx)
            .await?;
        self.shares.owner_moved(init.peer_id);
        let shares_push = SharesPush {
            peer_id: init.peer_id,
            see_all: self.sees_all(init.peer_id),
            shares: Arc::clone(&self.shares),
            sessions: Arc::clone(&self.sessions),
            peer_labels: Arc::clone(&self.peer_labels),
            session: Arc::clone(&session),
            out_tx: out_tx.clone(),
            wrote,
        };
        let l3_sender = L3Sender {
            session: Arc::clone(&session),
            out_tx: out_tx.clone(),
            session_counters: Arc::clone(&init.counters),
            gateway_counters: Arc::clone(&self.counters),
            counter_shard: init.counter_shard,
            ring: BufferRing::default(),
        };
        let l3_task = tokio::spawn(l3_sender.run(init.l3_rx));

        if let Ok(mut guard) = self.direct_senders.write() {
            guard.insert(init.session_id, (Arc::clone(&session), out_tx.downgrade()));
        }
        let mut ctx = TunnelSessionCtx {
            session_id: init.session_id,
            peer_id: init.peer_id,
            client_ip: init.client_ip,
            assigned_ip: init.assigned_ip,
            assigned_ipv6: init.assigned_ipv6,
            connected_at: init.connected_at,
            kick: Arc::clone(&init.kick),
            counters: init.counters,
            counter_shard: init.counter_shard,
            table_cache: self.router.table_cache(),
            egress_cache: self.router.egress_cache(),
            shard_of: None,
            l3_tx: init.l3_tx,
            session,
            out_tx,
            tcp_streams: Arc::new(Mutex::new(HashMap::new())),
            tcp_budget: init.tcp_budget,
            screenshare_budget: Arc::new(AtomicUsize::new(0)),
            unlocked_seals: init.unlocked_seals,
            shares_push: Some(AbortOnDrop(tokio::spawn(shares_push.run()))),
        };
        let loop_result = tokio::select! {
            r = self.run_session_loop(&mut reader, &mut ctx) => r,
            () = self.wait_peer_access_ended(init.peer_id, admitted_by_allowlist) => {
                tracing::info!(session_id = %init.session_id, peer_id = %init.peer_id, "peer access ended, closing tunnel and screenshare sessions");
                let _ = self
                    .screenshare
                    .terminate_peer_sessions(init.peer_id, "peer_access_ended")
                    .await;
                let _ = self.file_drop.terminate_peer_transfers(init.peer_id);
                self.revoke_peer_direct_paths(init.peer_id);
                Ok(())
            }
            () = init.kick.notified() => {
                tracing::info!(session_id = %init.session_id, peer_id = %init.peer_id, "session kicked by management");
                Ok(())
            }
        };

        // Before anything that waits for this peer, which may have stopped reading.
        self.cleanup_session_direct_paths(ctx.session_id);
        l3_task.abort();
        ctx.tcp_streams.lock().await.clear();
        drop(ctx.shares_push); // holds a sender too
        drop(ctx.out_tx);
        let _ = write_task.await;
        if ctx.shard_of.is_some() {
            self.router.detach_shard(ctx.assigned_ip, &ctx.l3_tx).await;
        } else {
            self.router.unregister_peer(ctx.assigned_ip).await;
        }
        self.sessions.remove(ctx.session_id).await;
        self.file_drop.cleanup_session_pending(ctx.session_id);
        self.shares.owner_moved(ctx.peer_id);
        self.directory.add_usage(
            ctx.peer_id,
            ctx.counters.rx_bytes(),
            ctx.counters.tx_bytes(),
        );
        self.directory.touch(ctx.peer_id);
        tracing::info!(
            session_id = %ctx.session_id,
            peer_id = %ctx.peer_id,
            assigned_ip = %ctx.assigned_ip,
            "client disconnected"
        );
        loop_result
    }

    async fn run_session_loop(
        &self,
        reader: &mut H2FrameReader,
        ctx: &mut TunnelSessionCtx,
    ) -> Result<()> {
        // Probe quietly, and drop a peer that answers nothing for a whole
        // `dead_peer_timeout`: its virtual IP and routes are freed.
        let probe = spawn_keepalive_probes(
            Arc::clone(&ctx.session),
            ctx.out_tx.clone(),
            self.dead_peer_timeout / 3,
        );
        let _probe = AbortOnDrop(probe);
        while let Some(mut wire) = timeout(self.dead_peer_timeout, reader.read_message_mut())
            .await
            .map_err(|_| Error::Protocol("peer unresponsive"))??
        {
            let (hdr, pt_len) = {
                let guard = ctx.session.read().await;
                guard.open_wire_in_place(&mut wire)?
            };
            let wire = wire.freeze();
            let payload = &wire[FRAME_HEADER_LEN..FRAME_HEADER_LEN + pt_len];
            if hdr.kind == FrameKind::ShardJoin {
                self.handle_shard_join(payload, ctx).await?;
                continue;
            }
            if self.dispatch_frame(&hdr, &wire, pt_len, ctx).await? {
                break;
            }
        }
        Ok(())
    }

    async fn handle_shard_join(&self, payload: &[u8], ctx: &mut TunnelSessionCtx) -> Result<()> {
        let raw: [u8; 16] = payload
            .try_into()
            .map_err(|_| Error::Protocol("malformed ShardJoin"))?;
        if ctx.shard_of.is_some() {
            return Err(Error::Protocol("duplicate ShardJoin"));
        }
        let primary = SessionId::from_bytes(raw);
        let ip = self
            .router
            .attach_shard(primary, ctx.peer_id, ctx.l3_tx.clone())
            .await
            .ok_or(Error::Protocol("ShardJoin rejected"))?;
        // This connection no longer needs its own address.
        self.router.unregister_peer(ctx.assigned_ip).await;
        ctx.assigned_ip = ip;
        ctx.shard_of = Some(primary);
        ctx.shares_push = None; // the primary connection carries it
        tracing::info!(session_id = %ctx.session_id, %primary, %ip, "connection joined as data shard");
        Ok(())
    }

    fn route_ip(&self, ctx: &mut TunnelSessionCtx, packet: &Bytes) {
        if self.serve_dns_stub(ctx.peer_id, ctx.assigned_ip, packet) {
            return;
        }
        let noise = is_link_noise(packet, self.router.ipv6_prefix().is_some());
        let outcome = self.router.route_packet_cached(
            ctx.sender(),
            ctx.assigned_ip,
            packet.clone(),
            &mut ctx.table_cache,
            &mut ctx.egress_cache,
        );
        self.note_direct_traffic(ctx, outcome, packet.len());
        self.log_route_outcome(ctx, packet, outcome, noise);
    }

    fn route_ip_batch(&self, ctx: &mut TunnelSessionCtx, backing: &Bytes, packets: &[&[u8]]) {
        if self.dns.stub_addr().is_some() {
            // Rare path: answer DNS queries, route the rest one by one.
            let rest: Vec<&[u8]> = packets
                .iter()
                .copied()
                .filter(|pkt| !self.serve_dns_stub(ctx.peer_id, ctx.assigned_ip, pkt))
                .collect();
            if rest.len() != packets.len() {
                for pkt in rest {
                    self.route_ip(ctx, &Bytes::copy_from_slice(pkt));
                }
                return;
            }
        }
        let ipv6_enabled = self.router.ipv6_prefix().is_some();
        let issues = self.router.route_batch_cached(
            ctx.sender(),
            ctx.assigned_ip,
            backing,
            packets,
            &mut ctx.table_cache,
            &mut ctx.egress_cache,
        );
        if self.direct.config().active_trigger().is_some() {
            let mut per_peer: HashMap<SessionId, u64> = HashMap::new();
            let now = Instant::now();
            for pkt in packets {
                if let Ok(meta) = pqpn_proto::inspect_ip_packet(pkt)
                    && let Some(dst_sid) = self.router.peer_session_for(meta.dst)
                    && dst_sid != ctx.sender()
                {
                    *per_peer.entry(dst_sid).or_default() += pkt.len() as u64;
                }
            }
            for (dst_sid, bytes) in per_peer {
                if self
                    .direct
                    .note_pair_traffic(ctx.sender(), dst_sid, bytes, now)
                {
                    self.spawn_lazy_direct_offer(ctx.sender(), dst_sid);
                }
            }
        }
        for (idx, outcome) in issues {
            let noise = is_link_noise(packets[idx], ipv6_enabled);
            self.log_route_outcome(ctx, packets[idx], outcome, noise);
        }
    }

    fn log_route_outcome(
        &self,
        ctx: &TunnelSessionCtx,
        packet: &[u8],
        outcome: RouteOutcome,
        noise: bool,
    ) {
        let (session_id, assigned_ip) = (ctx.session_id, ctx.assigned_ip);
        if matches!(
            outcome,
            RouteOutcome::NoRoute | RouteOutcome::SpoofedSource | RouteOutcome::DeniedByAcl
        ) {
            self.counters
                .shard(ctx.counter_shard)
                .dropped_packets
                .fetch_add(1, Ordering::Relaxed);
        }
        if outcome == RouteOutcome::NoRoute {
            tracing::debug!(%session_id, %assigned_ip, "no route for L3 packet");
        }
        if matches!(
            outcome,
            RouteOutcome::SpoofedSource | RouteOutcome::DeniedByAcl
        ) {
            if noise {
                // Interface bring-up chatter (IPv6 ND/MLD, `0.0.0.0` probes)
                // is dropped by design; it is not an attack worth a warning.
                tracing::debug!(%session_id, %assigned_ip, ?outcome, "dropped link-local L3 packet");
            } else if outcome == RouteOutcome::SpoofedSource {
                tracing::warn!(%session_id, %assigned_ip, ?outcome, "dropped L3 packet");
            } else if let Some(packet) = Packet::parse(packet) {
                let (dest, traffic) = (packet.dst, packet.traffic());
                if let Some(denial) = self.router.denial(ctx.sender(), dest, traffic) {
                    tracing::warn!(
                        %session_id,
                        %assigned_ip,
                        device = device_name(&self.peer_labels, denial.peer_id),
                        user = denial.user,
                        %dest,
                        %traffic,
                        reason = denial.reason,
                        repeated = denial.repeated,
                        ?outcome,
                        "dropped L3 packet"
                    );
                }
            }
        }
    }

    async fn push_route_config(
        &self,
        assigned_ip: Ipv4Addr,
        session: &SharedServerSession,
        out_tx: &mpsc::Sender<OutFrame>,
    ) -> Result<()> {
        let route_cfg = RouteConfig {
            assigned_ipv4: Some(assigned_ip),
            assigned_ipv6: self.router.v6_of(assigned_ip),
            routes: self.pushed_routes.clone(),
            dns_servers: self.dns_servers.clone(),
            dns_domains: self.dns_domains.clone(),
            mtu: self.mtu,
        };
        let cfg_wire = {
            let guard = session.read().await;
            guard
                .seal_frame(&PlainFrame {
                    kind: FrameKind::RouteConfig,
                    stream_id: 0,
                    payload: route_cfg.to_bytes()?,
                })?
                .to_bytes()?
        };
        let _ = out_tx.send(OutFrame::Wire(cfg_wire)).await;
        Ok(())
    }

    async fn spawn_mgmt_stream(&self, stream_id: u32, ctx: &TunnelSessionCtx) {
        if ctx.tcp_budget.fetch_add(1, Ordering::AcqRel) >= MAX_TCP_STREAMS_PER_SESSION {
            ctx.tcp_budget.fetch_sub(1, Ordering::AcqRel);
            send_tcp_close(&ctx.session, stream_id, &ctx.out_tx, None).await;
            return;
        }
        let (tx, rx) = mpsc::channel::<Vec<u8>>(256);
        ctx.tcp_streams.lock().await.insert(stream_id, tx);
        let mgmt_ctx = MgmtContext {
            caller: ctx.peer_id,
            caller_session: ctx.sender(),
            gateway_peer_id: self.identity.peer_id(),
            started_at: self.started_at,
            mtu: self.mtu,
            pushed_routes: self.pushed_routes.clone(),
            dns_servers: self.dns_servers.clone(),
            dead_peer_timeout: self.dead_peer_timeout,
            proxy_protocol: self.proxy_protocol,
            proxy_protocol_from: self.proxy_protocol_from.clone(),
            kuipa_relay_enabled: self.kuipa_relay.is_some(),
            join: self.join.clone(),
            allowlist: Arc::clone(&self.allowlist),
            unverifiable_peers: Arc::clone(&self.unverifiable_peers),
            suspended: Arc::clone(&self.suspended),
            revoked: Arc::clone(&self.revoked),
            shares: Arc::clone(&self.shares),
            screenshare: Arc::clone(&self.screenshare),
            file_drop: Arc::clone(&self.file_drop),
            direct: Arc::clone(&self.direct),
            events: Arc::clone(&self.events),
            tls_not_after: Arc::clone(&self.tls_not_after),
            client_cert_enabled: self.client_cert.is_some(),
            peer_routes: Arc::clone(&self.peer_routes),
            peer_labels: Arc::clone(&self.peer_labels),
            peer_owners: Arc::clone(&self.peer_owners),
            directory: Arc::clone(&self.directory),
            dns: Arc::clone(&self.dns),
            peers_generation: self.peers_generation.clone(),
            sessions: Arc::clone(&self.sessions),
            router: Arc::clone(&self.router),
            browser_proxy: self.browser_proxy.clone(),
            counters: Arc::clone(&self.counters),
        };
        // One runtime branch on the sealed marker type; each arm is a
        // distinct monomorphized dispatch, so mutation handlers are
        // unreachable from non-admin roles at compile time.
        if self.mgmt.is_admin(ctx.peer_id) {
            spawn_mgmt_stream(MgmtStreamParams {
                stream_id,
                role: Admin,
                rx,
                session: Arc::clone(&ctx.session),
                out_tx: ctx.out_tx.clone(),
                tcp_streams: Arc::clone(&ctx.tcp_streams),
                tcp_budget: Arc::clone(&ctx.tcp_budget),
                ctx: mgmt_ctx,
            });
        } else if self.mgmt.is_observer(ctx.peer_id) {
            spawn_mgmt_stream(MgmtStreamParams {
                stream_id,
                role: Observer,
                rx,
                session: Arc::clone(&ctx.session),
                out_tx: ctx.out_tx.clone(),
                tcp_streams: Arc::clone(&ctx.tcp_streams),
                tcp_budget: Arc::clone(&ctx.tcp_budget),
                ctx: mgmt_ctx,
            });
        } else if self.mgmt.is_member(ctx.peer_id) {
            spawn_mgmt_stream(MgmtStreamParams {
                stream_id,
                role: Member,
                rx,
                session: Arc::clone(&ctx.session),
                out_tx: ctx.out_tx.clone(),
                tcp_streams: Arc::clone(&ctx.tcp_streams),
                tcp_budget: Arc::clone(&ctx.tcp_budget),
                ctx: mgmt_ctx,
            });
        } else {
            spawn_mgmt_stream(MgmtStreamParams {
                stream_id,
                role: Peer,
                rx,
                session: Arc::clone(&ctx.session),
                out_tx: ctx.out_tx.clone(),
                tcp_streams: Arc::clone(&ctx.tcp_streams),
                tcp_budget: Arc::clone(&ctx.tcp_budget),
                ctx: mgmt_ctx,
            });
        }
    }

    async fn acquire_screenshare_stream_guard(
        stream_id: u32,
        ctx: &TunnelSessionCtx,
    ) -> Option<crate::screenshare::StreamCleanupGuard> {
        let guard = crate::screenshare::StreamCleanupGuard::try_acquire(
            stream_id,
            Arc::clone(&ctx.tcp_streams),
            Arc::clone(&ctx.screenshare_budget),
            MAX_SCREENSHARE_STREAMS_PER_SESSION,
        );
        if guard.is_none() {
            send_tcp_close(
                &ctx.session,
                stream_id,
                &ctx.out_tx,
                Some(OpenFailure::Busy),
            )
            .await;
        }
        guard
    }

    async fn handle_screenshare_target(
        &self,
        stream_id: u32,
        target: crate::screenshare::ScreenshareTarget<'_>,
        ctx: &TunnelSessionCtx,
    ) {
        use crate::screenshare::{HostStreamInit, ScreenshareTarget};

        match target {
            ScreenshareTarget::HostControl => {
                let groups = self.router.session_groups(ctx.sender());
                if !self.screenshare.config().can_register_host(
                    ctx.peer_id,
                    &groups,
                    &ctx.unlocked_seals,
                ) {
                    tracing::warn!(peer_id = %ctx.peer_id, "denied @pqpn-screenshare-host registration");
                    send_tcp_close(
                        &ctx.session,
                        stream_id,
                        &ctx.out_tx,
                        Some(OpenFailure::Denied),
                    )
                    .await;
                    return;
                }
                let Some(guard) = Self::acquire_screenshare_stream_guard(stream_id, ctx).await
                else {
                    return;
                };
                let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
                ctx.tcp_streams.lock().await.insert(stream_id, tx);
                let label = self
                    .peer_labels
                    .read()
                    .ok()
                    .and_then(|m| m.get(&ctx.peer_id).cloned());
                let owner = self
                    .peer_owners
                    .read()
                    .ok()
                    .and_then(|m| m.get(&ctx.peer_id).cloned());
                self.screenshare.spawn_host_stream(HostStreamInit {
                    peer_id: ctx.peer_id,
                    host_session_id: ctx.sender(),
                    label,
                    owner,
                    groups,
                    stream_id,
                    rx,
                    session: Arc::clone(&ctx.session),
                    out_tx: ctx.out_tx.clone(),
                    tcp_streams: Arc::clone(&ctx.tcp_streams),
                    guard,
                    events: Arc::clone(&self.events),
                });
            }
            ScreenshareTarget::Splice { role, token } => {
                let Some(guard) = Self::acquire_screenshare_stream_guard(stream_id, ctx).await
                else {
                    return;
                };
                let (tx, rx) = mpsc::channel::<Vec<u8>>(256);
                ctx.tcp_streams.lock().await.insert(stream_id, tx);
                let ep = SpliceEndpoint::new(
                    stream_id,
                    rx,
                    Arc::clone(&ctx.session),
                    ctx.out_tx.clone(),
                    Arc::clone(&ctx.tcp_streams),
                    guard,
                );
                if let Err(reason) = self.screenshare.attach_splice_endpoint(
                    role,
                    token,
                    ctx.peer_id,
                    ctx.sender(),
                    ep,
                ) {
                    ctx.tcp_streams.lock().await.remove(&stream_id);
                    send_tcp_close(&ctx.session, stream_id, &ctx.out_tx, Some(reason)).await;
                }
            }
        }
    }

    async fn handle_file_drop_target(
        &self,
        stream_id: u32,
        target: crate::file_drop::FileDropTarget<'_>,
        ctx: &TunnelSessionCtx,
    ) {
        use crate::file_drop::{FileDropTarget, ReceiverStreamInit};

        match target {
            FileDropTarget::ReceiverControl => {
                let groups = self.router.session_groups(ctx.sender());
                if !self
                    .file_drop
                    .config()
                    .can_register_receiver(ctx.peer_id, &groups)
                {
                    tracing::warn!(peer_id = %ctx.peer_id, "denied @pqpn-file-host registration");
                    send_tcp_close(
                        &ctx.session,
                        stream_id,
                        &ctx.out_tx,
                        Some(OpenFailure::Denied),
                    )
                    .await;
                    return;
                }
                let Some(guard) = Self::acquire_screenshare_stream_guard(stream_id, ctx).await
                else {
                    return;
                };
                let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
                ctx.tcp_streams.lock().await.insert(stream_id, tx);
                let label = self
                    .peer_labels
                    .read()
                    .ok()
                    .and_then(|m| m.get(&ctx.peer_id).cloned());
                let owner = self
                    .peer_owners
                    .read()
                    .ok()
                    .and_then(|m| m.get(&ctx.peer_id).cloned());
                self.file_drop.spawn_receiver_stream(ReceiverStreamInit {
                    peer_id: ctx.peer_id,
                    session_id: ctx.sender(),
                    label,
                    owner,
                    groups,
                    stream_id,
                    rx,
                    session: Arc::clone(&ctx.session),
                    out_tx: ctx.out_tx.clone(),
                    tcp_streams: Arc::clone(&ctx.tcp_streams),
                    guard,
                    events: Arc::clone(&self.events),
                });
            }
            FileDropTarget::Splice { role, token } => {
                let Some(guard) = Self::acquire_screenshare_stream_guard(stream_id, ctx).await
                else {
                    return;
                };
                let (tx, rx) = mpsc::channel::<Vec<u8>>(256);
                ctx.tcp_streams.lock().await.insert(stream_id, tx);
                let ep = SpliceEndpoint::new(
                    stream_id,
                    rx,
                    Arc::clone(&ctx.session),
                    ctx.out_tx.clone(),
                    Arc::clone(&ctx.tcp_streams),
                    guard,
                );
                if let Err(reason) = self.file_drop.attach_splice_endpoint(
                    role,
                    token,
                    ctx.peer_id,
                    ctx.sender(),
                    ep,
                ) {
                    ctx.tcp_streams.lock().await.remove(&stream_id);
                    send_tcp_close(&ctx.session, stream_id, &ctx.out_tx, Some(reason)).await;
                }
            }
        }
    }

    async fn handle_tcp_open(&self, stream_id: u32, target: String, ctx: &TunnelSessionCtx) {
        if target == MGMT_TARGET {
            self.spawn_mgmt_stream(stream_id, ctx).await;
            return;
        }
        if let Some(ss_target) = crate::screenshare::ScreenshareTarget::parse(&target) {
            self.handle_screenshare_target(stream_id, ss_target, ctx)
                .await;
            return;
        }
        if let Some(fd_target) = crate::file_drop::FileDropTarget::parse(&target) {
            self.handle_file_drop_target(stream_id, fd_target, ctx)
                .await;
            return;
        }
        if ctx.tcp_budget.fetch_add(1, Ordering::AcqRel) >= MAX_TCP_STREAMS_PER_SESSION {
            ctx.tcp_budget.fetch_sub(1, Ordering::AcqRel);
            tracing::warn!(session_id = %ctx.session_id, "per-session TCP stream limit reached");
            send_tcp_close(
                &ctx.session,
                stream_id,
                &ctx.out_tx,
                Some(OpenFailure::Busy),
            )
            .await;
            return;
        }
        let target = match self.rewrite_private_target(ctx.peer_id, target).await {
            Ok(t) => t,
            Err(reason) => {
                ctx.tcp_budget.fetch_sub(1, Ordering::AcqRel);
                send_tcp_close(&ctx.session, stream_id, &ctx.out_tx, Some(reason)).await;
                return;
            }
        };
        // Register before the dial so client data that follows the open is
        // queued instead of dropped.
        let (tx, rx) = mpsc::channel::<Vec<u8>>(256);
        ctx.tcp_streams.lock().await.insert(stream_id, tx);
        spawn_outbound_tcp(
            OutboundTcp {
                stream_id,
                target,
                rx,
                sender: ctx.sender(),
                peer_labels: Arc::clone(&self.peer_labels),
                router: Arc::clone(&self.router),
                session: Arc::clone(&ctx.session),
                out_tx: ctx.out_tx.clone(),
                tcp_streams: Arc::clone(&ctx.tcp_streams),
                session_counters: Arc::clone(&ctx.counters),
                gateway_counters: Arc::clone(&self.counters),
                counter_shard: ctx.counter_shard,
            },
            Arc::clone(&ctx.tcp_budget),
        );
    }

    /// Replace a service alias or `<device>.<suffix>` host with the device's
    /// current virtual address. Looked up on every open, so disconnects and
    /// address reuse are always reflected; only devices `caller` may see in the
    /// directory resolve.
    async fn rewrite_private_target(
        &self,
        caller: PeerId,
        target: String,
    ) -> std::result::Result<String, OpenFailure> {
        use crate::dns::PrivateHost;
        if self.dns.names.suffix.is_none() {
            return Ok(target);
        }
        let Some((host, port)) = target.rsplit_once(':') else {
            return Ok(target);
        };
        let Some(label) = self.dns.names.private_label(host) else {
            return Ok(target);
        };
        match self
            .dns
            .private_host(caller, self.sees_all(caller), &label)
            .await
        {
            PrivateHost::Alias(host) => Ok(format!("{host}:{port}")),
            PrivateHost::Device(ip) => Ok(format!("{ip}:{port}")),
            PrivateHost::Missing => Err(OpenFailure::ResolveFailed),
        }
    }

    fn sees_all(&self, peer: PeerId) -> bool {
        self.mgmt.sees_all(peer)
    }

    /// Answer `packet` in the gateway when it is a DNS query to the stub.
    fn serve_dns_stub(&self, peer: PeerId, assigned_ip: Ipv4Addr, packet: &[u8]) -> bool {
        let Some(stub) = self.dns.stub_addr() else {
            return false;
        };
        let Some(q) = crate::dns::udp_query(packet, stub) else {
            return false;
        };
        if q.src != assigned_ip {
            return false; // the router drops it as a spoofed source
        }
        let Ok(slot) = Arc::clone(&self.dns_slots).try_acquire_owned() else {
            return true;
        };
        let (dns, router, see_all) = (
            Arc::clone(&self.dns),
            Arc::clone(&self.router),
            self.sees_all(peer),
        );
        let (payload, sport) = (q.payload.to_vec(), q.sport);
        tokio::spawn(async move {
            if let Some(resp) = dns.answer(peer, see_all, &payload).await {
                let pkt = crate::dns::udp_reply(stub, assigned_ip, sport, &resp);
                let _ = router.deliver_from_egress(pkt);
            }
            drop(slot);
        });
        true
    }

    fn record_rx(&self, ctx: &TunnelSessionCtx, packets: u64, bytes: u64) {
        ctx.counters.add_rx(packets, bytes);
        let shard = self.counters.shard(ctx.counter_shard);
        if packets > 0 {
            shard.rx_packets.fetch_add(packets, Ordering::Relaxed);
        }
        shard.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Move the session to the next key epoch.
    async fn handle_rekey(&self, ctx: &TunnelSessionCtx, payload: &[u8]) -> Result<()> {
        // Enqueue the ack (sealed under the old epoch) while still
        // holding the session write lock so no frame sealed under the
        // new epoch can be queued ahead of it.
        let new_epoch = {
            let mut guard = ctx.session.write().await;
            let ack = guard.respond_rekey(payload)?;
            let _ = ctx.out_tx.send(OutFrame::Wire(ack.to_bytes()?)).await;
            guard.epoch()
        };
        ctx.counters.rekeys.fetch_add(1, Ordering::Relaxed);
        self.counters.rekeys.fetch_add(1, Ordering::Relaxed);
        self.sessions
            .insert(
                ctx.session_id,
                SessionInfo {
                    peer_id: ctx.peer_id,
                    epoch: new_epoch,
                    assigned_ipv4: ctx.assigned_ip,
                    assigned_ipv6: ctx.assigned_ipv6,
                    connected_at: ctx.connected_at,
                    kick: Arc::clone(&ctx.kick),
                    counters: Arc::clone(&ctx.counters),
                    tcp_budget: Arc::clone(&ctx.tcp_budget),
                },
            )
            .await;
        tracing::info!(
            session_id = %ctx.session_id,
            epoch = new_epoch,
            "gateway rotated session epoch"
        );
        Ok(())
    }

    /// Route one GSO super-packet: a 10-byte `virtio_net_hdr` and the packet.
    fn route_gso(&self, ctx: &mut TunnelSessionCtx, frame: &Bytes) {
        let Some(hdr) = frame.first_chunk::<10>() else {
            return;
        };
        let pkt = frame.slice(hdr.len()..);
        self.record_rx(ctx, 1, pkt.len() as u64);
        let noise = is_link_noise(&pkt, self.router.ipv6_prefix().is_some());
        let outcome = self.router.route_gso_packet_cached(
            ctx.sender(),
            ctx.assigned_ip,
            *hdr,
            pkt.clone(),
            &mut ctx.table_cache,
            &mut ctx.egress_cache,
        );
        self.note_direct_traffic(ctx, outcome, pkt.len());
        self.log_route_outcome(ctx, &pkt, outcome, noise);
    }

    async fn dispatch_frame(
        &self,
        hdr: &FrameHeader,
        wire: &Bytes,
        pt_len: usize,
        ctx: &mut TunnelSessionCtx,
    ) -> Result<bool> {
        let payload = &wire[FRAME_HEADER_LEN..FRAME_HEADER_LEN + pt_len];
        match hdr.kind {
            FrameKind::IpPacket => {
                self.record_rx(ctx, 1, pt_len as u64);
                self.route_ip(
                    ctx,
                    &wire.slice(FRAME_HEADER_LEN..FRAME_HEADER_LEN + pt_len),
                );
            }
            FrameKind::IpPacketBatch => {
                let mut pkts = Vec::with_capacity(64);
                for pkt in unpack_ip_batch(payload) {
                    pkts.push(pkt?);
                }
                let byte_count: u64 = pkts.iter().map(|p| p.len() as u64).sum();
                self.record_rx(ctx, pkts.len() as u64, byte_count);
                self.route_ip_batch(ctx, wire, &pkts);
            }
            FrameKind::TcpOpen => {
                let target = String::from_utf8(payload.to_vec())
                    .map_err(|_| Error::Protocol("invalid TcpOpen target"))?;
                self.handle_tcp_open(hdr.stream_id, target, ctx).await;
            }
            FrameKind::TcpData => {
                self.record_rx(ctx, 0, payload.len() as u64);
                let tx = ctx.tcp_streams.lock().await.get(&hdr.stream_id).cloned();
                if let Some(tx) = tx {
                    let _ = tx.send(payload.to_vec()).await;
                }
            }
            FrameKind::TcpClose => {
                let _ = ctx.tcp_streams.lock().await.remove(&hdr.stream_id);
            }
            FrameKind::RekeyInit => self.handle_rekey(ctx, payload).await?,
            FrameKind::Keepalive => {
                // Empty payload = probe (reply once with [0x01] pong).
                // Non-empty payload = pong (do not echo, avoiding a ping-pong storm).
                if payload.is_empty() {
                    let pong_wire = {
                        let guard = ctx.session.read().await;
                        guard
                            .seal_frame(&PlainFrame {
                                kind: FrameKind::Keepalive,
                                stream_id: 0,
                                payload: vec![0x01],
                            })?
                            .to_bytes()?
                    };
                    let _ = ctx.out_tx.send(OutFrame::Wire(pong_wire)).await;
                }
            }
            FrameKind::IpGsoPacket => self.route_gso(
                ctx,
                &wire.slice(FRAME_HEADER_LEN..FRAME_HEADER_LEN + pt_len),
            ),
            FrameKind::VnetCaps => {
                self.router.enable_peer_gso(ctx.assigned_ip);
                send_tcp_frame(
                    &ctx.session,
                    FrameKind::VnetCaps,
                    0,
                    Vec::new(),
                    &ctx.out_tx,
                )
                .await;
            }
            FrameKind::DirectControl => {
                self.handle_direct_control(ctx, payload).await;
            }
            FrameKind::Close => return Ok(true),
            FrameKind::UdpDatagram
            | FrameKind::RekeyAck
            | FrameKind::RouteConfig
            | FrameKind::TcpOpenOk
            | FrameKind::Shares
            | FrameKind::ShardJoin => {}
        }
        Ok(false)
    }
}

fn load_event_log(path: Option<std::path::PathBuf>, keep: usize) -> Arc<crate::events::EventLog> {
    let keep = if keep == 0 { 1000 } else { keep };
    Arc::new(crate::events::EventLog::load(path, keep))
}

/// How long a session may take to accept a pushed [`DirectControl`] frame.
const DIRECT_PUSH_TIMEOUT: Duration = Duration::from_secs(5);

/// Push [`DirectControl`] frames to their target live sessions, each on its own
/// task, so that a peer that does not read delays nobody else's revocation.
/// Frames may overtake each other: a revocation that arrives before its offer
/// still applies.
fn push_direct_controls(senders: &DirectSenderMap, messages: Vec<(SessionId, DirectControl)>) {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let Ok(guard) = senders.read() else {
        tracing::error!("direct path sender registry lock poisoned");
        return;
    };
    for (sid, msg) in messages {
        let Some((session, out_tx)) = guard
            .get(&sid)
            .and_then(|(session, tx)| Some((Arc::clone(session), tx.upgrade()?)))
        else {
            continue;
        };
        let bytes = match msg.to_bytes() {
            Ok(bytes) => bytes,
            Err(err) => {
                tracing::error!(session_id = %sid, error = %err, "cannot encode DirectControl");
                continue;
            }
        };
        runtime.spawn(async move {
            let push = send_tcp_frame(&session, FrameKind::DirectControl, 0, bytes, &out_tx);
            if timeout(DIRECT_PUSH_TIMEOUT, push).await.is_err() {
                tracing::warn!(session_id = %sid, "peer does not read; DirectControl not sent");
            }
        });
    }
}

/// The next message. Calls `idle` once if none comes for [`BUFFERS_IDLE`].
async fn recv_or_idle<T>(rx: &mut mpsc::Receiver<T>, idle: impl FnOnce()) -> Option<T> {
    if let Ok(message) = rx.try_recv() {
        return Some(message);
    }
    if let Ok(message) = tokio::time::timeout(BUFFERS_IDLE, rx.recv()).await {
        return message;
    }
    idle();
    rx.recv().await
}

fn spawn_frame_writer(
    mut writer: H2FrameWriter,
    mut out_rx: mpsc::Receiver<OutFrame>,
    wrote: Arc<tokio::sync::Notify>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut batch: Vec<OutFrame> = Vec::with_capacity(WRITE_BATCH);
        let mut preframed: Vec<Bytes> = Vec::with_capacity(WRITE_BATCH);
        while let Some(frame) = recv_or_idle(&mut out_rx, || writer.release_buffers()).await {
            // Coalesce whatever is already queued into one h2 write.
            let mut bytes = frame.len();
            batch.push(frame);
            while batch.len() < WRITE_BATCH && bytes < WRITE_BYTES {
                match out_rx.try_recv() {
                    Ok(f) => {
                        bytes += f.len();
                        batch.push(f);
                    }
                    Err(_) => break,
                }
            }
            let res = if writer.is_raw_h2()
                && batch.iter().all(|f| matches!(f, OutFrame::Preframed(_)))
            {
                preframed.extend(batch.drain(..).filter_map(|f| match f {
                    OutFrame::Preframed(b) => Some(b),
                    OutFrame::Wire(_) => None,
                }));
                writer.write_preframed(&mut preframed).await
            } else {
                let slices: Vec<&[u8]> = batch
                    .iter()
                    .map(|f| match f {
                        OutFrame::Wire(v) => v.as_slice(),
                        OutFrame::Preframed(b) => &b[4..],
                    })
                    .collect();
                let res = writer.write_messages(&slices).await;
                batch.clear();
                res
            };
            if res.is_err() {
                break;
            }
            wrote.notify_waiters();
        }
        let _ = writer.finish();
    })
}

/// Where the body of a frame starts: after the HTTP/2 message length and the header.
const FRAME_BODY_START: usize = 4 + FRAME_HEADER_LEN;

/// Seals the L3 packets for one session and queues them for its frame writer.
struct L3Sender {
    session: SharedServerSession,
    out_tx: mpsc::Sender<OutFrame>,
    session_counters: Arc<SessionCounters>,
    gateway_counters: Arc<GatewayCounters>,
    counter_shard: usize,
    ring: BufferRing,
}

impl L3Sender {
    /// Run until there are no more packets or the frame writer has ended.
    async fn run(mut self, mut rx: mpsc::Receiver<L3Packets>) {
        let mut carry: Option<(L3Packets, usize)> = None;
        loop {
            let (first, start_idx) = match carry.take() {
                Some(c) => c,
                None => match recv_or_idle(&mut rx, || self.ring.clear()).await {
                    Some(p) => (p, 0),
                    None => return,
                },
            };
            let sent = match first {
                L3Packets::GsoFramed(framed) => self.send_gso_framed(framed).await,
                L3Packets::Gso { hdr, data } => self.send_gso(hdr, &data).await,
                packets @ (L3Packets::One(_) | L3Packets::Batch { .. }) => {
                    let sent;
                    (sent, carry) = self.send_batch(packets, start_idx, &mut rx).await;
                    sent
                }
            };
            if sent.is_break() {
                return;
            }
        }
    }

    /// Send a GSO super-packet that is already laid out for sealing.
    async fn send_gso_framed(&self, mut framed: BytesMut) -> ControlFlow<()> {
        let overhead = FRAME_BODY_START + 10 + pqpn_crypto::TAG_LEN;
        if framed.len() <= overhead || framed.len() - overhead + 10 > MAX_FRAME_PAYLOAD {
            return ControlFlow::Continue(());
        }
        let byte_count = (framed.len() - overhead) as u64;
        if !self.seal(FrameKind::IpGsoPacket, &mut framed).await {
            return ControlFlow::Continue(());
        }
        self.queue(framed.freeze(), 1, byte_count).await
    }

    async fn send_gso(&mut self, hdr: [u8; 10], data: &[u8]) -> ControlFlow<()> {
        if hdr.len() + data.len() > MAX_FRAME_PAYLOAD {
            return ControlFlow::Continue(());
        }
        let mut buf = self.new_frame();
        buf.extend_from_slice(&hdr);
        buf.extend_from_slice(data);
        self.send_frame(FrameKind::IpGsoPacket, buf, 1, data.len() as u64)
            .await
    }

    /// Send `first` from its packet `start_idx` on, together with what else is queued
    /// and fits. Returns what did not fit.
    async fn send_batch(
        &mut self,
        first: L3Packets,
        start_idx: usize,
        rx: &mut mpsc::Receiver<L3Packets>,
    ) -> (ControlFlow<()>, Option<(L3Packets, usize)>) {
        let mut buf = self.new_frame();
        let mut pkt_count = 0usize;
        let mut byte_count = 0u64;
        let mut carry = append_l3_item(first, start_idx, &mut buf, &mut pkt_count, &mut byte_count);
        while carry.is_none()
            && pkt_count < IP_BATCH_MAX
            && buf.len() - FRAME_BODY_START < IP_BATCH_BYTES
            && let Ok(item) = rx.try_recv()
        {
            carry = append_l3_item(item, 0, &mut buf, &mut pkt_count, &mut byte_count);
        }
        if pkt_count == 0 {
            self.ring.put(buf);
            return (ControlFlow::Continue(()), carry);
        }
        let kind = if pkt_count == 1 {
            // Single packet: shift out the 2-byte batch item length prefix.
            buf.copy_within(FRAME_BODY_START + 2.., FRAME_BODY_START);
            buf.truncate(buf.len() - 2);
            FrameKind::IpPacket
        } else {
            FrameKind::IpPacketBatch
        };
        let sent = self
            .send_frame(kind, buf, pkt_count as u64, byte_count)
            .await;
        (sent, carry)
    }

    /// A buffer with room for the largest frame, ready for its body.
    fn new_frame(&mut self) -> BytesMut {
        let mut buf = self
            .ring
            .take(FRAME_BODY_START + IP_BATCH_BYTES + pqpn_crypto::TAG_LEN);
        buf.resize(FRAME_BODY_START, 0);
        buf
    }

    /// Seal and queue a frame from [`new_frame`](Self::new_frame) with its body.
    async fn send_frame(
        &mut self,
        kind: FrameKind,
        mut buf: BytesMut,
        packets: u64,
        bytes: u64,
    ) -> ControlFlow<()> {
        buf.resize(buf.len() + pqpn_crypto::TAG_LEN, 0);
        let sealed = self.seal(kind, &mut buf).await;
        let frame = sealed.then(|| buf.split().freeze());
        self.ring.put(buf);
        match frame {
            Some(frame) => self.queue(frame, packets, bytes).await,
            None => ControlFlow::Continue(()),
        }
    }

    /// Seal `buf` in place and write its message length. A frame that cannot be
    /// sealed is to be dropped.
    async fn seal(&self, kind: FrameKind, buf: &mut [u8]) -> bool {
        let (len, wire) = buf.split_at_mut(4);
        let sealed = self.session.read().await.seal_wire_in_place(kind, 0, wire);
        len.copy_from_slice(&u32::try_from(wire.len()).unwrap_or(u32::MAX).to_be_bytes());
        sealed.is_ok()
    }

    /// Queue a sealed frame and count it. Breaks if the writer has ended.
    async fn queue(&self, frame: Bytes, packets: u64, bytes: u64) -> ControlFlow<()> {
        if self.out_tx.send(OutFrame::Preframed(frame)).await.is_err() {
            return ControlFlow::Break(());
        }
        self.session_counters.add_tx(packets, bytes);
        let shard = self.gateway_counters.shard(self.counter_shard);
        shard.tx_packets.fetch_add(packets, Ordering::Relaxed);
        shard.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
        ControlFlow::Continue(())
    }
}

fn append_l3_item(
    item: L3Packets,
    from_idx: usize,
    buf: &mut BytesMut,
    pkt_count: &mut usize,
    byte_count: &mut u64,
) -> Option<(L3Packets, usize)> {
    if matches!(item, L3Packets::Gso { .. } | L3Packets::GsoFramed(_)) {
        return Some((item, 0));
    }
    for idx in from_idx..item.len() {
        let Some(pkt) = item.packet(idx) else {
            break;
        };
        let Ok(len) = u16::try_from(pkt.len()) else {
            continue;
        };
        if pkt.is_empty() {
            continue;
        }
        if *pkt_count > 0
            && (*pkt_count >= IP_BATCH_MAX
                || (buf.len() - FRAME_BODY_START) + 2 + pkt.len() > IP_BATCH_BYTES)
        {
            return Some((item, idx));
        }
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(pkt);
        *pkt_count += 1;
        *byte_count += pkt.len() as u64;
    }
    None
}

/// One client `TcpOpen` the gateway is about to dial.
struct OutboundTcp {
    stream_id: u32,
    target: String,
    rx: mpsc::Receiver<Vec<u8>>,
    /// The session whose limits apply.
    sender: SessionId,
    peer_labels: Arc<PeerLabels>,
    router: Arc<L3Router>,
    session: SharedServerSession,
    out_tx: mpsc::Sender<OutFrame>,
    tcp_streams: StreamMap,
    session_counters: Arc<SessionCounters>,
    gateway_counters: Arc<GatewayCounters>,
    counter_shard: usize,
}

fn spawn_outbound_tcp(job: OutboundTcp, tcp_budget: Arc<AtomicUsize>) {
    tokio::spawn(async move {
        run_outbound_tcp(job).await;
        tcp_budget.fetch_sub(1, Ordering::AcqRel);
    });
}

async fn run_outbound_tcp(job: OutboundTcp) {
    let OutboundTcp {
        stream_id,
        target,
        mut rx,
        sender,
        peer_labels,
        router,
        session,
        out_tx,
        tcp_streams,
        session_counters,
        gateway_counters,
        counter_shard,
    } = job;
    let (session, out_tx, tcp_streams) = (&session, &out_tx, &tcp_streams);
    {
        let connected = timeout(OUTBOUND_CONNECT_TIMEOUT, async {
            let addrs: Vec<_> = lookup_host(&target)
                .await
                .map_err(|_| OpenFailure::ResolveFailed)?
                .collect();
            let Some(first) = addrs.first().copied() else {
                return Err(OpenFailure::ResolveFailed);
            };
            let mut allowed = addrs;
            allowed.retain(|addr| router.tcp_allowed(sender, *addr));
            if allowed.is_empty() {
                log_refused_tcp(&router, sender, &target, first, &peer_labels);
                return Err(OpenFailure::Denied);
            }
            // A dual-stack name may list an address family the target does not
            // serve (e.g. `localhost` -> `::1` first); try each in resolver order.
            for addr in allowed {
                if let Ok(stream) = TcpStream::connect(addr).await {
                    return Ok(stream);
                }
            }
            Err(OpenFailure::ConnectFailed)
        })
        .await
        .unwrap_or(Err(OpenFailure::Timeout));
        let stream = match connected {
            Ok(stream) => stream,
            Err(reason) => {
                tcp_streams.lock().await.remove(&stream_id);
                send_tcp_close(session, stream_id, out_tx, Some(reason)).await;
                return;
            }
        };
        let _ = stream.set_nodelay(true);
        send_tcp_frame(session, FrameKind::TcpOpenOk, stream_id, Vec::new(), out_tx).await;

        let (mut rd, mut wr) = stream.into_split();
        let write_loop = tokio::spawn(async move {
            while let Some(data) = rx.recv().await {
                if wr.write_all(&data).await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
        });

        let mut buf = vec![0u8; 65_536];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let wire = {
                        let guard = session.read().await;
                        guard
                            .seal_frame(&PlainFrame {
                                kind: FrameKind::TcpData,
                                stream_id,
                                payload: buf[..n].to_vec(),
                            })
                            .and_then(|f| f.to_bytes())
                    };
                    match wire {
                        Ok(w) => {
                            if out_tx.send(OutFrame::Wire(w)).await.is_err() {
                                break;
                            }
                            let bytes = n as u64;
                            session_counters.add_tx(0, bytes);
                            gateway_counters
                                .shard(counter_shard)
                                .tx_bytes
                                .fetch_add(bytes, Ordering::Relaxed);
                        }
                        Err(_) => break,
                    }
                }
            }
        }

        {
            let mut map = tcp_streams.lock().await;
            let _ = map.remove(&stream_id);
        }
        write_loop.abort();
        send_tcp_close(session, stream_id, out_tx, None).await;
    }
}

type PeerLabels = std::sync::RwLock<HashMap<PeerId, String>>;

fn log_refused_tcp(
    router: &L3Router,
    sender: SessionId,
    target: &str,
    addr: std::net::SocketAddr,
    labels: &PeerLabels,
) {
    let Some(denial) = router.denial(sender, addr.ip(), Traffic::Tcp(addr.port())) else {
        return;
    };
    tracing::warn!(
        device = device_name(labels, denial.peer_id),
        user = denial.user,
        %target,
        reason = denial.reason,
        repeated = denial.repeated,
        "outbound TcpOpen blocked by gateway ACL or access rules"
    );
}

/// The label of a device for the log, or its peer ID.
fn device_name(labels: &PeerLabels, peer: PeerId) -> String {
    let label = labels.read().ok().and_then(|l| l.get(&peer).cloned());
    label.unwrap_or_else(|| peer.to_string())
}

/// Packets a freshly brought-up interface emits on its own: IPv4 from the
/// unspecified address, and IPv6 from `::` or a link-local address (all IPv6
/// when the gateway has no IPv6 prefix).
fn is_link_noise(packet: &[u8], ipv6_enabled: bool) -> bool {
    match packet.first().map(|b| b >> 4) {
        Some(6) if !ipv6_enabled => true,
        Some(6) => packet
            .get(8..24)
            .is_some_and(|src| src == [0u8; 16] || (src[0] == 0xfe && src[1] & 0xc0 == 0x80)),
        Some(4) => packet.get(12..16).is_some_and(|src| src == [0, 0, 0, 0]),
        _ => false,
    }
}

async fn send_tcp_close(
    session: &SharedServerSession,
    stream_id: u32,
    out_tx: &mpsc::Sender<OutFrame>,
    reason: Option<OpenFailure>,
) {
    let payload = reason.map(|r| vec![r as u8]).unwrap_or_default();
    send_tcp_frame(session, FrameKind::TcpClose, stream_id, payload, out_tx).await;
}

async fn send_tcp_frame(
    session: &SharedServerSession,
    kind: FrameKind,
    stream_id: u32,
    payload: Vec<u8>,
    out_tx: &mpsc::Sender<OutFrame>,
) {
    let close_wire = {
        let guard = session.read().await;
        guard
            .seal_frame(&PlainFrame {
                kind,
                stream_id,
                payload,
            })
            .and_then(|f| f.to_bytes())
    };
    if let Ok(wire) = close_wire {
        let _ = out_tx.send(OutFrame::Wire(wire)).await;
    }
}

fn ip_in(nets: &[IpNet], ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    nets.iter().any(|n| n.contains(ip))
}

/// The client address a trusted proxy appended to `X-Forwarded-For`: the last
/// entry, since a proxy that appends (rather than overwrites) adds the peer
/// it saw last, and everything before it is client-controlled.
fn forwarded_client_ip(headers: &http::HeaderMap) -> Option<IpAddr> {
    let v = headers.get("x-forwarded-for")?.to_str().ok()?;
    let last = v.rsplit(',').next()?.trim().trim_matches(['[', ']']);
    last.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

/// Whether a connection from `ip` must carry a PROXY header: always when no
/// trusted sources are configured, otherwise only from those sources.
fn header_expected_from(trusted: &[IpNet], ip: std::net::IpAddr) -> bool {
    // A dual-stack listener reports an IPv4 proxy as `::ffff:a.b.c.d`.
    let ip = ip.to_canonical();
    trusted.is_empty() || trusted.iter().any(|n| n.contains(ip))
}

#[cfg(test)]
mod idle_tests {
    #[test]
    fn forwarded_client_ip_takes_the_last_entry() {
        let h = |v: &str| {
            let mut m = http::HeaderMap::new();
            m.insert("x-forwarded-for", v.parse().unwrap());
            super::forwarded_client_ip(&m)
        };
        let ip = |s: &str| Some(s.parse::<std::net::IpAddr>().unwrap());
        assert_eq!(h("198.51.100.1"), ip("198.51.100.1"));
        assert_eq!(h("6.6.6.6, 198.51.100.1"), ip("198.51.100.1"));
        assert_eq!(h("[2001:db8::1]"), ip("2001:db8::1"));
        assert_eq!(h("::ffff:198.51.100.1"), ip("198.51.100.1"));
        assert_eq!(h("not-an-ip"), None);
        assert_eq!(super::forwarded_client_ip(&http::HeaderMap::new()), None);
    }

    #[test]
    fn proxy_header_only_from_trusted_sources() {
        let net: IpNet = "10.0.0.0/24".parse().unwrap();
        let ip = |s: &str| s.parse().unwrap();
        assert!(super::header_expected_from(&[], ip("192.0.2.1")));
        assert!(super::header_expected_from(&[net], ip("10.0.0.7")));
        assert!(!super::header_expected_from(&[net], ip("192.0.2.1")));
        assert!(super::header_expected_from(&[net], ip("::ffff:10.0.0.7")));
    }

    #[test]
    fn link_noise_is_ipv6_or_unspecified_ipv4_only() {
        let mut v4 = vec![0u8; 20];
        v4[0] = 0x45;
        v4[12..16].copy_from_slice(&[10, 100, 0, 4]);
        assert!(!super::is_link_noise(&v4, false));
        v4[12..16].copy_from_slice(&[0, 0, 0, 0]);
        assert!(super::is_link_noise(&v4, false));
        assert!(super::is_link_noise(&[0x60, 0, 0, 0], false));
        assert!(!super::is_link_noise(&[], false));
    }

    use super::*;

    type ClientSession = Session<pqpn_proto::Client, pqpn_proto::Established>;

    fn established_sessions() -> (ClientSession, SharedServerSession) {
        let suite = pqpn_crypto::CipherSuite::default();
        let gateway = IdentityKeyPair::generate(suite.sig()).unwrap();
        let client = IdentityKeyPair::generate(suite.sig()).unwrap();
        let kem = KemKeyPair::generate(suite.kem()).unwrap();
        let (sent, hello) = Session::new_client()
            .start_handshake(suite, &client, gateway.peer_id())
            .unwrap();
        let (awaiting, hello) = Session::new_server()
            .accept_client_hello(&gateway, &kem, &|_| true, &hello)
            .unwrap();
        let (client, finish) = sent.handle_server_hello(&client, &hello).unwrap();
        let session = awaiting.handle_client_finish(&kem, &finish).unwrap();
        (client, Arc::new(RwLock::new(session)))
    }

    #[tokio::test]
    async fn queued_packets_are_batched_around_gso_packets_in_order() {
        let (client, session) = established_sessions();
        let (out_tx, mut out_rx) = mpsc::channel(16);
        let counters = Arc::new(SessionCounters::default());
        let sender = L3Sender {
            session,
            out_tx,
            session_counters: Arc::clone(&counters),
            gateway_counters: Arc::new(GatewayCounters::default()),
            counter_shard: 0,
            ring: BufferRing::default(),
        };
        let gso = |len: usize| L3Packets::Gso {
            hdr: [7; 10],
            data: Bytes::from(vec![3; len]),
        };
        let mut framed = BytesMut::zeroed(FRAME_BODY_START);
        framed.extend_from_slice(&[7; 10]);
        framed.extend_from_slice(&[4; 30]);
        framed.extend_from_slice(&[0; pqpn_crypto::TAG_LEN]);

        let (tx, rx) = mpsc::channel(16);
        for packets in [
            L3Packets::One(Bytes::from_static(&[1; 20])),
            L3Packets::One(Bytes::from_static(&[2; 20])),
            gso(40),
            gso(MAX_FRAME_PAYLOAD), // too large, dropped
            L3Packets::GsoFramed(framed),
            L3Packets::One(Bytes::from_static(&[5; 20])),
        ] {
            tx.try_send(packets).unwrap();
        }
        // More than one frame holds: the rest starts the next one.
        for _ in 0..3 {
            tx.try_send(L3Packets::One(Bytes::from(vec![6; 30_000])))
                .unwrap();
        }
        drop(tx);
        sender.run(rx).await;

        let mut got = Vec::new();
        while let Some(OutFrame::Preframed(frame)) = out_rx.recv().await {
            let (len, wire) = frame.split_first_chunk().unwrap();
            assert_eq!(u32::from_be_bytes(*len) as usize, wire.len());
            let mut wire = wire.to_vec();
            let (hdr, pt_len) = client.open_wire_in_place(&mut wire).unwrap();
            let body = &wire[FRAME_HEADER_LEN..FRAME_HEADER_LEN + pt_len];
            let packets: Vec<(u8, usize)> = match hdr.kind {
                FrameKind::IpPacketBatch => unpack_ip_batch(body)
                    .map(|p| p.map(|p| (p[0], p.len())).unwrap())
                    .collect(),
                FrameKind::IpGsoPacket => {
                    assert_eq!(body[..10], [7; 10]);
                    vec![(body[10], pt_len - 10)]
                }
                _ => vec![(body[0], pt_len)],
            };
            got.push((hdr.kind, packets));
        }
        assert_eq!(
            got,
            [
                (FrameKind::IpPacketBatch, vec![(1, 20), (2, 20)]),
                (FrameKind::IpGsoPacket, vec![(3, 40)]),
                (FrameKind::IpGsoPacket, vec![(4, 30)]),
                (
                    FrameKind::IpPacketBatch,
                    vec![(5, 20), (6, 30_000), (6, 30_000)]
                ),
                (FrameKind::IpPacket, vec![(6, 30_000)]),
            ]
        );
        assert_eq!(counters.tx.tx_packets.load(Ordering::Relaxed), 8);
    }

    #[tokio::test]
    async fn a_session_that_does_not_read_does_not_delay_revocations_for_others() {
        let senders = DirectSenderMap::default();
        let (stuck_tx, _stuck_rx) = mpsc::channel(1);
        stuck_tx.try_send(OutFrame::Wire(Vec::new())).unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        let (stuck, other) = (
            SessionId::from_bytes([1; 16]),
            SessionId::from_bytes([2; 16]),
        );
        {
            let mut map = senders.write().unwrap();
            map.insert(stuck, (established_sessions().1, stuck_tx.downgrade()));
            map.insert(other, (established_sessions().1, tx.downgrade()));
        }
        let revoke = DirectControl::Revoke {
            target: pqpn_proto::DirectRevokeTarget::MinPolicyEpoch(2),
            reason: DirectRevokeReason::PolicyChanged,
        };
        push_direct_controls(&senders, vec![(stuck, revoke.clone()), (other, revoke)]);
        let pushed = timeout(DIRECT_PUSH_TIMEOUT / 5, rx.recv()).await;
        assert!(pushed.expect("not delayed").is_some());
    }

    #[test]
    fn idle_clock_only_moves_on_stream_start_and_end() {
        let idle = Duration::from_millis(200);
        let activity = ConnActivity::new(idle);
        std::thread::sleep(Duration::from_millis(120));
        // Requests answered without a stream (e.g. 404) do not reset the clock.
        let early = activity.idle_remaining().unwrap();
        assert!(early < Duration::from_millis(100), "{early:?}");
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(activity.idle_remaining(), Some(Duration::ZERO));

        let guard = StreamGuard::new(&activity);
        assert_eq!(
            activity.idle_remaining(),
            None,
            "never idle with a live stream"
        );
        drop(guard);
        let after = activity.idle_remaining().unwrap();
        assert!(
            after > Duration::from_millis(150),
            "clock restarts when the stream ends: {after:?}"
        );
    }
}
