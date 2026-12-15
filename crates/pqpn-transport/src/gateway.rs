//! Scalable HTTPS/2 PQPN VPN gateway with a sharded session table and ML-DSA
//! peer allowlist.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use http::{Method, Response, StatusCode};
use pqpn_crypto::{IdentityKeyPair, KemKeyPair, PeerId};
use pqpn_proto::{
    ClientFinish, ClientHello, DEFAULT_MTU, DestinationAcl, FrameKind, IpNet, PeerAuthorizer,
    PlainFrame, RouteAction, RouteConfig, Session, SessionId, pack_ip_batch, unpack_ip_batch,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::sync::{Mutex, RwLock, Semaphore, mpsc};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::error::{Error, Result};
use crate::framing::{H2FrameReader, H2FrameWriter};
use crate::router::{IpPool, L3Router, RouteOutcome};
use crate::tls::server_config;
use crate::tunnel::TUNNEL_PATH;

/// Number of independent shards in [`SessionTable`] to avoid global lock contention.
const SESSION_SHARDS: usize = 16;

/// Maximum number of queued frames coalesced into a single HTTP/2 write.
const WRITE_BATCH: usize = 32;

use crate::tunnel::{IP_BATCH_BYTES, IP_BATCH_MAX};

/// Maximum concurrent TCP connections accepted by [`Gateway::serve_listener`].
const MAX_CONNECTIONS: usize = 1024;

/// Deadline for the TLS and HTTP/2 handshakes of a new connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Deadline for the PQPN handshake once an HTTP/2 tunnel stream is open.
const PQ_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum concurrent HTTP/2 streams per connection.
const MAX_H2_STREAMS: u32 = 32;

/// Maximum concurrent (or pending) proxied TCP streams per session.
const MAX_TCP_STREAMS_PER_SESSION: usize = 256;

/// Deadline for resolving and connecting an outbound `TcpOpen` target.
const OUTBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

type StreamMap = Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>;
type SharedServerSession = Arc<Mutex<Session<pqpn_proto::Server, pqpn_proto::Established>>>;

/// Peer authorization policy for the gateway.
#[derive(Debug, Clone)]
pub enum PeerAllowlist {
    /// Only peers whose ML-DSA [`PeerId`] is in this set may connect.
    AllowSet(HashSet<PeerId>),
    /// Allow any cryptographically valid ML-DSA peer (intended for lab/dev use).
    AllowAny,
}

impl PeerAuthorizer for PeerAllowlist {
    fn is_authorized(&self, peer_id: PeerId) -> bool {
        match self {
            Self::AllowSet(set) => set.contains(&peer_id),
            Self::AllowAny => true,
        }
    }
}

/// Metadata tracked per active session in the sharded [`SessionTable`].
#[derive(Debug, Clone)]
pub struct SessionInfo {
    /// Authenticated client [`PeerId`].
    pub peer_id: PeerId,
    /// Current key epoch.
    pub epoch: u32,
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
    /// CIDR routes advertised to clients via [`FrameKind::RouteConfig`].
    pub pushed_routes: Vec<IpNet>,
    /// DNS servers advertised to clients.
    pub dns_servers: Vec<IpAddr>,
    /// Tunnel MTU advertised to clients.
    pub mtu: u16,
    /// Destination ACL enforced on both L3 `IpPacket` and L4 `TcpOpen` traffic.
    pub acl: DestinationAcl,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        let subnet = IpPool::default_subnet();
        Self {
            subnet,
            pushed_routes: vec![subnet],
            dns_servers: Vec::new(),
            mtu: DEFAULT_MTU,
            acl: DestinationAcl::default_secure(),
        }
    }
}

/// Scalable HTTPS/2 post-quantum VPN gateway.
pub struct Gateway {
    identity: Arc<IdentityKeyPair>,
    kem: Arc<KemKeyPair>,
    allowlist: Arc<PeerAllowlist>,
    sessions: Arc<SessionTable>,
    router: Arc<L3Router>,
    pushed_routes: Vec<IpNet>,
    dns_servers: Vec<IpAddr>,
    mtu: u16,
}

impl Gateway {
    /// Create a new gateway with default routing (`10.100.0.0/16`) and
    /// anti-SSRF [`DestinationAcl::default_secure`].
    #[must_use]
    pub fn new(identity: IdentityKeyPair, kem: KemKeyPair, allowlist: PeerAllowlist) -> Self {
        Self::with_config(identity, kem, allowlist, GatewayConfig::default())
    }

    /// Create a new gateway with an explicit [`GatewayConfig`].
    #[must_use]
    pub fn with_config(
        identity: IdentityKeyPair,
        kem: KemKeyPair,
        allowlist: PeerAllowlist,
        config: GatewayConfig,
    ) -> Self {
        let router = Arc::new(L3Router::new(config.subnet, config.acl));
        Self {
            identity: Arc::new(identity),
            kem: Arc::new(kem),
            allowlist: Arc::new(allowlist),
            sessions: Arc::new(SessionTable::new()),
            router,
            pushed_routes: config.pushed_routes,
            dns_servers: config.dns_servers,
            mtu: config.mtu,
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
        let tls_cfg = server_config(tls_cert_pem, tls_key_pem)?;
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
        loop {
            let (tcp, remote) = listener.accept().await?;
            let Ok(permit) = Arc::clone(&limit).try_acquire_owned() else {
                tracing::warn!(%remote, "connection limit reached; dropping connection");
                continue;
            };
            let _ = tcp.set_nodelay(true);
            let acceptor = acceptor.clone();
            let gw = Arc::clone(&self);
            tokio::spawn(async move {
                let _permit = permit;
                match timeout(CONNECT_TIMEOUT, acceptor.accept(tcp)).await {
                    Ok(Ok(tls)) => {
                        if let Err(err) = gw.serve_h2_io(tls).await {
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
        let mut builder = h2::server::Builder::new();
        builder
            .initial_window_size(4 * 1024 * 1024)
            .initial_connection_window_size(8 * 1024 * 1024)
            .max_frame_size(65_536)
            .max_concurrent_streams(MAX_H2_STREAMS);
        let mut conn = timeout(CONNECT_TIMEOUT, builder.handshake(io))
            .await
            .map_err(|_| Error::Protocol("HTTP/2 handshake timed out"))??;
        while let Some(res) = conn.accept().await {
            let (req, mut respond) = res?;
            if req.method() != Method::POST || req.uri().path() != TUNNEL_PATH {
                let resp = Response::builder().status(StatusCode::NOT_FOUND).body(())?;
                let _ = respond.send_response(resp, true);
                continue;
            }
            let resp = Response::builder().status(StatusCode::OK).body(())?;
            let send_stream = respond.send_response(resp, false)?;
            let recv_stream = req.into_body();
            let gw = Arc::clone(&self);
            tokio::spawn(async move {
                if let Err(err) = gw.handle_tunnel_stream(recv_stream, send_stream).await {
                    tracing::debug!(error = %err, "gateway tunnel stream ended");
                }
            });
        }
        Ok(())
    }

    async fn handshake_tunnel(
        &self,
        reader: &mut H2FrameReader,
        writer: &mut H2FrameWriter,
    ) -> Result<Session<pqpn_proto::Server, pqpn_proto::Established>> {
        let hello_bytes = reader
            .read_message()
            .await?
            .ok_or(Error::Protocol("EOF before ClientHello"))?;
        let client_hello = ClientHello::from_bytes(&hello_bytes)?;
        let suite = client_hello.suite;

        let (awaiting, server_hello) = Session::new_server().accept_client_hello(
            &self.identity,
            &self.kem,
            self.allowlist.as_ref(),
            &client_hello,
        )?;
        writer.write_message(&server_hello.to_bytes()?).await?;

        let finish_bytes = reader
            .read_message()
            .await?
            .ok_or(Error::Protocol("EOF before ClientFinish"))?;
        let client_finish = ClientFinish::from_bytes(&finish_bytes, suite)?;
        Ok(awaiting.handle_client_finish(&self.kem, &client_finish)?)
    }

    #[expect(clippy::too_many_lines, reason = "linear session lifecycle")]
    async fn handle_tunnel_stream(
        self: Arc<Self>,
        recv_stream: h2::RecvStream,
        send_stream: h2::SendStream<bytes::Bytes>,
    ) -> Result<()> {
        let mut reader = H2FrameReader::new(recv_stream);
        let mut writer = H2FrameWriter::new(send_stream);
        let established = timeout(
            PQ_HANDSHAKE_TIMEOUT,
            self.handshake_tunnel(&mut reader, &mut writer),
        )
        .await
        .map_err(|_| Error::Protocol("PQPN handshake timed out"))??;

        let session_id = established.session_id();
        let peer_id = established.peer_id();
        let (l3_tx, l3_rx) = mpsc::channel::<Vec<u8>>(1024);
        let assigned_ip = self
            .router
            .register_peer(session_id, peer_id, l3_tx.clone())
            .await
            .ok_or(Error::Protocol("virtual IP pool exhausted"))?;

        self.sessions
            .insert(
                session_id,
                SessionInfo {
                    peer_id,
                    epoch: established.epoch(),
                },
            )
            .await;
        tracing::info!(%session_id, %peer_id, %assigned_ip, "client authenticated");

        let session: SharedServerSession = Arc::new(Mutex::new(established));
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(1024);
        let tcp_streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
        let tcp_budget = Arc::new(AtomicUsize::new(0));

        let write_task = tokio::spawn(async move {
            let mut batch: Vec<Vec<u8>> = Vec::with_capacity(WRITE_BATCH);
            while let Some(wire) = out_rx.recv().await {
                // Coalesce whatever is already queued into one h2 write.
                batch.push(wire);
                while batch.len() < WRITE_BATCH {
                    match out_rx.try_recv() {
                        Ok(w) => batch.push(w),
                        Err(_) => break,
                    }
                }
                let res = writer.write_messages(&batch).await;
                batch.clear();
                if res.is_err() {
                    break;
                }
            }
            let _ = writer.finish();
        });

        self.push_route_config(assigned_ip, &session, &out_tx)
            .await?;
        let l3_task = spawn_l3_sender(Arc::clone(&session), out_tx.clone(), l3_rx);

        // `assigned_ip` follows the primary session's IP once this connection
        // joins it as a data shard (see `FrameKind::ShardJoin`).
        let mut assigned_ip = assigned_ip;
        let mut shard_of: Option<Ipv4Addr> = None;
        let loop_result: Result<()> = async {
            while let Some(wire) = reader.read_message().await? {
                let plain = {
                    let mut guard = session.lock().await;
                    guard.open_wire(&wire)?
                };
                if plain.kind == FrameKind::ShardJoin {
                    let raw: [u8; 16] = plain
                        .payload
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::Protocol("malformed ShardJoin"))?;
                    if shard_of.is_some() {
                        return Err(Error::Protocol("duplicate ShardJoin"));
                    }
                    let primary = SessionId::from_bytes(raw);
                    let ip = self
                        .router
                        .attach_shard(primary, peer_id, l3_tx.clone())
                        .await
                        .ok_or(Error::Protocol("ShardJoin rejected"))?;
                    // This connection no longer needs its own address.
                    self.router.unregister_peer(assigned_ip).await;
                    assigned_ip = ip;
                    shard_of = Some(ip);
                    tracing::info!(%session_id, %primary, %ip, "connection joined as data shard");
                    continue;
                }
                if self
                    .dispatch_frame(
                        plain,
                        session_id,
                        peer_id,
                        assigned_ip,
                        &session,
                        &out_tx,
                        &tcp_streams,
                        &tcp_budget,
                    )
                    .await?
                {
                    break;
                }
            }
            Ok(())
        }
        .await;

        l3_task.abort();
        tcp_streams.lock().await.clear();
        drop(out_tx);
        let _ = write_task.await;
        if shard_of.is_some() {
            self.router.detach_shard(assigned_ip, &l3_tx).await;
        } else {
            self.router.unregister_peer(assigned_ip).await;
        }
        self.sessions.remove(session_id).await;
        tracing::info!(%session_id, %peer_id, %assigned_ip, "client disconnected");
        loop_result
    }

    async fn route_ip(&self, assigned_ip: Ipv4Addr, session_id: SessionId, packet: Vec<u8>) {
        let outcome = self.router.route_packet(assigned_ip, packet).await;
        if matches!(
            outcome,
            RouteOutcome::SpoofedSource | RouteOutcome::DeniedByAcl
        ) {
            tracing::warn!(%session_id, %assigned_ip, ?outcome, "dropped L3 packet");
        }
    }

    async fn push_route_config(
        &self,
        assigned_ip: Ipv4Addr,
        session: &SharedServerSession,
        out_tx: &mpsc::Sender<Vec<u8>>,
    ) -> Result<()> {
        let route_cfg = RouteConfig {
            assigned_ipv4: Some(assigned_ip),
            assigned_ipv6: None,
            routes: self.pushed_routes.clone(),
            dns_servers: self.dns_servers.clone(),
            mtu: self.mtu,
        };
        let cfg_wire = {
            let mut guard = session.lock().await;
            guard
                .seal_frame(&PlainFrame {
                    kind: FrameKind::RouteConfig,
                    stream_id: 0,
                    payload: route_cfg.to_bytes()?,
                })?
                .to_bytes()?
        };
        let _ = out_tx.send(cfg_wire).await;
        Ok(())
    }

    #[expect(clippy::too_many_arguments, reason = "internal frame dispatcher")]
    async fn dispatch_frame(
        &self,
        plain: PlainFrame,
        session_id: SessionId,
        peer_id: PeerId,
        assigned_ip: Ipv4Addr,
        session: &SharedServerSession,
        out_tx: &mpsc::Sender<Vec<u8>>,
        tcp_streams: &StreamMap,
        tcp_budget: &Arc<AtomicUsize>,
    ) -> Result<bool> {
        match plain.kind {
            FrameKind::IpPacket => {
                self.route_ip(assigned_ip, session_id, plain.payload).await;
            }
            FrameKind::IpPacketBatch => {
                for pkt in unpack_ip_batch(&plain.payload) {
                    let pkt = pkt?;
                    self.route_ip(assigned_ip, session_id, pkt.to_vec()).await;
                }
            }
            FrameKind::TcpOpen => {
                let target = String::from_utf8(plain.payload)
                    .map_err(|_| Error::Protocol("invalid TcpOpen target"))?;
                if tcp_budget.fetch_add(1, Ordering::AcqRel) >= MAX_TCP_STREAMS_PER_SESSION {
                    tcp_budget.fetch_sub(1, Ordering::AcqRel);
                    tracing::warn!(%session_id, "per-session TCP stream limit reached");
                    send_tcp_close(session, plain.stream_id, out_tx).await;
                } else {
                    spawn_outbound_tcp(
                        plain.stream_id,
                        target,
                        Arc::clone(&self.router),
                        Arc::clone(session),
                        out_tx.clone(),
                        Arc::clone(tcp_streams),
                        Arc::clone(tcp_budget),
                    );
                }
            }
            FrameKind::TcpData => {
                let tx = tcp_streams.lock().await.get(&plain.stream_id).cloned();
                if let Some(tx) = tx {
                    let _ = tx.send(plain.payload).await;
                }
            }
            FrameKind::TcpClose => {
                let _ = tcp_streams.lock().await.remove(&plain.stream_id);
            }
            FrameKind::RekeyInit => {
                // Enqueue the ack (sealed under the old epoch) while still
                // holding the session lock so no frame sealed under the new
                // epoch can be queued ahead of it.
                let new_epoch = {
                    let mut guard = session.lock().await;
                    let ack = guard.respond_rekey(&plain.payload)?;
                    let _ = out_tx.send(ack.to_bytes()?).await;
                    guard.epoch()
                };
                self.sessions
                    .insert(
                        session_id,
                        SessionInfo {
                            peer_id,
                            epoch: new_epoch,
                        },
                    )
                    .await;
                tracing::info!(%session_id, epoch = new_epoch, "gateway rotated session epoch");
            }
            FrameKind::Keepalive => {
                let pong_wire = {
                    let mut guard = session.lock().await;
                    guard
                        .seal_frame(&PlainFrame {
                            kind: FrameKind::Keepalive,
                            stream_id: 0,
                            payload: Vec::new(),
                        })?
                        .to_bytes()?
                };
                let _ = out_tx.send(pong_wire).await;
            }
            FrameKind::Close => return Ok(true),
            FrameKind::UdpDatagram
            | FrameKind::RekeyAck
            | FrameKind::RouteConfig
            | FrameKind::ShardJoin => {}
        }
        Ok(false)
    }
}

fn spawn_l3_sender(
    session: SharedServerSession,
    out_tx: mpsc::Sender<Vec<u8>>,
    l3_rx: mpsc::Receiver<Vec<u8>>,
) -> tokio::task::JoinHandle<()> {
    let mut rx = l3_rx;
    tokio::spawn(async move {
        let mut batch: Vec<Vec<u8>> = Vec::with_capacity(IP_BATCH_MAX);
        let mut carry: Option<Vec<u8>> = None;
        loop {
            let first = match carry.take() {
                Some(p) => p,
                None => match rx.recv().await {
                    Some(p) => p,
                    None => break,
                },
            };
            let mut bytes = first.len() + 2;
            batch.push(first);
            // Pack the already-queued packets into one sealed frame.
            while batch.len() < IP_BATCH_MAX {
                match rx.try_recv() {
                    Ok(p) if bytes + p.len() + 2 > IP_BATCH_BYTES => {
                        carry = Some(p);
                        break;
                    }
                    Ok(p) => {
                        bytes += p.len() + 2;
                        batch.push(p);
                    }
                    Err(_) => break,
                }
            }
            if !send_l3(&session, &out_tx, std::mem::take(&mut batch)).await {
                break;
            }
        }
    })
}

/// Seal `packets` (as a batch frame when more than one) and queue the wire
/// bytes. Returns `false` once the connection's writer is gone.
async fn send_l3(
    session: &SharedServerSession,
    out_tx: &mpsc::Sender<Vec<u8>>,
    mut packets: Vec<Vec<u8>>,
) -> bool {
    let frame = if packets.len() == 1 {
        PlainFrame {
            kind: FrameKind::IpPacket,
            stream_id: 0,
            payload: packets.remove(0),
        }
    } else {
        match pack_ip_batch(&packets) {
            Ok(payload) => PlainFrame {
                kind: FrameKind::IpPacketBatch,
                stream_id: 0,
                payload,
            },
            Err(_) => return true,
        }
    };
    let wire = {
        let mut guard = session.lock().await;
        guard.seal_frame_wire(&frame)
    };
    match wire {
        Ok(w) => out_tx.send(w).await.is_ok(),
        Err(_) => true,
    }
}

fn spawn_outbound_tcp(
    stream_id: u32,
    target: String,
    router: Arc<L3Router>,
    session: SharedServerSession,
    out_tx: mpsc::Sender<Vec<u8>>,
    tcp_streams: StreamMap,
    tcp_budget: Arc<AtomicUsize>,
) {
    tokio::spawn(async move {
        run_outbound_tcp(stream_id, target, router, &session, &out_tx, &tcp_streams).await;
        tcp_budget.fetch_sub(1, Ordering::AcqRel);
    });
}

async fn run_outbound_tcp(
    stream_id: u32,
    target: String,
    router: Arc<L3Router>,
    session: &SharedServerSession,
    out_tx: &mpsc::Sender<Vec<u8>>,
    tcp_streams: &StreamMap,
) {
    {
        let connected = timeout(OUTBOUND_CONNECT_TIMEOUT, async {
            let addrs = lookup_host(&target).await.ok()?;
            let dial_addr = addrs.into_iter().find(|addr| {
                router.acl().check(addr.ip(), Some(addr.port())) == RouteAction::Allow
            });
            let Some(dial_addr) = dial_addr else {
                tracing::warn!(%target, "outbound TcpOpen blocked by gateway ACL");
                return None;
            };
            TcpStream::connect(dial_addr).await.ok()
        })
        .await;
        let Ok(Some(stream)) = connected else {
            send_tcp_close(session, stream_id, out_tx).await;
            return;
        };
        let _ = stream.set_nodelay(true);

        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
        {
            let mut map = tcp_streams.lock().await;
            map.insert(stream_id, tx);
        }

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
                        let mut guard = session.lock().await;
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
                            if out_tx.send(w).await.is_err() {
                                break;
                            }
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
        send_tcp_close(session, stream_id, out_tx).await;
    }
}

async fn send_tcp_close(
    session: &SharedServerSession,
    stream_id: u32,
    out_tx: &mpsc::Sender<Vec<u8>>,
) {
    let close_wire = {
        let mut guard = session.lock().await;
        guard
            .seal_frame(&PlainFrame {
                kind: FrameKind::TcpClose,
                stream_id,
                payload: Vec::new(),
            })
            .and_then(|f| f.to_bytes())
    };
    if let Ok(wire) = close_wire {
        let _ = out_tx.send(wire).await;
    }
}
