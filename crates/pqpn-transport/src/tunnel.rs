//! Typestate HTTPS/2 client [`Tunnel`] enforcing connection and post-quantum
//! authentication order at compile time.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Method, Request, StatusCode, Uri, header};
use pqpn_crypto::{CipherSuite, IdentityKeyPair, IdentityPublicKey, PeerId};
use pqpn_proto::{
    Client, DirectControl, Established, FRAME_HEADER_LEN, FrameKind, OpenFailure, PlainFrame,
    RouteConfig, ServerHello, Session, SessionId, flow_hash, pack_ip_batch, unpack_ip_batch,
};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Mutex, RwLock as AsyncRwLock, mpsc, oneshot, watch};
use tokio::time::{MissedTickBehavior, interval, timeout};
use tokio_rustls::TlsConnector;

use crate::buffers::BufferRing;
use crate::dataplane::{PacketBatch, PacketDevice};
use crate::direct::{DirectOverlay, GatewayLinkState};
use crate::error::{Error, Result};
use crate::framing::{H2FrameReader, H2FrameWriter};
use crate::join::{self, JOIN_PATH};
use crate::kuipa_relay::KUIPA_RELAY_PREFIX;
use crate::options::{Liveness, SocketHook, connect_tcp};
use crate::tls::{TlsCertPolicy, client_config};
use crate::worker::WorkerPool;

/// HTTP/2 tunnel endpoint path.
pub const TUNNEL_PATH: &str = "/pqpn/v1/tunnel";

mod private {
    pub trait Sealed {}
}

/// Sealed typestate trait for [`Tunnel`] lifecycle states.
pub trait TunnelState: private::Sealed + fmt::Debug {
    /// Human-readable state name.
    const NAME: &'static str;
}

/// Capability trait implemented only for an authenticated [`Active`] tunnel.
pub trait ActiveTunnelState: TunnelState {
    /// Negotiated post-quantum [`SessionId`].
    fn session_id(&self) -> SessionId;
    /// Authenticated gateway [`PeerId`].
    fn peer_id(&self) -> PeerId;
    /// Current key epoch.
    fn epoch(&self) -> u32;
}

/// Initial disconnected tunnel state.
#[derive(Debug, Default)]
pub struct Disconnected;

/// HTTPS/2 stream established and ready for the post-quantum handshake.
pub struct H2Ready {
    reader: H2FrameReader,
    writer: H2FrameWriter,
}

impl fmt::Debug for H2Ready {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("H2Ready").finish_non_exhaustive()
    }
}

/// Post-quantum authenticated tunnel ready for encrypted VPN traffic.
pub struct Active {
    session: Session<Client, Established>,
    reader: H2FrameReader,
    writer: H2FrameWriter,
}

impl fmt::Debug for Active {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Active")
            .field("session_id", &self.session.session_id())
            .field("peer_id", &self.session.peer_id())
            .field("epoch", &self.session.epoch())
            .finish_non_exhaustive()
    }
}

/// Terminal closed tunnel state.
#[derive(Debug, Clone, Copy)]
pub struct Closed {
    /// Session identifier that was closed.
    pub session_id: SessionId,
    /// Final key epoch reached.
    pub final_epoch: u32,
}

impl private::Sealed for Disconnected {}
impl private::Sealed for H2Ready {}
impl private::Sealed for Active {}
impl private::Sealed for Closed {}

impl TunnelState for Disconnected {
    const NAME: &'static str = "Disconnected";
}

impl TunnelState for H2Ready {
    const NAME: &'static str = "H2Ready";
}

impl TunnelState for Active {
    const NAME: &'static str = "Active";
}

impl TunnelState for Closed {
    const NAME: &'static str = "Closed";
}

impl ActiveTunnelState for Active {
    fn session_id(&self) -> SessionId {
        self.session.session_id()
    }

    fn peer_id(&self) -> PeerId {
        self.session.peer_id()
    }

    fn epoch(&self) -> u32 {
        self.session.epoch()
    }
}

/// Typestate client VPN tunnel over HTTPS/2.
///
/// State transitions:
/// `Tunnel<Disconnected>` -> `Tunnel<H2Ready>` -> `Tunnel<Active>` -> `Tunnel<Closed>`.
#[derive(Debug)]
pub struct Tunnel<S: TunnelState> {
    state: S,
}

impl<S: TunnelState> Tunnel<S> {
    /// Human-readable name of the current tunnel state.
    #[must_use]
    pub const fn state_name(&self) -> &'static str {
        S::NAME
    }
}

impl<S: ActiveTunnelState> Tunnel<S> {
    /// Negotiated [`SessionId`].
    #[must_use]
    pub fn session_id(&self) -> SessionId {
        self.state.session_id()
    }

    /// Authenticated gateway [`PeerId`].
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        self.state.peer_id()
    }

    /// Current traffic key epoch.
    #[must_use]
    pub fn epoch(&self) -> u32 {
        self.state.epoch()
    }
}

/// Reusable client-side HTTPS/2 connection to a PQPN gateway.
///
/// Allows executing pre-authentication `kuipa` recovery requests over
/// `/pqpn/v1/kuipa/...` and then opening `/pqpn/v1/tunnel` on the **exact same
/// HTTPS/2 connection**, enabling gateway-side fresh-unlock binding.
#[derive(Clone)]
pub struct H2Connection {
    send_req: h2::client::SendRequest<Bytes>,
    authority: String,
}

impl fmt::Debug for H2Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("H2Connection")
            .field("authority", &self.authority)
            .finish_non_exhaustive()
    }
}

impl H2Connection {
    /// Establish TCP + TLS 1.3 + HTTP/2 to a PQPN gateway.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`], [`Error::Tls`], [`Error::H2`], or [`Error::Protocol`].
    pub async fn connect_https(
        addr: &str,
        server_name: &str,
        tls_policy: &TlsCertPolicy,
    ) -> Result<Self> {
        Self::connect_https_with(addr, server_name, tls_policy, None).await
    }

    /// Like [`connect_https`](Self::connect_https), running `hook` on the TCP
    /// socket before it connects (for example Android `VpnService.protect`).
    ///
    /// # Errors
    ///
    /// As [`connect_https`](Self::connect_https), plus [`Error::Io`] if `hook` fails.
    pub async fn connect_https_with(
        addr: &str,
        server_name: &str,
        tls_policy: &TlsCertPolicy,
        hook: Option<&SocketHook>,
    ) -> Result<Self> {
        let tcp = connect_tcp(addr, hook).await?;
        let _ = tcp.set_nodelay(true);
        let cfg = client_config(tls_policy)?;
        let connector = TlsConnector::from(cfg);
        let sni = ServerName::try_from(server_name.to_owned())
            .map_err(|_| Error::Protocol("invalid TLS server name"))?;
        let tls_stream = connector.connect(sni, tcp).await?;
        Self::connect_over_io(tls_stream, server_name).await
    }

    /// Establish HTTP/2 over any async stream `IO` (TLS stream or duplex).
    ///
    /// # Errors
    ///
    /// Returns [`Error::H2`] if the HTTP/2 handshake fails.
    pub async fn connect_over_io<IO>(io: IO, authority: &str) -> Result<Self>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut builder = h2::client::Builder::new();
        builder
            .initial_window_size(16 * 1024 * 1024)
            .initial_connection_window_size(32 * 1024 * 1024)
            .max_frame_size(131_072);
        let (send_req, conn) = builder.handshake(io).await?;
        tokio::spawn(async move {
            if let Err(err) = conn.await {
                tracing::debug!(error = %err, "h2 client connection ended");
            }
        });
        Ok(Self {
            send_req,
            authority: authority.to_owned(),
        })
    }

    /// Send a pre-authentication `kuipa` relay request (`POST rec/{kid}` or
    /// `GET adv`) to `server` through this gateway HTTPS/2 connection.
    ///
    /// # Errors
    ///
    /// Returns [`Error::H2`], [`Error::Http`], or [`Error::Protocol`].
    pub async fn relay_kuipa(
        &self,
        method: Method,
        server: &str,
        subpath: &str,
        body: Vec<u8>,
    ) -> Result<(StatusCode, Option<String>, Vec<u8>)> {
        let mut send_req = self.send_req.clone().ready().await?;
        let clean_sub = subpath.trim_start_matches('/');
        let uri: Uri = if clean_sub.is_empty() {
            format!("https://{}{KUIPA_RELAY_PREFIX}{server}", self.authority)
        } else {
            format!(
                "https://{}{KUIPA_RELAY_PREFIX}{server}/{clean_sub}",
                self.authority
            )
        }
        .parse()
        .map_err(|_| Error::Protocol("invalid kuipa relay URI"))?;
        let mut req_builder = Request::builder().method(method).uri(uri);
        if !body.is_empty() {
            req_builder = req_builder.header(header::CONTENT_TYPE, "application/octet-stream");
        }
        let req = req_builder.body(())?;

        let end_of_stream = body.is_empty();
        let (resp_fut, mut send_stream) = send_req.send_request(req, end_of_stream)?;
        if !end_of_stream {
            let mut remaining = Bytes::from(body);
            while !remaining.is_empty() {
                send_stream.reserve_capacity(remaining.len());
                // The server may send an early HTTP/2 error response (403/404/413/429)
                // and stop reading the request body; break and read `resp_fut`.
                let Ok(avail) = std::future::poll_fn(|cx| send_stream.poll_capacity(cx))
                    .await
                    .ok_or(Error::Closed)
                    .and_then(|r| r.map_err(Error::from))
                else {
                    break;
                };
                let chunk = remaining.split_to(avail.min(remaining.len()));
                let end = remaining.is_empty();
                if send_stream.send_data(chunk, end).is_err() {
                    break;
                }
            }
        }

        let response = resp_fut.await?;
        let status = response.status();
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let mut recv = response.into_body();
        let mut out = Vec::new();
        while let Some(chunk) = recv.data().await {
            let chunk = chunk?;
            let _ = recv.flow_control().release_capacity(chunk.len());
            out.extend_from_slice(&chunk);
        }
        Ok((status, content_type, out))
    }

    /// Fetch the gateway's PEM certificate (`GET /pqpn/v1/ca.pem`).
    ///
    /// Used when an invite carries a 32-byte `ca_sha256` pin instead of the
    /// full CA certificate (e.g. for large post-quantum ML-DSA certificates).
    /// Callers must verify the SHA-256 digest of the returned certificate(s)
    /// against the out-of-band pin before trusting it.
    ///
    /// # Errors
    ///
    /// [`Error::Protocol`] if the gateway refuses or returns an oversized body;
    /// otherwise [`Error::H2`] / [`Error::Http`].
    pub async fn fetch_ca_pem(&self) -> Result<Vec<u8>> {
        const MAX_CA_PEM_BYTES: usize = 65_536;
        let mut send_req = self.send_req.clone().ready().await?;
        let uri: Uri = format!("https://{}{}", self.authority, crate::join::CA_PEM_PATH)
            .parse()
            .map_err(|_| Error::Protocol("invalid ca.pem URI"))?;
        let req = Request::builder().method(Method::GET).uri(uri).body(())?;
        let (resp_fut, _) = send_req.send_request(req, true)?;
        let resp = resp_fut.await?;
        if resp.status() != StatusCode::OK {
            return Err(Error::Protocol("gateway does not serve ca.pem"));
        }
        let mut body = resp.into_body();
        let mut out = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk?;
            if out.len() + chunk.len() > MAX_CA_PEM_BYTES {
                return Err(Error::Protocol("gateway ca.pem exceeds size limit"));
            }
            out.extend_from_slice(&chunk);
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        Ok(out)
    }

    /// Ask the gateway to prove it holds the identity `expected` and to state
    /// the routing scope it pushes to clients. No invite token is sent.
    ///
    /// # Errors
    ///
    /// [`Error::Protocol`] if the gateway has no join support, answers with a
    /// different identity, or signs anything but this connection's challenge.
    pub async fn join_scope(&self, expected: PeerId) -> Result<join::JoinScope> {
        let nonce = join::new_nonce().ok_or(Error::Protocol("cannot generate a challenge"))?;
        let mut send_req = self.send_req.clone().ready().await?;
        let uri: Uri = format!("https://{}{}", self.authority, join::SCOPE_PATH)
            .parse()
            .map_err(|_| Error::Protocol("invalid scope URI"))?;
        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "text/plain")
            .body(())?;
        let (resp_fut, mut send_stream) = send_req.send_request(req, false)?;
        send_stream.send_data(Bytes::from(nonce.clone()), true)?;
        let resp = resp_fut.await?;
        if resp.status() != StatusCode::OK {
            return Err(Error::Protocol(
                "gateway does not support authenticated join scope",
            ));
        }
        let mut body = resp.into_body();
        let mut out = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk?;
            if out.len() + chunk.len() > join::MAX_SCOPE_BYTES {
                return Err(Error::Protocol("gateway join scope exceeds size limit"));
            }
            out.extend_from_slice(&chunk);
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        let text =
            std::str::from_utf8(&out).map_err(|_| Error::Protocol("malformed join scope"))?;
        join::verify_scope(text, &nonce, expected).map_err(Error::Protocol)
    }

    /// Redeem a one-time invite token, authorizing `peer` on the gateway.
    ///
    /// # Errors
    ///
    /// [`Error::Protocol`] if the gateway refuses (invalid, expired or used
    /// token, or invites are disabled); otherwise [`Error::H2`] / [`Error::Http`].
    pub async fn join(&self, token: &str, peer: PeerId) -> Result<crate::join::JoinOutcome> {
        let mut send_req = self.send_req.clone().ready().await?;
        let uri: Uri = format!("https://{}{JOIN_PATH}", self.authority)
            .parse()
            .map_err(|_| Error::Protocol("invalid join URI"))?;
        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "text/plain")
            .body(())?;
        let (resp_fut, mut send_stream) = send_req.send_request(req, false)?;
        send_stream.send_data(Bytes::from(join::request_body(token, peer)), true)?;
        let status = resp_fut.await?.status();
        match status {
            StatusCode::NO_CONTENT => Ok(crate::join::JoinOutcome::Admitted { retired: None }),
            StatusCode::ACCEPTED => Ok(crate::join::JoinOutcome::Pending),
            StatusCode::FORBIDDEN => Err(Error::Protocol(
                "invite is invalid, expired or already used",
            )),
            StatusCode::NOT_FOUND => Err(Error::Protocol("gateway does not accept invites")),
            _ => Err(Error::Protocol("gateway failed to process the invite")),
        }
    }

    /// Open a bidirectional VPN tunnel stream (`POST /pqpn/v1/tunnel`) on this
    /// HTTPS/2 connection.
    ///
    /// # Errors
    ///
    /// Returns [`Error::H2`], [`Error::Http`], or [`Error::Protocol`].
    pub async fn open_tunnel(&self) -> Result<Tunnel<H2Ready>> {
        let mut send_req = self.send_req.clone().ready().await?;
        let uri: Uri = format!("https://{}{TUNNEL_PATH}", self.authority)
            .parse()
            .map_err(|_| Error::Protocol("invalid tunnel URI"))?;
        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(())?;

        let (resp_fut, send_stream) = send_req.send_request(req, false)?;
        let response = resp_fut.await?;
        if response.status() != StatusCode::OK {
            return Err(Error::Protocol("gateway rejected tunnel HTTP/2 stream"));
        }
        let recv_stream = response.into_body();
        Ok(Tunnel {
            state: H2Ready {
                reader: H2FrameReader::new(recv_stream),
                writer: H2FrameWriter::new(send_stream),
            },
        })
    }
}

impl Tunnel<Disconnected> {
    /// Create a new disconnected tunnel handle.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: Disconnected,
        }
    }

    /// Connect over TCP + TLS 1.3 (`rustls-native-ossl`) and open an HTTP/2
    /// bidirectional tunnel stream (`POST /pqpn/v1/tunnel`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`], [`Error::Tls`], [`Error::H2`], or [`Error::Protocol`].
    pub async fn connect_https(
        self,
        addr: &str,
        server_name: &str,
        tls_policy: &TlsCertPolicy,
    ) -> Result<Tunnel<H2Ready>> {
        self.connect_https_with(addr, server_name, tls_policy, None)
            .await
    }

    /// Like [`connect_https`](Self::connect_https), running `hook` on the TCP
    /// socket before it connects.
    ///
    /// # Errors
    ///
    /// As [`connect_https`](Self::connect_https), plus [`Error::Io`] if `hook` fails.
    pub async fn connect_https_with(
        self,
        addr: &str,
        server_name: &str,
        tls_policy: &TlsCertPolicy,
        hook: Option<&SocketHook>,
    ) -> Result<Tunnel<H2Ready>> {
        H2Connection::connect_https_with(addr, server_name, tls_policy, hook)
            .await?
            .open_tunnel()
            .await
    }

    /// Open an HTTP/2 bidirectional tunnel stream over any async stream `IO`
    /// (TLS stream, Unix socket, or in-memory duplex for testing).
    ///
    /// # Errors
    ///
    /// Returns [`Error::H2`], [`Error::Http`], or [`Error::Protocol`].
    pub async fn connect_over_io<IO>(self, io: IO, authority: &str) -> Result<Tunnel<H2Ready>>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        H2Connection::connect_over_io(io, authority)
            .await?
            .open_tunnel()
            .await
    }
}

impl Default for Tunnel<Disconnected> {
    fn default() -> Self {
        Self::new()
    }
}

impl Tunnel<H2Ready> {
    /// Execute the mutual post-quantum handshake (dual ML-KEM + ML-DSA) over
    /// the open HTTP/2 stream, transitioning `H2Ready -> Active`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Proto`], [`Error::H2`], or [`Error::Protocol`].
    pub async fn handshake(
        self,
        suite: CipherSuite,
        identity: &IdentityKeyPair,
        pinned_server: PeerId,
    ) -> Result<Tunnel<Active>> {
        self.handshake_with_cert(suite, identity, pinned_server, Vec::new())
            .await
    }

    /// Execute the mutual post-quantum handshake presenting an optional DER
    /// X.509 client certificate chain (leaf first) for CA-based authorization.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Proto`], [`Error::H2`], or [`Error::Protocol`].
    pub async fn handshake_with_cert(
        mut self,
        suite: CipherSuite,
        identity: &IdentityKeyPair,
        pinned_server: PeerId,
        client_cert_chain: Vec<Vec<u8>>,
    ) -> Result<Tunnel<Active>> {
        let (hello_sent, client_hello) = Session::new_client().start_handshake_with_cert(
            suite,
            identity,
            pinned_server,
            client_cert_chain,
        )?;
        let hello_bytes = client_hello.to_bytes()?;
        self.state.writer.write_message(&hello_bytes).await?;

        let server_bytes = self
            .state
            .reader
            .read_message()
            .await?
            .ok_or(Error::Protocol("EOF waiting for ServerHello"))?;
        let server_hello = ServerHello::from_bytes(&server_bytes)?;

        let (established, client_finish) =
            hello_sent.handle_server_hello(identity, &server_hello)?;
        let finish_bytes = client_finish.to_bytes()?;
        self.state.writer.write_message(&finish_bytes).await?;

        tracing::info!(
            session_id = %established.session_id(),
            gateway = %established.peer_id(),
            %suite,
            "post-quantum VPN tunnel established"
        );

        Ok(Tunnel {
            state: Active {
                session: established,
                reader: self.state.reader,
                writer: self.state.writer,
            },
        })
    }
}

impl Tunnel<Active> {
    /// Encrypt and transmit a single [`PlainFrame`] over the HTTPS/2 tunnel.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Proto`] or [`Error::H2`].
    pub async fn send_frame(&mut self, frame: &PlainFrame) -> Result<()> {
        let enc = self.state.session.seal_frame(frame)?;
        let wire = enc.to_bytes()?;
        self.state.writer.write_message(&wire).await
    }

    /// Receive and decrypt the next [`PlainFrame`] from the HTTPS/2 tunnel.
    ///
    /// Returns `Ok(None)` if the remote closed the HTTP/2 stream cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Proto`] or [`Error::H2`].
    pub async fn recv_frame(&mut self) -> Result<Option<PlainFrame>> {
        let Some(wire) = self.state.reader.read_message().await? else {
            return Ok(None);
        };
        let plain = self.state.session.open_wire(&wire)?;
        Ok(Some(plain))
    }

    /// Perform an in-band ML-KEM epoch rekey, advancing the tunnel to
    /// `epoch + 1` with fresh forward-secret keys.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Proto`], [`Error::H2`], or [`Error::Protocol`].
    pub async fn rekey(mut self) -> Result<Tunnel<Active>> {
        let (rekeying, init_frame) = self.state.session.initiate_rekey()?;
        let wire = init_frame.to_bytes()?;
        self.state.writer.write_message(&wire).await?;

        loop {
            let msg = self
                .state
                .reader
                .read_message()
                .await?
                .ok_or(Error::Protocol("EOF while waiting for RekeyAck"))?;
            let plain = rekeying.open_wire(&msg)?;
            if plain.kind == FrameKind::RekeyAck {
                let established = rekeying.complete_rekey(&plain.payload)?;
                tracing::info!(
                    session_id = %established.session_id(),
                    epoch = established.epoch(),
                    "completed in-band ML-KEM epoch rekey"
                );
                return Ok(Tunnel {
                    state: Active {
                        session: established,
                        reader: self.state.reader,
                        writer: self.state.writer,
                    },
                });
            }
        }
    }

    /// Gracefully close the tunnel, zeroizing all session keys.
    ///
    /// # Errors
    ///
    /// Returns [`Error::H2`] if finishing the HTTP/2 stream fails.
    pub async fn close(mut self) -> Result<Tunnel<Closed>> {
        let _ = self
            .send_frame(&PlainFrame {
                kind: FrameKind::Close,
                stream_id: 0,
                payload: Vec::new(),
            })
            .await;
        let _ = self.state.writer.finish();
        let closed = self.state.session.close();
        Ok(Tunnel {
            state: Closed {
                session_id: closed.state().session_id(),
                final_epoch: closed.state().final_epoch(),
            },
        })
    }

    /// Split an active tunnel into a shareable [`TunnelMux`] for concurrent
    /// SOCKS5 / HTTP `CONNECT` / L3 packet streams and spawn its background
    /// reader/writer tasks, with default [`Liveness`] dead-peer detection.
    #[must_use]
    pub fn into_multiplexed(self) -> TunnelMux {
        self.into_multiplexed_with(Liveness::DEFAULT)
    }

    /// Like [`into_multiplexed`](Self::into_multiplexed) with explicit
    /// [`Liveness`] settings, also applied to shards attached later.
    #[must_use]
    pub fn into_multiplexed_with(self, liveness: Liveness) -> TunnelMux {
        self.into_multiplexed_with_workers(liveness, None)
    }

    /// Like [`into_multiplexed_with`](Self::into_multiplexed_with), pinning
    /// shard tasks and packet-device loops onto `workers` when provided.
    #[must_use]
    pub fn into_multiplexed_with_workers(
        self,
        liveness: Liveness,
        workers: Option<Arc<WorkerPool>>,
    ) -> TunnelMux {
        let session_id = self.state.session.session_id();
        let peer_id = self.state.session.peer_id();
        let gateway_public_key = Arc::new(self.state.session.peer_public_key().clone());
        let (ip_tx, ip_rx) = mpsc::channel::<InboundPacket>(1024);
        let (route_tx, route_rx) = watch::channel::<Option<RouteConfig>>(None);
        let (direct_tx, direct_rx) = mpsc::channel::<DirectControl>(64);
        let (gw_link_tx, gw_link_rx) = watch::channel(GatewayLinkState::default());
        let streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let telemetry = Arc::new(TunnelTelemetry::default());
        let termination = Arc::new(std::sync::Mutex::new(None));
        let peer_gso = Arc::new(AtomicBool::new(false));
        let local_vnet = Arc::new(AtomicBool::new(false));
        let vnet_ack_sent = Arc::new(AtomicBool::new(false));
        let primary_worker = workers.as_ref().map(|w| w.handle(0));
        let out_tx = spawn_session_tasks(
            self.state,
            Arc::clone(&streams),
            ip_tx.clone(),
            route_tx,
            liveness,
            Arc::clone(&telemetry),
            Arc::clone(&termination),
            VnetNegotiation {
                peer_gso: Arc::clone(&peer_gso),
                local_vnet: Arc::clone(&local_vnet),
                ack_sent: Arc::clone(&vnet_ack_sent),
            },
            Some((direct_tx, gw_link_tx)),
            primary_worker,
        );

        TunnelMux {
            session_id,
            peer_id,
            gateway_public_key,
            next_stream_id: Arc::new(AtomicU32::new(1)),
            out_tx,
            streams,
            ip_rx: Arc::new(Mutex::new(Some(ip_rx))),
            shard_rxs: Arc::new(Mutex::new(Some(Vec::new()))),
            route_rx,
            direct_rx: Arc::new(Mutex::new(Some(direct_rx))),
            gw_link_rx,
            shards: Arc::new(RwLock::new(Arc::from([]))),
            telemetry,
            liveness,
            termination,
            peer_gso,
            local_vnet,
            vnet_ack_sent,
            workers,
        }
    }
}

/// Queue `packets` on one connection as a single (batch) frame.
async fn send_ip_frame(tx: &mpsc::Sender<PlainFrame>, mut packets: Vec<Vec<u8>>) -> Result<()> {
    let frame = if packets.len() == 1 {
        PlainFrame {
            kind: FrameKind::IpPacket,
            stream_id: 0,
            payload: packets.remove(0),
        }
    } else {
        PlainFrame {
            kind: FrameKind::IpPacketBatch,
            stream_id: 0,
            payload: pack_ip_batch(&packets)?,
        }
    };
    tx.send(frame).await.map_err(|_| Error::Closed)
}

const TELEMETRY_SHARDS: usize = 16;

#[repr(align(64))]
#[derive(Default)]
struct TelemetryTxShard(AtomicU64);

#[repr(align(64))]
#[derive(Default)]
struct TelemetryRxShard(AtomicU64);

#[derive(Default)]
struct TunnelTelemetry {
    tx_shards: [TelemetryTxShard; TELEMETRY_SHARDS],
    rx_shards: [TelemetryRxShard; TELEMETRY_SHARDS],
    next_shard: AtomicUsize,
    // Zero means no sample; store milliseconds plus one.
    latency_ms: AtomicU64,
    /// Waiters for the gateway's `TcpOpenOk`, keyed by stream id (shared here
    /// because every reader and the mux already hold this `Arc`).
    open_waiters: std::sync::Mutex<HashMap<u32, OpenWaiter>>,
    /// The last [`FrameKind::Shares`] list and when it arrived.
    shares: std::sync::Mutex<Option<(String, Instant)>>,
}

impl TunnelTelemetry {
    fn alloc_shard(&self) -> usize {
        self.next_shard.fetch_add(1, Ordering::Relaxed) % TELEMETRY_SHARDS
    }

    #[inline]
    fn add_tx(&self, shard: usize, bytes: u64) {
        self.tx_shards[shard % TELEMETRY_SHARDS]
            .0
            .fetch_add(bytes, Ordering::Relaxed);
    }

    #[inline]
    fn add_rx(&self, shard: usize, bytes: u64) {
        self.rx_shards[shard % TELEMETRY_SHARDS]
            .0
            .fetch_add(bytes, Ordering::Relaxed);
    }

    fn total_tx(&self) -> u64 {
        self.tx_shards
            .iter()
            .map(|s| s.0.load(Ordering::Relaxed))
            .sum()
    }

    fn total_rx(&self) -> u64 {
        self.rx_shards
            .iter()
            .map(|s| s.0.load(Ordering::Relaxed))
            .sum()
    }
}

/// The services shared with this peer, as the gateway last pushed them.
///
/// Keeps no connection open.
#[derive(Clone)]
pub struct PushedShares(Arc<TunnelTelemetry>);

impl PushedShares {
    /// The list (a JSON array of `shares.list` rows) and its age, by which the
    /// `expires_in_secs` of each row has shrunk. `None` if the gateway sent none,
    /// which one that predates this never does.
    ///
    /// # Panics
    ///
    /// Panics if the lock is poisoned.
    #[must_use]
    pub fn latest(&self) -> Option<(String, Duration)> {
        let guard = self.0.shares.lock().expect("shares lock poisoned");
        guard
            .as_ref()
            .map(|(json, received)| (json.clone(), received.elapsed()))
    }
}

impl TunnelTelemetry {
    fn record_shares(&self, payload: &[u8]) {
        if let Ok(json) = std::str::from_utf8(payload) {
            *self.shares.lock().expect("shares lock poisoned") =
                Some((json.to_owned(), Instant::now()));
        }
    }

    /// Wake the `probe_tcp` waiter for `stream_id`, if any.
    fn resolve_open(&self, stream_id: u32, outcome: std::result::Result<(), Option<OpenFailure>>) {
        let waiter = self
            .open_waiters
            .lock()
            .expect("waiters lock poisoned")
            .remove(&stream_id);
        if let Some(waiter) = waiter {
            let _ = waiter.send(outcome);
        }
    }
}

/// Outcome of [`TunnelMux::probe_tcp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpProbe {
    /// The gateway acknowledged an established outbound connection.
    Connected,
    /// The gateway closed the stream before connecting, with its reason when it gave one (an
    /// older gateway gives none), or the tunnel ended.
    Refused(Option<OpenFailure>),
    /// Neither an acknowledgement nor a close arrived in time: a slow connect, or a gateway
    /// that predates acknowledgements.
    NoAnswer,
}

type Termination = Arc<std::sync::Mutex<Option<(&'static str, u64)>>>;

fn record_termination(termination: &Termination, reason: &'static str) {
    let mut recorded = termination.lock().expect("termination lock poisoned");
    if recorded.is_none() {
        let time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        *recorded = Some((reason, time));
    }
}

fn data_bytes(kind: FrameKind, payload: &[u8]) -> u64 {
    match kind {
        FrameKind::TcpData | FrameKind::IpPacket => payload.len() as u64,
        FrameKind::IpGsoPacket => payload.len().saturating_sub(10) as u64,
        FrameKind::IpPacketBatch => unpack_ip_batch(payload)
            .filter_map(std::result::Result::ok)
            .map(|packet| packet.len() as u64)
            .sum(),
        _ => 0,
    }
}

#[derive(Clone)]
struct VnetNegotiation {
    peer_gso: Arc<AtomicBool>,
    local_vnet: Arc<AtomicBool>,
    ack_sent: Arc<AtomicBool>,
}

/// Decrypted L3 packet delivered from a tunnel reader to the TUN writer.
enum InboundPacket {
    Plain(Bytes),
    Gso { hdr: [u8; 10], data: Bytes },
}

fn spawn_task<F>(
    worker: Option<&tokio::runtime::Handle>,
    fut: F,
) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    match worker {
        Some(handle) => handle.spawn(fut),
        None => tokio::spawn(fut),
    }
}

/// Spawn the reader/writer tasks of one authenticated connection and return
/// the sender used to queue frames on it.
#[expect(clippy::too_many_arguments)]
fn spawn_session_tasks(
    state: Active,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>,
    ip_tx: mpsc::Sender<InboundPacket>,
    route_tx: watch::Sender<Option<RouteConfig>>,
    liveness: Liveness,
    telemetry: Arc<TunnelTelemetry>,
    termination: Termination,
    vnet: VnetNegotiation,
    direct: Option<(mpsc::Sender<DirectControl>, watch::Sender<GatewayLinkState>)>,
    worker: Option<&tokio::runtime::Handle>,
) -> mpsc::Sender<PlainFrame> {
    let Active {
        session,
        reader,
        writer,
    } = state;
    let session = Arc::new(AsyncRwLock::new(session));
    let (out_tx, out_rx) = mpsc::channel::<PlainFrame>(1024);
    // Pre-sealed frames (rekey acks) that must precede any frame sealed
    // under the new epoch.
    let (raw_tx, raw_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    // The reader drops `stop_tx` when the peer goes silent or the stream
    // ends, which stops the writer and so marks the tunnel closed.
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let probe = Arc::new(std::sync::Mutex::new(Some(
        std::collections::VecDeque::new(),
    )));
    let telemetry_shard = telemetry.alloc_shard();
    spawn_mux_writer(
        Arc::clone(&session),
        writer,
        out_rx,
        raw_rx,
        stop_rx,
        MuxShared {
            telemetry: Arc::clone(&telemetry),
            telemetry_shard,
            probe: Arc::clone(&probe),
            termination: Arc::clone(&termination),
        },
        worker,
    );
    spawn_mux_reader(
        session,
        reader,
        ReaderSinks {
            streams,
            ip_tx,
            route_tx,
            direct,
        },
        out_tx.downgrade(),
        raw_tx,
        (stop_tx, liveness.dead_after()),
        MuxShared {
            telemetry,
            telemetry_shard,
            probe,
            termination,
        },
        vnet,
        worker,
    );
    spawn_liveness_probes(out_tx.downgrade(), liveness.probe_interval(), worker);
    out_tx
}

/// Queue a sealed `Keepalive` every `every` until the writer is gone. The
/// gateway echoes it, so any reply resets the reader's dead-peer deadline.
///
/// Holds only a weak sender, as the reader does: once the last [`TunnelMux`] is
/// dropped the writer ends and the gateway drops the session.
fn spawn_liveness_probes(
    tx: mpsc::WeakSender<PlainFrame>,
    every: Duration,
    worker: Option<&tokio::runtime::Handle>,
) {
    spawn_task(worker, async move {
        let mut tick = interval(every);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        tick.tick().await;
        loop {
            tick.tick().await;
            let Some(tx) = tx.upgrade() else { return };
            // A full queue means real traffic is already flowing.
            let probe = tx.try_send(PlainFrame {
                kind: FrameKind::Keepalive,
                stream_id: 0,
                payload: Vec::new(),
            });
            if matches!(probe, Err(mpsc::error::TrySendError::Closed(_))) {
                return;
            }
        }
    });
}

/// Maximum number of queued frames coalesced into a single HTTP/2 write.
const WRITE_BATCH: usize = 32;

/// Maximum packets / payload bytes packed into one `IpPacketBatch` frame
/// (the byte budget stays below `MAX_FRAME_PAYLOAD`).
type OpenWaiter = oneshot::Sender<std::result::Result<(), Option<OpenFailure>>>;

pub(crate) const IP_BATCH_MAX: usize = 64;
pub(crate) const IP_BATCH_BYTES: usize = 65_000;

/// State the mux reader and writer tasks share.
struct MuxShared {
    telemetry: Arc<TunnelTelemetry>,
    telemetry_shard: usize,
    probe: Arc<std::sync::Mutex<Option<std::collections::VecDeque<Instant>>>>,
    termination: Termination,
}

#[expect(clippy::too_many_lines)]
fn spawn_mux_writer(
    session: Arc<AsyncRwLock<Session<Client, Established>>>,
    mut writer: H2FrameWriter,
    mut out_rx: mpsc::Receiver<PlainFrame>,
    mut raw_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    mut stop_rx: oneshot::Receiver<()>,
    MuxShared {
        telemetry,
        telemetry_shard,
        probe,
        termination,
    }: MuxShared,
    worker: Option<&tokio::runtime::Handle>,
) {
    spawn_task(worker, async move {
        let mut ring = BufferRing::default();
        loop {
            let first = tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                raw = raw_rx.recv() => {
                    let Some(raw) = raw else { break };
                    if let Err(err) = writer.write_message(&raw).await {
                        tracing::debug!(error = %err, "tunnel writer stopped");
                        record_termination(&termination, "tunnel_write_failed");
                        break;
                    }
                    continue;
                }
                frame = out_rx.recv() => match frame {
                    Some(frame) => frame,
                    None => break,
                },
            };
            // Coalesce already-queued frames so they share one h2 write.
            let mut frames = vec![first];
            while frames.len() < WRITE_BATCH {
                match out_rx.try_recv() {
                    Ok(f) => frames.push(f),
                    Err(_) => break,
                }
            }
            for _ in frames
                .iter()
                .filter(|frame| frame.kind == FrameKind::Keepalive && frame.payload.is_empty())
            {
                let mut pending = probe.lock().expect("probe lock poisoned");
                if let Some(queue) = pending.as_mut() {
                    if queue.len() == 64 {
                        *pending = None;
                        telemetry.latency_ms.store(0, Ordering::Relaxed);
                    } else {
                        queue.push_back(Instant::now());
                    }
                }
            }
            let bytes: u64 = frames
                .iter()
                .map(|frame| data_bytes(frame.kind, &frame.payload))
                .sum();

            // Seal the batch and drain queued pre-sealed frames under one lock
            // so a rekey ack (queued while the lock was held) is always
            // written before any frame sealed under the new epoch.
            if writer.is_raw_h2() {
                let (pre, preframed_res) = {
                    let guard = session.read().await;
                    let mut out = Vec::with_capacity(frames.len());
                    let mut err = None;
                    for f in &frames {
                        let total = 4 + FRAME_HEADER_LEN + f.payload.len() + pqpn_crypto::TAG_LEN;
                        let mut buf = ring.take(total);
                        buf.resize(4 + FRAME_HEADER_LEN, 0);
                        buf.extend_from_slice(&f.payload);
                        buf.resize(total, 0);
                        match guard.seal_wire_in_place(f.kind, f.stream_id, &mut buf[4..]) {
                            Ok(()) => {
                                let h2_len = u32::try_from(buf.len() - 4).unwrap_or(u32::MAX);
                                buf[..4].copy_from_slice(&h2_len.to_be_bytes());
                                let chunk = buf.split().freeze();
                                ring.put(buf);
                                out.push(chunk);
                            }
                            Err(e) => {
                                ring.put(buf);
                                err = Some(e);
                                break;
                            }
                        }
                    }
                    let mut pre = Vec::new();
                    while let Ok(raw) = raw_rx.try_recv() {
                        pre.push(raw);
                    }
                    (pre, err.map_or(Ok(out), Err))
                };
                if !pre.is_empty()
                    && let Err(err) = writer.write_messages(&pre).await
                {
                    tracing::debug!(error = %err, "tunnel writer stopped");
                    record_termination(&termination, "tunnel_write_failed");
                    let _ = writer.finish();
                    return;
                }
                let mut preframed = match preframed_res {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::error!(error = %err, "failed to seal outgoing frame");
                        record_termination(&termination, "tunnel_frame_failed");
                        let _ = writer.finish();
                        return;
                    }
                };
                if let Err(err) = writer.write_preframed(&mut preframed).await {
                    tracing::debug!(error = %err, "tunnel writer stopped");
                    record_termination(&termination, "tunnel_write_failed");
                    break;
                }
            } else {
                let (pre, sealed) = {
                    let guard = session.read().await;
                    let sealed: Vec<_> = frames.iter().map(|f| guard.seal_frame_wire(f)).collect();
                    let mut pre = Vec::new();
                    while let Ok(raw) = raw_rx.try_recv() {
                        pre.push(raw);
                    }
                    (pre, sealed)
                };
                if !pre.is_empty()
                    && let Err(err) = writer.write_messages(&pre).await
                {
                    tracing::debug!(error = %err, "tunnel writer stopped");
                    record_termination(&termination, "tunnel_write_failed");
                    let _ = writer.finish();
                    return;
                }
                let mut wires = Vec::with_capacity(sealed.len());
                for res in sealed {
                    match res {
                        Ok(wire) => wires.push(wire),
                        Err(err) => {
                            tracing::error!(error = %err, "failed to seal outgoing frame");
                            record_termination(&termination, "tunnel_frame_failed");
                            let _ = writer.finish();
                            return;
                        }
                    }
                }
                if let Err(err) = writer.write_messages(&wires).await {
                    tracing::debug!(error = %err, "tunnel writer stopped");
                    record_termination(&termination, "tunnel_write_failed");
                    break;
                }
            }
            telemetry.add_tx(telemetry_shard, bytes);
        }
        let _ = writer.finish();
    });
}

/// Where the reader delivers decoded inbound frames.
struct ReaderSinks {
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>,
    ip_tx: mpsc::Sender<InboundPacket>,
    route_tx: watch::Sender<Option<RouteConfig>>,
    direct: Option<(mpsc::Sender<DirectControl>, watch::Sender<GatewayLinkState>)>,
}

#[expect(clippy::too_many_arguments, clippy::too_many_lines)]
fn spawn_mux_reader(
    session: Arc<AsyncRwLock<Session<Client, Established>>>,
    mut reader: H2FrameReader,
    ReaderSinks {
        streams,
        ip_tx,
        route_tx,
        direct,
    }: ReaderSinks,
    ack_tx: mpsc::WeakSender<PlainFrame>,
    raw_tx: mpsc::UnboundedSender<Vec<u8>>,
    (stop, dead_after): (oneshot::Sender<()>, Duration),
    MuxShared {
        telemetry,
        telemetry_shard,
        probe,
        termination,
    }: MuxShared,
    vnet: VnetNegotiation,
    worker: Option<&tokio::runtime::Handle>,
) {
    spawn_task(worker, async move {
        loop {
            let mut wire = match timeout(dead_after, reader.read_message_mut()).await {
                Ok(Ok(Some(wire))) => wire,
                Err(_) => {
                    tracing::warn!(?dead_after, "gateway silent; closing tunnel");
                    record_termination(&termination, "gateway_timeout");
                    break;
                }
                Ok(Ok(None)) => {
                    record_termination(&termination, "tunnel_eof");
                    break;
                }
                Ok(Err(_)) => {
                    record_termination(&termination, "tunnel_read_failed");
                    break;
                }
            };
            let opened = {
                let guard = session.read().await;
                guard.open_wire_in_place(&mut wire)
            };
            let Ok((hdr, pt_len)) = opened else {
                continue;
            };
            let payload = &wire[FRAME_HEADER_LEN..FRAME_HEADER_LEN + pt_len];
            telemetry.add_rx(telemetry_shard, data_bytes(hdr.kind, payload));
            match hdr.kind {
                FrameKind::IpPacket => {
                    wire.truncate(FRAME_HEADER_LEN + pt_len);
                    let _ = wire.split_to(FRAME_HEADER_LEN);
                    let _ = ip_tx.try_send(InboundPacket::Plain(wire.freeze()));
                }
                FrameKind::IpGsoPacket => {
                    if let Some((hdr_slice, _)) = payload.split_at_checked(10)
                        && let Ok(hdr) = <[u8; 10]>::try_from(hdr_slice)
                    {
                        wire.truncate(FRAME_HEADER_LEN + pt_len);
                        let _ = wire.split_to(FRAME_HEADER_LEN + 10);
                        let _ = ip_tx.try_send(InboundPacket::Gso {
                            hdr,
                            data: wire.freeze(),
                        });
                    }
                }
                FrameKind::IpPacketBatch => {
                    let frozen = wire.freeze();
                    for pkt in unpack_ip_batch(&frozen[FRAME_HEADER_LEN..FRAME_HEADER_LEN + pt_len])
                    {
                        let Ok(pkt) = pkt else { break };
                        let _ = ip_tx.try_send(InboundPacket::Plain(frozen.slice_ref(pkt)));
                    }
                }
                FrameKind::VnetCaps => {
                    vnet.peer_gso.store(true, Ordering::Release);
                    if vnet.local_vnet.load(Ordering::Acquire)
                        && !vnet.ack_sent.swap(true, Ordering::AcqRel)
                        && let Some(ack_tx) = ack_tx.upgrade()
                    {
                        let _ = ack_tx.try_send(PlainFrame {
                            kind: FrameKind::VnetCaps,
                            stream_id: 0,
                            payload: Vec::new(),
                        });
                    }
                }
                FrameKind::RouteConfig => {
                    if let Ok(cfg) = RouteConfig::from_bytes(payload) {
                        tracing::info!(
                            assigned_ipv4 = ?cfg.assigned_ipv4,
                            routes = cfg.routes.len(),
                            mtu = cfg.mtu,
                            "received gateway route configuration"
                        );
                        let _ = route_tx.send(Some(cfg));
                    }
                }
                FrameKind::TcpData => {
                    let tx = streams.lock().await.get(&hdr.stream_id).cloned();
                    if let Some(tx) = tx {
                        let _ = tx.send(payload.to_vec()).await;
                    }
                }
                FrameKind::TcpClose => {
                    let _ = streams.lock().await.remove(&hdr.stream_id);
                    telemetry.resolve_open(hdr.stream_id, Err(OpenFailure::from_payload(payload)));
                }
                FrameKind::Shares => telemetry.record_shares(payload),
                FrameKind::DirectControl => {
                    if let Some((direct_tx, gw_link_tx)) = &direct
                        && let Ok(ctrl) = DirectControl::from_bytes(payload)
                    {
                        if let DirectControl::Revoke { target, .. } = &ctrl {
                            gw_link_tx.send_modify(|s| s.apply_revoke(*target));
                        }
                        let _ = direct_tx.try_send(ctrl);
                    }
                }
                FrameKind::TcpOpenOk => {
                    telemetry.resolve_open(hdr.stream_id, Ok(()));
                }
                FrameKind::RekeyInit => {
                    let epoch = {
                        let mut guard = session.write().await;
                        // Queue the old-epoch ack while holding the write lock.
                        guard.respond_rekey(payload).ok().and_then(|ack| {
                            let wire = ack.to_bytes().ok()?;
                            raw_tx.send(wire).ok()?;
                            Some(guard.epoch())
                        })
                    };
                    if let Some(epoch) = epoch {
                        tracing::info!(epoch, "rotated to new epoch on peer rekey");
                    }
                }
                FrameKind::Keepalive => {
                    if payload == [0x01] {
                        record_probe_reply(&probe, &telemetry);
                    } else if payload.is_empty()
                        && let Some(ack_tx) = ack_tx.upgrade()
                    {
                        let _ = ack_tx.try_send(PlainFrame {
                            kind: FrameKind::Keepalive,
                            stream_id: 0,
                            payload: vec![0x01],
                        });
                    }
                }
                FrameKind::Close => {
                    record_termination(&termination, "gateway_closed");
                    break;
                }
                _ => {}
            }
        }
        streams.lock().await.clear();
        if let Some((_, gw_link_tx)) = &direct {
            gw_link_tx.send_replace(GatewayLinkState::Lost);
        }
        // Dropping the sender stops the writer, marking the tunnel closed.
        drop(stop);
    });
}

/// Fold a keepalive reply into the latency estimate.
fn record_probe_reply(
    probe: &std::sync::Mutex<Option<std::collections::VecDeque<Instant>>>,
    telemetry: &TunnelTelemetry,
) {
    let sent = probe
        .lock()
        .expect("probe lock poisoned")
        .as_mut()
        .and_then(std::collections::VecDeque::pop_front);
    if let Some(sent) = sent {
        let millis = u64::try_from(sent.elapsed().as_millis()).unwrap_or(u64::MAX - 1);
        telemetry
            .latency_ms
            .store(millis.saturating_add(1), Ordering::Relaxed);
    }
}

type ShardRxList = Arc<Mutex<Option<Vec<mpsc::Receiver<InboundPacket>>>>>;

/// Shareable handle to a multiplexed active PQPN tunnel.
///
/// Cheap to clone; used by the unprivileged SOCKS5 / HTTP `CONNECT` proxy and
/// platform dataplane adapters to open concurrent encrypted streams over a
/// single HTTPS/2 connection.
#[derive(Clone)]
pub struct TunnelMux {
    session_id: SessionId,
    peer_id: PeerId,
    gateway_public_key: Arc<IdentityPublicKey>,
    next_stream_id: Arc<AtomicU32>,
    out_tx: mpsc::Sender<PlainFrame>,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>,
    ip_rx: Arc<Mutex<Option<mpsc::Receiver<InboundPacket>>>>,
    shard_rxs: ShardRxList,
    /// Extra data-shard connections (the primary `out_tx` is shard 0).
    shards: Arc<RwLock<Arc<[mpsc::Sender<PlainFrame>]>>>,
    telemetry: Arc<TunnelTelemetry>,
    liveness: Liveness,
    route_rx: watch::Receiver<Option<RouteConfig>>,
    direct_rx: Arc<Mutex<Option<mpsc::Receiver<DirectControl>>>>,
    gw_link_rx: watch::Receiver<GatewayLinkState>,
    termination: Termination,
    peer_gso: Arc<AtomicBool>,
    local_vnet: Arc<AtomicBool>,
    vnet_ack_sent: Arc<AtomicBool>,
    workers: Option<Arc<WorkerPool>>,
}

impl TunnelMux {
    /// Payload bytes sent and received across all tunnel shards, and latest
    /// keepalive round-trip time in milliseconds if a response was observed.
    #[must_use]
    pub fn telemetry(&self) -> (u64, u64, Option<u64>) {
        let latency = self
            .telemetry
            .latency_ms
            .load(Ordering::Relaxed)
            .checked_sub(1);
        (
            self.telemetry.total_tx(),
            self.telemetry.total_rx(),
            latency,
        )
    }

    /// The services shared with this peer, kept up to date by the gateway.
    #[must_use]
    pub fn shares(&self) -> PushedShares {
        PushedShares(Arc::clone(&self.telemetry))
    }

    /// Negotiated [`SessionId`].
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Authenticated gateway [`PeerId`].
    #[must_use]
    pub const fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Authenticated gateway's ML-DSA [`IdentityPublicKey`], verified against
    /// the pinned [`PeerId`] during the handshake.
    #[must_use]
    pub fn gateway_public_key(&self) -> &IdentityPublicKey {
        &self.gateway_public_key
    }

    /// Send an in-band [`DirectControl`] frame (`pqpn-direct/v1`) to the gateway.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Proto`] if encoding fails or [`Error::Closed`] if the
    /// tunnel has shut down.
    pub async fn send_direct_control(&self, msg: &DirectControl) -> Result<()> {
        let payload = msg.to_bytes()?;
        self.out_tx
            .send(PlainFrame {
                kind: FrameKind::DirectControl,
                stream_id: 0,
                payload,
            })
            .await
            .map_err(|_| Error::Closed)
    }

    /// Like [`send_direct_control`](Self::send_direct_control), but fails
    /// instead of waiting if the tunnel's queue is full.
    pub(crate) fn try_send_direct_control(&self, msg: &DirectControl) -> Result<()> {
        self.out_tx
            .try_send(PlainFrame {
                kind: FrameKind::DirectControl,
                stream_id: 0,
                payload: msg.to_bytes()?,
            })
            .map_err(|_| Error::Closed)
    }

    /// Take the bounded receiver for gateway-pushed [`DirectControl`] messages.
    pub async fn take_direct_control_rx(&self) -> Option<mpsc::Receiver<DirectControl>> {
        self.direct_rx.lock().await.take()
    }

    /// Subscribe to the primary gateway tunnel's live [`GatewayLinkState`]
    /// (dead-man's switch and push-revocation watch for [`crate::DirectPath`]).
    #[must_use]
    pub fn gateway_link_watch(&self) -> watch::Receiver<GatewayLinkState> {
        self.gw_link_rx.clone()
    }

    /// Open a new multiplexed TCP tunnel stream to `target` (`"host:port"`).
    ///
    /// Returns `(stream_id, incoming_data_rx)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] if the underlying tunnel has shut down.
    pub async fn open_tcp_stream(&self, target: &str) -> Result<(u32, mpsc::Receiver<Vec<u8>>)> {
        self.open_tcp_stream_with(target, None).await
    }

    async fn open_tcp_stream_with(
        &self,
        target: &str,
        waiter: Option<oneshot::Sender<std::result::Result<(), Option<OpenFailure>>>>,
    ) -> Result<(u32, mpsc::Receiver<Vec<u8>>)> {
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        if let Some(waiter) = waiter {
            self.telemetry
                .open_waiters
                .lock()
                .expect("waiters lock poisoned")
                .insert(stream_id, waiter);
        }
        let (tx, rx) = mpsc::channel(256);
        {
            let mut map = self.streams.lock().await;
            map.insert(stream_id, tx);
        }
        self.out_tx
            .send(PlainFrame {
                kind: FrameKind::TcpOpen,
                stream_id,
                payload: target.as_bytes().to_vec(),
            })
            .await
            .map_err(|_| Error::Closed)?;
        Ok((stream_id, rx))
    }

    /// Ask the gateway to open a multiplexed TCP stream and wait for the
    /// gateway's `TcpOpenOk` acknowledgement before returning it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] if the tunnel closed, or [`Error::Protocol`]
    /// if the gateway refused the target or timed out.
    ///
    /// # Panics
    ///
    /// Panics if the waiter lock is poisoned.
    pub async fn open_tcp_stream_checked(
        &self,
        target: &str,
        wait: Duration,
    ) -> Result<(u32, mpsc::Receiver<Vec<u8>>)> {
        let (tx, rx) = oneshot::channel();
        let (sid, stream_rx) = self.open_tcp_stream_with(target, Some(tx)).await?;
        let outcome = timeout(wait, rx).await;
        self.telemetry
            .open_waiters
            .lock()
            .expect("waiters lock poisoned")
            .remove(&sid);
        match outcome {
            Ok(Ok(Ok(()))) => Ok((sid, stream_rx)),
            Ok(Ok(Err(Some(OpenFailure::Denied)))) => {
                self.close_tcp_stream(sid).await;
                Err(Error::Protocol("target denied by gateway policy"))
            }
            Ok(Ok(Err(Some(OpenFailure::Busy)))) => {
                self.close_tcp_stream(sid).await;
                Err(Error::Protocol("gateway stream limit reached"))
            }
            Ok(Ok(Err(_)) | Err(_)) => {
                self.close_tcp_stream(sid).await;
                Err(Error::Protocol("gateway refused stream"))
            }
            Err(_) => {
                self.close_tcp_stream(sid).await;
                Err(Error::Protocol(
                    "timed out waiting for stream acknowledgement",
                ))
            }
        }
    }

    /// Ask the gateway to connect to `target` and report whether it did, then close the stream.
    /// Sends no payload, so it is safe against any service.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] if the underlying tunnel has shut down.
    ///
    /// # Panics
    ///
    /// Panics if the waiter lock is poisoned.
    pub async fn probe_tcp(&self, target: &str, wait: Duration) -> Result<TcpProbe> {
        let (tx, rx) = oneshot::channel();
        let (sid, _rx) = self.open_tcp_stream_with(target, Some(tx)).await?;
        let outcome = match timeout(wait, rx).await {
            Ok(Ok(Ok(()))) => TcpProbe::Connected,
            Ok(Ok(Err(reason))) => TcpProbe::Refused(reason),
            Ok(Err(_)) => TcpProbe::Refused(None),
            Err(_) => TcpProbe::NoAnswer,
        };
        self.telemetry
            .open_waiters
            .lock()
            .expect("waiters lock poisoned")
            .remove(&sid);
        self.close_tcp_stream(sid).await;
        Ok(outcome)
    }

    /// Send payload bytes on an open multiplexed TCP stream.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] if the underlying tunnel has shut down.
    pub async fn send_tcp_data(&self, stream_id: u32, data: Vec<u8>) -> Result<()> {
        self.out_tx
            .send(PlainFrame {
                kind: FrameKind::TcpData,
                stream_id,
                payload: data,
            })
            .await
            .map_err(|_| Error::Closed)
    }

    /// Close a multiplexed TCP stream and remove its local demux entry.
    pub async fn close_tcp_stream(&self, stream_id: u32) {
        {
            let mut map = self.streams.lock().await;
            let _ = map.remove(&stream_id);
        }
        let _ = self
            .out_tx
            .send(PlainFrame {
                kind: FrameKind::TcpClose,
                stream_id,
                payload: Vec::new(),
            })
            .await;
    }

    /// Send a raw L3 IP packet (for TUN / mobile `VpnService` / `NEPacketTunnelProvider`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] if the underlying tunnel has shut down.
    pub async fn send_ip_packet(&self, packet: Vec<u8>) -> Result<()> {
        self.send_ip_packets(vec![packet]).await
    }

    /// Send several raw L3 packets in one sealed frame (one AEAD operation and
    /// one queue slot instead of one per packet).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] if the underlying tunnel has shut down, or a
    /// protocol error if a packet cannot be encoded.
    pub async fn send_ip_packets(&self, mut packets: Vec<Vec<u8>>) -> Result<()> {
        let extra: Arc<[mpsc::Sender<PlainFrame>]> = self
            .shards
            .read()
            .map_or_else(|_| Arc::from([]), |g| Arc::clone(&g));
        if extra.is_empty() {
            return send_ip_frame(&self.out_tx, packets).await;
        }
        // Pin each flow to one connection; keep per-flow packet order.
        let n = extra.len() + 1;
        if packets.len() == 1 {
            let idx = flow_hash(&packets[0]) as usize % n;
            let tx = if idx == 0 {
                &self.out_tx
            } else {
                &extra[idx - 1]
            };
            return send_ip_frame(tx, packets).await;
        }
        let mut groups: Vec<Vec<Vec<u8>>> = (0..n).map(|_| Vec::new()).collect();
        for pkt in packets.drain(..) {
            groups[flow_hash(&pkt) as usize % n].push(pkt);
        }
        for (i, group) in groups.into_iter().enumerate() {
            if group.is_empty() {
                continue;
            }
            let tx = if i == 0 { &self.out_tx } else { &extra[i - 1] };
            send_ip_frame(tx, group).await?;
        }
        Ok(())
    }

    /// Send one packet on the connection of its flow, or drop it if the queue
    /// there is full.
    pub(crate) fn try_send_ip_packet(&self, packet: Vec<u8>) {
        let extra: Arc<[mpsc::Sender<PlainFrame>]> = self
            .shards
            .read()
            .map_or_else(|_| Arc::from([]), |g| Arc::clone(&g));
        let tx = match flow_hash(&packet) as usize % (extra.len() + 1) {
            0 => &self.out_tx,
            n => &extra[n - 1],
        };
        let _ = tx.try_send(PlainFrame {
            kind: FrameKind::IpPacket,
            stream_id: 0,
            payload: packet,
        });
    }

    /// Whether the remote peer advertised `FrameKind::VnetCaps`.
    pub(crate) fn peer_supports_gso(&self) -> bool {
        self.peer_gso.load(Ordering::Acquire)
    }

    /// Send an unsegmented GSO super-packet with its 10-byte `virtio_net_hdr`.
    pub(crate) async fn send_gso_packet(&self, hdr: [u8; 10], data: &[u8]) -> Result<()> {
        let mut payload = Vec::with_capacity(10 + data.len());
        payload.extend_from_slice(&hdr);
        payload.extend_from_slice(data);
        let frame = PlainFrame {
            kind: FrameKind::IpGsoPacket,
            stream_id: 0,
            payload,
        };
        let extra: Arc<[mpsc::Sender<PlainFrame>]> = self
            .shards
            .read()
            .map_or_else(|_| Arc::from([]), |g| Arc::clone(&g));
        let tx = if extra.is_empty() {
            &self.out_tx
        } else {
            let n = extra.len() + 1;
            let idx = flow_hash(data) as usize % n;
            if idx == 0 {
                &self.out_tx
            } else {
                &extra[idx - 1]
            }
        };
        tx.send(frame).await.map_err(|_| Error::Closed)
    }

    /// `true` once the primary connection is gone and nothing can be sent.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.out_tx.is_closed()
    }

    /// Completes once the primary connection is gone, including when the
    /// gateway went silent for longer than the [`Liveness`] limit.
    pub async fn closed(&self) {
        self.out_tx.closed().await;
    }

    /// First observed primary tunnel or packet bridge termination and its local
    /// Unix timestamp. The reason is a fixed, non-sensitive identifier.
    ///
    /// # Panics
    ///
    /// Panics if the termination lock is poisoned.
    #[must_use]
    pub fn termination(&self) -> Option<(&'static str, u64)> {
        *self.termination.lock().expect("termination lock poisoned")
    }

    /// Number of data connections carrying L3 traffic (primary plus shards).
    #[must_use]
    pub fn shard_count(&self) -> usize {
        1 + self.shards.read().map_or(0, |g| g.len())
    }

    /// Runtime handle for worker `idx`, when this tunnel uses a [`WorkerPool`].
    #[must_use]
    pub fn worker_handle(&self, idx: usize) -> Option<&tokio::runtime::Handle> {
        self.workers.as_ref().map(|w| w.handle(idx))
    }

    /// Add an additional authenticated connection of the *same peer* as a data
    /// shard: it is bound to this session's virtual IP via
    /// [`FrameKind::ShardJoin`], and L3 flows are then spread across all
    /// connections so that TLS, HTTP/2 and sealing work proceed in parallel.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] if the new connection is already gone.
    pub async fn attach_shard(&self, tunnel: Tunnel<Active>) -> Result<()> {
        if self.shard_rxs.lock().await.is_none() {
            return Err(Error::Closed);
        }
        let shard_idx = self.shards.read().map_or(0, |g| g.len()) + 1;
        let worker = self.worker_handle(shard_idx);
        let (route_tx, _route_rx) = watch::channel::<Option<RouteConfig>>(None);
        let (shard_ip_tx, shard_ip_rx) = mpsc::channel::<InboundPacket>(1024);
        let out_tx = spawn_session_tasks(
            tunnel.state,
            Arc::clone(&self.streams),
            shard_ip_tx,
            route_tx,
            self.liveness,
            Arc::clone(&self.telemetry),
            Arc::new(std::sync::Mutex::new(None)),
            VnetNegotiation {
                peer_gso: Arc::clone(&self.peer_gso),
                local_vnet: Arc::clone(&self.local_vnet),
                ack_sent: Arc::clone(&self.vnet_ack_sent),
            },
            None,
            worker,
        );
        out_tx
            .send(PlainFrame {
                kind: FrameKind::ShardJoin,
                stream_id: 0,
                payload: self.session_id.as_bytes().to_vec(),
            })
            .await
            .map_err(|_| Error::Closed)?;
        {
            let mut rxs = self.shard_rxs.lock().await;
            let Some(list) = rxs.as_mut() else {
                return Err(Error::Closed);
            };
            list.push(shard_ip_rx);
        }
        let mut guard = self.shards.write().map_err(|_| Error::Closed)?;
        let mut next = guard.to_vec();
        next.push(out_tx);
        *guard = Arc::from(next);
        Ok(())
    }

    /// Take ownership of the incoming decrypted L3 IP packet channel (once).
    ///
    /// Note: callers that attach extra data shards via [`attach_shard`](Self::attach_shard)
    /// should use [`bridge_packet_devices`](Self::bridge_packet_devices) so all
    /// shard receivers are drained.
    pub async fn take_ip_receiver(&self) -> Option<mpsc::Receiver<Vec<u8>>> {
        let mut rx = self.ip_rx.lock().await.take()?;
        *self.shard_rxs.lock().await = None;
        let (plain_tx, plain_rx) = mpsc::channel(1024);
        tokio::spawn(async move {
            while let Some(pkt) = rx.recv().await {
                let bytes = match pkt {
                    InboundPacket::Plain(v) | InboundPacket::Gso { data: v, .. } => v.to_vec(),
                };
                if plain_tx.send(bytes).await.is_err() {
                    break;
                }
            }
        });
        Some(plain_rx)
    }

    async fn take_all_ip_receivers(&self) -> Option<Vec<mpsc::Receiver<InboundPacket>>> {
        let primary = self.ip_rx.lock().await.take()?;
        let mut rxs = vec![primary];
        if let Some(extra) = self.shard_rxs.lock().await.take() {
            rxs.extend(extra);
        }
        Some(rxs)
    }

    /// Return the latest gateway-pushed [`RouteConfig`], if received.
    #[must_use]
    pub fn route_config(&self) -> Option<RouteConfig> {
        self.route_rx.borrow().clone()
    }

    /// Wait until the gateway pushes its initial [`RouteConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] if the tunnel closes before route config arrives.
    pub async fn wait_route_config(&mut self) -> Result<RouteConfig> {
        loop {
            if let Some(cfg) = self.route_rx.borrow().clone() {
                return Ok(cfg);
            }
            self.route_rx.changed().await.map_err(|_| Error::Closed)?;
        }
    }

    /// Bridge a platform [`PacketDevice`] (TUN FD, Android `VpnService`, iOS
    /// `NEPacketTunnelProvider`, Wintun, `utun`) bidirectionally to this tunnel.
    ///
    /// Returns a [`JoinHandle`](tokio::task::JoinHandle) that completes when
    /// either direction ends (device error or tunnel closed), so callers can
    /// react to a dead tunnel. Dropping the handle detaches the bridge. Packets
    /// the bridge read from the device after the tunnel was already gone are
    /// returned instead of dropped, so a caller can replay them on the next
    /// tunnel. Packets already queued on a connection that then dies are lost.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] if the L3 IP receiver was already taken.
    pub async fn bridge_packet_device<D: PacketDevice + 'static>(
        &self,
        device: Arc<D>,
    ) -> Result<tokio::task::JoinHandle<Vec<Vec<u8>>>> {
        self.bridge_packet_devices(vec![device]).await
    }

    /// Bridge multiple multi-queue [`PacketDevice`] handles concurrently to
    /// this multiplexed tunnel.
    ///
    /// Each queue runs its own upstream reader and each shard RX channel binds
    /// directly to a queue writer so kernel TUN I/O scales without a central
    /// fan-in channel.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] if the tunnel is closed or the receiver was
    /// already taken.
    pub async fn bridge_packet_devices<D: PacketDevice + 'static>(
        &self,
        devices: Vec<Arc<D>>,
    ) -> Result<tokio::task::JoinHandle<Vec<Vec<u8>>>> {
        self.bridge_packet_devices_with_direct(devices, None).await
    }

    /// Like [`bridge_packet_devices`](Self::bridge_packet_devices), optionally
    /// offloading eligible new L3 flows through a [`DirectOverlay`] while
    /// keeping existing flows pinned to the gateway and falling back
    /// automatically on revocation or teardown.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] if the tunnel is closed or the receiver was
    /// already taken.
    pub async fn bridge_packet_devices_with_direct<D: PacketDevice + 'static>(
        &self,
        devices: Vec<Arc<D>>,
        direct: Option<(Arc<DirectOverlay>, mpsc::Receiver<Vec<u8>>)>,
    ) -> Result<tokio::task::JoinHandle<Vec<Vec<u8>>>> {
        if devices.is_empty() {
            return Err(Error::Closed);
        }
        let rxs = self.take_all_ip_receivers().await.ok_or(Error::Closed)?;
        if devices[0].supports_vnet_hdr() {
            self.local_vnet.store(true, Ordering::Release);
            if !self.vnet_ack_sent.swap(true, Ordering::AcqRel) {
                let _ = self.out_tx.try_send(PlainFrame {
                    kind: FrameKind::VnetCaps,
                    stream_id: 0,
                    payload: Vec::new(),
                });
            }
        }
        let (direct_overlay, direct_in_rx) = match direct {
            Some((overlay, rx)) => (Some(overlay), Some(rx)),
            None => (None, None),
        };
        let mut up_handles = Vec::with_capacity(devices.len());
        let mut down_handles = Vec::with_capacity(rxs.len() + usize::from(direct_in_rx.is_some()));

        for (idx, dev) in devices.iter().enumerate() {
            up_handles.push(spawn_upstream_reader(
                self.clone(),
                Arc::clone(dev),
                direct_overlay.clone(),
                idx == 0,
                self.worker_handle(idx),
            ));
        }
        for (idx, mut rx) in rxs.into_iter().enumerate() {
            let dev = Arc::clone(&devices[idx % devices.len()]);
            let termination = Arc::clone(&self.termination);
            down_handles.push(spawn_task(self.worker_handle(idx), async move {
                while let Some(pkt) = rx.recv().await {
                    let res = match pkt {
                        InboundPacket::Plain(p) => dev.write_packet(&p).await,
                        InboundPacket::Gso { hdr, data } => {
                            dev.write_vnet_packet(&hdr, &data).await
                        }
                    };
                    if res.is_err() {
                        if idx == 0 {
                            record_termination(&termination, "packet_device_write_failed");
                        }
                        break;
                    }
                }
            }));
        }

        // After the gateway's receivers: the first of those ends the bridge.
        if let Some(mut direct_rx) = direct_in_rx {
            let dev = Arc::clone(&devices[0]);
            down_handles.push(spawn_task(self.worker_handle(0), async move {
                while let Some(pkt) = direct_rx.recv().await {
                    if dev.write_packet(&pkt).await.is_err() {
                        break;
                    }
                }
            }));
        }

        let mut primary_up = up_handles.remove(0);
        let mut primary_down = down_handles.remove(0);
        Ok(tokio::spawn(async move {
            let unsent = tokio::select! {
                biased;
                res = &mut primary_up => {
                    primary_down.abort();
                    res.unwrap_or_default()
                }
                _ = &mut primary_down => {
                    primary_up.abort();
                    Vec::new()
                }
            };
            for h in up_handles {
                h.abort();
            }
            for h in down_handles {
                h.abort();
            }
            unsent
        }))
    }
}

async fn dispatch_outbound_packets(
    mux: &TunnelMux,
    direct: Option<&DirectOverlay>,
    packets: Vec<Vec<u8>>,
) -> Result<()> {
    let Some(overlay) = direct else {
        return mux.send_ip_packets(packets).await;
    };
    let mut gw_packets = Vec::new();
    for pkt in packets {
        if let Some(tx) = overlay.route_outbound(&pkt) {
            match tx.try_send(pkt) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(p) | mpsc::error::TrySendError::Closed(p)) => {
                    gw_packets.push(p);
                }
            }
        } else {
            gw_packets.push(pkt);
        }
    }
    if gw_packets.is_empty() {
        Ok(())
    } else {
        mux.send_ip_packets(gw_packets).await
    }
}

#[expect(clippy::too_many_lines)]
fn spawn_upstream_reader<D: PacketDevice + 'static>(
    mux: TunnelMux,
    dev_tx: Arc<D>,
    direct: Option<Arc<DirectOverlay>>,
    primary: bool,
    worker: Option<&tokio::runtime::Handle>,
) -> tokio::task::JoinHandle<Vec<Vec<u8>>> {
    spawn_task(worker, async move {
        let mut unsent = Vec::new();
        if dev_tx.supports_vnet_hdr() {
            let mut batch = PacketBatch::new();
            loop {
                // Direct paths carry only whole packets.
                // shortcut: gateway traffic is segmented too while any direct path
                // is active, route each GSO packet if that costs too much.
                let allow_gso = mux.peer_supports_gso()
                    && direct.as_ref().is_none_or(|d| d.active_path_count() == 0);
                match dev_tx.read_packets_with_gso(&mut batch, allow_gso).await {
                    Ok(()) if batch.is_empty() => {
                        if primary {
                            record_termination(&mux.termination, "packet_device_eof");
                        }
                        break;
                    }
                    Ok(()) => {
                        if mux.is_closed() {
                            let (data, packets) = batch.packets();
                            unsent.extend(packets.iter().map(|r| data[r.clone()].to_vec()));
                            let (data, gso) = batch.gso_packets();
                            unsent.extend(gso.iter().map(|(_, r)| data[r.clone()].to_vec()));
                            break;
                        }
                        let (data, gso) = batch.gso_packets();
                        for (hdr, range) in gso {
                            if let Some(overlay) = &direct {
                                overlay.pin_to_gateway(&data[range.clone()]);
                            }
                            if mux
                                .send_gso_packet(*hdr, &data[range.clone()])
                                .await
                                .is_err()
                            {
                                if primary {
                                    record_termination(&mux.termination, "packet_send_failed");
                                }
                                return unsent;
                            }
                        }
                        let (data, packets) = batch.packets();
                        if !packets.is_empty() {
                            let pkts: Vec<Vec<u8>> =
                                packets.iter().map(|r| data[r.clone()].to_vec()).collect();
                            if dispatch_outbound_packets(&mux, direct.as_deref(), pkts)
                                .await
                                .is_err()
                            {
                                if primary {
                                    record_termination(&mux.termination, "packet_send_failed");
                                }
                                return unsent;
                            }
                        }
                        batch.clear();
                    }
                    Err(_) => {
                        if primary {
                            record_termination(&mux.termination, "packet_device_read_failed");
                        }
                        break;
                    }
                }
            }
            return unsent;
        }
        let mut buf = vec![0u8; 65_536];
        let mut batch: Vec<Vec<u8>> = Vec::with_capacity(IP_BATCH_MAX);
        let mut carry: Option<Vec<u8>> = None;
        loop {
            let first = match carry.take() {
                Some(p) => p,
                None => match dev_tx.read_packet(&mut buf).await {
                    Ok(n) if n > 0 => buf[..n].to_vec(),
                    Ok(_) => {
                        if primary {
                            record_termination(&mux.termination, "packet_device_eof");
                        }
                        break;
                    }
                    Err(_) => {
                        if primary {
                            record_termination(&mux.termination, "packet_device_read_failed");
                        }
                        break;
                    }
                },
            };
            if mux.is_closed() {
                unsent.push(first);
                break;
            }
            let mut bytes = first.len() + 2;
            batch.push(first);
            // Drain whatever is already queued in the device so that the
            // whole burst shares one sealed frame.
            while batch.len() < IP_BATCH_MAX {
                match dev_tx.try_read_packet(&mut buf) {
                    Some(Ok(n)) if n > 0 => {
                        let pkt = buf[..n].to_vec();
                        if bytes + n + 2 > IP_BATCH_BYTES {
                            carry = Some(pkt);
                            break;
                        }
                        bytes += n + 2;
                        batch.push(pkt);
                    }
                    _ => break,
                }
            }
            if dispatch_outbound_packets(&mux, direct.as_deref(), std::mem::take(&mut batch))
                .await
                .is_err()
            {
                if primary {
                    record_termination(&mux.termination, "packet_send_failed");
                }
                break;
            }
        }
        unsent
    })
}

impl fmt::Debug for TunnelMux {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelMux")
            .field("session_id", &self.session_id)
            .field("peer_id", &self.peer_id)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod telemetry_tests {
    use super::{FrameKind, data_bytes, pack_ip_batch};

    #[test]
    fn packet_batches_count_payload_not_batch_headers() {
        let batch = pack_ip_batch(&[vec![1, 2, 3], vec![4, 5]]).expect("batch");
        assert_eq!(data_bytes(FrameKind::IpPacketBatch, &batch), 5);
        assert_eq!(data_bytes(FrameKind::Keepalive, &[1]), 0);
    }
}
