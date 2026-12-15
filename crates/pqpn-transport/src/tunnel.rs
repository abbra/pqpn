//! Typestate HTTPS/2 client [`Tunnel`] enforcing connection and post-quantum
//! authentication order at compile time.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use http::{Method, Request, StatusCode, Uri};
use pqpn_crypto::{CipherSuite, IdentityKeyPair, PeerId};
use pqpn_proto::{
    Client, EncryptedFrame, Established, FrameKind, PlainFrame, RouteConfig, ServerHello, Session,
    SessionId,
};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, mpsc, watch};
use tokio_rustls::TlsConnector;

use crate::dataplane::PacketDevice;
use crate::error::{Error, Result};
use crate::framing::{H2FrameReader, H2FrameWriter};
use crate::tls::{TlsCertPolicy, client_config};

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
        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);
        let cfg = client_config(tls_policy)?;
        let connector = TlsConnector::from(cfg);
        let sni = ServerName::try_from(server_name.to_owned())
            .map_err(|_| Error::Protocol("invalid TLS server name"))?;
        let tls_stream = connector.connect(sni, tcp).await?;
        self.connect_over_io(tls_stream, server_name).await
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
        let mut builder = h2::client::Builder::new();
        builder
            .initial_window_size(4 * 1024 * 1024)
            .initial_connection_window_size(8 * 1024 * 1024)
            .max_frame_size(65_536);
        let (mut send_req, conn) = builder.handshake(io).await?;
        tokio::spawn(async move {
            if let Err(err) = conn.await {
                tracing::debug!(error = %err, "h2 client connection ended");
            }
        });

        let uri: Uri = format!("https://{authority}{TUNNEL_PATH}")
            .parse()
            .map_err(|_| Error::Protocol("invalid tunnel URI"))?;
        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header("content-type", "application/octet-stream")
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
        mut self,
        suite: CipherSuite,
        identity: &IdentityKeyPair,
        pinned_server: PeerId,
    ) -> Result<Tunnel<Active>> {
        let (hello_sent, client_hello) =
            Session::new_client().start_handshake(suite, identity, pinned_server)?;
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
        let enc = EncryptedFrame::from_bytes(&wire)?;
        let plain = self.state.session.open_frame(&enc)?;
        Ok(Some(plain))
    }

    /// Perform an in-band ML-KEM epoch rekey, advancing the tunnel to
    /// `epoch + 1` with fresh forward-secret keys.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Proto`], [`Error::H2`], or [`Error::Protocol`].
    pub async fn rekey(mut self) -> Result<Tunnel<Active>> {
        let (mut rekeying, init_frame) = self.state.session.initiate_rekey()?;
        let wire = init_frame.to_bytes()?;
        self.state.writer.write_message(&wire).await?;

        loop {
            let msg = self
                .state
                .reader
                .read_message()
                .await?
                .ok_or(Error::Protocol("EOF while waiting for RekeyAck"))?;
            let enc = EncryptedFrame::from_bytes(&msg)?;
            let plain = rekeying.open_frame(&enc)?;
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
    /// reader/writer tasks.
    #[must_use]
    pub fn into_multiplexed(self) -> TunnelMux {
        let session_id = self.state.session.session_id();
        let peer_id = self.state.session.peer_id();
        let Active {
            session,
            reader,
            writer,
        } = self.state;

        let session = Arc::new(Mutex::new(session));
        let (out_tx, out_rx) = mpsc::channel::<PlainFrame>(256);
        // Pre-sealed frames (rekey acks) that must precede any frame sealed
        // under the new epoch.
        let (raw_tx, raw_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (ip_tx, ip_rx) = mpsc::channel::<Vec<u8>>(256);
        let (route_tx, route_rx) = watch::channel::<Option<RouteConfig>>(None);
        let streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        spawn_mux_writer(Arc::clone(&session), writer, out_rx, raw_rx);
        spawn_mux_reader(
            session,
            reader,
            Arc::clone(&streams),
            out_tx.clone(),
            raw_tx,
            ip_tx,
            route_tx,
        );

        TunnelMux {
            session_id,
            peer_id,
            next_stream_id: Arc::new(AtomicU32::new(1)),
            out_tx,
            streams,
            ip_rx: Arc::new(Mutex::new(Some(ip_rx))),
            route_rx,
        }
    }
}

fn spawn_mux_writer(
    session: Arc<Mutex<Session<Client, Established>>>,
    mut writer: H2FrameWriter,
    mut out_rx: mpsc::Receiver<PlainFrame>,
    mut raw_rx: mpsc::UnboundedReceiver<Vec<u8>>,
) {
    tokio::spawn(async move {
        loop {
            let frame = tokio::select! {
                biased;
                raw = raw_rx.recv() => {
                    let Some(raw) = raw else { break };
                    if let Err(err) = writer.write_message(&raw).await {
                        tracing::debug!(error = %err, "tunnel writer stopped");
                        break;
                    }
                    continue;
                }
                frame = out_rx.recv() => match frame {
                    Some(frame) => frame,
                    None => break,
                },
            };
            // Seal and drain queued pre-sealed frames under one lock so a
            // rekey ack (queued while the lock was held) is always written
            // before any frame sealed under the new epoch.
            let (pre, enc) = {
                let mut guard = session.lock().await;
                let enc = guard.seal_frame(&frame);
                let mut pre = Vec::new();
                while let Ok(raw) = raw_rx.try_recv() {
                    pre.push(raw);
                }
                (pre, enc)
            };
            for raw in pre {
                if let Err(err) = writer.write_message(&raw).await {
                    tracing::debug!(error = %err, "tunnel writer stopped");
                    let _ = writer.finish();
                    return;
                }
            }
            match enc.and_then(|f| f.to_bytes()) {
                Ok(wire) => {
                    if let Err(err) = writer.write_message(&wire).await {
                        tracing::debug!(error = %err, "tunnel writer stopped");
                        break;
                    }
                }
                Err(err) => {
                    tracing::error!(error = %err, "failed to seal outgoing frame");
                    break;
                }
            }
        }
        let _ = writer.finish();
    });
}

fn spawn_mux_reader(
    session: Arc<Mutex<Session<Client, Established>>>,
    mut reader: H2FrameReader,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>,
    ack_tx: mpsc::Sender<PlainFrame>,
    raw_tx: mpsc::UnboundedSender<Vec<u8>>,
    ip_tx: mpsc::Sender<Vec<u8>>,
    route_tx: watch::Sender<Option<RouteConfig>>,
) {
    tokio::spawn(async move {
        while let Ok(Some(wire)) = reader.read_message().await {
            let Ok(enc) = EncryptedFrame::from_bytes(&wire) else {
                continue;
            };
            let plain = {
                let mut guard = session.lock().await;
                guard.open_frame(&enc)
            };
            let Ok(plain) = plain else {
                continue;
            };
            match plain.kind {
                FrameKind::IpPacket => {
                    let _ = ip_tx.try_send(plain.payload);
                }
                FrameKind::RouteConfig => {
                    if let Ok(cfg) = RouteConfig::from_bytes(&plain.payload) {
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
                    let tx = streams.lock().await.get(&plain.stream_id).cloned();
                    if let Some(tx) = tx {
                        let _ = tx.send(plain.payload).await;
                    }
                }
                FrameKind::TcpClose => {
                    let _ = streams.lock().await.remove(&plain.stream_id);
                }
                FrameKind::RekeyInit => {
                    let epoch = {
                        let mut guard = session.lock().await;
                        // Queue the old-epoch ack while holding the lock.
                        guard.respond_rekey(&plain.payload).ok().and_then(|ack| {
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
                    let _ = ack_tx.try_send(PlainFrame {
                        kind: FrameKind::Keepalive,
                        stream_id: 0,
                        payload: Vec::new(),
                    });
                }
                FrameKind::Close => break,
                _ => {}
            }
        }
        streams.lock().await.clear();
    });
}

/// Shareable handle to a multiplexed active PQPN tunnel.
///
/// Cheap to clone; used by the unprivileged SOCKS5 / HTTP `CONNECT` proxy and
/// platform dataplane adapters to open concurrent encrypted streams over a
/// single HTTPS/2 connection.
#[derive(Clone)]
pub struct TunnelMux {
    session_id: SessionId,
    peer_id: PeerId,
    next_stream_id: Arc<AtomicU32>,
    out_tx: mpsc::Sender<PlainFrame>,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>,
    ip_rx: Arc<Mutex<Option<mpsc::Receiver<Vec<u8>>>>>,
    route_rx: watch::Receiver<Option<RouteConfig>>,
}

impl TunnelMux {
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

    /// Open a new multiplexed TCP tunnel stream to `target` (`"host:port"`).
    ///
    /// Returns `(stream_id, incoming_data_rx)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] if the underlying tunnel has shut down.
    pub async fn open_tcp_stream(&self, target: &str) -> Result<(u32, mpsc::Receiver<Vec<u8>>)> {
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(64);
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
        self.out_tx
            .send(PlainFrame {
                kind: FrameKind::IpPacket,
                stream_id: 0,
                payload: packet,
            })
            .await
            .map_err(|_| Error::Closed)
    }

    /// Take ownership of the incoming decrypted L3 IP packet channel (once).
    pub async fn take_ip_receiver(&self) -> Option<mpsc::Receiver<Vec<u8>>> {
        self.ip_rx.lock().await.take()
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
    /// # Errors
    ///
    /// Returns [`Error::Closed`] if the L3 IP receiver was already taken.
    pub async fn bridge_packet_device<D: PacketDevice + 'static>(
        &self,
        device: Arc<D>,
    ) -> Result<()> {
        let mut ip_rx = self.take_ip_receiver().await.ok_or(Error::Closed)?;
        let dev_tx = Arc::clone(&device);
        let mux = self.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            while let Ok(n) = dev_tx.read_packet(&mut buf).await {
                if n == 0 || mux.send_ip_packet(buf[..n].to_vec()).await.is_err() {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            while let Some(pkt) = ip_rx.recv().await {
                if device.write_packet(&pkt).await.is_err() {
                    break;
                }
            }
        });
        Ok(())
    }
}

impl fmt::Debug for TunnelMux {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelMux")
            .field("session_id", &self.session_id)
            .field("peer_id", &self.peer_id)
            .finish_non_exhaustive()
    }
}
