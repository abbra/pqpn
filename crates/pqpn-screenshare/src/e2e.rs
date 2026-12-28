//! Mandatory nested Client ↔ Host end-to-end `pqpn/v1` channel over a
//! gateway-spliced `TcpOpen` stream.
//!
//! All RDP bytes, ephemeral RDP TLS certificate pins, optional credentials,
//! and shared `kuipa` fleet seal attestations are encrypted inside this inner
//! post-quantum session so the gateway only ever observes AES-256-GCM
//! ciphertext.
//!
//! Channel phases are enforced at compile time via [`E2eChannel<R, S>`]:
//!
//! - [`AwaitingHandoff`]: nested `pqpn/v1` handshake completed; host must send
//!   [`E2eHandoff`] and client must receive it.
//! - [`AwaitingConfirm`]: handoff exchanged; viewer must verify binding and
//!   host trust then send [`E2eViewerConfirm`], and host must receive and
//!   verify it.
//! - [`Ready`]: mutual session confirmation succeeded; only in this state are
//!   raw data I/O (`send_data`, `recv_data`, `into_duplex`, `pump_with_io`)
//!   available.

use std::marker::PhantomData;

use pqpn_crypto::{CipherSuite, IdentityKeyPair, KemKeyPair, PeerId};
use pqpn_proto::{
    Client, ClientFinish, ClientHello, Established, FrameKind, MAX_FRAME_PAYLOAD, PeerAuthorizer,
    PlainFrame, Server, ServerHello, Session,
};
use pqpn_transport::{ClipboardPolicy, FileTransferPolicy, ScreenshareCaps, TunnelMux};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::attest::FleetAttestation;
use crate::error::{Error, Result};
use crate::types::{
    DisplayBackend, E2eSessionBinding, RdpTransportMode, ScreenshareSessionId, Sha256Pin,
};

/// Maximum `u32be`-framed message length on the inner E2E stream (matches `pqpn-transport`).
const MAX_WIRE_MSG: usize = 131_072;

/// Maximum plaintext payload per inner E2E frame so the 4-byte length prefix
/// plus sealed `pqpn/v1` frame overhead always fit inside a single outer
/// `MAX_FRAME_PAYLOAD` `TcpData` frame without splitting into runt frames.
const INNER_CHUNK_MAX: usize = MAX_FRAME_PAYLOAD - 256;

mod private {
    pub trait Sealed {}
    impl Sealed for super::AwaitingHandoff {}
    impl Sealed for super::AwaitingConfirm {}
    impl Sealed for super::Ready {}
}

/// Sealed marker trait for [`E2eChannel`] lifecycle phases.
pub trait E2eState: private::Sealed {}

/// Inner E2E channel immediately after `pqpn/v1` handshake, before [`E2eHandoff`].
#[derive(Debug)]
pub struct AwaitingHandoff;
impl E2eState for AwaitingHandoff {}

/// Inner E2E channel after [`E2eHandoff`], awaiting mutual [`E2eViewerConfirm`].
#[derive(Debug)]
pub struct AwaitingConfirm;
impl E2eState for AwaitingConfirm {}

/// Mutually confirmed inner E2E channel ready to carry display/input bytes.
#[derive(Debug)]
pub struct Ready;
impl E2eState for Ready {}

/// First authenticated JSON message sent from Host → Viewer inside the inner
/// E2E `pqpn/v1` channel before raw RDP bytes flow.
///
/// Serializes to/from the flat JSON wire schema shared with the browser
/// `WebExtension` (`browser/lib/pqpn-screenshare.js`), while enforcing typed
/// invariants in Rust (`PlainInE2e` cannot carry TLS pins or secrets;
/// `clipboard`, `backend`, `rdp_transport`, and `rdp_tls_sha256` are validated
/// strictly at deserialization time).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "E2eHandoffWire", into = "E2eHandoffWire")]
pub struct E2eHandoff {
    /// Session/profile/gateway binding verified mutually by both endpoints.
    pub binding: E2eSessionBinding,
    /// Display protocol name (`rdp` or `ironrdp`).
    pub backend: DisplayBackend,
    /// Inner RDP transport framing (`plain-in-e2e` or `rdp-tls` with optional pin/creds).
    pub transport: RdpTransportMode,
    /// Effective negotiated capabilities.
    pub caps: ScreenshareCaps,
    /// Optional transcript-bound shared `kuipa` fleet seal attestation.
    pub fleet_attestation: Option<FleetAttestation>,
}

impl E2eHandoff {
    /// Construct a validated [`E2eHandoff`].
    #[must_use]
    pub fn new(
        binding: E2eSessionBinding,
        backend: DisplayBackend,
        transport: RdpTransportMode,
        caps: ScreenshareCaps,
        fleet_attestation: Option<FleetAttestation>,
    ) -> Self {
        Self {
            binding,
            backend,
            transport,
            caps,
            fleet_attestation,
        }
    }

    /// Effective clipboard policy for this session.
    #[must_use]
    pub const fn clipboard_policy(&self) -> ClipboardPolicy {
        self.caps.clipboard
    }

    /// Effective file transfer policy for this session.
    #[must_use]
    pub const fn file_transfer_policy(&self) -> FileTransferPolicy {
        self.caps.file_transfer
    }
}

#[derive(Serialize, Deserialize)]
struct E2eHandoffWire {
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    profile: String,
    #[serde(default)]
    gateway_peer_id: String,
    backend: String,
    #[serde(default = "default_rdp_transport")]
    rdp_transport: String,
    view_only: bool,
    clipboard: String,
    audio: bool,
    file_transfer: String,
    max_session_secs: u64,
    rdp_tls_sha256: Option<String>,
    rdp_username: Option<String>,
    rdp_secret: Option<String>,
    fleet_attestation: Option<FleetAttestation>,
}

fn default_rdp_transport() -> String {
    "rdp-tls".to_owned()
}

impl TryFrom<E2eHandoffWire> for E2eHandoff {
    type Error = Error;

    fn try_from(wire: E2eHandoffWire) -> Result<Self> {
        let session_id: ScreenshareSessionId = wire.session_id.parse().map_err(|_| {
            Error::Trust(format!(
                "invalid session_id `{}` in E2eHandoff",
                wire.session_id
            ))
        })?;
        let gateway_peer_id: PeerId = wire.gateway_peer_id.parse().map_err(|_| {
            Error::Trust(format!(
                "invalid gateway_peer_id `{}` in E2eHandoff",
                wire.gateway_peer_id
            ))
        })?;
        let binding = E2eSessionBinding::try_new(session_id, wire.profile, gateway_peer_id)
            .map_err(|e| Error::Trust(e.to_string()))?;
        let backend: DisplayBackend = wire.backend.parse()?;
        let clipboard: ClipboardPolicy =
            wire.clipboard
                .parse()
                .map_err(|e: pqpn_transport::ParseClipboardPolicyError| {
                    Error::Protocol(e.to_string())
                })?;
        let file_transfer: FileTransferPolicy = wire.file_transfer.parse().map_err(
            |e: pqpn_transport::ParseFileTransferPolicyError| Error::Protocol(e.to_string()),
        )?;
        let transport = match wire.rdp_transport.as_str() {
            "plain-in-e2e" => {
                if wire.rdp_tls_sha256.is_some()
                    || wire.rdp_username.is_some()
                    || wire.rdp_secret.is_some()
                {
                    return Err(Error::Protocol(
                        "plain-in-e2e handoff must not include TLS pin or RDP credentials"
                            .to_owned(),
                    ));
                }
                RdpTransportMode::PlainInE2e
            }
            "rdp-tls" => {
                let cert_sha256 = wire
                    .rdp_tls_sha256
                    .as_deref()
                    .map(str::parse::<Sha256Pin>)
                    .transpose()?;
                RdpTransportMode::RdpTls {
                    cert_sha256,
                    username: wire.rdp_username,
                    secret: wire.rdp_secret,
                }
            }
            other => {
                return Err(Error::Protocol(format!(
                    "unsupported rdp_transport `{other}` in E2eHandoff (expected `plain-in-e2e` or `rdp-tls`)"
                )));
            }
        };

        Ok(Self {
            binding,
            backend,
            transport,
            caps: ScreenshareCaps {
                view_only: wire.view_only,
                clipboard,
                audio: wire.audio,
                file_transfer,
                max_session_secs: wire.max_session_secs,
            },
            fleet_attestation: wire.fleet_attestation,
        })
    }
}

impl From<E2eHandoff> for E2eHandoffWire {
    fn from(h: E2eHandoff) -> Self {
        let rdp_transport = h.transport.as_wire_str().to_owned();
        let (rdp_tls_sha256, rdp_username, rdp_secret) = match h.transport {
            RdpTransportMode::PlainInE2e => (None, None, None),
            RdpTransportMode::RdpTls {
                cert_sha256,
                username,
                secret,
            } => (cert_sha256.map(|p| p.to_string()), username, secret),
        };
        Self {
            session_id: h.binding.session_id.into(),
            profile: h.binding.profile,
            gateway_peer_id: h.binding.gateway_peer_id.to_string(),
            backend: h.backend.as_str().to_owned(),
            rdp_transport,
            view_only: h.caps.view_only,
            clipboard: h.caps.clipboard.as_str().to_owned(),
            audio: h.caps.audio,
            file_transfer: h.caps.file_transfer.as_str().to_owned(),
            max_session_secs: h.caps.max_session_secs,
            rdp_tls_sha256,
            rdp_username,
            rdp_secret,
            fleet_attestation: h.fleet_attestation,
        }
    }
}

/// Authenticated JSON confirmation sent from Viewer → Host inside the inner
/// E2E `pqpn/v1` channel after verifying [`E2eHandoff`] and host trust, before
/// any display or input bytes flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct E2eViewerConfirm {
    /// Session/profile/gateway binding echoed back by the viewer.
    pub binding: E2eSessionBinding,
}

impl E2eViewerConfirm {
    /// Construct a viewer confirmation from a validated [`E2eSessionBinding`].
    #[must_use]
    pub const fn new(binding: E2eSessionBinding) -> Self {
        Self { binding }
    }
}

/// Framed byte-stream adapter over one multiplexed outer `TcpOpen` stream.
struct MuxWire {
    mux: TunnelMux,
    stream_id: u32,
    rx: mpsc::Receiver<Vec<u8>>,
    buf: Vec<u8>,
}

impl MuxWire {
    fn new(mux: TunnelMux, stream_id: u32, rx: mpsc::Receiver<Vec<u8>>) -> Self {
        Self {
            mux,
            stream_id,
            rx,
            buf: Vec::new(),
        }
    }

    async fn close(self) {
        self.mux.close_tcp_stream(self.stream_id).await;
    }

    async fn send_msg_on(mux: &TunnelMux, stream_id: u32, payload: &[u8]) -> Result<()> {
        if payload.len() > MAX_WIRE_MSG {
            return Err(Error::Protocol(
                "inner E2E message exceeds wire limit".to_owned(),
            ));
        }
        let len = u32::try_from(payload.len())
            .map_err(|_| Error::Protocol("inner E2E message length overflow".to_owned()))?;
        let mut framed = Vec::with_capacity(4 + payload.len());
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(payload);
        for chunk in framed.chunks(MAX_FRAME_PAYLOAD) {
            mux.send_tcp_data(stream_id, chunk.to_vec()).await?;
        }
        Ok(())
    }

    async fn send_msg(&self, payload: &[u8]) -> Result<()> {
        Self::send_msg_on(&self.mux, self.stream_id, payload).await
    }

    /// Cancel-safe frame reader: never drains bytes from `buf` until all
    /// `4 + len` bytes are buffered, so dropping this future inside
    /// `tokio::select!` cannot desynchronize inner E2E framing.
    async fn recv_msg_from(
        rx: &mut mpsc::Receiver<Vec<u8>>,
        buf: &mut Vec<u8>,
    ) -> Result<Option<Vec<u8>>> {
        while buf.len() < 4 {
            let Some(chunk) = rx.recv().await else {
                return if buf.is_empty() {
                    Ok(None)
                } else {
                    Err(Error::Protocol("truncated inner E2E message".to_owned()))
                };
            };
            buf.extend_from_slice(&chunk);
        }
        let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if len > MAX_WIRE_MSG {
            return Err(Error::Protocol(
                "inner E2E frame exceeds wire limit".to_owned(),
            ));
        }
        let total = 4usize
            .checked_add(len)
            .ok_or_else(|| Error::Protocol("inner E2E frame length overflow".to_owned()))?;
        while buf.len() < total {
            let Some(chunk) = rx.recv().await else {
                return Err(Error::Protocol(
                    "unexpected EOF in inner E2E frame".to_owned(),
                ));
            };
            buf.extend_from_slice(&chunk);
        }
        buf.drain(..4);
        Ok(Some(buf.drain(..len).collect()))
    }

    async fn recv_msg(&mut self) -> Result<Option<Vec<u8>>> {
        Self::recv_msg_from(&mut self.rx, &mut self.buf).await
    }
}

/// Established inner E2E `pqpn/v1` channel over a gateway-spliced stream,
/// parameterized by role `R` and sealed lifecycle phase `S`.
pub struct E2eChannel<R: pqpn_proto::Role, S: E2eState = Ready> {
    session: Session<R, Established>,
    wire: MuxWire,
    _state: PhantomData<S>,
}

impl<R: pqpn_proto::Role, S: E2eState> std::fmt::Debug for E2eChannel<R, S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("E2eChannel")
            .field("stream_id", &self.wire.stream_id)
            .finish_non_exhaustive()
    }
}

impl<R: pqpn_proto::Role, S: E2eState> E2eChannel<R, S> {
    /// Authenticated remote peer's ML-DSA [`PeerId`].
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        self.session.peer_id()
    }

    /// Negotiated post-quantum [`CipherSuite`].
    #[must_use]
    pub fn suite(&self) -> CipherSuite {
        self.session.suite()
    }

    /// Handshake transcript hash (`h2`) bound to both peers and ephemeral KEMs.
    #[must_use]
    pub fn handshake_hash(&self) -> &[u8] {
        self.session.handshake_hash()
    }

    /// Close the underlying outer gateway-spliced stream.
    pub async fn close(self) {
        self.wire.close().await;
    }

    fn into_state<Next: E2eState>(self) -> E2eChannel<R, Next> {
        E2eChannel {
            session: self.session,
            wire: self.wire,
            _state: PhantomData,
        }
    }

    async fn send_plain_data(&self, data: &[u8]) -> Result<()> {
        for chunk in data.chunks(INNER_CHUNK_MAX) {
            let wire = self.session.seal_frame_wire(&PlainFrame {
                kind: FrameKind::TcpData,
                stream_id: 1,
                payload: chunk.to_vec(),
            })?;
            self.wire.send_msg(&wire).await?;
        }
        Ok(())
    }

    async fn recv_plain_data(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            let Some(wire) = self.wire.recv_msg().await? else {
                return Ok(None);
            };
            let plain = self.session.open_wire(&wire)?;
            match plain.kind {
                FrameKind::TcpData => return Ok(Some(plain.payload)),
                FrameKind::Close | FrameKind::TcpClose => return Ok(None),
                FrameKind::Keepalive => {}
                _ => {
                    return Err(Error::Protocol(format!(
                        "unexpected inner E2E frame kind {:?}",
                        plain.kind
                    )));
                }
            }
        }
    }
}

impl E2eChannel<Client, AwaitingHandoff> {
    /// Complete a nested `pqpn/v1` client handshake to `expected_host_peer_id`
    /// over a spliced viewer stream (`@pqpn-screenshare-connect/<token>`).
    ///
    /// # Errors
    ///
    /// Returns an error if the handshake fails or the remote peer ID does not
    /// match `expected_host_peer_id`.
    pub async fn connect_client(
        mux: TunnelMux,
        stream_id: u32,
        rx: mpsc::Receiver<Vec<u8>>,
        suite: CipherSuite,
        client_identity: &IdentityKeyPair,
        expected_host_peer_id: PeerId,
    ) -> Result<Self> {
        let mut wire = MuxWire::new(mux, stream_id, rx);
        let res: Result<Session<Client, Established>> = async {
            let (awaiting, hello) = Session::new_client().start_handshake(
                suite,
                client_identity,
                expected_host_peer_id,
            )?;
            wire.send_msg(&hello.to_bytes()?).await?;

            let sh_bytes = wire.recv_msg().await?.ok_or_else(|| {
                Error::Protocol("host closed E2E channel before ServerHello".to_owned())
            })?;
            let server_hello = ServerHello::from_bytes(&sh_bytes)?;
            let (established, finish) =
                awaiting.handle_server_hello(client_identity, &server_hello)?;
            wire.send_msg(&finish.to_bytes()?).await?;
            Ok(established)
        }
        .await;
        match res {
            Ok(session) => Ok(Self {
                session,
                wire,
                _state: PhantomData,
            }),
            Err(err) => {
                wire.close().await;
                Err(err)
            }
        }
    }

    /// Receive the Host's encrypted [`E2eHandoff`] frame, advancing the channel
    /// to [`AwaitingConfirm`].
    ///
    /// # Errors
    ///
    /// Closes the stream and returns an error if the stream closes or the frame
    /// cannot be decrypted/validated.
    pub async fn recv_handoff(
        mut self,
    ) -> Result<(E2eChannel<Client, AwaitingConfirm>, E2eHandoff)> {
        let payload = match self.recv_plain_data().await {
            Ok(Some(p)) => p,
            Ok(None) => {
                self.close().await;
                return Err(Error::Protocol(
                    "host closed E2E channel before handoff".to_owned(),
                ));
            }
            Err(e) => {
                self.close().await;
                return Err(e);
            }
        };
        let handoff: E2eHandoff = match serde_json::from_slice(&payload) {
            Ok(h) => h,
            Err(e) => {
                self.close().await;
                return Err(e.into());
            }
        };
        Ok((self.into_state::<AwaitingConfirm>(), handoff))
    }
}

impl E2eChannel<Client, AwaitingConfirm> {
    /// Send the Viewer's encrypted [`E2eViewerConfirm`] frame to the host after
    /// verifying session binding and host identity trust, advancing the channel
    /// to [`Ready`].
    ///
    /// # Errors
    ///
    /// Closes the stream and returns an error if serialization or encryption fails.
    pub async fn send_viewer_confirm(
        self,
        confirm: &E2eViewerConfirm,
    ) -> Result<E2eChannel<Client, Ready>> {
        let bytes = match serde_json::to_vec(confirm) {
            Ok(b) => b,
            Err(e) => {
                self.close().await;
                return Err(e.into());
            }
        };
        if let Err(e) = self.send_plain_data(&bytes).await {
            self.close().await;
            return Err(e);
        }
        Ok(self.into_state::<Ready>())
    }
}

impl E2eChannel<Server, AwaitingHandoff> {
    /// Accept a nested `pqpn/v1` client handshake from a viewer over a spliced
    /// host stream (`@pqpn-screenshare-splice/<token>`), enforcing `authorizer`
    /// cryptographically on the viewer's ML-DSA `PeerId`.
    ///
    /// # Errors
    ///
    /// Returns an error if the viewer is unauthorized or the handshake fails.
    pub async fn accept_host<A: PeerAuthorizer>(
        mux: TunnelMux,
        stream_id: u32,
        rx: mpsc::Receiver<Vec<u8>>,
        host_identity: &IdentityKeyPair,
        host_kem: &KemKeyPair,
        authorizer: &A,
    ) -> Result<Self> {
        let mut wire = MuxWire::new(mux, stream_id, rx);
        let res: Result<Session<Server, Established>> = async {
            let hello_bytes = wire.recv_msg().await?.ok_or_else(|| {
                Error::Protocol("viewer closed E2E channel before ClientHello".to_owned())
            })?;
            let client_hello = ClientHello::from_bytes(&hello_bytes)?;
            let suite = client_hello.suite;
            let (awaiting, server_hello) = Session::new_server().accept_client_hello(
                host_identity,
                host_kem,
                authorizer,
                &client_hello,
            )?;
            wire.send_msg(&server_hello.to_bytes()?).await?;

            let finish_bytes = wire.recv_msg().await?.ok_or_else(|| {
                Error::Protocol("viewer closed E2E channel before ClientFinish".to_owned())
            })?;
            let client_finish = ClientFinish::from_bytes(&finish_bytes, suite)?;
            Ok(awaiting.handle_client_finish(host_kem, &client_finish)?)
        }
        .await;
        match res {
            Ok(session) => Ok(Self {
                session,
                wire,
                _state: PhantomData,
            }),
            Err(err) => {
                wire.close().await;
                Err(err)
            }
        }
    }

    /// Send the encrypted [`E2eHandoff`] frame to the viewer, advancing the
    /// channel to [`AwaitingConfirm`].
    ///
    /// # Errors
    ///
    /// Closes the stream and returns an error if serialization or encryption fails.
    pub async fn send_handoff(
        self,
        handoff: &E2eHandoff,
    ) -> Result<E2eChannel<Server, AwaitingConfirm>> {
        let bytes = match serde_json::to_vec(handoff) {
            Ok(b) => b,
            Err(e) => {
                self.close().await;
                return Err(e.into());
            }
        };
        if let Err(e) = self.send_plain_data(&bytes).await {
            self.close().await;
            return Err(e);
        }
        Ok(self.into_state::<AwaitingConfirm>())
    }
}

impl E2eChannel<Server, AwaitingConfirm> {
    /// Receive the Viewer's encrypted [`E2eViewerConfirm`] frame, advancing the
    /// channel to [`Ready`].
    ///
    /// # Errors
    ///
    /// Closes the stream and returns an error if the stream closes or the frame
    /// cannot be decrypted/validated.
    pub async fn recv_viewer_confirm(
        mut self,
    ) -> Result<(E2eChannel<Server, Ready>, E2eViewerConfirm)> {
        let payload = match self.recv_plain_data().await {
            Ok(Some(p)) => p,
            Ok(None) => {
                self.close().await;
                return Err(Error::Protocol(
                    "viewer closed E2E channel before session confirmation".to_owned(),
                ));
            }
            Err(e) => {
                self.close().await;
                return Err(e);
            }
        };
        let confirm: E2eViewerConfirm = match serde_json::from_slice(&payload) {
            Ok(c) => c,
            Err(e) => {
                self.close().await;
                return Err(e.into());
            }
        };
        Ok((self.into_state::<Ready>(), confirm))
    }
}

impl<R: pqpn_proto::Role> E2eChannel<R, Ready> {
    /// Encrypt and transmit raw application bytes over the confirmed E2E channel.
    ///
    /// # Errors
    ///
    /// Returns an error if encryption or outer tunnel transmission fails.
    pub async fn send_data(&self, data: &[u8]) -> Result<()> {
        self.send_plain_data(data).await
    }

    /// Receive and decrypt the next application data chunk (`None` on clean close).
    ///
    /// # Errors
    ///
    /// Returns an error on authentication failure, replay, or malformed wire data.
    pub async fn recv_data(&mut self) -> Result<Option<Vec<u8>>> {
        self.recv_plain_data().await
    }

    /// Expose this confirmed E2E-encrypted channel as an in-memory
    /// [`tokio::io::DuplexStream`] (`AsyncRead + AsyncWrite + Unpin + Send`),
    /// spawning a background pump task.
    ///
    /// Used by the in-process `IronRDP` server, embedded `IronRDP` viewer, and
    /// host-side PDU policy filter to avoid binding any local TCP port.
    #[must_use]
    pub fn into_duplex(self) -> tokio::io::DuplexStream
    where
        R: Send + Sync + 'static,
    {
        let (app_end, bridge_end) = tokio::io::duplex(131_072);
        tokio::spawn(async move {
            if let Err(e) = self.pump_with_io(bridge_end).await {
                tracing::warn!(error = %e, "inner E2E duplex pump exited with error");
            }
        });
        app_end
    }

    /// Bridge this confirmed E2E-encrypted channel bidirectionally with any
    /// local async stream (`UnixStream` to a Podman RDP socket or `TcpStream`
    /// to an RDP viewer/server) until either side closes.
    ///
    /// Runs TX (local → E2E tunnel) and RX (E2E tunnel → local) concurrently so
    /// outbound RDP audio `WaveConfirm` ACKs and RTT probes are never delayed
    /// behind inbound graphics bursts.
    ///
    /// # Errors
    ///
    /// Returns an error if E2E decryption/encryption fails; clean EOF returns `Ok(())`.
    pub async fn pump_with_io<S>(self, io: S) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let Self {
            session,
            wire,
            _state: _,
        } = self;
        let MuxWire {
            mux,
            stream_id,
            mut rx,
            mut buf,
        } = wire;
        let (mut rd, mut wr) = tokio::io::split(io);

        let tx_fut = async {
            let mut local_buf = vec![0u8; INNER_CHUNK_MAX];
            loop {
                match rd.read(&mut local_buf).await {
                    Ok(0) | Err(_) => {
                        if let Ok(close_wire) = session.seal_frame_wire(&PlainFrame {
                            kind: FrameKind::Close,
                            stream_id: 0,
                            payload: Vec::new(),
                        }) {
                            let _ = MuxWire::send_msg_on(&mux, stream_id, &close_wire).await;
                        }
                        return Ok::<(), Error>(());
                    }
                    Ok(n) => {
                        for chunk in local_buf[..n].chunks(INNER_CHUNK_MAX) {
                            let sealed = session.seal_frame_wire(&PlainFrame {
                                kind: FrameKind::TcpData,
                                stream_id: 1,
                                payload: chunk.to_vec(),
                            })?;
                            if MuxWire::send_msg_on(&mux, stream_id, &sealed)
                                .await
                                .is_err()
                            {
                                return Ok(());
                            }
                        }
                    }
                }
            }
        };

        let rx_fut = async {
            loop {
                let Some(wire_msg) = MuxWire::recv_msg_from(&mut rx, &mut buf).await? else {
                    return Ok::<(), Error>(());
                };
                let plain = session.open_wire(&wire_msg)?;
                match plain.kind {
                    FrameKind::TcpData => {
                        if wr.write_all(&plain.payload).await.is_err() {
                            return Ok(());
                        }
                    }
                    FrameKind::Close | FrameKind::TcpClose => return Ok(()),
                    FrameKind::Keepalive => {}
                    _ => {
                        return Err(Error::Protocol(format!(
                            "unexpected inner E2E frame kind {:?}",
                            plain.kind
                        )));
                    }
                }
            }
        };

        let res = tokio::select! {
            tx_res = tx_fut => tx_res,
            rx_res = rx_fut => rx_res,
        };
        let _ = wr.shutdown().await;
        mux.close_tcp_stream(stream_id).await;
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handoff_json_wire_roundtrip_and_strict_validation() {
        let gw = PeerId::from_bytes([0xab; 32]);
        let binding = E2eSessionBinding::try_new("sess1".parse().unwrap(), "desktop", gw).unwrap();
        let handoff = E2eHandoff::new(
            binding.clone(),
            DisplayBackend::IronRdp,
            RdpTransportMode::PlainInE2e,
            ScreenshareCaps {
                view_only: false,
                clipboard: ClipboardPolicy::Bidirectional,
                audio: true,
                file_transfer: FileTransferPolicy::Disabled,
                max_session_secs: 3600,
            },
            None,
        );
        let json = serde_json::to_value(&handoff).expect("serialize");
        assert_eq!(json["session_id"], "sess1");
        assert_eq!(json["profile"], "desktop");
        assert_eq!(json["gateway_peer_id"], gw.to_string());
        assert_eq!(json["backend"], "ironrdp");
        assert_eq!(json["rdp_transport"], "plain-in-e2e");
        assert_eq!(json["clipboard"], "bidirectional");
        let back: E2eHandoff = serde_json::from_value(json.clone()).expect("deserialize");
        assert_eq!(back, handoff);

        // Confirm JSON matches browser flat schema.
        let confirm = E2eViewerConfirm::new(binding);
        let cjson = serde_json::to_value(&confirm).expect("serialize confirm");
        assert_eq!(cjson["session_id"], "sess1");
        assert_eq!(cjson["profile"], "desktop");
        assert_eq!(cjson["gateway_peer_id"], gw.to_string());

        // Unknown rdp_transport must fail closed.
        let mut bad_transport = json.clone();
        bad_transport["rdp_transport"] = serde_json::json!("rdp-plain-typo");
        assert!(serde_json::from_value::<E2eHandoff>(bad_transport).is_err());

        // plain-in-e2e with stray TLS pin must fail closed.
        let mut stray_pin = json.clone();
        stray_pin["rdp_tls_sha256"] = serde_json::json!("aa".repeat(32));
        assert!(serde_json::from_value::<E2eHandoff>(stray_pin).is_err());

        // rdp-tls with malformed SHA-256 pin must fail closed.
        let mut bad_pin = json;
        bad_pin["rdp_transport"] = serde_json::json!("rdp-tls");
        bad_pin["rdp_tls_sha256"] = serde_json::json!("not-a-pin");
        assert!(serde_json::from_value::<E2eHandoff>(bad_pin).is_err());
    }
}
