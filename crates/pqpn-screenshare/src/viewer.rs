//! Viewer-side screenshare client (`pqpn screenshare list|connect|attach|stop`).
//!
//! Orchestrates `screenshare.*` RPCs over `@pqpn-mgmt`, completes the mandatory
//! nested E2E `pqpn/v1` handshake directly with the screenshare host, verifies
//! host identity via shared `kuipa` fleet seal attestation and/or TOFU, and
//! exposes a local `127.0.0.1:<port>` TCP bridge (`TCP_NODELAY`) for native
//! RDP viewers (`wlfreerdp3`, `xfreerdp3`, `gnome-connections`, or external).

use std::net::SocketAddr;
use std::time::Duration;

use pqpn_crypto::{CipherSuite, IdentityKeyPair, PeerId};
use pqpn_proto::Client;
use pqpn_transport::{ClipboardPolicy, MGMT_TARGET, TunnelMux};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;

use crate::e2e::{AwaitingConfirm, E2eChannel, E2eHandoff, E2eViewerConfirm, Ready};
use crate::error::{Error, Result};
use crate::trust::{
    HostTrustIdentity, HostTrustPolicy, TofuDecision, TrustOutcome, verify_host_trust,
};
use crate::types::{
    DisplayBackend, E2eSessionBinding, LoopbackSocketAddr, RdpTransportMode, ScreenshareSessionId,
};

/// Response from `screenshare.start` or `screenshare.attach`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionStartReply {
    /// Gateway-assigned session identifier.
    pub session_id: ScreenshareSessionId,
    /// Host ML-DSA peer ID (serialized as 64 lowercase hex chars).
    pub host_peer_id: String,
    /// Optional host label.
    pub host_name: Option<String>,
    /// Selected profile name.
    pub profile: String,
    /// Selected backend (`rdp` or `ironrdp`).
    pub backend: DisplayBackend,
    /// Single-use `@pqpn-screenshare-connect/<viewer_token>` target.
    pub connect_target: String,
    /// Hard session expiration (Unix seconds).
    pub expires_unix: u64,
}

/// Maximum response line size on `@pqpn-mgmt` (128 KiB).
const MAX_MGMT_LINE_BYTES: usize = 128 * 1024;

/// Established, trust-verified, mutually confirmed viewer screenshare session
/// ready to bridge to a local or embedded RDP viewer.
///
/// Constructible only via [`connect_and_verify`]; fields are private so
/// external callers cannot forge an unverified session.
#[derive(Debug)]
pub struct VerifiedViewerSession {
    meta: SessionStartReply,
    handoff: E2eHandoff,
    trust: TrustOutcome,
    channel: E2eChannel<Client, Ready>,
}

impl VerifiedViewerSession {
    /// Gateway session metadata.
    #[must_use]
    pub const fn meta(&self) -> &SessionStartReply {
        &self.meta
    }

    /// Decrypted, validated E2E handoff received directly from the host.
    #[must_use]
    pub const fn handoff(&self) -> &E2eHandoff {
        &self.handoff
    }

    /// How the host's identity was verified (`FleetSeal`, `Pinned`, `PinnedNew`).
    #[must_use]
    pub const fn trust(&self) -> &TrustOutcome {
        &self.trust
    }

    /// Expose the confirmed inner E2E channel as an in-memory
    /// [`tokio::io::DuplexStream`] for embedded viewers.
    #[must_use]
    pub fn into_duplex(self) -> tokio::io::DuplexStream {
        self.channel.into_duplex()
    }

    /// Decompose into owned verified parts.
    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        SessionStartReply,
        E2eHandoff,
        TrustOutcome,
        E2eChannel<Client, Ready>,
    ) {
        (self.meta, self.handoff, self.trust, self.channel)
    }

    /// Bind a loopback TCP listener at `listen_addr` (e.g. `127.0.0.1:0`),
    /// notify `on_ready` with the bound address, accept one local RDP viewer
    /// connection, and pump bytes through the inner E2E `pqpn/v1` channel.
    ///
    /// # Errors
    ///
    /// Returns an I/O, timeout, or E2E protocol error on failure.
    pub async fn serve_one_loopback(
        self,
        listen_addr: LoopbackSocketAddr,
        on_ready: impl FnOnce(SocketAddr, &E2eHandoff),
    ) -> Result<()> {
        let listener = TcpListener::bind(listen_addr.as_socket_addr()).await?;
        let bound = listener.local_addr()?;
        on_ready(bound, &self.handoff);
        let (stream, _peer) = tokio::time::timeout(Duration::from_secs(60), listener.accept())
            .await
            .map_err(|_| Error::Protocol("timed out waiting for local RDP viewer".to_owned()))??;
        let _ = stream.set_nodelay(true);
        self.channel.pump_with_io(stream).await
    }
}

/// Send one JSON-RPC request over `@pqpn-mgmt` and return its parsed `result`.
///
/// # Errors
///
/// Returns [`Error::Protocol`] if the gateway reports `ok: false` or closes the stream.
pub async fn mgmt_call(
    mux: &TunnelMux,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value> {
    let (sid, mut rx) = mux.open_tcp_stream(MGMT_TARGET).await?;
    let line = format!(
        "{}\n",
        serde_json::json!({ "id": 1, "method": method, "params": params })
    );
    if let Err(e) = mux.send_tcp_data(sid, line.into_bytes()).await {
        mux.close_tcp_stream(sid).await;
        return Err(e.into());
    }
    let mut buf = Vec::new();
    let reply_res = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(chunk) = rx.recv().await {
            if buf.len().saturating_add(chunk.len()) > MAX_MGMT_LINE_BYTES {
                return Err(Error::Protocol(format!(
                    "`@pqpn-mgmt` `{method}` reply exceeded {MAX_MGMT_LINE_BYTES} bytes"
                )));
            }
            buf.extend_from_slice(&chunk);
            if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
                return Ok(Some(buf.drain(..=nl).collect::<Vec<u8>>()));
            }
        }
        Ok(None)
    })
    .await;
    mux.close_tcp_stream(sid).await;
    let reply_bytes = reply_res
        .map_err(|_| Error::Protocol(format!("timed out waiting for `@pqpn-mgmt` `{method}`")))??
        .ok_or_else(|| Error::Protocol(format!("gateway closed `@pqpn-mgmt` during `{method}`")))?;

    let resp: serde_json::Value = serde_json::from_slice(&reply_bytes)?;
    if resp.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
        let err = resp
            .get("error")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("management RPC failed");
        return Err(Error::Protocol(err.to_owned()));
    }
    Ok(resp
        .get("result")
        .cloned()
        .unwrap_or(serde_json::Value::Null))
}

/// Parameters for opening and verifying a screenshare viewer session.
///
/// The gateway `PeerId` is always taken directly from the authenticated outer
/// [`TunnelMux::peer_id`], making a mismatch between outer tunnel and binding
/// impossible.
pub struct ConnectParams<'a, F = fn(&str, PeerId) -> TofuDecision> {
    /// Post-quantum cipher suite for the nested inner E2E handshake.
    pub suite: CipherSuite,
    /// Viewer's ML-DSA identity keypair.
    pub client_identity: &'a IdentityKeyPair,
    /// Caller-requested host label for TOFU pinning (prevents gateway redirection).
    pub expected_host_name: Option<&'a str>,
    /// Host identity trust policy (fleet seal, TOFU, or both).
    pub trust: HostTrustPolicy<'a, F>,
    /// Session metadata returned by `screenshare.start` or `screenshare.attach`.
    pub start_reply: SessionStartReply,
}

impl<F> std::fmt::Debug for ConnectParams<'_, F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectParams")
            .field("suite", &self.suite)
            .field("expected_host_name", &self.expected_host_name)
            .field("trust", &self.trust)
            .field("start_reply", &self.start_reply)
            .finish_non_exhaustive()
    }
}

async fn open_e2e_handoff(
    mux: &TunnelMux,
    suite: CipherSuite,
    client_identity: &IdentityKeyPair,
    start_reply: &SessionStartReply,
) -> Result<(
    PeerId,
    E2eSessionBinding,
    E2eChannel<Client, AwaitingConfirm>,
    E2eHandoff,
)> {
    if !start_reply
        .connect_target
        .starts_with(pqpn_transport::SCREENSHARE_CONNECT_PREFIX)
    {
        return Err(Error::Protocol(
            "invalid screenshare connect_target prefix from gateway".to_owned(),
        ));
    }
    let expected_binding = E2eSessionBinding::try_new(
        start_reply.session_id.clone(),
        start_reply.profile.clone(),
        mux.peer_id(),
    )?;
    let host_peer_id: PeerId = start_reply
        .host_peer_id
        .parse()
        .map_err(|_| Error::Protocol("invalid host_peer_id from gateway".to_owned()))?;

    let (sid, rx) = mux
        .open_tcp_stream_checked(&start_reply.connect_target, Duration::from_secs(30))
        .await?;

    let hs_res = tokio::time::timeout(Duration::from_secs(30), async {
        let awaiting =
            E2eChannel::connect_client(mux.clone(), sid, rx, suite, client_identity, host_peer_id)
                .await?;
        awaiting.recv_handoff().await
    })
    .await;

    let (channel, handoff) = match hs_res {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            mux.close_tcp_stream(sid).await;
            return Err(e);
        }
        Err(_) => {
            mux.close_tcp_stream(sid).await;
            return Err(Error::Protocol(
                "timed out completing inner E2E screenshare handshake".to_owned(),
            ));
        }
    };

    if handoff.binding != expected_binding {
        channel.close().await;
        return Err(Error::Trust(format!(
            "E2E handoff binding mismatch (expected session={}, profile={}, gw={}; got session={}, profile={}, gw={})",
            expected_binding.session_id,
            expected_binding.profile,
            expected_binding.gateway_peer_id,
            handoff.binding.session_id,
            handoff.binding.profile,
            handoff.binding.gateway_peer_id,
        )));
    }
    Ok((host_peer_id, expected_binding, channel, handoff))
}

/// Open `@pqpn-screenshare-connect/<token>`, complete the mandatory nested E2E
/// `pqpn/v1` handshake, receive [`E2eHandoff`], verify session binding and host
/// identity according to `params.trust`, and send the encrypted
/// [`E2eViewerConfirm`].
///
/// # Errors
///
/// Fails closed if the splice stream, inner E2E handshake, session binding, or
/// host identity trust verification fails.
pub async fn connect_and_verify<F>(
    mux: &TunnelMux,
    params: ConnectParams<'_, F>,
) -> Result<VerifiedViewerSession>
where
    F: FnOnce(&str, PeerId) -> TofuDecision,
{
    let (host_peer_id, expected_binding, channel, handoff) = open_e2e_handoff(
        mux,
        params.suite,
        params.client_identity,
        &params.start_reply,
    )
    .await?;

    let host_name = params
        .expected_host_name
        .filter(|s| !s.trim().is_empty())
        .or(params.start_reply.host_name.as_deref())
        .unwrap_or(&params.start_reply.host_peer_id);

    let trust = match verify_host_trust(
        &HostTrustIdentity {
            host_name,
            host_peer_id,
            suite: params.suite,
            handshake_hash: channel.handshake_hash(),
            attestation: handoff.fleet_attestation.as_ref(),
        },
        params.trust,
    ) {
        Ok(t) => t,
        Err(e) => {
            channel.close().await;
            return Err(e);
        }
    };

    let channel = channel
        .send_viewer_confirm(&E2eViewerConfirm::new(expected_binding))
        .await?;

    Ok(VerifiedViewerSession {
        meta: params.start_reply,
        handoff,
        trust,
        channel,
    })
}

/// Build command-line arguments for launching a native `FreeRDP` 3 viewer
/// (`wlfreerdp3` or `xfreerdp3`) pinned to the E2E-delivered `rdp_tls_sha256`.
///
/// # Errors
///
/// Returns [`Error::Protocol`] if the host offered [`RdpTransportMode::PlainInE2e`],
/// which external `FreeRDP` binaries cannot speak directly (use the embedded
/// `IronRDP` viewer instead).
pub fn freerdp_args(addr: SocketAddr, handoff: &E2eHandoff, title: &str) -> Result<Vec<String>> {
    let RdpTransportMode::RdpTls {
        cert_sha256,
        username,
        secret,
    } = &handoff.transport
    else {
        return Err(Error::Protocol(
            "external FreeRDP viewer requires rdp-tls transport; use the embedded viewer for plain-in-e2e"
                .to_owned(),
        ));
    };

    let mut args = vec![
        format!("/v:{addr}"),
        format!("/t:{title}"),
        "/dynamic-resolution".to_owned(),
        "/network:auto".to_owned(),
    ];
    if let Some(pin) = cert_sha256 {
        args.push(format!("/cert:fingerprint:sha256:{pin}"));
    } else {
        args.push("/cert:tofu".to_owned());
    }
    if secret.is_none() {
        // Ephemeral sandbox backends (e.g. weston --backend=rdp) use RDP TLS
        // without NLA inside the already-authenticated E2E pqpn/v1 tunnel.
        args.push("/sec:tls".to_owned());
        if username.is_none() {
            args.push("/u:sandbox".to_owned());
        }
        args.push("/p:".to_owned());
        args.push("/d:".to_owned());
    } else {
        // NLA backends (e.g. gnome-remote-desktop): secret is delivered over
        // stdin, never on argv (invisible in /proc).
        args.push("/sec:nla".to_owned());
        args.push("/d:".to_owned());
        args.push("/from-stdin".to_owned());
    }
    if let Some(user) = username {
        args.push(format!("/u:{user}"));
    }
    if handoff.clipboard_policy() == ClipboardPolicy::Disabled {
        args.push("-clipboard".to_owned());
    } else {
        args.push("+clipboard".to_owned());
    }
    if handoff.caps.audio {
        // Requesting 48 kHz negotiates native PipeWire-rate Opus on
        // gnome-remote-desktop (avoiding 44.1 kHz resampling and uncompressed
        // PCM bandwidth spikes), while 50 ms latency keeps audio smooth and
        // lip-synced without 100–200 ms prebuf stalls.
        args.push("/sound:rate:48000,latency:50".to_owned());
    }
    Ok(args)
}
