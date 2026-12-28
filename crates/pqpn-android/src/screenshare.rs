//! Interactive remote graphics (`pqpn screenshare`) bridge for Android.
//!
//! Exposes `screenshare.list`, `screenshare.start`, `screenshare.attach`, and
//! `screenshare.stop` over the active [`Vpn`](crate::Vpn) tunnel, performs the
//! mandatory nested Client ↔ Host E2E `pqpn/v1` handshake with shared `kuipa`
//! fleet seal and/or TOFU host verification, and binds an ephemeral
//! `127.0.0.1:<port>` loopback bridge (`TCP_NODELAY`) for an Android RDP viewer.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

use pqpn_crypto::{CipherSuite, IdentityKeyPair, PeerId};
use pqpn_screenshare::{
    ConnectParams, FrameDimensions, HostTrustMode, HostTrustPolicy, RdpTransportMode,
    ScreenshareSessionId, SealId, SessionStartReply, TofuBackend, TofuDecision, TrustOutcome,
    TrustedFleetSeal, connect_and_verify, mgmt_call,
};
use pqpn_transport::{ClipboardPolicy, TunnelMux};
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio::runtime::Handle;
use tokio::task::JoinHandle;

use crate::VpnError;

/// A trusted shared `kuipa` fleet seal attestation key configured in the app.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ScreenshareFleetSeal {
    /// Human-readable seal name (shown in trust confirmation).
    pub name: String,
    /// 32-hex `kuipa` `SealId`.
    pub seal_id: String,
    /// Fleet attestation ML-DSA public key (base64) or 64-hex `PeerId`.
    pub pubkey_or_peer_id: String,
}

impl TryFrom<&ScreenshareFleetSeal> for TrustedFleetSeal {
    type Error = VpnError;

    fn try_from(s: &ScreenshareFleetSeal) -> Result<Self, Self::Error> {
        let seal_id: SealId = s
            .seal_id
            .parse()
            .map_err(|e| VpnError::Screenshare(format!("invalid fleet seal_id: {e}")))?;
        Ok(Self {
            name: s.name.clone(),
            seal_id,
            pubkey_or_peer_id: s.pubkey_or_peer_id.clone(),
        })
    }
}

/// TOFU verification policy for unattested hosts (no filesystem access on Android).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ScreenshareTofuPolicy {
    /// Require the host to match this previously pinned 64-hex `PeerId`; reject
    /// any unknown or changed identity fail-closed.
    RequirePinned {
        /// Previously pinned host 64-hex `PeerId` from app storage.
        host_peer_id: String,
    },
    /// Accept an unpinned host on first connect; [`ScreenshareTrustOutcome::PinnedNew`]
    /// returns the verified host `PeerId` for the app to persist.
    PinNew,
}

/// How the Android client verifies a screenshare host's ML-DSA identity during
/// the mandatory nested E2E `pqpn/v1` handshake.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ScreenshareTrust {
    /// Enterprise strict mode: require a trusted shared `kuipa` fleet seal;
    /// reject unattested hosts fail-closed.
    KuipaSeal {
        /// Trusted shared `kuipa` fleet seals.
        fleet_seals: Vec<ScreenshareFleetSeal>,
    },
    /// Use TOFU pinning only (no fleet seal verification).
    Tofu {
        /// TOFU pinning policy.
        policy: ScreenshareTofuPolicy,
    },
    /// Accept hosts proving a trusted shared `kuipa` fleet seal automatically;
    /// fall back to TOFU pinning for unattested personal/ad-hoc hosts.
    KuipaSealOrTofu {
        /// Trusted shared `kuipa` fleet seals.
        fleet_seals: Vec<ScreenshareFleetSeal>,
        /// Fallback TOFU pinning policy for unattested hosts.
        tofu: ScreenshareTofuPolicy,
    },
}

/// How to attach to an existing screenshare session.
///
/// Mutually exclusive takeover vs. shadow semantics and shadow view-only
/// enforcement are represented in the type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ScreenshareAttachMode {
    /// Reattach to a detached session.
    Reattach {
        /// Request read-only observation mode.
        view_only: bool,
    },
    /// Replace the caller's own currently active viewer splice.
    Takeover {
        /// Request read-only observation mode.
        view_only: bool,
    },
    /// Attach as a concurrent read-only shadow observer alongside an active viewer.
    Shadow,
}

/// Effective clipboard transfer policy negotiated for a screenshare session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ScreenshareClipboardPolicy {
    /// Clipboard synchronization disabled.
    Disabled,
    /// Client to host only.
    ToHost,
    /// Host to client only.
    FromHost,
    /// Bidirectional clipboard synchronization.
    Bidirectional,
}

impl From<ClipboardPolicy> for ScreenshareClipboardPolicy {
    fn from(policy: ClipboardPolicy) -> Self {
        match policy {
            ClipboardPolicy::Disabled => Self::Disabled,
            ClipboardPolicy::ToHost => Self::ToHost,
            ClipboardPolicy::FromHost => Self::FromHost,
            ClipboardPolicy::Bidirectional => Self::Bidirectional,
        }
    }
}

/// Inner RDP transport framing delivered inside the nested E2E `pqpn/v1` tunnel.
#[derive(Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ScreenshareRdpTransport {
    /// Plaintext RDP framed directly inside the mandatory E2E `pqpn/v1` tunnel.
    PlainInE2e,
    /// RDP over TLS with optional pinned certificate digest and ephemeral credentials.
    RdpTls {
        /// Pinned inner RDP TLS certificate SHA-256 hex fingerprint (if provided).
        cert_sha256: Option<String>,
        /// Ephemeral RDP username delivered inside the E2E handoff (if any).
        username: Option<String>,
        /// Ephemeral RDP secret delivered inside the E2E handoff (if any).
        secret: Option<String>,
    },
}

impl fmt::Debug for ScreenshareRdpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PlainInE2e => f.write_str("PlainInE2e"),
            Self::RdpTls {
                cert_sha256,
                username,
                secret,
            } => f
                .debug_struct("RdpTls")
                .field("cert_sha256", cert_sha256)
                .field("username", username)
                .field("secret", &secret.as_ref().map(|_| "<redacted>"))
                .finish(),
        }
    }
}

/// How the screenshare host's ML-DSA identity was verified.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ScreenshareTrustOutcome {
    /// Verified against a configured shared `kuipa` fleet seal.
    FleetSeal {
        /// Human-readable seal name from configuration.
        seal_name: String,
    },
    /// Matched the caller's previously pinned TOFU host `PeerId`.
    Pinned,
    /// Accepted on first connect under TOFU; the caller must persist `host_peer_id`.
    PinnedNew {
        /// Verified host 64-hex `PeerId` to store as the TOFU pin.
        host_peer_id: String,
    },
}

/// One advertised profile on a screenshare host.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ScreenshareProfileInfo {
    /// Profile name (e.g. `"desktop"`, `"gnome"`, `"app:firefox"`).
    pub name: String,
    /// Execution mode (`"container"` or `"local"`).
    pub mode: String,
    /// Display backend (`"rdp"`).
    pub backend: String,
    /// Whether the session survives viewer disconnects up to idle timeout.
    pub persistent: bool,
}

/// An online screenshare host the caller is authorized to reach.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ScreenshareHostInfo {
    /// Host display name assigned by the gateway.
    pub name: String,
    /// Host 64-hex ML-DSA `PeerId`.
    pub peer_id: String,
    /// Host operating system (`"linux"`, ...).
    pub os: String,
    /// Host CPU architecture (`"x86_64"`, `"aarch64"`, ...).
    pub arch: String,
    /// Currently running sessions on this host.
    pub active_sessions: u32,
    /// Maximum concurrent sessions permitted on this host.
    pub max_sessions: u32,
    /// Advertised session profiles.
    pub profiles: Vec<ScreenshareProfileInfo>,
}

/// An active or detached screenshare session visible to the caller.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ScreenshareSessionInfo {
    /// Gateway session identifier.
    pub session_id: String,
    /// Host display name.
    pub host_name: String,
    /// Host 64-hex ML-DSA `PeerId`.
    pub host_peer_id: String,
    /// Selected profile name.
    pub profile: String,
    /// Session state (`"starting"`, `"splicing"`, `"active"`, `"detached"`).
    pub state: String,
    /// Whether input is restricted to view-only.
    pub view_only: bool,
    /// Number of concurrent read-only shadow viewers currently attached.
    pub shadow_viewers: u32,
}

/// Snapshot returned by [`Vpn::screenshare_list`](crate::Vpn::screenshare_list).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ScreenshareList {
    /// Online screenshare hosts reachable by this device.
    pub hosts: Vec<ScreenshareHostInfo>,
    /// Caller's active or detached sessions (all sessions for admins).
    pub sessions: Vec<ScreenshareSessionInfo>,
}

/// Request to start a new screenshare session and open a local E2E RDP bridge.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ScreenshareStartRequest {
    /// Target host name or `PeerId`.
    pub host: String,
    /// Profile name on the host (e.g. `"gnome"`, `"desktop"`).
    pub profile: String,
    /// Optional initial display geometry (`"WIDTHxHEIGHT"`, e.g. `"1280x720"`).
    pub geometry: Option<String>,
    /// Optional DPI scaling hint.
    pub dpi: Option<u32>,
    /// Request view-only mode (no remote pointer/keyboard input).
    pub view_only: bool,
    /// Host identity trust configuration.
    pub trust: ScreenshareTrust,
}

/// Request to reattach to an existing screenshare session and open a local E2E
/// RDP bridge.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ScreenshareAttachRequest {
    /// Session ID returned by `screenshare_list` or a previous start.
    pub session_id: String,
    /// How to attach (reattach, takeover, or read-only shadow).
    pub mode: ScreenshareAttachMode,
    /// Host identity trust configuration.
    pub trust: ScreenshareTrust,
}

/// Connection details for an Android RDP viewer connecting to a running
/// [`ScreenshareBridge`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ScreenshareBridgeInfo {
    /// Gateway session identifier.
    pub session_id: String,
    /// Verified host 64-hex ML-DSA `PeerId`.
    pub host_peer_id: String,
    /// Host display name.
    pub host_name: String,
    /// Selected profile name.
    pub profile: String,
    /// Local loopback endpoint (`127.0.0.1:<port>`) to point the RDP viewer at.
    pub listen_addr: String,
    /// Inner RDP transport mode and any associated TLS pin / ephemeral credentials.
    pub rdp_transport: ScreenshareRdpTransport,
    /// Effective view-only capability negotiated with gateway and host.
    pub view_only: bool,
    /// Effective clipboard policy.
    pub clipboard: ScreenshareClipboardPolicy,
    /// Effective audio flag.
    pub audio: bool,
    /// How host trust was verified (and whether a new TOFU pin should be persisted).
    pub trust_outcome: ScreenshareTrustOutcome,
}

/// Single authoritative runtime state for [`ScreenshareBridge`].
enum BridgeState {
    Running(JoinHandle<()>),
    Stopped,
}

/// Transitions [`BridgeState`] to `Stopped` when the bridge task exits on its own.
struct BridgeStoppedGuard(Arc<Mutex<BridgeState>>);

impl Drop for BridgeStoppedGuard {
    fn drop(&mut self) {
        let mut guard = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = BridgeState::Stopped;
    }
}

/// Active handle to a local loopback screenshare bridge, pumping one RDP
/// viewer connection through a verified nested E2E `pqpn/v1` tunnel.
#[derive(uniffi::Object)]
pub struct ScreenshareBridge {
    info: ScreenshareBridgeInfo,
    state: Arc<Mutex<BridgeState>>,
}

#[uniffi::export]
impl ScreenshareBridge {
    /// Loopback endpoint, pinned RDP TLS fingerprint, and E2E credentials.
    #[must_use]
    pub fn info(&self) -> ScreenshareBridgeInfo {
        self.info.clone()
    }

    /// Whether the local loopback bridge task is still running.
    #[must_use]
    pub fn is_running(&self) -> bool {
        matches!(
            *self.state.lock().unwrap_or_else(PoisonError::into_inner),
            BridgeState::Running(_)
        )
    }

    /// Stop the local loopback bridge and drop the spliced viewer stream.
    ///
    /// Persistent sessions detach on the host until `idle_timeout_secs`; call
    /// [`Vpn::screenshare_stop`](crate::Vpn::screenshare_stop) to terminate the
    /// remote session immediately.
    pub fn stop(&self) {
        let handle = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            match std::mem::replace(&mut *guard, BridgeState::Stopped) {
                BridgeState::Running(handle) => Some(handle),
                BridgeState::Stopped => None,
            }
        };
        if let Some(handle) = handle {
            handle.abort();
        }
    }
}

impl Drop for ScreenshareBridge {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Shared state extracted from a running [`Engine`](crate::engine::Engine) so
/// screenshare RPCs run without holding `Vpn::slot`.
pub(crate) struct ScreenshareContext {
    rt: Handle,
    mux: TunnelMux,
    suite: CipherSuite,
    identity: IdentityKeyPair,
}

#[derive(Deserialize)]
struct RawListReply {
    #[serde(default)]
    hosts: Vec<RawHost>,
    #[serde(default)]
    sessions: Vec<RawSession>,
}

#[derive(Deserialize)]
struct RawHost {
    name: String,
    peer_id: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    arch: String,
    #[serde(default)]
    active_sessions: u32,
    #[serde(default)]
    max_sessions: u32,
    #[serde(default)]
    profiles: Vec<RawProfile>,
}

#[derive(Deserialize)]
struct RawProfile {
    name: String,
    #[serde(default)]
    mode: String,
    #[serde(default)]
    backend: String,
    #[serde(default)]
    persistent: bool,
}

#[derive(Deserialize)]
struct RawSession {
    session_id: String,
    host_name: String,
    host_peer_id: String,
    profile: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    view_only: bool,
    #[serde(default)]
    shadow_viewers: u32,
}

impl ScreenshareContext {
    pub(crate) fn new(
        rt: Handle,
        mux: TunnelMux,
        suite: CipherSuite,
        identity: IdentityKeyPair,
    ) -> Self {
        Self {
            rt,
            mux,
            suite,
            identity,
        }
    }

    pub(crate) fn list(&self) -> Result<ScreenshareList, VpnError> {
        let raw = self
            .rt
            .block_on(mgmt_call(
                &self.mux,
                "screenshare.list",
                serde_json::json!({}),
            ))
            .map_err(|e| VpnError::Screenshare(e.to_string()))?;
        let parsed: RawListReply =
            serde_json::from_value(raw).map_err(|e| VpnError::Screenshare(e.to_string()))?;
        Ok(ScreenshareList {
            hosts: parsed
                .hosts
                .into_iter()
                .map(|h| ScreenshareHostInfo {
                    name: h.name,
                    peer_id: h.peer_id,
                    os: h.os,
                    arch: h.arch,
                    active_sessions: h.active_sessions,
                    max_sessions: h.max_sessions,
                    profiles: h
                        .profiles
                        .into_iter()
                        .map(|p| ScreenshareProfileInfo {
                            name: p.name,
                            mode: p.mode,
                            backend: p.backend,
                            persistent: p.persistent,
                        })
                        .collect(),
                })
                .collect(),
            sessions: parsed
                .sessions
                .into_iter()
                .map(|s| ScreenshareSessionInfo {
                    session_id: s.session_id,
                    host_name: s.host_name,
                    host_peer_id: s.host_peer_id,
                    profile: s.profile,
                    state: s.state,
                    view_only: s.view_only,
                    shadow_viewers: s.shadow_viewers,
                })
                .collect(),
        })
    }

    pub(crate) fn connect(
        &self,
        req: ScreenshareStartRequest,
    ) -> Result<Arc<ScreenshareBridge>, VpnError> {
        let mut params = serde_json::json!({
            "host": req.host,
            "profile": req.profile,
            "view_only": req.view_only.to_string(),
        });
        if let Some(geom) = req.geometry {
            let dims: FrameDimensions = geom
                .parse()
                .map_err(|e| VpnError::Screenshare(format!("invalid geometry: {e}")))?;
            params["geometry"] = serde_json::Value::String(dims.to_string());
        }
        if let Some(dpi) = req.dpi {
            params["dpi"] = serde_json::Value::String(dpi.to_string());
        }
        self.open_bridge(
            "screenshare.start",
            params,
            &req.trust,
            Some(req.host.as_str()),
        )
    }

    pub(crate) fn attach(
        &self,
        req: &ScreenshareAttachRequest,
    ) -> Result<Arc<ScreenshareBridge>, VpnError> {
        let session_id: ScreenshareSessionId = req
            .session_id
            .parse()
            .map_err(|e| VpnError::Screenshare(format!("invalid session_id: {e}")))?;
        let (takeover, shadow, view_only) = match req.mode {
            ScreenshareAttachMode::Reattach { view_only } => (false, false, view_only),
            ScreenshareAttachMode::Takeover { view_only } => (true, false, view_only),
            ScreenshareAttachMode::Shadow => (false, true, true),
        };
        let params = serde_json::json!({
            "session_id": session_id.as_str(),
            "takeover": takeover.to_string(),
            "shadow": shadow.to_string(),
            "view_only": view_only.to_string(),
        });
        self.open_bridge("screenshare.attach", params, &req.trust, None)
    }

    pub(crate) fn stop_session(&self, session_id: &str) -> Result<(), VpnError> {
        let session_id: ScreenshareSessionId = session_id
            .parse()
            .map_err(|e| VpnError::Screenshare(format!("invalid session_id: {e}")))?;
        self.rt
            .block_on(mgmt_call(
                &self.mux,
                "screenshare.stop",
                serde_json::json!({ "session_id": session_id.as_str() }),
            ))
            .map_err(|e| VpnError::Screenshare(e.to_string()))?;
        Ok(())
    }

    fn open_bridge(
        &self,
        method: &str,
        params: serde_json::Value,
        trust: &ScreenshareTrust,
        expected_host_name: Option<&str>,
    ) -> Result<Arc<ScreenshareBridge>, VpnError> {
        let (trust_mode, seals, pinned_peer_id, tofu_decision) = parse_android_trust(trust)?;

        self.rt.block_on(async {
            let reply_val = mgmt_call(&self.mux, method, params)
                .await
                .map_err(|e| VpnError::Screenshare(e.to_string()))?;
            let start_reply: SessionStartReply = serde_json::from_value(reply_val)
                .map_err(|e| VpnError::Screenshare(e.to_string()))?;

            let policy = HostTrustPolicy::from_mode(
                trust_mode,
                &seals,
                TofuBackend::in_memory(pinned_peer_id, move |_, _| tofu_decision),
            );
            let verified = tokio::time::timeout(
                std::time::Duration::from_secs(45),
                connect_and_verify(
                    &self.mux,
                    ConnectParams {
                        suite: self.suite,
                        client_identity: &self.identity,
                        expected_host_name,
                        trust: policy,
                        start_reply,
                    },
                ),
            )
            .await
            .map_err(|_| {
                VpnError::Screenshare("timed out establishing E2E screenshare bridge".to_owned())
            })?
            .map_err(|e| VpnError::Screenshare(e.to_string()))?;

            let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .map_err(|e| VpnError::Screenshare(format!("loopback bind: {e}")))?;
            let bound = listener
                .local_addr()
                .map_err(|e| VpnError::Screenshare(format!("loopback local_addr: {e}")))?;

            let (meta, handoff, trust_outcome, channel) = verified.into_parts();
            let info = build_bridge_info(meta, handoff, &trust_outcome, bound);

            let state = Arc::new(Mutex::new(BridgeState::Stopped));
            {
                let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
                let task_state = Arc::clone(&state);
                let task = tokio::spawn(async move {
                    let _drop_guard = BridgeStoppedGuard(task_state);
                    if let Ok(Ok((stream, _))) =
                        tokio::time::timeout(std::time::Duration::from_secs(60), listener.accept())
                            .await
                    {
                        let _ = stream.set_nodelay(true);
                        let _ = channel.pump_with_io(stream).await;
                    }
                });
                *guard = BridgeState::Running(task);
            }

            Ok(Arc::new(ScreenshareBridge { info, state }))
        })
    }
}

fn parse_tofu_policy(
    policy: &ScreenshareTofuPolicy,
) -> Result<(Option<PeerId>, TofuDecision), VpnError> {
    match policy {
        ScreenshareTofuPolicy::RequirePinned { host_peer_id } => {
            let peer = host_peer_id
                .parse::<PeerId>()
                .map_err(|e| VpnError::Screenshare(format!("invalid pinned host_peer_id: {e}")))?;
            Ok((Some(peer), TofuDecision::Reject))
        }
        ScreenshareTofuPolicy::PinNew => Ok((None, TofuDecision::AcceptAndPin)),
    }
}

fn parse_android_trust(
    trust: &ScreenshareTrust,
) -> Result<
    (
        HostTrustMode,
        Vec<TrustedFleetSeal>,
        Option<PeerId>,
        TofuDecision,
    ),
    VpnError,
> {
    match trust {
        ScreenshareTrust::KuipaSeal { fleet_seals } => {
            let seals = fleet_seals
                .iter()
                .map(TrustedFleetSeal::try_from)
                .collect::<Result<Vec<_>, _>>()?;
            Ok((HostTrustMode::KuipaSeal, seals, None, TofuDecision::Reject))
        }
        ScreenshareTrust::Tofu { policy } => {
            let (pinned, decision) = parse_tofu_policy(policy)?;
            Ok((HostTrustMode::Tofu, Vec::new(), pinned, decision))
        }
        ScreenshareTrust::KuipaSealOrTofu { fleet_seals, tofu } => {
            let seals = fleet_seals
                .iter()
                .map(TrustedFleetSeal::try_from)
                .collect::<Result<Vec<_>, _>>()?;
            let (pinned, decision) = parse_tofu_policy(tofu)?;
            Ok((HostTrustMode::KuipaSealOrTofu, seals, pinned, decision))
        }
    }
}

fn build_bridge_info(
    meta: SessionStartReply,
    handoff: pqpn_screenshare::E2eHandoff,
    trust_outcome: &TrustOutcome,
    bound: SocketAddr,
) -> ScreenshareBridgeInfo {
    let host_name = meta
        .host_name
        .clone()
        .unwrap_or_else(|| meta.host_peer_id.clone());
    let trust_outcome = match trust_outcome {
        TrustOutcome::FleetSeal { seal_name } => ScreenshareTrustOutcome::FleetSeal {
            seal_name: seal_name.clone(),
        },
        TrustOutcome::PinnedNew => ScreenshareTrustOutcome::PinnedNew {
            host_peer_id: meta.host_peer_id.clone(),
        },
        _ => ScreenshareTrustOutcome::Pinned,
    };
    let rdp_transport = match handoff.transport {
        RdpTransportMode::PlainInE2e => ScreenshareRdpTransport::PlainInE2e,
        RdpTransportMode::RdpTls {
            cert_sha256,
            username,
            secret,
        } => ScreenshareRdpTransport::RdpTls {
            cert_sha256: cert_sha256.map(|p| p.to_string()),
            username,
            secret,
        },
    };

    ScreenshareBridgeInfo {
        session_id: meta.session_id.into(),
        host_peer_id: meta.host_peer_id,
        host_name,
        profile: meta.profile,
        listen_addr: bound.to_string(),
        rdp_transport,
        view_only: handoff.caps.view_only,
        clipboard: handoff.caps.clipboard.into(),
        audio: handoff.caps.audio,
        trust_outcome,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixDatagram;
    use std::time::Duration;

    use pqpn_crypto::KemKeyPair;
    use pqpn_screenshare::{
        DisplayBackend, FleetAttestSigner, HostAgent, HostConfig, ProfileConfig, ProfileMode,
        format_seal_id,
    };
    use pqpn_transport::{Gateway, GatewayConfig, PeerAllowlist, ScreenshareConfig, Tunnel};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::runtime::Builder;

    use super::*;
    use crate::engine::{Connected, Engine};
    use crate::{Host, State};

    struct NoopHost;
    impl Host for NoopHost {
        fn protect(&self, _: i32) -> bool {
            true
        }
        fn on_state(&self, _: State, _: String) {}
    }

    fn spawn_mock_rdp(rt: &tokio::runtime::Runtime) -> (SocketAddr, JoinHandle<()>) {
        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 16];
                        if let Ok(n) = sock.read(&mut buf).await
                            && &buf[..n] == b"ANDROID-RDP-REQ"
                        {
                            let _ = sock.write_all(b"ANDROID-RDP-OK").await;
                        }
                    });
                }
            });
            (addr, task)
        })
    }

    fn spawn_host_agent(
        rt: &tokio::runtime::Runtime,
        host_mux: TunnelMux,
        host_id: IdentityKeyPair,
        host_kem: KemKeyPair,
        viewer_peer: PeerId,
        mock_rdp_addr: SocketAddr,
        fleet: FleetAttestSigner,
    ) -> (tokio::sync::oneshot::Sender<()>, JoinHandle<()>) {
        let mut host_cfg = HostConfig {
            allow_peers: vec![viewer_peer],
            ..HostConfig::default()
        };
        host_cfg.profiles.insert(
            "gnome".to_owned(),
            ProfileConfig {
                mode: ProfileMode::Local,
                backend: DisplayBackend::Rdp,
                persistent: true,
                local_target: Some(mock_rdp_addr.to_string()),
                rdp_tls_sha256: Some("aa".repeat(32).parse().unwrap()),
                rdp_username: Some("sandbox".to_owned()),
                ..ProfileConfig::default()
            },
        );
        let agent = Arc::new(HostAgent::new(host_cfg, host_id, host_kem, Some(fleet)).unwrap());
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let host_task = rt.spawn(async move {
            let _ = Arc::clone(&agent)
                .run(
                    host_mux,
                    Box::pin(async move {
                        let _ = stop_rx.await;
                    }),
                )
                .await;
        });
        (stop_tx, host_task)
    }

    struct TestFixture {
        engine: Engine<crate::engine::Running>,
        fleet_peer: PeerId,
        seal_id: [u8; 16],
        stop_tx: tokio::sync::oneshot::Sender<()>,
        tasks: Vec<JoinHandle<()>>,
    }

    impl TestFixture {
        fn start() -> Self {
            let rt = Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
            let gw_id = IdentityKeyPair::generate(suite.sig()).unwrap();
            let gw_kem = KemKeyPair::generate(suite.kem()).unwrap();
            let gw_peer = gw_id.peer_id();
            let host_id = IdentityKeyPair::generate(suite.sig()).unwrap();
            let host_peer = host_id.peer_id();
            let host_kem = KemKeyPair::generate(suite.kem()).unwrap();
            let viewer_id = IdentityKeyPair::generate(suite.sig()).unwrap();
            let viewer_peer = viewer_id.peer_id();
            let fleet_key = IdentityKeyPair::generate(suite.sig()).unwrap();
            let fleet_peer = fleet_key.peer_id();
            let seal_id = [0x42; 16];

            let (mock_rdp_addr, rdp_task) = spawn_mock_rdp(&rt);

            let mut ss_cfg = ScreenshareConfig {
                enabled: true,
                ..ScreenshareConfig::default()
            };
            ss_cfg.host_peers.insert(host_peer);
            let gateway = Arc::new(Gateway::with_config(
                gw_id,
                gw_kem,
                PeerAllowlist::AllowAny,
                GatewayConfig {
                    screenshare: ss_cfg,
                    ..GatewayConfig::default()
                },
            ));
            gateway.reload_peer_labels(HashMap::from([
                (host_peer, "client2-gnome".to_owned()),
                (viewer_peer, "pixel-phone".to_owned()),
            ]));
            gateway.reload_peer_owners(HashMap::from([
                (host_peer, "alice@IPA.TEST".to_owned()),
                (viewer_peer, "alice@IPA.TEST".to_owned()),
            ]));

            let (h_c, h_s) = tokio::io::duplex(131_072);
            let (v_c, v_s) = tokio::io::duplex(131_072);
            let h_gw = Arc::clone(&gateway);
            let v_gw = Arc::clone(&gateway);
            let h_srv = rt.spawn(async move {
                let _ = h_gw.serve_h2_io(h_s).await;
            });
            let v_srv = rt.spawn(async move {
                let _ = v_gw.serve_h2_io(v_s).await;
            });

            let (host_mux, viewer_mux, route) = rt.block_on(async {
                let mut hm = Tunnel::new()
                    .connect_over_io(h_c, "gw.test")
                    .await
                    .unwrap()
                    .handshake(suite, &host_id, gw_peer)
                    .await
                    .unwrap()
                    .into_multiplexed();
                hm.wait_route_config().await.unwrap();

                let mut vm = Tunnel::new()
                    .connect_over_io(v_c, "gw.test")
                    .await
                    .unwrap()
                    .handshake(suite, &viewer_id, gw_peer)
                    .await
                    .unwrap()
                    .into_multiplexed();
                let route = vm.wait_route_config().await.unwrap();
                (hm, vm, route)
            });

            let (stop_tx, host_task) = spawn_host_agent(
                &rt,
                host_mux,
                host_id,
                host_kem,
                viewer_peer,
                mock_rdp_addr,
                FleetAttestSigner {
                    seal_id: SealId::from_bytes(seal_id),
                    key: fleet_key,
                },
            );

            let (tun, _app) = UnixDatagram::pair().unwrap();
            tun.set_nonblocking(true).unwrap();
            let engine = Engine::from_connected_for_test(
                rt,
                Arc::new(NoopHost),
                Connected::for_test(viewer_mux, route, suite, viewer_id),
            )
            .run(tun.as_fd().try_clone_to_owned().unwrap())
            .unwrap();

            Self {
                engine,
                fleet_peer,
                seal_id,
                stop_tx,
                tasks: vec![rdp_task, host_task, h_srv, v_srv],
            }
        }

        fn teardown(self) {
            let _ = self.stop_tx.send(());
            for task in self.tasks {
                task.abort();
            }
            self.engine.stop();
        }
    }

    #[test]
    fn android_screenshare_list_e2e_bridge_and_stop() {
        let fx = TestFixture::start();
        let ctx = fx.engine.screenshare();

        let mut list = ScreenshareList {
            hosts: Vec::new(),
            sessions: Vec::new(),
        };
        for _ in 0..50 {
            list = ctx.list().unwrap();
            if !list.hosts.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(list.hosts.len(), 1);
        assert_eq!(list.hosts[0].name, "client2-gnome");
        assert_eq!(list.hosts[0].profiles[0].name, "gnome");

        // Strict kuipa fleet seal mode rejects an unconfigured seal fail-closed.
        let rejected = ctx.connect(ScreenshareStartRequest {
            host: "client2-gnome".to_owned(),
            profile: "gnome".to_owned(),
            geometry: None,
            dpi: None,
            view_only: false,
            trust: ScreenshareTrust::KuipaSeal {
                fleet_seals: Vec::new(),
            },
        });
        assert!(matches!(rejected, Err(VpnError::Screenshare(_))));

        // Invalid geometry is rejected before contacting the gateway.
        let bad_geom = ctx.connect(ScreenshareStartRequest {
            host: "client2-gnome".to_owned(),
            profile: "gnome".to_owned(),
            geometry: Some("0x720".to_owned()),
            dpi: None,
            view_only: false,
            trust: ScreenshareTrust::KuipaSeal {
                fleet_seals: Vec::new(),
            },
        });
        assert!(matches!(bad_geom, Err(VpnError::Screenshare(_))));

        // Strict kuipa fleet seal verification succeeds without TOFU prompt.
        let bridge = ctx
            .connect(ScreenshareStartRequest {
                host: "client2-gnome".to_owned(),
                profile: "gnome".to_owned(),
                geometry: Some("1280x720".to_owned()),
                dpi: None,
                view_only: false,
                trust: ScreenshareTrust::KuipaSeal {
                    fleet_seals: vec![ScreenshareFleetSeal {
                        name: "corp-hosts".to_owned(),
                        seal_id: format_seal_id(&fx.seal_id),
                        pubkey_or_peer_id: fx.fleet_peer.to_string(),
                    }],
                },
            })
            .unwrap();

        let info = bridge.info();
        assert_eq!(info.host_name, "client2-gnome");
        assert_eq!(
            info.trust_outcome,
            ScreenshareTrustOutcome::FleetSeal {
                seal_name: "corp-hosts".to_owned(),
            }
        );
        assert!(matches!(
            info.rdp_transport,
            ScreenshareRdpTransport::RdpTls {
                username: Some(ref u),
                ..
            } if u == "sandbox"
        ));
        assert!(bridge.is_running());

        // Verify loopback RDP bytes traverse the mandatory nested E2E pqpn/v1 tunnel.
        let mut rdp_client = TcpStream::connect(&info.listen_addr).unwrap();
        rdp_client.write_all(b"ANDROID-RDP-REQ").unwrap();
        let mut reply = [0u8; 14];
        rdp_client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"ANDROID-RDP-OK");
        drop(rdp_client);

        ctx.stop_session(&info.session_id).unwrap();
        bridge.stop();
        assert!(!bridge.is_running());

        fx.teardown();
    }

    #[test]
    fn screenshare_requires_running_vpn() {
        let vpn = crate::Vpn::new(Arc::new(NoopHost));
        assert!(matches!(vpn.screenshare_list(), Err(VpnError::State(_))));
        assert!(matches!(
            vpn.screenshare_stop("deadbeef"),
            Err(VpnError::State(_))
        ));
    }
}
