//! Interactive remote graphics (`pqpn screenshare`) bridge for Android.
//!
//! Exposes `screenshare.list`, `screenshare.start`, `screenshare.attach`, and
//! `screenshare.stop` over the active [`Vpn`](crate::Vpn) tunnel, performs the
//! mandatory nested Client ↔ Host E2E `pqpn/v1` handshake with shared `kuipa`
//! fleet seal and/or TOFU host verification, and binds an ephemeral
//! `127.0.0.1:<port>` loopback bridge (`TCP_NODELAY`) for an Android RDP viewer.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use pqpn_crypto::{CipherSuite, IdentityKeyPair, PeerId};
use pqpn_screenshare::{
    AudioCodec, ConnectParams, EmbeddedRdpViewer, FileDropOutboundItem, FileTransferCommand,
    FileTransferDestination, FileTransferEvent, FileTransferSource, FrameDimensions, HostTrustMode,
    HostTrustPolicy, MouseButton, PressState, RdpScancode, RdpTransportMode, SanitizedFileName,
    ScreenshareSessionId, ScrollAxis, SealId, SendFilesParams, SessionStartReply, TofuBackend,
    TofuDecision, TrustOutcome, TrustedFleetSeal, VerifiedViewerSession, ViewerCommand,
    ViewerEvent, connect_and_verify, list_file_drop_receivers, mgmt_call, send_files_e2e,
};
use pqpn_transport::{ClipboardPolicy, FileTransferPolicy, TunnelMux};
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio::runtime::Handle;
use tokio::sync::mpsc;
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

impl From<ScreenshareClipboardPolicy> for ClipboardPolicy {
    fn from(policy: ScreenshareClipboardPolicy) -> Self {
        match policy {
            ScreenshareClipboardPolicy::Disabled => Self::Disabled,
            ScreenshareClipboardPolicy::ToHost => Self::ToHost,
            ScreenshareClipboardPolicy::FromHost => Self::FromHost,
            ScreenshareClipboardPolicy::Bidirectional => Self::Bidirectional,
        }
    }
}

/// Effective directional file transfer policy negotiated for a screenshare session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ScreenshareFileTransferPolicy {
    /// File transfer disabled.
    Disabled,
    /// Client to host uploads only.
    ToHost,
    /// Host to client downloads only.
    FromHost,
    /// Bidirectional file transfer.
    Bidirectional,
}

impl From<FileTransferPolicy> for ScreenshareFileTransferPolicy {
    fn from(policy: FileTransferPolicy) -> Self {
        match policy {
            FileTransferPolicy::Disabled => Self::Disabled,
            FileTransferPolicy::ToHost => Self::ToHost,
            FileTransferPolicy::FromHost => Self::FromHost,
            FileTransferPolicy::Bidirectional => Self::Bidirectional,
        }
    }
}

impl From<ScreenshareFileTransferPolicy> for FileTransferPolicy {
    fn from(policy: ScreenshareFileTransferPolicy) -> Self {
        match policy {
            ScreenshareFileTransferPolicy::Disabled => Self::Disabled,
            ScreenshareFileTransferPolicy::ToHost => Self::ToHost,
            ScreenshareFileTransferPolicy::FromHost => Self::FromHost,
            ScreenshareFileTransferPolicy::Bidirectional => Self::Bidirectional,
        }
    }
}

/// File transfer lifecycle event emitted by [`ScreenshareViewerListener::on_file_event`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ScreenshareFileTransferEvent {
    /// Remote host offered a file for download; call `accept_file` or `reject_file`.
    IncomingOffer {
        /// Per-session transfer identifier.
        transfer_id: u32,
        /// Sanitized base filename.
        name: String,
        /// Total byte length advertised by the sender.
        size_bytes: u64,
    },
    /// Transfer progress update.
    Progress {
        /// Per-session transfer identifier.
        transfer_id: u32,
        /// `true` for viewer → host upload, `false` for host → viewer download.
        outbound: bool,
        /// Bytes transferred so far.
        transferred_bytes: u64,
        /// Total byte length.
        total_bytes: u64,
    },
    /// Transfer finished and passed SHA-256 verification.
    Completed {
        /// Per-session transfer identifier.
        transfer_id: u32,
        /// `true` for viewer → host upload, `false` for host → viewer download.
        outbound: bool,
        /// Sanitized base filename.
        name: String,
        /// Verified byte length.
        size_bytes: u64,
        /// Final saved filesystem path (set for directory-backed downloads).
        saved_path: Option<String>,
    },
    /// Transfer was rejected, cancelled, or failed integrity verification.
    Failed {
        /// Per-session transfer identifier.
        transfer_id: u32,
        /// `true` for viewer → host upload, `false` for host → viewer download.
        outbound: bool,
        /// Human-readable error reason.
        reason: String,
    },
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

/// One online standalone file-drop receiver returned by [`Vpn::file_drop_list`](crate::Vpn::file_drop_list).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FileDropReceiver {
    /// Device display label.
    pub name: String,
    /// Full 64-hex ML-DSA `PeerId`.
    pub peer_id: String,
    /// Optional owner principal.
    pub owner: Option<String>,
    /// Effective max single-file byte limit advertised for this receiver.
    pub max_file_bytes: u64,
    /// Number of currently active file transfers on this receiver.
    pub active_transfers: u64,
}

/// Snapshot returned by [`Vpn::file_drop_list`](crate::Vpn::file_drop_list).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FileDropList {
    /// Whether standalone file transfer is enabled on the gateway.
    pub enabled: bool,
    /// Online receivers the caller is authorized to send files to.
    pub receivers: Vec<FileDropReceiver>,
}

/// Result of a completed standalone E2E P2P file drop.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FileDropSendResult {
    /// Receiver display name.
    pub receiver_name: String,
    /// Verified receiver 64-hex ML-DSA `PeerId`.
    pub receiver_peer_id: String,
    /// How receiver identity was verified.
    pub trust_outcome: ScreenshareTrustOutcome,
    /// Verified filenames transmitted cleanly.
    pub sent_files: Vec<String>,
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
    /// Effective file transfer policy.
    pub file_transfer: ScreenshareFileTransferPolicy,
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

/// Mouse button for built-in [`ScreenshareViewer`] pointer input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ScreenshareMouseButton {
    /// Primary (left) mouse button.
    Left,
    /// Middle mouse button.
    Middle,
    /// Secondary (right) mouse button.
    Right,
    /// Auxiliary X1 button.
    X1,
    /// Auxiliary X2 button.
    X2,
}

impl From<ScreenshareMouseButton> for MouseButton {
    fn from(btn: ScreenshareMouseButton) -> Self {
        match btn {
            ScreenshareMouseButton::Left => Self::Left,
            ScreenshareMouseButton::Middle => Self::Middle,
            ScreenshareMouseButton::Right => Self::Right,
            ScreenshareMouseButton::X1 => Self::X1,
            ScreenshareMouseButton::X2 => Self::X2,
        }
    }
}

/// Audio codec delivered by [`ScreenshareViewerListener::on_audio`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ScreenshareAudioCodec {
    /// Uncompressed 16-bit little-endian PCM frames.
    Pcm,
    /// Raw Opus frames (48 kHz stereo).
    Opus,
}

impl From<AudioCodec> for ScreenshareAudioCodec {
    fn from(codec: AudioCodec) -> Self {
        match codec {
            AudioCodec::Pcm => Self::Pcm,
            AudioCodec::Opus => Self::Opus,
        }
    }
}

/// Callbacks receiving live video, audio, clipboard, and lifecycle events from
/// the built-in Rust `IronRDP` [`ScreenshareViewer`].
#[uniffi::export(with_foreign)]
pub trait ScreenshareViewerListener: Send + Sync {
    /// The remote framebuffer resized to `width` × `height` pixels.
    fn on_resize(&self, width: u16, height: u16);

    /// A top-down RGBA8888 bitmap rectangle (`width * height * 4` bytes) arrived.
    fn on_rgba_rect(&self, x: u16, y: u16, width: u16, height: u16, rgba: Vec<u8>);

    /// An Annex-B H.264 access unit arrived over `MS-RDPEGFX` (`AVC420`).
    fn on_h264_frame(&self, width: u16, height: u16, nal_data: Vec<u8>);

    /// A remote audio packet arrived (`AUDIO_PLAYBACK_DVC` or `RDPSND`).
    fn on_audio(
        &self,
        codec: ScreenshareAudioCodec,
        sample_rate: u32,
        channels: u16,
        timestamp_ms: u32,
        data: Vec<u8>,
    );

    /// Remote UTF-8 clipboard text arrived (when clipboard policy allows `from-host`).
    fn on_clipboard_text(&self, text: String);

    /// A `PQPN_FILE_TRANSFER` lifecycle event arrived.
    fn on_file_event(&self, event: ScreenshareFileTransferEvent);

    /// The embedded viewer session ended.
    fn on_closed(&self, reason: String);
}

/// Connection metadata for a running built-in [`ScreenshareViewer`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ScreenshareViewerInfo {
    /// Gateway session identifier.
    pub session_id: String,
    /// Verified host 64-hex ML-DSA `PeerId`.
    pub host_peer_id: String,
    /// Host display name.
    pub host_name: String,
    /// Selected profile name.
    pub profile: String,
    /// Initial remote framebuffer width in pixels.
    pub width: u16,
    /// Initial remote framebuffer height in pixels.
    pub height: u16,
    /// Inner RDP transport framing.
    pub rdp_transport: ScreenshareRdpTransport,
    /// Effective view-only capability negotiated with gateway and host.
    pub view_only: bool,
    /// Effective clipboard policy.
    pub clipboard: ScreenshareClipboardPolicy,
    /// Effective file transfer policy.
    pub file_transfer: ScreenshareFileTransferPolicy,
    /// Effective audio flag.
    pub audio: bool,
    /// How host trust was verified.
    pub trust_outcome: ScreenshareTrustOutcome,
}

/// Single authoritative runtime state for [`ScreenshareViewer`].
enum ViewerState {
    Running {
        task: JoinHandle<()>,
        cmd_tx: mpsc::Sender<ViewerCommand>,
    },
    Stopped,
}

/// Transitions [`ViewerState`] to `Stopped` when the viewer event loop exits.
struct ViewerStoppedGuard(Arc<Mutex<ViewerState>>);

impl Drop for ViewerStoppedGuard {
    fn drop(&mut self) {
        let mut guard = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = ViewerState::Stopped;
    }
}

/// Active handle to the built-in Rust `IronRDP` viewer running directly over
/// the verified nested E2E `pqpn/v1` tunnel (zero local TCP port).
#[derive(uniffi::Object)]
pub struct ScreenshareViewer {
    info: ScreenshareViewerInfo,
    rt: Handle,
    state: Arc<Mutex<ViewerState>>,
    next_transfer_id: AtomicU32,
}

impl ScreenshareViewer {
    fn send_cmd(&self, cmd: ViewerCommand) {
        let _ = self.send_cmd_checked(cmd);
    }

    fn send_cmd_checked(&self, cmd: ViewerCommand) -> Result<(), VpnError> {
        let tx = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            match &*guard {
                ViewerState::Running { cmd_tx, .. } => Some(cmd_tx.clone()),
                ViewerState::Stopped => None,
            }
        };
        let Some(tx) = tx else {
            return Err(VpnError::Screenshare(
                "screenshare viewer is not running".to_owned(),
            ));
        };
        tx.try_send(cmd)
            .map_err(|_| VpnError::Screenshare("viewer command queue is full or closed".to_owned()))
    }

    fn alloc_transfer_id(&self) -> u32 {
        loop {
            let id = self.next_transfer_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    fn ensure_upload_allowed(&self) -> Result<(), VpnError> {
        if self.info.view_only
            || !matches!(
                self.info.file_transfer,
                ScreenshareFileTransferPolicy::ToHost
                    | ScreenshareFileTransferPolicy::Bidirectional
            )
        {
            return Err(VpnError::Screenshare(
                "file upload is disabled by session policy".to_owned(),
            ));
        }
        Ok(())
    }
}

#[uniffi::export]
impl ScreenshareViewer {
    /// Verified session metadata, capabilities, and initial framebuffer size.
    #[must_use]
    pub fn info(&self) -> ScreenshareViewerInfo {
        self.info.clone()
    }

    /// Whether the built-in `IronRDP` viewer loop is still running.
    #[must_use]
    pub fn is_running(&self) -> bool {
        matches!(
            *self.state.lock().unwrap_or_else(PoisonError::into_inner),
            ViewerState::Running { .. }
        )
    }

    /// Move the remote pointer to desktop pixel `(x, y)`.
    pub fn send_mouse_move(&self, x: u16, y: u16) {
        self.send_cmd(ViewerCommand::MouseMove { x, y });
    }

    /// Press or release a mouse button.
    pub fn send_mouse_button(&self, button: ScreenshareMouseButton, pressed: bool) {
        self.send_cmd(ViewerCommand::MouseButton {
            button: button.into(),
            state: if pressed {
                PressState::Pressed
            } else {
                PressState::Released
            },
        });
    }

    /// Send mouse wheel scroll steps (positive = up/right, negative = down/left).
    pub fn send_wheel(&self, horizontal: bool, steps: i16) {
        self.send_cmd(ViewerCommand::Wheel {
            axis: if horizontal {
                ScrollAxis::Horizontal
            } else {
                ScrollAxis::Vertical
            },
            steps,
        });
    }

    /// Send an XT/AT Set-1 keyboard scancode press or release.
    pub fn send_key(&self, scancode: u8, extended: bool, pressed: bool) {
        self.send_cmd(ViewerCommand::Key {
            scancode: RdpScancode {
                code: scancode,
                extended,
            },
            state: if pressed {
                PressState::Pressed
            } else {
                PressState::Released
            },
        });
    }

    /// Request a dynamic remote desktop resize via `DisplayControl` (ignored if view-only).
    pub fn send_resize(&self, width: u16, height: u16) {
        self.send_cmd(ViewerCommand::ResizeRequest { width, height });
    }

    /// Push local UTF-8 clipboard text to the remote host (subject to clipboard policy).
    pub fn send_clipboard_text(&self, text: String) {
        self.send_cmd(ViewerCommand::SetClipboardText(text));
    }

    /// Upload a local file from `path` with display filename `name` to the remote
    /// host over `PQPN_FILE_TRANSFER`. Returns the allocated `transfer_id`.
    ///
    /// # Errors
    /// Returns [`VpnError::Screenshare`] if `name` is not a valid base filename,
    /// uploads are disabled by session policy, or the viewer is stopped/full.
    pub fn send_file_path(&self, name: &str, path: String) -> Result<u32, VpnError> {
        self.ensure_upload_allowed()?;
        let name = SanitizedFileName::try_new(name)
            .map_err(|e| VpnError::Screenshare(format!("invalid file name: {e}")))?;
        let transfer_id = self.alloc_transfer_id();
        self.send_cmd_checked(ViewerCommand::FileTransfer(FileTransferCommand::SendFile {
            transfer_id,
            name,
            source: FileTransferSource::Path(std::path::PathBuf::from(path)),
        }))?;
        Ok(transfer_id)
    }

    /// Upload in-memory bytes as `name` to the remote host over `PQPN_FILE_TRANSFER`.
    /// Returns the allocated `transfer_id`.
    ///
    /// # Errors
    /// Returns [`VpnError::Screenshare`] if `name` is not a valid base filename,
    /// uploads are disabled by session policy, or the viewer is stopped/full.
    pub fn send_file_bytes(&self, name: &str, data: Vec<u8>) -> Result<u32, VpnError> {
        self.ensure_upload_allowed()?;
        let name = SanitizedFileName::try_new(name)
            .map_err(|e| VpnError::Screenshare(format!("invalid file name: {e}")))?;
        let transfer_id = self.alloc_transfer_id();
        self.send_cmd_checked(ViewerCommand::FileTransfer(FileTransferCommand::SendFile {
            transfer_id,
            name,
            source: FileTransferSource::Bytes(data),
        }))?;
        Ok(transfer_id)
    }

    /// Accept a pending incoming file offer and save it atomically inside `destination_dir`.
    pub fn accept_file(&self, transfer_id: u32, destination_dir: String) {
        self.send_cmd(ViewerCommand::FileTransfer(FileTransferCommand::Accept {
            transfer_id,
            destination: FileTransferDestination::Directory(std::path::PathBuf::from(
                destination_dir,
            )),
        }));
    }

    /// Reject a pending incoming file offer.
    pub fn reject_file(&self, transfer_id: u32, reason: String) {
        self.send_cmd(ViewerCommand::FileTransfer(FileTransferCommand::Reject {
            transfer_id,
            reason,
        }));
    }

    /// Cancel an active upload or download.
    pub fn cancel_file(&self, transfer_id: u32, reason: String) {
        self.send_cmd(ViewerCommand::FileTransfer(FileTransferCommand::Cancel {
            transfer_id,
            reason,
        }));
    }

    /// Stop the built-in viewer and detach from the remote session.
    pub fn stop(&self) {
        let running = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            match std::mem::replace(&mut *guard, ViewerState::Stopped) {
                ViewerState::Running { task, cmd_tx } => Some((task, cmd_tx)),
                ViewerState::Stopped => None,
            }
        };
        if let Some((task, cmd_tx)) = running {
            let _ = cmd_tx.try_send(ViewerCommand::Quit);
            let abort_handle = task.abort_handle();
            self.rt.spawn(async move {
                tokio::select! {
                    _ = task => {}
                    () = tokio::time::sleep(std::time::Duration::from_secs(2)) => {
                        abort_handle.abort();
                    }
                }
            });
        }
    }
}

impl Drop for ScreenshareViewer {
    fn drop(&mut self) {
        self.stop();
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
    identity: Arc<IdentityKeyPair>,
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
            identity: Arc::new(identity),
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
        req: &ScreenshareStartRequest,
    ) -> Result<Arc<ScreenshareBridge>, VpnError> {
        let (params, _) = build_start_params(req)?;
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
        let params = build_attach_params(req)?;
        self.open_bridge("screenshare.attach", params, &req.trust, None)
    }

    pub(crate) fn open_viewer(
        &self,
        req: &ScreenshareStartRequest,
        listener: Arc<dyn ScreenshareViewerListener>,
    ) -> Result<Arc<ScreenshareViewer>, VpnError> {
        let (params, dims) = build_start_params(req)?;
        self.start_embedded_viewer(
            "screenshare.start",
            params,
            &req.trust,
            Some(req.host.as_str()),
            dims,
            listener,
        )
    }

    pub(crate) fn attach_viewer(
        &self,
        req: &ScreenshareAttachRequest,
        listener: Arc<dyn ScreenshareViewerListener>,
    ) -> Result<Arc<ScreenshareViewer>, VpnError> {
        let params = build_attach_params(req)?;
        self.start_embedded_viewer(
            "screenshare.attach",
            params,
            &req.trust,
            None,
            FrameDimensions::DEFAULT_HD,
            listener,
        )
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

    pub(crate) fn start_host(
        &self,
        config: &crate::screenshare_host::ScreenshareHostConfig,
        listener: Arc<dyn crate::screenshare_host::ScreenshareHostListener>,
    ) -> Result<Arc<crate::screenshare_host::ScreenshareHost>, VpnError> {
        crate::screenshare_host::start_android_host(
            &self.rt,
            self.mux.clone(),
            Arc::clone(&self.identity),
            self.suite,
            config,
            listener,
        )
    }

    pub(crate) fn file_drop_list(&self) -> Result<FileDropList, VpnError> {
        let reply = self
            .rt
            .block_on(list_file_drop_receivers(&self.mux))
            .map_err(|e| VpnError::Screenshare(e.to_string()))?;
        Ok(FileDropList {
            enabled: reply.enabled,
            receivers: reply
                .receivers
                .into_iter()
                .map(|r| FileDropReceiver {
                    name: r.name,
                    peer_id: r.peer_id,
                    owner: r.owner,
                    max_file_bytes: r.max_file_bytes,
                    active_transfers: r.active_transfers,
                })
                .collect(),
        })
    }

    pub(crate) fn file_drop_send(
        &self,
        target: &str,
        name: &str,
        source: FileTransferSource,
        trust: &ScreenshareTrust,
    ) -> Result<FileDropSendResult, VpnError> {
        let sanitized = SanitizedFileName::try_new(name)
            .map_err(|e| VpnError::Screenshare(format!("invalid file name: {e}")))?;
        let (trust_mode, seals, pinned_peer_id, tofu_decision) = parse_android_trust(trust)?;
        let policy = HostTrustPolicy::from_mode(
            trust_mode,
            &seals,
            TofuBackend::in_memory(pinned_peer_id, move |_, _| tofu_decision),
        );
        let report = self
            .rt
            .block_on(tokio::time::timeout(
                std::time::Duration::from_secs(300),
                send_files_e2e(
                    &self.mux,
                    SendFilesParams {
                        suite: self.suite,
                        sender_identity: &self.identity,
                        target,
                        trust: policy,
                        items: vec![FileDropOutboundItem {
                            name: sanitized,
                            source,
                        }],
                        progress_tx: None,
                    },
                ),
            ))
            .map_err(|_| VpnError::Screenshare("timed out sending file".to_owned()))?
            .map_err(|e| VpnError::Screenshare(e.to_string()))?;
        let peer_hex = report.receiver_peer_id.to_string();
        let trust_outcome = convert_trust_outcome(&report.trust_outcome, &peer_hex);
        Ok(FileDropSendResult {
            receiver_name: report.receiver_name,
            receiver_peer_id: peer_hex,
            trust_outcome,
            sent_files: report
                .sent_files
                .into_iter()
                .map(|(n, _)| n.to_string())
                .collect(),
        })
    }

    async fn open_verified_session(
        &self,
        method: &str,
        params: serde_json::Value,
        trust: &ScreenshareTrust,
        expected_host_name: Option<&str>,
    ) -> Result<VerifiedViewerSession, VpnError> {
        let (trust_mode, seals, pinned_peer_id, tofu_decision) = parse_android_trust(trust)?;
        let reply_val = mgmt_call(&self.mux, method, params)
            .await
            .map_err(|e| VpnError::Screenshare(e.to_string()))?;
        let start_reply: SessionStartReply =
            serde_json::from_value(reply_val).map_err(|e| VpnError::Screenshare(e.to_string()))?;

        let policy = HostTrustPolicy::from_mode(
            trust_mode,
            &seals,
            TofuBackend::in_memory(pinned_peer_id, move |_, _| tofu_decision),
        );
        tokio::time::timeout(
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
            VpnError::Screenshare("timed out establishing E2E screenshare session".to_owned())
        })?
        .map_err(|e| VpnError::Screenshare(e.to_string()))
    }

    fn open_bridge(
        &self,
        method: &str,
        params: serde_json::Value,
        trust: &ScreenshareTrust,
        expected_host_name: Option<&str>,
    ) -> Result<Arc<ScreenshareBridge>, VpnError> {
        self.rt.block_on(async {
            let verified = self
                .open_verified_session(method, params, trust, expected_host_name)
                .await?;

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

    fn start_embedded_viewer(
        &self,
        method: &str,
        params: serde_json::Value,
        trust: &ScreenshareTrust,
        expected_host_name: Option<&str>,
        dims: FrameDimensions,
        listener: Arc<dyn ScreenshareViewerListener>,
    ) -> Result<Arc<ScreenshareViewer>, VpnError> {
        self.rt.block_on(async {
            let verified = self
                .open_verified_session(method, params, trust, expected_host_name)
                .await?;

            let meta = verified.meta().clone();
            let handoff = verified.handoff().clone();
            let trust_outcome = verified.trust().clone();

            let mut viewer = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                EmbeddedRdpViewer::connect_session(
                    verified,
                    dims.width().max(320),
                    dims.height().max(240),
                ),
            )
            .await
            .map_err(|_| VpnError::Screenshare("timed out during IronRDP handshake".to_owned()))?
            .map_err(|e| VpnError::Screenshare(e.to_string()))?;

            let (width, height) = (viewer.frame().width, viewer.frame().height);
            let info = build_viewer_info(meta, handoff, &trust_outcome, width, height);

            let (cmd_tx, cmd_rx) = mpsc::channel::<ViewerCommand>(256);
            let (ev_tx, mut ev_rx) = mpsc::channel::<ViewerEvent>(64);
            let close_reason: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
            let close_reason_for_loop = Arc::clone(&close_reason);

            let _forwarder = self.rt.spawn_blocking(move || {
                while let Some(ev) = ev_rx.blocking_recv() {
                    dispatch_viewer_event(&*listener, ev);
                }
                let reason = close_reason
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
                    .unwrap_or_else(|| "session ended".to_owned());
                listener.on_closed(reason);
            });

            let state = Arc::new(Mutex::new(ViewerState::Stopped));
            {
                let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
                let task_state = Arc::clone(&state);
                let task = tokio::spawn(async move {
                    let _drop_guard = ViewerStoppedGuard(task_state);
                    // Keep `ev_tx` alive until `close_reason_for_loop` is published so
                    // `_forwarder` always reads the real error reason before `on_closed`.
                    let res = viewer.run_event_loop(cmd_rx, ev_tx.clone()).await;
                    let _ = viewer.shutdown().await;
                    if let Err(err) = res {
                        *close_reason_for_loop
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner) = Some(err.to_string());
                    }
                    drop(ev_tx);
                });
                *guard = ViewerState::Running { task, cmd_tx };
            }

            Ok(Arc::new(ScreenshareViewer {
                info,
                rt: self.rt.clone(),
                state,
                next_transfer_id: AtomicU32::new(1),
            }))
        })
    }
}

fn dispatch_viewer_event(listener: &dyn ScreenshareViewerListener, ev: ViewerEvent) {
    match ev {
        ViewerEvent::Resize { width, height } => listener.on_resize(width, height),
        ViewerEvent::RgbaRect {
            x,
            y,
            width,
            height,
            rgba,
        } => listener.on_rgba_rect(x, y, width, height, rgba),
        ViewerEvent::H264Frame {
            width,
            height,
            nal_data,
        } => listener.on_h264_frame(width, height, nal_data),
        ViewerEvent::Audio(pkt) => listener.on_audio(
            pkt.codec.into(),
            pkt.sample_rate,
            pkt.channels,
            pkt.timestamp_ms,
            pkt.data,
        ),
        ViewerEvent::ClipboardText(text) => listener.on_clipboard_text(text),
        ViewerEvent::FileTransfer(ft) => {
            let mapped = match ft {
                FileTransferEvent::IncomingOffer {
                    transfer_id,
                    name,
                    size_bytes,
                } => ScreenshareFileTransferEvent::IncomingOffer {
                    transfer_id,
                    name: name.to_string(),
                    size_bytes,
                },
                FileTransferEvent::Progress {
                    transfer_id,
                    outbound,
                    transferred_bytes,
                    total_bytes,
                } => ScreenshareFileTransferEvent::Progress {
                    transfer_id,
                    outbound,
                    transferred_bytes,
                    total_bytes,
                },
                FileTransferEvent::Completed {
                    transfer_id,
                    outbound,
                    name,
                    size_bytes,
                    saved_path,
                    ..
                } => ScreenshareFileTransferEvent::Completed {
                    transfer_id,
                    outbound,
                    name: name.to_string(),
                    size_bytes,
                    saved_path: saved_path.map(|p| p.display().to_string()),
                },
                FileTransferEvent::Failed {
                    transfer_id,
                    outbound,
                    reason,
                } => ScreenshareFileTransferEvent::Failed {
                    transfer_id,
                    outbound,
                    reason,
                },
                _ => return,
            };
            listener.on_file_event(mapped);
        }
    }
}

fn build_start_params(
    req: &ScreenshareStartRequest,
) -> Result<(serde_json::Value, FrameDimensions), VpnError> {
    let mut params = serde_json::json!({
        "host": req.host,
        "profile": req.profile,
        "view_only": req.view_only.to_string(),
    });
    let dims = if let Some(geom) = &req.geometry {
        let parsed: FrameDimensions = geom
            .parse()
            .map_err(|e| VpnError::Screenshare(format!("invalid geometry: {e}")))?;
        params["geometry"] = serde_json::Value::String(parsed.to_string());
        parsed
    } else {
        FrameDimensions::DEFAULT_HD
    };
    if let Some(dpi) = req.dpi {
        params["dpi"] = serde_json::Value::String(dpi.to_string());
    }
    Ok((params, dims))
}

fn build_attach_params(req: &ScreenshareAttachRequest) -> Result<serde_json::Value, VpnError> {
    let session_id: ScreenshareSessionId = req
        .session_id
        .parse()
        .map_err(|e| VpnError::Screenshare(format!("invalid session_id: {e}")))?;
    let (takeover, shadow, view_only) = match req.mode {
        ScreenshareAttachMode::Reattach { view_only } => (false, false, view_only),
        ScreenshareAttachMode::Takeover { view_only } => (true, false, view_only),
        ScreenshareAttachMode::Shadow => (false, true, true),
    };
    Ok(serde_json::json!({
        "session_id": session_id.as_str(),
        "takeover": takeover.to_string(),
        "shadow": shadow.to_string(),
        "view_only": view_only.to_string(),
    }))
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

fn build_viewer_info(
    meta: SessionStartReply,
    handoff: pqpn_screenshare::E2eHandoff,
    trust_outcome: &TrustOutcome,
    width: u16,
    height: u16,
) -> ScreenshareViewerInfo {
    let host_name = meta
        .host_name
        .clone()
        .unwrap_or_else(|| meta.host_peer_id.clone());
    let trust_outcome = convert_trust_outcome(trust_outcome, &meta.host_peer_id);
    let rdp_transport = convert_rdp_transport(handoff.transport);

    ScreenshareViewerInfo {
        session_id: meta.session_id.into(),
        host_peer_id: meta.host_peer_id,
        host_name,
        profile: meta.profile,
        width,
        height,
        rdp_transport,
        view_only: handoff.caps.view_only,
        clipboard: handoff.caps.clipboard.into(),
        file_transfer: handoff.caps.file_transfer.into(),
        audio: handoff.caps.audio,
        trust_outcome,
    }
}

fn convert_trust_outcome(
    trust_outcome: &TrustOutcome,
    host_peer_id: &str,
) -> ScreenshareTrustOutcome {
    match trust_outcome {
        TrustOutcome::FleetSeal { seal_name } => ScreenshareTrustOutcome::FleetSeal {
            seal_name: seal_name.clone(),
        },
        TrustOutcome::PinnedNew => ScreenshareTrustOutcome::PinnedNew {
            host_peer_id: host_peer_id.to_owned(),
        },
        _ => ScreenshareTrustOutcome::Pinned,
    }
}

fn convert_rdp_transport(transport: RdpTransportMode) -> ScreenshareRdpTransport {
    match transport {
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
    let trust_outcome = convert_trust_outcome(trust_outcome, &meta.host_peer_id);
    let rdp_transport = convert_rdp_transport(handoff.transport);

    ScreenshareBridgeInfo {
        session_id: meta.session_id.into(),
        host_peer_id: meta.host_peer_id,
        host_name,
        profile: meta.profile,
        listen_addr: bound.to_string(),
        rdp_transport,
        view_only: handoff.caps.view_only,
        clipboard: handoff.caps.clipboard.into(),
        file_transfer: handoff.caps.file_transfer.into(),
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
        host_cfg.profiles.insert(
            "native".to_owned(),
            ProfileConfig {
                mode: ProfileMode::IronRdp,
                backend: DisplayBackend::IronRdp,
                persistent: false,
                capture: Some("test-pattern".to_owned()),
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
        let rejected = ctx.connect(&ScreenshareStartRequest {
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
        let bad_geom = ctx.connect(&ScreenshareStartRequest {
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
            .connect(&ScreenshareStartRequest {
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
    fn android_screenshare_embedded_viewer_renders_frames_and_stops() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct RecordingListener {
            rgba_rects: AtomicUsize,
            closed: AtomicBool,
        }
        impl ScreenshareViewerListener for RecordingListener {
            fn on_resize(&self, _width: u16, _height: u16) {}
            fn on_rgba_rect(&self, _x: u16, _y: u16, _w: u16, _h: u16, rgba: Vec<u8>) {
                if !rgba.is_empty() {
                    self.rgba_rects.fetch_add(1, Ordering::Relaxed);
                }
            }
            fn on_h264_frame(&self, _w: u16, _h: u16, _nal: Vec<u8>) {}
            fn on_audio(
                &self,
                _c: ScreenshareAudioCodec,
                _sr: u32,
                _ch: u16,
                _ts: u32,
                _d: Vec<u8>,
            ) {
            }
            fn on_clipboard_text(&self, _text: String) {}
            fn on_file_event(&self, _event: ScreenshareFileTransferEvent) {}
            fn on_closed(&self, _reason: String) {
                self.closed.store(true, Ordering::Relaxed);
            }
        }

        let fx = TestFixture::start();
        let ctx = fx.engine.screenshare();
        for _ in 0..50 {
            if !ctx.list().unwrap().hosts.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let listener = Arc::new(RecordingListener {
            rgba_rects: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
        });
        let viewer = ctx
            .open_viewer(
                &ScreenshareStartRequest {
                    host: "client2-gnome".to_owned(),
                    profile: "native".to_owned(),
                    geometry: Some("640x360".to_owned()),
                    dpi: None,
                    view_only: false,
                    trust: ScreenshareTrust::KuipaSeal {
                        fleet_seals: vec![ScreenshareFleetSeal {
                            name: "corp-hosts".to_owned(),
                            seal_id: format_seal_id(&fx.seal_id),
                            pubkey_or_peer_id: fx.fleet_peer.to_string(),
                        }],
                    },
                },
                listener.clone(),
            )
            .unwrap();

        let info = viewer.info();
        assert_eq!(info.width, 640);
        assert_eq!(info.height, 360);
        assert_eq!(info.rdp_transport, ScreenshareRdpTransport::PlainInE2e);
        assert!(viewer.is_running());

        for _ in 0..100 {
            if listener.rgba_rects.load(Ordering::Relaxed) > 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(listener.rgba_rects.load(Ordering::Relaxed) > 0);

        viewer.send_mouse_move(100, 100);
        viewer.send_mouse_button(ScreenshareMouseButton::Left, true);
        viewer.send_mouse_button(ScreenshareMouseButton::Left, false);
        viewer.stop();
        assert!(!viewer.is_running());

        for _ in 0..50 {
            if listener.closed.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(listener.closed.load(Ordering::Relaxed));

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
