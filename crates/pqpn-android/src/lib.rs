//! Android VPN engine for PQPN.
//!
//! `UniFFI` generates the Kotlin side. A `VpnService` drives the [`Vpn`]
//! object in three calls from a background thread (they block):
//!
//! First launch: [`new_identity`] (store it wrapped by the Keystore), then
//! [`Vpn::join`] with the scanned invite, which returns the [`Profile`] to
//! keep and connect with, and whether an administrator must approve it first.
//!
//! 1. [`Vpn::connect`]: handshake with the gateway, returns the [`RouteInfo`]
//!    to build the `VpnService.Builder` from;
//! 2. [`Vpn::run`]: hand over the fd from `Builder.establish()`;
//! 3. [`Vpn::stop`].
//!
//! The Kotlin [`Host`] implementation must call `VpnService.protect(fd)` in
//! [`Host::protect`], otherwise the tunnel's own socket would loop into the
//! VPN.

mod engine;
mod screenshare;
mod screenshare_host;

pub use screenshare::{
    FileDropList, FileDropReceiver, FileDropSendResult, ScreenshareAttachMode,
    ScreenshareAttachRequest, ScreenshareAudioCodec, ScreenshareBridge, ScreenshareBridgeInfo,
    ScreenshareClipboardPolicy, ScreenshareFileTransferEvent, ScreenshareFileTransferPolicy,
    ScreenshareFleetSeal, ScreenshareHostInfo, ScreenshareList, ScreenshareMouseButton,
    ScreenshareProfileInfo, ScreenshareRdpTransport, ScreenshareSessionInfo,
    ScreenshareStartRequest, ScreenshareTofuPolicy, ScreenshareTrust, ScreenshareTrustOutcome,
    ScreenshareViewer, ScreenshareViewerInfo, ScreenshareViewerListener,
};
pub use screenshare_host::{
    ScreenshareHost, ScreenshareHostAccess, ScreenshareHostConfig, ScreenshareHostInputEvent,
    ScreenshareHostListener,
};

use std::fmt;
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;

use engine::{Connected, Engine, Idle, Running};

uniffi::setup_scaffolding!();

/// Callbacks into the app.
#[uniffi::export(with_foreign)]
pub trait Host: Send + Sync {
    /// Exclude `fd` from the VPN (`VpnService.protect`). Returning `false`
    /// aborts the connection attempt.
    fn protect(&self, fd: i32) -> bool;

    /// The session changed state without the app asking for it.
    fn on_state(&self, state: State, detail: String);
}

/// Asynchronous state change reported through [`Host::on_state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum State {
    /// The tunnel is gone; the app should reconnect or stop.
    Disconnected,
}

/// One gateway to try.
#[derive(Debug, Clone, uniffi::Record)]
pub struct Gateway {
    /// `host:port`.
    pub addr: String,
    /// TLS server name.
    pub sni: String,
}

/// Everything needed to connect, usually derived from an invite.
#[derive(Clone, uniffi::Record)]
pub struct Profile {
    /// Gateways, tried in order.
    pub gateways: Vec<Gateway>,
    /// Hex `PeerId` of the gateway.
    pub server_peer_id: String,
    /// Cipher-suite wire id (1 = ML-KEM-768 / ML-DSA-65).
    pub suite: u8,
    /// PEM CA bundle for the gateway certificate; `None` uses system roots.
    pub ca_pem: Option<Vec<u8>>,
    /// Identity file bytes (`identity.json` or PKCS#8 PEM), unwrapped by the
    /// app from its Keystore only for this call.
    pub identity: Vec<u8>,
    /// DER ML-DSA client certificate chain, empty for bare-key identities.
    pub client_cert_chain: Vec<Vec<u8>>,
    /// Parallel data connections, at least 1.
    pub shards: u8,
    /// Seconds between keepalive probes; larger saves battery.
    pub probe_interval_secs: u32,
    /// Seconds of silence after which the tunnel is dropped; at least twice
    /// `probe_interval_secs`.
    pub dead_after_secs: u32,
    /// Default-route decision recorded at join time; `Some(false)` refuses a
    /// gateway that later pushes a default route. `None` imposes no limit.
    pub allow_default_route: Option<bool>,
}

impl fmt::Debug for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Profile")
            .field("gateways", &self.gateways)
            .field("identity", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// What [`Vpn::join`] achieved.
#[derive(Debug, Clone, uniffi::Record)]
pub struct Enrollment {
    /// To keep and connect with.
    pub profile: Profile,
    /// The gateway refuses this device until an administrator approves it.
    pub pending: bool,
}

/// A service that another device shares with this one.
///
/// The names come from other devices: show them as plain text.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SharedService {
    /// What its owner calls it.
    pub name: String,
    /// The owner's name, or the start of its peer ID if the gateway knows none.
    pub owner: String,
    /// `address:port` inside the VPN.
    pub host: String,
    /// Seconds until the share ends.
    pub expires_in_secs: u64,
}

/// A freshly generated device identity.
#[derive(Clone, uniffi::Record)]
pub struct NewIdentity {
    /// `identity.json` bytes: secret, keep only Keystore-wrapped.
    pub identity: Vec<u8>,
    /// Hex `PeerId` derived from it.
    pub peer_id: String,
}

impl fmt::Debug for NewIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewIdentity")
            .field("peer_id", &self.peer_id)
            .finish_non_exhaustive()
    }
}

/// Generate the device's post-quantum identity (blocks briefly).
///
/// # Errors
///
/// [`VpnError::Identity`] if key generation fails.
#[uniffi::export]
pub fn new_identity() -> Result<NewIdentity, VpnError> {
    engine::new_identity()
}

/// Public invitation details available before any enrollment or network access.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct InvitePreview {
    /// Gateway endpoint from the invitation.
    pub endpoint: String,
    /// Full gateway peer ID claimed by the invitation.
    pub gateway_peer_id: String,
}

/// Parse an invitation without generating an identity or contacting the gateway.
///
/// # Errors
///
/// [`VpnError::InvalidProfile`] if the invitation is malformed.
#[uniffi::export]
pub fn preview_invite(invite: &str) -> Result<InvitePreview, VpnError> {
    let invite: pqpn_client::Invite = invite
        .parse()
        .map_err(|e: pqpn_client::InviteError| VpnError::InvalidProfile(e.to_string()))?;
    Ok(InvitePreview {
        endpoint: invite.server().to_owned(),
        gateway_peer_id: invite.server_peer_id().to_string(),
    })
}

/// Routing scope a gateway proved and signed during an invitation, shown before enrollment.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct JoinScopeInfo {
    /// CIDRs the gateway pushes to every client.
    pub routes: Vec<String>,
    /// DNS resolvers the gateway pushes.
    pub dns_servers: Vec<String>,
    /// Whether the routes include a default route (all traffic).
    pub default_route: bool,
}

impl From<&pqpn_client::JoinScope> for JoinScopeInfo {
    fn from(s: &pqpn_client::JoinScope) -> Self {
        Self {
            routes: s.routes.iter().map(ToString::to_string).collect(),
            dns_servers: s.dns_servers.iter().map(ToString::to_string).collect(),
            default_route: s.has_default_route(),
        }
    }
}

/// Interface configuration pushed by the gateway.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RouteInfo {
    /// Virtual IPv4 address.
    pub assigned_ipv4: Option<String>,
    /// Virtual IPv6 address.
    pub assigned_ipv6: Option<String>,
    /// CIDRs to route into the tunnel.
    pub routes: Vec<String>,
    /// DNS resolvers.
    pub dns_servers: Vec<String>,
    /// Tunnel MTU.
    pub mtu: u32,
}

/// Packet counters since [`Vpn::run`], from the TUN fd's point of view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct Stats {
    /// Bytes written to the TUN fd (received from the gateway).
    pub rx_bytes: u64,
    /// Bytes read from the TUN fd (sent to the gateway).
    pub tx_bytes: u64,
    /// Packets received.
    pub rx_packets: u64,
    /// Packets sent.
    pub tx_packets: u64,
}

/// Failure reported to the app.
#[derive(Debug, uniffi::Error)]
#[uniffi(flat_error)]
pub enum VpnError {
    /// The profile is malformed.
    InvalidProfile(String),
    /// The stored identity could not be loaded.
    Identity(String),
    /// No gateway could be reached or authenticated.
    Connect(String),
    /// The TUN fd could not be used.
    Tun(String),
    /// The call does not fit the current lifecycle state.
    State(String),
    /// A `pqpn screenshare` operation or host identity trust check failed.
    Screenshare(String),
}

impl fmt::Display for VpnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProfile(m) => write!(f, "invalid profile: {m}"),
            Self::Identity(m) => write!(f, "identity: {m}"),
            Self::Connect(m) => write!(f, "connect: {m}"),
            Self::Tun(m) => write!(f, "tun: {m}"),
            Self::State(m) => write!(f, "{m}"),
            Self::Screenshare(m) => write!(f, "screenshare: {m}"),
        }
    }
}

impl std::error::Error for VpnError {}

/// The engine's runtime lifecycle, as seen across the FFI boundary where the
/// typestate must live in a value.
enum Slot {
    Idle,
    /// A blocking call owns the engine; `stop` ends up here only to flag it.
    Busy,
    Connected(Box<Engine<Connected>>),
    Running(Box<Engine<Running>>),
}

/// A VPN session.
#[derive(uniffi::Object)]
pub struct Vpn {
    host: Arc<dyn Host>,
    slot: Mutex<Slot>,
    /// Wakes the `connect` in flight; `stop` uses it.
    cancel: Mutex<Option<Arc<Notify>>>,
    /// Set by a `stop` that found a blocking call running; `run` honors it.
    stop_requested: AtomicBool,
}

impl Vpn {
    fn slot(&self) -> MutexGuard<'_, Slot> {
        self.slot.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ask the blocking call in flight to give up. Call with the slot seen
    /// `Busy` and still locked, so the call cannot finish unnoticed.
    fn interrupt(&self) {
        self.stop_requested.store(true, Ordering::SeqCst);
        if let Some(c) = &*self.cancel.lock().unwrap_or_else(PoisonError::into_inner) {
            c.notify_one();
        }
    }

    /// Take the slot, leaving `Busy` while a blocking call runs unlocked.
    fn take(&self, want: &str, ok: impl FnOnce(&Slot) -> bool) -> Result<Slot, VpnError> {
        let mut slot = self.slot();
        if !ok(&slot) {
            return Err(VpnError::State(format!("not {want}")));
        }
        Ok(std::mem::replace(&mut *slot, Slot::Busy))
    }

    fn running_screenshare(&self) -> Result<Arc<screenshare::ScreenshareContext>, VpnError> {
        match &*self.slot() {
            Slot::Running(e) => Ok(e.screenshare()),
            _ => Err(VpnError::State("not running".into())),
        }
    }
}

#[uniffi::export]
impl Vpn {
    /// A new, idle session reporting to `host`.
    #[uniffi::constructor]
    pub fn new(host: Arc<dyn Host>) -> Arc<Self> {
        Arc::new(Self {
            host,
            slot: Mutex::new(Slot::Idle),
            cancel: Mutex::new(None),
            stop_requested: AtomicBool::new(false),
        })
    }

    /// Redeem a `pqpn://join?...` invite (blocks, at most 30 s) so the
    /// gateway authorizes `identity`, now or once an administrator approves it,
    /// and return the [`Profile`] to [`Vpn::connect`] with. Works in any state; the request goes through
    /// [`Host::protect`] like the tunnel itself.
    ///
    /// # Errors
    ///
    /// [`VpnError::InvalidProfile`] for a malformed invite,
    /// [`VpnError::Identity`] for an unusable identity, [`VpnError::Connect`]
    /// if the gateway is unreachable or refuses the invite.
    pub fn join(
        &self,
        invite: &str,
        identity: Vec<u8>,
        approved: &JoinScopeInfo,
    ) -> Result<Enrollment, VpnError> {
        engine::join(&self.host, invite, identity, approved)
    }

    /// Ask the invite's gateway to prove its identity and state its routing
    /// scope, without sending the invite token (blocks, at most 30 s). Show
    /// the result, then pass what the user approved to [`Vpn::join`].
    ///
    /// # Errors
    ///
    /// [`VpnError::InvalidProfile`] for a malformed invite, [`VpnError::Connect`]
    /// if the gateway is unreachable or cannot prove the invited identity.
    pub fn join_scope(&self, invite: &str) -> Result<JoinScopeInfo, VpnError> {
        engine::join_scope(&self.host, invite)
    }

    /// Connect to the gateway (blocks, at most 30 s) and return the interface
    /// configuration. Only valid when idle.
    ///
    /// # Errors
    ///
    /// [`VpnError::State`] unless idle, otherwise as the engine's connect.
    pub fn connect(&self, profile: Profile) -> Result<RouteInfo, VpnError> {
        self.take("idle", |s| matches!(s, Slot::Idle))?;
        self.stop_requested.store(false, Ordering::SeqCst);
        // A fresh notifier per call: a `stop` that lands before the engine
        // starts waiting leaves a permit, so it still cancels this connect.
        let cancel = Arc::new(Notify::new());
        *self.cancel.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&cancel));
        let result = Engine::<Idle>::new(Arc::clone(&self.host))
            .map_err(|e| VpnError::Connect(e.to_string()))
            .and_then(|e| e.connect(profile, &cancel));
        *self.cancel.lock().unwrap_or_else(PoisonError::into_inner) = None;
        let mut slot = self.slot();
        match result {
            Ok(engine) => {
                let route = engine.route();
                *slot = Slot::Connected(Box::new(engine));
                Ok(route)
            }
            Err(e) => {
                *slot = Slot::Idle;
                Err(e)
            }
        }
    }

    /// Start forwarding packets over `tun_fd`, the fd from
    /// `VpnService.Builder.establish()`. Ownership of the fd moves here (pass
    /// `ParcelFileDescriptor.detachFd()`, or a `dup` to keep the interface
    /// across reconnects). Only valid after [`Vpn::connect`]; on failure the
    /// fd is closed and the session is idle again.
    ///
    /// # Errors
    ///
    /// [`VpnError::State`] unless connected; [`VpnError::Tun`] if the fd is
    /// negative or cannot be used.
    pub fn run(&self, tun_fd: i32) -> Result<(), VpnError> {
        if tun_fd < 0 {
            return Err(VpnError::Tun("negative fd".into()));
        }
        // SAFETY: the caller transfers ownership of an open fd (documented
        // contract of this call); nothing else closes it. Owned before the
        // state check so every error path closes it.
        #[allow(unsafe_code)]
        let tun = unsafe { OwnedFd::from_raw_fd(tun_fd) };
        let Slot::Connected(engine) =
            self.take("connected", |s| matches!(s, Slot::Connected(_)))?
        else {
            unreachable!("take checked the variant")
        };
        let stopped = || VpnError::State("stopped".into());
        if self.stop_requested.load(Ordering::SeqCst) {
            *self.slot() = Slot::Idle;
            return Err(stopped());
        }
        let result = engine.run(tun);
        // A stop that arrived while `run` was blocking found the slot Busy.
        if self.stop_requested.swap(false, Ordering::SeqCst) {
            *self.slot() = Slot::Idle;
            if let Ok(engine) = result {
                engine.stop();
            }
            return Err(stopped());
        }
        let mut slot = self.slot();
        match result {
            Ok(engine) => {
                *slot = Slot::Running(Box::new(engine));
                Ok(())
            }
            Err(e) => {
                *slot = Slot::Idle;
                Err(e)
            }
        }
    }

    /// Counters, or `None` unless running.
    pub fn stats(&self) -> Option<Stats> {
        match &*self.slot() {
            Slot::Running(e) => Some(e.stats()),
            _ => None,
        }
    }

    /// Services shared with this device, as the gateway last told. `None` unless
    /// running, or if the gateway is too old to tell.
    pub fn shares(&self) -> Option<Vec<SharedService>> {
        match &*self.slot() {
            Slot::Running(e) => e.shares(),
            _ => None,
        }
    }

    /// List authorized screenshare hosts, profiles, and active/detached
    /// sessions over the running VPN tunnel.
    ///
    /// # Errors
    ///
    /// [`VpnError::State`] unless running; [`VpnError::Screenshare`] if the
    /// gateway rejects or fails the RPC.
    pub fn screenshare_list(&self) -> Result<ScreenshareList, VpnError> {
        self.running_screenshare()?.list()
    }

    /// Start a new screenshare session on a remote host, complete the mandatory
    /// nested E2E `pqpn/v1` handshake and host-trust check, and bind a local
    /// `127.0.0.1:<port>` loopback bridge for an Android RDP viewer.
    ///
    /// # Errors
    ///
    /// [`VpnError::State`] unless running; [`VpnError::Screenshare`] if policy,
    /// E2E handshake, host trust verification, or local bind fails.
    pub fn screenshare_connect(
        &self,
        request: &ScreenshareStartRequest,
    ) -> Result<Arc<ScreenshareBridge>, VpnError> {
        self.running_screenshare()?.connect(request)
    }

    /// Reattach to an existing screenshare session (with optional owner
    /// takeover) and bind a local `127.0.0.1:<port>` E2E loopback bridge.
    ///
    /// # Errors
    ///
    /// [`VpnError::State`] unless running; [`VpnError::Screenshare`] if attach,
    /// E2E handshake, host trust verification, or local bind fails.
    pub fn screenshare_attach(
        &self,
        request: &ScreenshareAttachRequest,
    ) -> Result<Arc<ScreenshareBridge>, VpnError> {
        self.running_screenshare()?.attach(request)
    }

    /// Start a new screenshare session and run the built-in Rust `IronRDP`
    /// viewer directly over the nested E2E `pqpn/v1` tunnel (zero loopback TCP
    /// port), streaming decoded frames and audio to `listener`.
    ///
    /// # Errors
    ///
    /// [`VpnError::State`] unless running; [`VpnError::Screenshare`] if policy,
    /// E2E handshake, host trust verification, or `IronRDP` handshake fails.
    pub fn screenshare_open_viewer(
        &self,
        request: &ScreenshareStartRequest,
        listener: Arc<dyn ScreenshareViewerListener>,
    ) -> Result<Arc<ScreenshareViewer>, VpnError> {
        self.running_screenshare()?.open_viewer(request, listener)
    }

    /// Attach to an existing screenshare session with the built-in Rust
    /// `IronRDP` viewer directly over the nested E2E `pqpn/v1` tunnel.
    ///
    /// # Errors
    ///
    /// [`VpnError::State`] unless running; [`VpnError::Screenshare`] if attach,
    /// E2E handshake, host trust verification, or `IronRDP` handshake fails.
    pub fn screenshare_attach_viewer(
        &self,
        request: &ScreenshareAttachRequest,
        listener: Arc<dyn ScreenshareViewerListener>,
    ) -> Result<Arc<ScreenshareViewer>, VpnError> {
        self.running_screenshare()?.attach_viewer(request, listener)
    }

    /// Stop a screenshare session on the gateway and host.
    ///
    /// # Errors
    ///
    /// [`VpnError::State`] unless running; [`VpnError::Screenshare`] if the
    /// gateway rejects or fails the RPC.
    pub fn screenshare_stop(&self, session_id: &str) -> Result<(), VpnError> {
        self.running_screenshare()?.stop_session(session_id)
    }

    /// Register this Android device as a `pqpn screenshare host` over the active
    /// VPN tunnel, streaming screen frames and audio to verified viewers and
    /// delivering optional remote input to `listener`.
    ///
    /// # Errors
    ///
    /// [`VpnError::State`] unless running; [`VpnError::Screenshare`] if config
    /// validation or gateway host registration fails.
    pub fn screenshare_start_host(
        &self,
        config: &ScreenshareHostConfig,
        listener: Arc<dyn ScreenshareHostListener>,
    ) -> Result<Arc<ScreenshareHost>, VpnError> {
        self.running_screenshare()?.start_host(config, listener)
    }

    /// List online standalone file-drop receivers (`pqpn receive` peers)
    /// authorized for this device.
    ///
    /// # Errors
    ///
    /// [`VpnError::State`] unless running; [`VpnError::Screenshare`] if the
    /// management RPC fails.
    pub fn file_drop_list(&self) -> Result<FileDropList, VpnError> {
        self.running_screenshare()?.file_drop_list()
    }

    /// Send a local file at `path` (presented as `name`) end-to-end encrypted
    /// to `target` over standalone `pqpn send` / `pqpn-file-transfer/v1`.
    ///
    /// # Errors
    ///
    /// [`VpnError::State`] unless running; [`VpnError::Screenshare`] if
    /// authorization, E2E trust verification, or transfer fails.
    pub fn file_drop_send_path(
        &self,
        target: &str,
        name: &str,
        path: String,
        trust: &ScreenshareTrust,
    ) -> Result<FileDropSendResult, VpnError> {
        self.running_screenshare()?.file_drop_send(
            target,
            name,
            pqpn_screenshare::FileTransferSource::Path(std::path::PathBuf::from(path)),
            trust,
        )
    }

    /// Send in-memory bytes as `name` end-to-end encrypted to `target`.
    ///
    /// # Errors
    ///
    /// [`VpnError::State`] unless running; [`VpnError::Screenshare`] if
    /// authorization, E2E trust verification, or transfer fails.
    pub fn file_drop_send_bytes(
        &self,
        target: &str,
        name: &str,
        data: Vec<u8>,
        trust: &ScreenshareTrust,
    ) -> Result<FileDropSendResult, VpnError> {
        self.running_screenshare()?.file_drop_send(
            target,
            name,
            pqpn_screenshare::FileTransferSource::Bytes(data),
            trust,
        )
    }

    /// Interrupt a blocking call in flight (a `connect` returns promptly with
    /// [`VpnError::Connect`], a `run` ends as [`VpnError::State`]) and do
    /// nothing otherwise. Never blocks, so it suits the main thread.
    pub fn cancel(&self) {
        let slot = self.slot();
        if matches!(*slot, Slot::Busy) {
            self.interrupt();
        }
    }

    /// Tear the session down and return to idle. Safe in any state, from any
    /// thread; a blocking call in flight is interrupted as by [`Vpn::cancel`].
    /// Stopping a running session waits up to a second for its tasks.
    pub fn stop(&self) {
        let old = {
            let mut slot = self.slot();
            if matches!(*slot, Slot::Busy) {
                self.interrupt();
                return;
            }
            std::mem::replace(&mut *slot, Slot::Idle)
        };
        if let Slot::Running(e) = old {
            e.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::fd::IntoRawFd;

    use super::*;

    struct NoHost;
    impl Host for NoHost {
        fn protect(&self, _: i32) -> bool {
            true
        }
        fn on_state(&self, _: State, _: String) {}
    }

    #[test]
    fn invite_preview_returns_full_public_details_and_rejects_bad_invites() {
        let peer = "cd".repeat(32);
        let uri = format!("pqpn://join?server=[::1]:8444&peer={peer}&token=Secret123");
        let preview = preview_invite(&uri).unwrap();
        assert_eq!(preview.endpoint, "[::1]:8444");
        assert_eq!(preview.gateway_peer_id, peer);
        assert!(matches!(
            preview_invite("pqpn://join?server=bad"),
            Err(VpnError::InvalidProfile(_))
        ));
    }

    #[test]
    fn run_closes_the_fd_when_not_connected() {
        let (reader, mut writer) = std::io::pipe().unwrap();
        let err = Vpn::new(Arc::new(NoHost))
            .run(reader.into_raw_fd())
            .unwrap_err();
        assert!(matches!(err, VpnError::State(_)));
        // The read end is gone, so writing fails instead of buffering.
        assert!(writer.write_all(b"x").is_err());
    }
}
