//! Screenshare host agent (`pqpn screenshare host`).
//!
//! Connects outbound over a [`TunnelMux`] to the gateway's
//! `@pqpn-screenshare-host` control channel, enforces its own local host
//! policy (defense in depth), manages display backends (rootless Podman
//! sandboxes, local/console bridges, or native in-process `IronRDP`),
//! completes mandatory nested E2E `pqpn/v1` handshakes directly with viewers,
//! and signs optional shared `kuipa` fleet seal attestations bound to the
//! inner handshake hash `h2`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use pqpn_crypto::{IdentityKeyPair, KemKeyPair, PeerId};
use pqpn_proto::PeerAuthorizer;
use pqpn_transport::{
    ClipboardPolicy, FileTransferPolicy, SCREENSHARE_HOST_TARGET, SCREENSHARE_SPLICE_PREFIX,
    ScreenshareCaps, TunnelMux,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::attest::sign_fleet_attestation;
use crate::backend::{BackendTarget, ProfileConfig, RunningBackend, connect_external_endpoint};
use crate::desktop_bridge::{
    AudioCapture, DesktopBridgeConfig, DesktopBridgeFactory, DesktopBridgeSessionInfo,
    start_desktop_bridge,
};
use crate::e2e::{E2eChannel, E2eHandoff, Ready};
use crate::error::{Error, Result};
use crate::types::{
    DisplayBackend, E2eSessionBinding, FrameDimensions, PodmanConnection, ProfileMode,
    ScreenshareSessionId, SealId,
};

/// Configuration file (`host.toml`) for `pqpn screenshare host`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HostConfig {
    /// Maximum concurrent sessions hosted by this agent.
    pub max_sessions: usize,
    /// Default idle timeout for detached persistent sessions (seconds).
    pub default_idle_timeout_secs: u64,
    /// Only accept viewers matching `allow_peers` / `allow_principals`
    /// (when both are empty and `allow_any_gateway_viewer` is false, fail closed).
    pub allow_peers: Vec<PeerId>,
    /// Allowed viewer Kerberos principals reported by the gateway.
    pub allow_principals: Vec<String>,
    /// Trust the gateway's `[access.screenshare]` admission without a local
    /// per-viewer allowlist (useful for gateway-hosted container sandboxes).
    pub allow_any_gateway_viewer: bool,
    /// Maximum concurrent read-only shadow viewers per active session
    /// (`0` disables shadowing on this host, fail-closed).
    pub max_shadow_viewers: usize,
    /// Optional local capability ceiling (intersected with gateway policy).
    pub view_only: bool,
    /// Local clipboard policy ceiling (`disabled`, `to-host`, `from-host`, `bidirectional`).
    #[serde(with = "crate::types::serde_clipboard_policy")]
    pub clipboard: ClipboardPolicy,
    /// Local file transfer policy ceiling (`disabled`, `to-host`, `from-host`, `bidirectional`).
    #[serde(with = "crate::types::serde_file_transfer_policy")]
    pub file_transfer: FileTransferPolicy,
    /// Optional maximum single-file transfer size in bytes (default 256 MiB).
    pub max_file_bytes: Option<u64>,
    /// Default directory where incoming/outgoing host file transfers are staged.
    pub transfer_dir: Option<PathBuf>,
    /// Local audio permission.
    pub audio: bool,
    /// Local hard cap on session duration in seconds.
    pub max_session_secs: u64,
    /// Optional path to ML-DSA fleet attestation key (`identity.json`) unlocked
    /// from the shared `kuipa` host seal.
    pub fleet_attest_key: Option<PathBuf>,
    /// Optional 16-byte `kuipa` [`SealId`] corresponding to `fleet_attest_key`.
    pub fleet_seal_id: Option<SealId>,
    /// Directory where per-session private `0700` IPC/TLS folders are created.
    pub runtime_dir: Option<PathBuf>,
    /// Default `podman --connection` / `podman machine` VM name (or `"auto"`)
    /// inherited by `mode = "container"` profiles that do not set one.
    pub podman_connection: Option<PodmanConnection>,
    /// Named profiles advertised to the gateway (`[profiles.<name>]`).
    pub profiles: BTreeMap<String, ProfileConfig>,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            max_sessions: 4,
            default_idle_timeout_secs: pqpn_transport::DEFAULT_IDLE_TIMEOUT_SECS,
            allow_peers: Vec::new(),
            allow_principals: Vec::new(),
            allow_any_gateway_viewer: false,
            max_shadow_viewers: 0,
            view_only: false,
            clipboard: ClipboardPolicy::Disabled,
            file_transfer: FileTransferPolicy::Disabled,
            max_file_bytes: None,
            transfer_dir: None,
            audio: false,
            max_session_secs: pqpn_transport::DEFAULT_MAX_SESSION_SECS,
            fleet_attest_key: None,
            fleet_seal_id: None,
            runtime_dir: None,
            podman_connection: None,
            profiles: BTreeMap::new(),
        }
    }
}

impl HostConfig {
    /// Local host capability ceiling.
    #[must_use]
    pub const fn local_caps(&self) -> ScreenshareCaps {
        ScreenshareCaps {
            view_only: self.view_only,
            clipboard: self.clipboard,
            audio: self.audio,
            file_transfer: self.file_transfer,
            max_session_secs: self.max_session_secs,
        }
    }

    /// Validate and return the paired `(fleet_attest_key, fleet_seal_id)` if
    /// fleet attestation is configured.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] if only one of `fleet_attest_key` or
    /// `fleet_seal_id` is configured.
    pub fn fleet_attest_config(&self) -> Result<Option<(&Path, SealId)>> {
        match (self.fleet_attest_key.as_deref(), self.fleet_seal_id) {
            (Some(key), Some(seal_id)) => Ok(Some((key, seal_id))),
            (Some(_), None) => Err(Error::Protocol(
                "fleet_attest_key is set, but fleet_seal_id is missing (pass --fleet-seal-id)"
                    .to_owned(),
            )),
            (None, Some(_)) => Err(Error::Protocol(
                "fleet_seal_id is set, but fleet_attest_key is missing (pass --fleet-attest-key)"
                    .to_owned(),
            )),
            (None, None) => Ok(None),
        }
    }

    /// Check whether `viewer_peer_id` / `viewer_principals` satisfy local host policy.
    #[must_use]
    pub fn allows_viewer(&self, viewer_peer_id: PeerId, viewer_principals: &[String]) -> bool {
        if self.allow_any_gateway_viewer {
            return true;
        }
        if self.allow_peers.contains(&viewer_peer_id) {
            return true;
        }
        self.allow_principals
            .iter()
            .any(|ap| viewer_principals.iter().any(|vp| vp == ap))
    }
}

/// Optional shared `kuipa` fleet seal attestation credentials loaded in RAM.
pub struct FleetAttestSigner {
    /// 16-byte `kuipa` [`SealId`].
    pub seal_id: SealId,
    /// Unlocked ML-DSA signing keypair.
    pub key: IdentityKeyPair,
}

impl std::fmt::Debug for FleetAttestSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FleetAttestSigner")
            .field("seal_id", &self.seal_id)
            .field("peer_id", &self.key.peer_id())
            .finish_non_exhaustive()
    }
}

/// RAII lease accounting for one active read-only shadow viewer on a session.
///
/// Always decrements the session's active shadow counter on drop, even if the
/// splice task fails, exits early, or is aborted.
struct ShadowLease {
    counter: Arc<AtomicUsize>,
}

impl ShadowLease {
    fn try_acquire(counter: &Arc<AtomicUsize>, max_shadows: usize) -> Option<Self> {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= max_shadows {
                return None;
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Some(Self {
                        counter: Arc::clone(counter),
                    });
                }
                Err(next) => cur = next,
            }
        }
    }
}

impl Drop for ShadowLease {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// RAII reservation for an in-flight `session.create` slot.
///
/// Automatically removes `SessionEntry::Starting` from [`SessionTable`] on
/// drop if the task exits, errors, or is aborted before calling [`Self::commit`].
struct PendingSessionGuard {
    table: Arc<Mutex<SessionTable>>,
    session_id: ScreenshareSessionId,
    armed: bool,
}

impl PendingSessionGuard {
    fn reserve(
        table: &Arc<Mutex<SessionTable>>,
        session_id: ScreenshareSessionId,
        max_sessions: usize,
    ) -> std::result::Result<Self, &'static str> {
        let mut tbl = table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if tbl.entries.contains_key(&session_id) {
            return Err("duplicate session_id");
        }
        if tbl.entries.len() >= max_sessions.max(1) {
            return Err("local host max_sessions limit reached");
        }
        tbl.entries
            .insert(session_id.clone(), SessionEntry::Starting);
        Ok(Self {
            table: Arc::clone(table),
            session_id,
            armed: true,
        })
    }

    /// Atomically replace the `Starting` reservation with `live`.
    ///
    /// Returns `Ok(())` if the reservation was still present (not cancelled by
    /// `session.terminate`), or `Err(live)` so the caller can stop `live.backend`.
    fn commit(mut self, live: Box<LiveSession>) -> std::result::Result<(), Box<LiveSession>> {
        let mut tbl = self
            .table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.armed = false;
        if matches!(
            tbl.entries.get(&self.session_id),
            Some(SessionEntry::Starting)
        ) {
            tbl.entries
                .insert(self.session_id.clone(), SessionEntry::Live(live));
            Ok(())
        } else {
            Err(live)
        }
    }
}

impl Drop for PendingSessionGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut tbl = self
            .table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(
            tbl.entries.get(&self.session_id),
            Some(SessionEntry::Starting)
        ) {
            tbl.entries.remove(&self.session_id);
        }
    }
}

struct LiveSession {
    viewer_peer_id: PeerId,
    profile_name: String,
    profile_cfg: ProfileConfig,
    backend_kind: DisplayBackend,
    persistent: bool,
    caps: ScreenshareCaps,
    backend: RunningBackend,
    active_shadows: Arc<AtomicUsize>,
    splice_handles: Vec<tokio::task::JoinHandle<()>>,
}

impl LiveSession {
    fn abort_splices(&mut self) {
        for handle in self.splice_handles.drain(..) {
            handle.abort();
        }
    }
}

enum SessionEntry {
    Starting,
    Live(Box<LiveSession>),
}

#[derive(Default)]
struct SessionTable {
    entries: HashMap<ScreenshareSessionId, SessionEntry>,
}

/// Exact-peer authorizer passed into the nested inner E2E `pqpn/v1` handshake.
struct ExactViewer(PeerId);

impl PeerAuthorizer for ExactViewer {
    fn is_authorized(&self, peer_id: PeerId) -> bool {
        peer_id == self.0
    }
}

/// Maximum gateway JSON control line size on `@pqpn-screenshare-host` (128 KiB).
const MAX_GATEWAY_CTRL_LINE: usize = 128 * 1024;

/// Optional platform-native consent hook for [`HostAgent`] (replaces the
/// desktop `zenity`/`kdialog`/`osascript` prompt on embedded hosts such as
/// Android).
pub trait HostConsentHook: Send + Sync {
    /// Confirm whether `viewer_peer_id` (with optional `viewer_label`) is
    /// allowed to attach to `session_id`. Return `Ok(())` to allow or an error
    /// to deny fail-closed.
    fn confirm(
        &self,
        session_id: &ScreenshareSessionId,
        viewer_label: Option<&str>,
        viewer_peer_id: PeerId,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send>>;
}

/// Runtime screenshare host agent serving requests over an active [`TunnelMux`].
pub struct HostAgent {
    config: HostConfig,
    host_identity: Arc<IdentityKeyPair>,
    host_kem: Arc<KemKeyPair>,
    fleet_signer: Option<Arc<FleetAttestSigner>>,
    desktop_bridge_factory: Option<Arc<dyn DesktopBridgeFactory>>,
    consent_hook: Option<Arc<dyn HostConsentHook>>,
    runtime_root: PathBuf,
    table: Arc<Mutex<SessionTable>>,
}

impl std::fmt::Debug for HostAgent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostAgent")
            .field("peer_id", &self.host_identity.peer_id())
            .field("runtime_root", &self.runtime_root)
            .field("profiles", &self.config.profiles.len())
            .field("has_fleet_signer", &self.fleet_signer.is_some())
            .finish_non_exhaustive()
    }
}

impl HostAgent {
    /// Create a new host agent using `host_identity`, an ephemeral or static
    /// ML-KEM keypair `host_kem` for nested E2E handshakes, and optional
    /// [`FleetAttestSigner`].
    ///
    /// # Errors
    ///
    /// Currently infallible once `config` is constructed; returns [`Result`]
    /// for forward compatibility with runtime path validation.
    pub fn new(
        config: HostConfig,
        host_identity: IdentityKeyPair,
        host_kem: KemKeyPair,
        fleet_signer: Option<FleetAttestSigner>,
    ) -> Result<Self> {
        Self::with_shared_identity(config, Arc::new(host_identity), host_kem, fleet_signer)
    }

    /// Create a new host agent sharing an existing `Arc<IdentityKeyPair>` so
    /// embedded callers (such as Android) do not duplicate secret key material.
    ///
    /// # Errors
    ///
    /// Currently infallible once `config` is constructed; returns [`Result`]
    /// for forward compatibility with runtime path validation.
    pub fn with_shared_identity(
        config: HostConfig,
        host_identity: Arc<IdentityKeyPair>,
        host_kem: KemKeyPair,
        fleet_signer: Option<FleetAttestSigner>,
    ) -> Result<Self> {
        let runtime_root = config.runtime_dir.clone().unwrap_or_else(|| {
            if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR") {
                PathBuf::from(xdg).join("pqpn-screenshare")
            } else if cfg!(target_os = "macos")
                && let Some(home) = std::env::var_os("HOME")
            {
                // `$HOME` is virtiofs-shared into `podman machine` VMs on macOS,
                // unlike `/var/folders/...` temp dirs.
                PathBuf::from(home).join(".cache/pqpn-screenshare")
            } else {
                std::env::temp_dir().join(format!("pqpn-screenshare-{}", std::process::id()))
            }
        });
        Ok(Self {
            config,
            host_identity,
            host_kem: Arc::new(host_kem),
            fleet_signer: fleet_signer.map(Arc::new),
            desktop_bridge_factory: None,
            consent_hook: None,
            runtime_root,
            table: Arc::new(Mutex::new(SessionTable::default())),
        })
    }

    /// Attach a custom [`DesktopBridgeFactory`] for live embedded `IronRDP`
    /// capture profiles (used by the Android host binding).
    #[must_use]
    pub fn with_desktop_bridge_factory(mut self, factory: Arc<dyn DesktopBridgeFactory>) -> Self {
        self.desktop_bridge_factory = Some(factory);
        self
    }

    /// Attach a custom [`HostConsentHook`] to confirm incoming viewers inside
    /// an embedding app instead of spawning desktop prompt binaries.
    #[must_use]
    pub fn with_consent_hook(mut self, hook: Arc<dyn HostConsentHook>) -> Self {
        self.consent_hook = Some(hook);
        self
    }

    async fn register_host(
        &self,
        mux: &TunnelMux,
        ctrl_sid: u32,
        ctrl_rx: &mut mpsc::Receiver<Vec<u8>>,
        buf: &mut Vec<u8>,
        stop: &mut (impl std::future::Future<Output = ()> + Unpin),
    ) -> Result<bool> {
        let reg_line = self.build_register_line();
        mux.send_tcp_data(ctrl_sid, reg_line.into_bytes()).await?;
        let Some(line) = read_ctrl_line(ctrl_rx, buf, stop).await? else {
            return Ok(false);
        };
        let val: serde_json::Value = serde_json::from_str(&line)?;
        if val.get("ok").and_then(serde_json::Value::as_bool) == Some(true) {
            tracing::info!(
                peer_id = %self.host_identity.peer_id(),
                profiles = self.config.profiles.len(),
                "registered as pqpn screenshare host"
            );
            return Ok(true);
        }
        let err = val
            .get("error")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("host registration rejected");
        Err(Error::Protocol(err.to_owned()))
    }

    /// Run the host control loop on `mux` until the gateway closes the stream
    /// or `stop` resolves.
    ///
    /// # Errors
    ///
    /// Returns an error if opening `@pqpn-screenshare-host` or registering fails.
    pub async fn run(
        self: Arc<Self>,
        mux: TunnelMux,
        stop: impl std::future::Future<Output = ()> + Unpin,
    ) -> Result<()> {
        self.run_with_registered(mux, stop, None).await
    }

    /// Like [`Self::run`], signalling `registered` once the gateway accepts
    /// host registration.
    ///
    /// # Errors
    ///
    /// Returns an error if opening `@pqpn-screenshare-host` or registering fails.
    pub async fn run_with_registered(
        self: Arc<Self>,
        mux: TunnelMux,
        mut stop: impl std::future::Future<Output = ()> + Unpin,
        registered: Option<tokio::sync::oneshot::Sender<()>>,
    ) -> Result<()> {
        let (ctrl_sid, mut ctrl_rx) = mux
            .open_tcp_stream_checked(SCREENSHARE_HOST_TARGET, Duration::from_secs(15))
            .await?;

        let mut buf: Vec<u8> = Vec::new();
        let reg_ok = match self
            .register_host(&mux, ctrl_sid, &mut ctrl_rx, &mut buf, &mut stop)
            .await
        {
            Ok(ok) => ok,
            Err(e) => {
                mux.close_tcp_stream(ctrl_sid).await;
                return Err(e);
            }
        };

        if reg_ok {
            if let Some(tx) = registered {
                let _ = tx.send(());
            }
            while let Ok(Some(line)) = read_ctrl_line(&mut ctrl_rx, &mut buf, &mut stop).await {
                self.handle_gateway_command(&mux, ctrl_sid, &line).await;
            }
        }

        // Tear down every active splice and running sandbox/backend cleanly on shutdown.
        let drained: Vec<Box<LiveSession>> = {
            let mut tbl = self
                .table
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            tbl.entries
                .drain()
                .filter_map(|(_, entry)| match entry {
                    SessionEntry::Starting => None,
                    SessionEntry::Live(s) => Some(s),
                })
                .collect()
        };
        for mut sess in drained {
            sess.abort_splices();
            sess.backend.stop().await;
        }
        mux.close_tcp_stream(ctrl_sid).await;
        Ok(())
    }

    fn build_register_line(&self) -> String {
        let mut backends_set = HashSet::new();
        let profiles: Vec<serde_json::Value> = self
            .config
            .profiles
            .iter()
            .map(|(name, p)| {
                backends_set.insert(p.backend.as_str());
                serde_json::json!({
                    "name": name,
                    "mode": p.mode.as_str(),
                    "backend": p.backend.as_str(),
                    "persistent": p.persistent,
                })
            })
            .collect();
        let mut backends: Vec<&str> = backends_set.into_iter().collect();
        if backends.is_empty() {
            backends.push(DisplayBackend::Rdp.as_str());
        }
        backends.sort_unstable();
        let req = serde_json::json!({
            "id": 1,
            "method": "host.register",
            "params": {
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "max_sessions": self.config.max_sessions,
                "backends": backends,
                "host_kem_pk": B64.encode(self.host_kem.public().as_bytes()),
                "profiles": profiles,
            }
        });
        format!("{req}\n")
    }

    async fn handle_gateway_command(self: &Arc<Self>, mux: &TunnelMux, ctrl_sid: u32, text: &str) {
        let msg = match parse_gateway_control_msg(text) {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(error = %e, "ignoring malformed gateway screenshare control message");
                return;
            }
        };
        match msg {
            GatewayControlMsg::SessionCreate { session_id, req } => {
                let agent = Arc::clone(self);
                let mux = mux.clone();
                tokio::spawn(async move {
                    agent
                        .handle_session_create(&mux, ctrl_sid, session_id, req)
                        .await;
                });
            }
            GatewayControlMsg::SessionCreateInvalid { session_id, error } => {
                send_session_failed(mux, ctrl_sid, &session_id, &error).await;
            }
            GatewayControlMsg::SessionAttach(att) => {
                let agent = Arc::clone(self);
                let mux = mux.clone();
                tokio::spawn(async move {
                    agent.handle_session_attach(&mux, ctrl_sid, att).await;
                });
            }
            GatewayControlMsg::SessionTerminate { session_id } => {
                let removed = {
                    let mut tbl = self
                        .table
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    match tbl.entries.remove(&session_id) {
                        Some(SessionEntry::Live(sess)) => Some(sess),
                        Some(SessionEntry::Starting) | None => None,
                    }
                };
                if let Some(mut sess) = removed {
                    sess.abort_splices();
                    sess.backend.stop().await;
                    tracing::info!(%session_id, "stopped screenshare session");
                }
            }
            GatewayControlMsg::Unknown(other) => {
                tracing::debug!(method = other, "ignoring unknown gateway control method");
            }
        }
    }

    fn authorize_create(
        &self,
        session_id: &ScreenshareSessionId,
        req: &CreateParams,
    ) -> std::result::Result<(&ProfileConfig, PendingSessionGuard), String> {
        if !self
            .config
            .allows_viewer(req.viewer_peer_id, &req.viewer_principals)
        {
            return Err("viewer denied by local host screenshare policy".to_owned());
        }
        let profile = self
            .config
            .profiles
            .get(&req.profile_name)
            .ok_or_else(|| format!("unknown profile `{}`", req.profile_name))?;
        let reservation =
            PendingSessionGuard::reserve(&self.table, session_id.clone(), self.config.max_sessions)
                .map_err(str::to_owned)?;
        Ok((profile, reservation))
    }

    async fn maybe_confirm_custom_consent(
        &self,
        session_id: &ScreenshareSessionId,
        viewer_label: Option<&str>,
        viewer_peer_id: PeerId,
        profile: &ProfileConfig,
    ) -> Result<bool> {
        if !profile_needs_consent(profile) {
            return Ok(false);
        }
        if let Some(hook) = &self.consent_hook {
            hook.confirm(session_id, viewer_label, viewer_peer_id)
                .await?;
            return Ok(true);
        }
        Ok(false)
    }

    async fn start_session_backend(
        &self,
        session_id: &ScreenshareSessionId,
        req: &CreateParams,
        profile: &ProfileConfig,
    ) -> std::result::Result<(ProfileConfig, RunningBackend), String> {
        let viewer_summary = format_viewer_summary(req.viewer_label.as_deref(), req.viewer_peer_id);
        let mut effective_profile = profile.clone();
        if effective_profile.podman_connection.is_none() {
            effective_profile
                .podman_connection
                .clone_from(&self.config.podman_connection);
        }
        let custom_confirmed = self
            .maybe_confirm_custom_consent(
                session_id,
                req.viewer_label.as_deref(),
                req.viewer_peer_id,
                &effective_profile,
            )
            .await
            .map_err(|e| format!("viewer denied by host user: {e}"))?;
        // Keep `effective_profile.console_prompt` intact for future shadow-attach
        // consent checks; suppress only the backend's duplicate prompt for this start.
        let mut backend_profile = effective_profile.clone();
        if custom_confirmed {
            backend_profile.console_prompt = Some(false);
        }
        let backend = RunningBackend::start(
            session_id,
            &backend_profile,
            req.geometry,
            &self.runtime_root,
            Some(&viewer_summary),
        )
        .await
        .map_err(|e| format!("backend start failed: {e}"))?;
        Ok((effective_profile, backend))
    }

    async fn handle_session_create(
        self: &Arc<Self>,
        mux: &TunnelMux,
        ctrl_sid: u32,
        session_id: ScreenshareSessionId,
        req: CreateParams,
    ) {
        let (profile, reservation) = match self.authorize_create(&session_id, &req) {
            Ok(pair) => pair,
            Err(msg) => {
                send_session_failed(mux, ctrl_sid, session_id.as_str(), &msg).await;
                return;
            }
        };

        let effective_caps = req
            .gw_caps
            .intersect(profile_caps(profile, self.config.local_caps()));
        let (effective_profile, backend) =
            match self.start_session_backend(&session_id, &req, profile).await {
                Ok(pair) => pair,
                Err(msg) => {
                    drop(reservation);
                    send_session_failed(mux, ctrl_sid, session_id.as_str(), &msg).await;
                    return;
                }
            };

        let job = SpliceJob {
            session_id: session_id.clone(),
            profile_name: req.profile_name.clone(),
            viewer_peer_id: req.viewer_peer_id,
            viewer_label: req.viewer_label,
            splice_token: req.splice_token,
            backend_kind: profile.backend,
            role: SpliceRole::Owner {
                persistent: profile.persistent,
            },
            caps: effective_caps,
            transfer_dir: effective_profile
                .transfer_dir
                .clone()
                .or_else(|| self.config.transfer_dir.clone()),
            max_file_bytes: clamp_max_file_bytes(
                effective_profile.max_file_bytes,
                self.config.max_file_bytes,
            ),
            target: backend.target().clone(),
        };
        let live = Box::new(LiveSession {
            viewer_peer_id: req.viewer_peer_id,
            profile_name: req.profile_name,
            profile_cfg: effective_profile,
            backend_kind: profile.backend,
            persistent: profile.persistent,
            caps: effective_caps,
            backend,
            active_shadows: Arc::new(AtomicUsize::new(0)),
            splice_handles: Vec::new(),
        });
        if let Err(cancelled) = reservation.commit(live) {
            cancelled.backend.stop().await;
            return;
        }

        if send_session_ready(
            mux,
            ctrl_sid,
            &session_id,
            job.backend_kind,
            profile.persistent,
        )
        .await
        .is_err()
        {
            self.cleanup_ephemeral_session(mux, ctrl_sid, &session_id)
                .await;
            return;
        }
        self.spawn_splice_handler(mux.clone(), ctrl_sid, job);
    }

    fn prepare_host_attach(
        &self,
        att: &AttachParams,
    ) -> std::result::Result<(ProfileConfig, bool, SpliceJob), String> {
        let tbl = self
            .table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(SessionEntry::Live(s)) = tbl.entries.get(&att.session_id) else {
            return Err("session not found on host".to_owned());
        };
        if !att.shadow && s.viewer_peer_id != att.viewer_peer_id {
            return Err("session not found on host".to_owned());
        }
        let (effective_caps, role) = if att.shadow {
            if !s.backend.target().supports_shadowing() {
                return Err(
                    "shadowing requires a plain-in-e2e IronRDP backend so view-only DLP can be enforced"
                        .to_owned(),
                );
            }
            let Some(lease) =
                ShadowLease::try_acquire(&s.active_shadows, self.config.max_shadow_viewers)
            else {
                return Err("local host max_shadow_viewers limit reached".to_owned());
            };
            let caps = ScreenshareCaps {
                view_only: true,
                clipboard: ClipboardPolicy::Disabled,
                audio: false,
                file_transfer: FileTransferPolicy::Disabled,
                max_session_secs: s.caps.max_session_secs,
            };
            (caps, SpliceRole::Shadow(lease))
        } else {
            (
                s.caps,
                SpliceRole::Owner {
                    persistent: s.persistent,
                },
            )
        };
        Ok((
            s.profile_cfg.clone(),
            s.persistent,
            SpliceJob {
                session_id: att.session_id.clone(),
                profile_name: s.profile_name.clone(),
                viewer_peer_id: att.viewer_peer_id,
                viewer_label: att.viewer_label.clone(),
                splice_token: att.splice_token.clone(),
                backend_kind: s.backend_kind,
                role,
                caps: effective_caps,
                transfer_dir: s
                    .profile_cfg
                    .transfer_dir
                    .clone()
                    .or_else(|| self.config.transfer_dir.clone()),
                max_file_bytes: clamp_max_file_bytes(
                    s.profile_cfg.max_file_bytes,
                    self.config.max_file_bytes,
                ),
                target: s.backend.target().clone(),
            },
        ))
    }

    async fn handle_session_attach(
        self: &Arc<Self>,
        mux: &TunnelMux,
        ctrl_sid: u32,
        att: AttachParams,
    ) {
        if att.shadow {
            if self.config.max_shadow_viewers == 0 {
                send_session_failed(
                    mux,
                    ctrl_sid,
                    att.session_id.as_str(),
                    "shadowing disabled by local host policy",
                )
                .await;
                return;
            }
            if !self
                .config
                .allows_viewer(att.viewer_peer_id, &att.viewer_principals)
            {
                send_session_failed(
                    mux,
                    ctrl_sid,
                    att.session_id.as_str(),
                    "shadow viewer denied by local host policy",
                )
                .await;
                return;
            }
        }

        let (profile_cfg, persistent, job) = match self.prepare_host_attach(&att) {
            Ok(triple) => triple,
            Err(msg) => {
                send_session_failed(mux, ctrl_sid, att.session_id.as_str(), &msg).await;
                return;
            }
        };

        if att.shadow && profile_needs_consent(&profile_cfg) {
            if let Some(hook) = &self.consent_hook {
                if let Err(e) = hook
                    .confirm(
                        &att.session_id,
                        att.viewer_label.as_deref(),
                        att.viewer_peer_id,
                    )
                    .await
                {
                    drop(job);
                    send_session_failed(
                        mux,
                        ctrl_sid,
                        att.session_id.as_str(),
                        &format!("shadow viewer denied by host user: {e}"),
                    )
                    .await;
                    return;
                }
            } else {
                let viewer_summary =
                    format_viewer_summary(att.viewer_label.as_deref(), att.viewer_peer_id);
                if let Err(e) = crate::backend::confirm_local_console_consent(
                    &profile_cfg,
                    Some(&viewer_summary),
                )
                .await
                {
                    // Dropping `job` automatically releases any held `ShadowLease`.
                    drop(job);
                    send_session_failed(mux, ctrl_sid, att.session_id.as_str(), &e.to_string())
                        .await;
                    return;
                }
            }
        }

        if send_session_ready(mux, ctrl_sid, &job.session_id, job.backend_kind, persistent)
            .await
            .is_err()
        {
            // Dropping `job` automatically releases any held `ShadowLease`.
            return;
        }
        self.spawn_splice_handler(mux.clone(), ctrl_sid, job);
    }

    fn spawn_splice_handler(self: &Arc<Self>, mux: TunnelMux, ctrl_sid: u32, job: SpliceJob) {
        let sid = job.session_id.clone();
        let agent = Arc::clone(self);
        let handle = tokio::spawn(agent.run_splice_session(mux, ctrl_sid, job));
        let mut tbl = self
            .table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(SessionEntry::Live(sess)) = tbl.entries.get_mut(&sid) {
            sess.splice_handles.retain(|h| !h.is_finished());
            sess.splice_handles.push(handle);
        } else {
            handle.abort();
        }
    }

    async fn run_splice_session(self: Arc<Self>, mux: TunnelMux, ctrl_sid: u32, job: SpliceJob) {
        self.run_splice_session_inner(&mux, &job).await;
        match job.role {
            SpliceRole::Shadow(_lease) => {
                // `_lease` drops here, decrementing `active_shadows` automatically.
            }
            SpliceRole::Owner { persistent: false } => {
                self.cleanup_ephemeral_session(&mux, ctrl_sid, &job.session_id)
                    .await;
            }
            SpliceRole::Owner { persistent: true } => {}
        }
    }

    async fn accept_verified_e2e(
        &self,
        mux: &TunnelMux,
        job: &SpliceJob,
    ) -> Option<E2eChannel<pqpn_proto::Server, Ready>> {
        let target = format!("{SCREENSHARE_SPLICE_PREFIX}{}", job.splice_token);
        let Ok((sp_sid, sp_rx)) = mux
            .open_tcp_stream_checked(&target, Duration::from_secs(30))
            .await
        else {
            tracing::warn!(session_id = %job.session_id, "failed to open host splice stream");
            return None;
        };
        let auth = ExactViewer(job.viewer_peer_id);
        let awaiting_handoff = match tokio::time::timeout(
            Duration::from_secs(30),
            E2eChannel::accept_host(
                mux.clone(),
                sp_sid,
                sp_rx,
                &self.host_identity,
                &self.host_kem,
                &auth,
            ),
        )
        .await
        {
            Ok(Ok(ch)) => ch,
            Ok(Err(e)) => {
                tracing::warn!(session_id = %job.session_id, error = %e, "inner E2E handshake failed on host");
                mux.close_tcp_stream(sp_sid).await;
                return None;
            }
            Err(_) => {
                tracing::warn!(session_id = %job.session_id, "inner E2E handshake timed out on host");
                mux.close_tcp_stream(sp_sid).await;
                return None;
            }
        };

        let gateway_peer_id = mux.peer_id();
        let handoff = match self.build_e2e_handoff(
            job,
            gateway_peer_id,
            awaiting_handoff.handshake_hash(),
        ) {
            Ok(h) => h,
            Err(e) => {
                tracing::error!(session_id = %job.session_id, error = %e, "failed to build E2E handoff");
                awaiting_handoff.close().await;
                return None;
            }
        };
        let expected_binding = handoff.binding.clone();
        let awaiting_confirm = match awaiting_handoff.send_handoff(&handoff).await {
            Ok(ch) => ch,
            Err(e) => {
                tracing::warn!(session_id = %job.session_id, error = %e, "failed to send E2E handoff");
                return None;
            }
        };
        let (ready, confirm) = match tokio::time::timeout(
            Duration::from_secs(120),
            awaiting_confirm.recv_viewer_confirm(),
        )
        .await
        {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => {
                tracing::warn!(session_id = %job.session_id, error = %e, "viewer closed or rejected E2E confirmation");
                return None;
            }
            Err(_) => {
                tracing::warn!(session_id = %job.session_id, "timed out waiting for viewer E2E confirmation");
                mux.close_tcp_stream(sp_sid).await;
                return None;
            }
        };
        if confirm.binding != expected_binding {
            tracing::warn!(
                session_id = %job.session_id,
                got_session = %confirm.binding.session_id,
                expected_profile = %job.profile_name,
                got_profile = %confirm.binding.profile,
                "E2E viewer session confirmation mismatch — aborting splice"
            );
            ready.close().await;
            return None;
        }
        Some(ready)
    }

    async fn run_splice_session_inner(&self, mux: &TunnelMux, job: &SpliceJob) {
        let Some(e2e) = self.accept_verified_e2e(mux, job).await else {
            return;
        };
        if job.caps.max_session_secs > 0 {
            let limit = Duration::from_secs(job.caps.max_session_secs);
            if tokio::time::timeout(
                limit,
                Box::pin(pump_splice_backend(
                    e2e,
                    job,
                    self.desktop_bridge_factory.as_deref(),
                )),
            )
            .await
            .is_err()
            {
                tracing::info!(
                    session_id = %job.session_id,
                    max_session_secs = job.caps.max_session_secs,
                    "screenshare session reached max_session_secs cap"
                );
            }
        } else {
            Box::pin(pump_splice_backend(
                e2e,
                job,
                self.desktop_bridge_factory.as_deref(),
            ))
            .await;
        }
    }

    fn build_e2e_handoff(
        &self,
        job: &SpliceJob,
        gateway_peer_id: PeerId,
        handshake_hash: &[u8],
    ) -> Result<E2eHandoff> {
        let binding =
            E2eSessionBinding::try_new(job.session_id.clone(), &job.profile_name, gateway_peer_id)?;
        let transport = job.target.to_rdp_transport();
        let fleet_attestation = self
            .fleet_signer
            .as_ref()
            .map(|signer| {
                sign_fleet_attestation(
                    &signer.key,
                    signer.seal_id,
                    self.host_identity.peer_id(),
                    handshake_hash,
                )
            })
            .transpose()?;
        Ok(E2eHandoff::new(
            binding,
            job.backend_kind,
            transport,
            job.caps,
            fleet_attestation,
        ))
    }

    async fn cleanup_ephemeral_session(
        &self,
        mux: &TunnelMux,
        ctrl_sid: u32,
        session_id: &ScreenshareSessionId,
    ) {
        let removed = {
            let mut tbl = self
                .table
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match tbl.entries.remove(session_id) {
                Some(SessionEntry::Live(sess)) => Some(sess),
                Some(SessionEntry::Starting) | None => None,
            }
        };
        if let Some(sess) = removed {
            tracing::info!(
                %session_id,
                profile = %sess.profile_name,
                "ephemeral screenshare session ended; tearing down backend"
            );
            sess.backend.stop().await;
        }
        let ended = format!(
            "{}\n",
            serde_json::json!({
                "method": "session.ended",
                "params": { "session_id": session_id.as_str(), "reason": "viewer_closed" }
            })
        );
        let _ = mux.send_tcp_data(ctrl_sid, ended.into_bytes()).await;
    }
}

async fn read_ctrl_line(
    ctrl_rx: &mut mpsc::Receiver<Vec<u8>>,
    buf: &mut Vec<u8>,
    stop: &mut (impl std::future::Future<Output = ()> + Unpin),
) -> Result<Option<String>> {
    loop {
        if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = buf.drain(..=nl).collect();
            let text = String::from_utf8_lossy(&line).trim().to_owned();
            if !text.is_empty() {
                return Ok(Some(text));
            }
            continue;
        }
        tokio::select! {
            () = &mut *stop => return Ok(None),
            chunk = ctrl_rx.recv() => {
                let Some(data) = chunk else { return Ok(None) };
                if buf.len().saturating_add(data.len()) > MAX_GATEWAY_CTRL_LINE {
                    tracing::warn!("gateway screenshare control line exceeded limit; closing host stream");
                    return Ok(None);
                }
                buf.extend_from_slice(&data);
            }
        }
    }
}

fn host_ft_config_for_job(job: &SpliceJob) -> Option<crate::ironrdp_host::HostFileTransferConfig> {
    if job.caps.file_transfer == FileTransferPolicy::Disabled {
        return None;
    }
    let mut limits = crate::file_transfer::TransferLimits::default();
    if let Some(max_bytes) = job.max_file_bytes {
        limits.max_file_bytes = max_bytes;
        limits.max_session_bytes = limits.max_session_bytes.max(max_bytes);
    }
    let transfer_dir = job
        .transfer_dir
        .clone()
        .unwrap_or_else(crate::ironrdp_host::default_host_transfer_dir);
    Some(crate::ironrdp_host::HostFileTransferConfig {
        transfer_dir,
        limits,
        cmd_rx: None,
        event_tx: None,
    })
}

async fn pump_embedded_ironrdp(
    e2e: E2eChannel<pqpn_proto::Server, Ready>,
    job: &SpliceJob,
    dimensions: FrameDimensions,
    capture: Option<&crate::desktop_bridge::DesktopCaptureTarget>,
    desktop_bridge_factory: Option<&dyn DesktopBridgeFactory>,
) {
    if let Some(target) = capture {
        let cfg = DesktopBridgeConfig {
            target: target.clone(),
            dimensions,
            audio: if job.caps.audio {
                AudioCapture::Enabled
            } else {
                AudioCapture::Disabled
            },
            clipboard: job.caps.clipboard,
        };
        let bridge_res = if let Some(factory) = desktop_bridge_factory {
            factory
                .start(
                    DesktopBridgeSessionInfo {
                        session_id: job.session_id.clone(),
                        viewer_label: job.viewer_label.clone(),
                        viewer_peer_id: job.viewer_peer_id,
                        view_only: job.caps.view_only,
                    },
                    cfg,
                )
                .await
        } else {
            start_desktop_bridge(cfg).await
        };
        match bridge_res {
            Ok(mut started) => {
                if started.streams.file_transfer.is_none() {
                    started.streams.file_transfer = host_ft_config_for_job(job);
                }
                let _ = crate::ironrdp_host::serve_ironrdp_live_session(
                    e2e.into_duplex(),
                    job.caps,
                    started.streams,
                    started.input_sink,
                )
                .await;
                started.bridge.stop().await;
            }
            Err(e) => {
                tracing::error!(
                    session_id = %job.session_id,
                    error = %e,
                    "live desktop bridge failed to start"
                );
            }
        }
        return;
    }
    let display = crate::ironrdp_host::TestPatternDisplay {
        width: dimensions.width(),
        height: dimensions.height(),
    };
    let (video_tx, video_rx) = mpsc::channel(4);
    let (_audio_tx, audio_rx) = mpsc::channel(4);
    let feeder = tokio::spawn(async move {
        use crate::ironrdp_host::DisplaySource as _;
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        loop {
            tick.tick().await;
            let frame = display.capture_frame();
            if video_tx
                .send(crate::ironrdp_host::VideoFrame::Bgra(frame))
                .await
                .is_err()
            {
                break;
            }
        }
    });
    let file_transfer = host_ft_config_for_job(job);
    let input_sink = Arc::new(crate::ironrdp_host::NoopInputSink);
    if let Err(e) = crate::ironrdp_host::serve_ironrdp_live_session(
        e2e.into_duplex(),
        job.caps,
        crate::ironrdp_host::LiveSessionStreams {
            width: dimensions.width(),
            height: dimensions.height(),
            video_rx,
            audio_rx,
            resize_tx: None,
            clipboard_rx: None,
            clipboard_tx: None,
            file_transfer,
        },
        input_sink,
    )
    .await
    {
        tracing::warn!(
            session_id = %job.session_id,
            error = %e,
            "embedded IronRDP test-pattern session ended with error"
        );
    }
    feeder.abort();
}

async fn pump_splice_backend(
    e2e: E2eChannel<pqpn_proto::Server, Ready>,
    job: &SpliceJob,
    desktop_bridge_factory: Option<&dyn DesktopBridgeFactory>,
) {
    match &job.target {
        BackendTarget::EmbeddedIronRdp {
            dimensions,
            capture,
        } => {
            pump_embedded_ironrdp(
                e2e,
                job,
                *dimensions,
                capture.as_ref(),
                desktop_bridge_factory,
            )
            .await;
        }
        BackendTarget::PlainIronRdp(endpoint) => {
            let local_io = match connect_external_endpoint(endpoint).await {
                Ok(io) => io,
                Err(e) => {
                    tracing::warn!(
                        session_id = %job.session_id,
                        error = %e,
                        "cannot connect to local IronRDP Unix socket"
                    );
                    return;
                }
            };
            if crate::rdp_filter::needs_rdp_policy_filter(job.caps) {
                let _ = Box::pin(crate::rdp_filter::pump_rdp_with_policy(
                    e2e.into_duplex(),
                    local_io,
                    job.caps,
                ))
                .await;
            } else {
                let _ = e2e.pump_with_io(local_io).await;
            }
        }
        BackendTarget::RdpTls { endpoint, .. } => {
            let local_io = match connect_external_endpoint(endpoint).await {
                Ok(io) => io,
                Err(e) => {
                    tracing::warn!(
                        session_id = %job.session_id,
                        error = %e,
                        "cannot connect to local RDP backend"
                    );
                    return;
                }
            };
            let _ = e2e.pump_with_io(local_io).await;
        }
    }
}

fn format_viewer_summary(viewer_label: Option<&str>, viewer_peer_id: PeerId) -> String {
    match viewer_label {
        Some(lbl) if !lbl.is_empty() => {
            format!("{lbl} ({})", viewer_peer_id.short_fingerprint())
        }
        _ => viewer_peer_id.short_fingerprint(),
    }
}

enum SpliceRole {
    Owner { persistent: bool },
    Shadow(ShadowLease),
}

struct SpliceJob {
    session_id: ScreenshareSessionId,
    profile_name: String,
    viewer_peer_id: PeerId,
    viewer_label: Option<String>,
    splice_token: String,
    backend_kind: DisplayBackend,
    role: SpliceRole,
    caps: ScreenshareCaps,
    transfer_dir: Option<PathBuf>,
    max_file_bytes: Option<u64>,
    target: BackendTarget,
}

struct CreateParams {
    viewer_peer_id: PeerId,
    viewer_principals: Vec<String>,
    viewer_label: Option<String>,
    profile_name: String,
    splice_token: String,
    geometry: Option<FrameDimensions>,
    gw_caps: ScreenshareCaps,
}

struct AttachParams {
    session_id: ScreenshareSessionId,
    splice_token: String,
    viewer_peer_id: PeerId,
    viewer_label: Option<String>,
    shadow: bool,
    viewer_principals: Vec<String>,
}

enum GatewayControlMsg {
    SessionCreate {
        session_id: ScreenshareSessionId,
        req: CreateParams,
    },
    SessionCreateInvalid {
        session_id: String,
        error: String,
    },
    SessionAttach(AttachParams),
    SessionTerminate {
        session_id: ScreenshareSessionId,
    },
    Unknown(String),
}

fn parse_gateway_control_msg(text: &str) -> Result<GatewayControlMsg> {
    let val: serde_json::Value = serde_json::from_str(text)?;
    let method = val
        .get("method")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let params = val.get("params");
    match method {
        "session.create" => {
            let Some(p) = params else {
                return Err(Error::Protocol("session.create missing params".to_owned()));
            };
            let Some(raw_sid) = p.get("session_id").and_then(serde_json::Value::as_str) else {
                return Err(Error::Protocol(
                    "session.create missing session_id".to_owned(),
                ));
            };
            let session_id = match raw_sid.parse::<ScreenshareSessionId>() {
                Ok(id) => id,
                Err(e) => {
                    return Ok(GatewayControlMsg::SessionCreateInvalid {
                        session_id: raw_sid.to_owned(),
                        error: e.to_string(),
                    });
                }
            };
            match parse_create_params(p) {
                Ok(req) => Ok(GatewayControlMsg::SessionCreate { session_id, req }),
                Err(msg) => Ok(GatewayControlMsg::SessionCreateInvalid {
                    session_id: raw_sid.to_owned(),
                    error: msg.to_owned(),
                }),
            }
        }
        "session.attach" => {
            let p = params
                .ok_or_else(|| Error::Protocol("session.attach missing params".to_owned()))?;
            let att = parse_attach_params(p)
                .ok_or_else(|| Error::Protocol("malformed session.attach params".to_owned()))?;
            Ok(GatewayControlMsg::SessionAttach(att))
        }
        "session.terminate" => {
            let sid = params
                .and_then(|p| p.get("session_id"))
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| Error::Protocol("session.terminate missing session_id".to_owned()))?
                .parse::<ScreenshareSessionId>()?;
            Ok(GatewayControlMsg::SessionTerminate { session_id: sid })
        }
        other => Ok(GatewayControlMsg::Unknown(other.to_owned())),
    }
}

fn parse_create_params(
    params: &serde_json::Value,
) -> std::result::Result<CreateParams, &'static str> {
    let viewer_peer_id = params
        .get("viewer_peer_id")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| s.parse::<PeerId>().ok())
        .ok_or("missing or invalid viewer_peer_id")?;
    let profile_name = params
        .get("profile")
        .and_then(serde_json::Value::as_str)
        .ok_or("missing profile")?
        .to_owned();
    let splice_token = params
        .get("splice_token")
        .and_then(serde_json::Value::as_str)
        .ok_or("missing splice_token")?
        .to_owned();
    let viewer_principals = params
        .get("viewer_principals")
        .and_then(serde_json::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(serde_json::Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let geometry = params
        .get("geometry")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| s.parse::<FrameDimensions>().ok());
    Ok(CreateParams {
        viewer_peer_id,
        viewer_principals,
        viewer_label: params
            .get("viewer_label")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned),
        profile_name,
        splice_token,
        geometry,
        gw_caps: parse_caps(params.get("capabilities")),
    })
}

async fn send_session_ready(
    mux: &TunnelMux,
    ctrl_sid: u32,
    session_id: &ScreenshareSessionId,
    backend_kind: DisplayBackend,
    persistent: bool,
) -> std::result::Result<(), pqpn_transport::Error> {
    let ready_line = format!(
        "{}\n",
        serde_json::json!({
            "method": "session.ready",
            "params": {
                "session_id": session_id.as_str(),
                "backend": backend_kind.as_str(),
                "persistent": persistent,
            }
        })
    );
    mux.send_tcp_data(ctrl_sid, ready_line.into_bytes()).await
}

fn parse_attach_params(params: &serde_json::Value) -> Option<AttachParams> {
    Some(AttachParams {
        session_id: params
            .get("session_id")
            .and_then(serde_json::Value::as_str)?
            .parse::<ScreenshareSessionId>()
            .ok()?,
        splice_token: params
            .get("splice_token")
            .and_then(serde_json::Value::as_str)?
            .to_owned(),
        viewer_peer_id: params
            .get("viewer_peer_id")
            .and_then(serde_json::Value::as_str)?
            .parse::<PeerId>()
            .ok()?,
        viewer_label: params
            .get("viewer_label")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned),
        shadow: params
            .get("shadow")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        viewer_principals: params
            .get("viewer_principals")
            .and_then(serde_json::Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
    })
}

async fn send_session_failed(mux: &TunnelMux, ctrl_sid: u32, session_id: &str, error: &str) {
    let err_line = format!(
        "{}\n",
        serde_json::json!({
            "method": "session.failed",
            "params": { "session_id": session_id, "error": error }
        })
    );
    let _ = mux.send_tcp_data(ctrl_sid, err_line.into_bytes()).await;
}

fn clamp_max_file_bytes(profile: Option<u64>, host: Option<u64>) -> Option<u64> {
    match (profile, host) {
        (Some(p), Some(h)) => Some(p.min(h)),
        (p, h) => p.or(h),
    }
}

fn profile_caps(profile: &ProfileConfig, base: ScreenshareCaps) -> ScreenshareCaps {
    let mut c = base;
    if let Some(vo) = profile.view_only {
        c.view_only = c.view_only || vo;
    }
    if let Some(cb) = profile.clipboard {
        c.clipboard = c.clipboard.intersect(cb);
    }
    if let Some(ft) = profile.file_transfer {
        c.file_transfer = c.file_transfer.intersect(ft);
    }
    if c.view_only {
        c.file_transfer = c.file_transfer.intersect(FileTransferPolicy::FromHost);
    }
    if profile.mode == ProfileMode::Container {
        // Container sandboxes do not yet mount a dedicated transfer dropbox;
        // fail closed so E2eHandoff never advertises unsupported uploads.
        c.file_transfer = FileTransferPolicy::Disabled;
    }
    if let Some(audio) = profile.audio {
        c.audio = c.audio && audio;
    }
    c
}

fn parse_caps(val: Option<&serde_json::Value>) -> ScreenshareCaps {
    let Some(v) = val else {
        return ScreenshareCaps::default();
    };
    ScreenshareCaps {
        view_only: v
            .get("view_only")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        clipboard: v
            .get("clipboard")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| s.parse().ok())
            .unwrap_or(ClipboardPolicy::Disabled),
        audio: v
            .get("audio")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        file_transfer: v
            .get("file_transfer")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| s.parse().ok())
            .unwrap_or(FileTransferPolicy::Disabled),
        max_session_secs: v
            .get("max_session_secs")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(pqpn_transport::DEFAULT_MAX_SESSION_SECS),
    }
}

fn profile_needs_consent(profile: &ProfileConfig) -> bool {
    profile.console_prompt.unwrap_or(true)
        && (profile.mode == ProfileMode::Console
            || (profile.mode == ProfileMode::IronRdp
                && profile
                    .capture
                    .as_deref()
                    .is_some_and(|c| c != "test-pattern")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_needs_consent_covers_console_and_live_ironrdp_only() {
        let live_android = ProfileConfig {
            mode: ProfileMode::IronRdp,
            backend: DisplayBackend::IronRdp,
            capture: Some("android".to_owned()),
            console_prompt: Some(true),
            ..ProfileConfig::default()
        };
        assert!(profile_needs_consent(&live_android));

        let prompt_disabled = ProfileConfig {
            console_prompt: Some(false),
            ..live_android.clone()
        };
        assert!(!profile_needs_consent(&prompt_disabled));

        let test_pattern = ProfileConfig {
            capture: Some("test-pattern".to_owned()),
            ..live_android
        };
        assert!(!profile_needs_consent(&test_pattern));

        let console_default = ProfileConfig {
            mode: ProfileMode::Console,
            backend: DisplayBackend::IronRdp,
            ..ProfileConfig::default()
        };
        assert!(profile_needs_consent(&console_default));
    }

    #[tokio::test]
    async fn start_session_backend_preserves_consent_flag_for_shadow_attach() {
        struct CountingConsent(Arc<AtomicUsize>);
        impl HostConsentHook for CountingConsent {
            fn confirm(
                &self,
                _session_id: &ScreenshareSessionId,
                _viewer_label: Option<&str>,
                _viewer_peer_id: PeerId,
            ) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            }
        }

        let suite = pqpn_crypto::CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let host_id = Arc::new(IdentityKeyPair::generate(suite.sig()).expect("host id"));
        let host_kem = KemKeyPair::generate(suite.kem()).expect("host kem");
        let calls = Arc::new(AtomicUsize::new(0));
        let agent = HostAgent::with_shared_identity(
            HostConfig::default(),
            Arc::clone(&host_id),
            host_kem,
            None,
        )
        .expect("agent")
        .with_consent_hook(Arc::new(CountingConsent(Arc::clone(&calls))));

        let sid: ScreenshareSessionId = "sess_shadow_consent".parse().expect("sid");
        let profile = ProfileConfig {
            mode: ProfileMode::IronRdp,
            backend: DisplayBackend::IronRdp,
            capture: Some("android".to_owned()),
            console_prompt: Some(true),
            ..ProfileConfig::default()
        };
        let req = CreateParams {
            profile_name: "android".to_owned(),
            viewer_peer_id: host_id.peer_id(),
            viewer_label: Some("viewer-a".to_owned()),
            viewer_principals: Vec::new(),
            geometry: None,
            splice_token: "tok".to_owned(),
            gw_caps: ScreenshareCaps::default(),
        };
        let (effective, backend) = agent
            .start_session_backend(&sid, &req, &profile)
            .await
            .expect("backend start");
        backend.stop().await;

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(effective.console_prompt, Some(true));
        assert!(profile_needs_consent(&effective));
    }

    #[test]
    fn pending_session_guard_and_shadow_lease_release_on_drop() {
        let table = Arc::new(Mutex::new(SessionTable::default()));
        let sid: ScreenshareSessionId = "sess_1".parse().unwrap();

        let guard = PendingSessionGuard::reserve(&table, sid.clone(), 1).expect("reserve");
        assert!(PendingSessionGuard::reserve(&table, sid.clone(), 1).is_err());
        drop(guard);
        assert!(
            table.lock().unwrap().entries.is_empty(),
            "dropping uncommitted PendingSessionGuard frees slot"
        );

        let shadows = Arc::new(AtomicUsize::new(0));
        let l1 = ShadowLease::try_acquire(&shadows, 1).expect("acquire lease");
        assert!(ShadowLease::try_acquire(&shadows, 1).is_none());
        drop(l1);
        assert_eq!(shadows.load(Ordering::Acquire), 0);
        assert!(ShadowLease::try_acquire(&shadows, 1).is_some());
    }

    #[test]
    fn host_config_validates_fleet_attest_pair_and_rejects_bad_clipboard() {
        let mut cfg = HostConfig::default();
        assert!(cfg.fleet_attest_config().unwrap().is_none());
        cfg.fleet_attest_key = Some(PathBuf::from("/tmp/key.sealed"));
        assert!(cfg.fleet_attest_config().is_err());
        cfg.fleet_seal_id = Some(SealId::from_bytes([0x11; 16]));
        assert!(cfg.fleet_attest_config().unwrap().is_some());

        let bad = r#"clipboard = "not-a-policy""#;
        assert!(toml::from_str::<HostConfig>(bad).is_err());
    }
}
