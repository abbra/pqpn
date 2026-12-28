//! Built-in Android `pqpn screenshare host` `UniFFI` bindings.
//!
//! Lets the Android app register itself as a `pqpn screenshare` host on the
//! active [`Vpn`](crate::Vpn) tunnel, enforce local consent and view-only
//! policy, stream hardware-encoded H.264 video (`MediaProjection` +
//! `MediaCodec`) and optional audio (`AudioPlaybackCapture`) over nested E2E
//! `pqpn/v1` + `IronRDP`, and deliver decoded pointer/keyboard input to the
//! optional Android `AccessibilityService`.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use pqpn_crypto::{CipherSuite, IdentityKeyPair, KemKeyPair, PeerId};
use pqpn_screenshare::{
    AudioCodec, AudioPacket, CallbackInputSink, DecodedHostInput, DesktopBridge,
    DesktopBridgeConfig, DesktopBridgeFactory, DesktopBridgeSessionInfo, DisplayBackend,
    DisplayFrame, HostAgent, HostConfig, HostConsentHook, LiveSessionStreams, MouseButton,
    PressState, ProfileConfig, ProfileMode, ScreenshareSessionId, ScrollAxis, StartedDesktopBridge,
    VideoFrame,
};
use pqpn_transport::{ClipboardPolicy, TunnelMux};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::VpnError;
use crate::screenshare::{
    ScreenshareAudioCodec, ScreenshareClipboardPolicy, ScreenshareMouseButton,
};

/// Default local session duration ceiling (4 hours) so a forgotten screen share
/// cannot run indefinitely.
const DEFAULT_ANDROID_MAX_SESSION_SECS: u64 = 4 * 60 * 60;

/// Consent prompt timeout kept strictly under gateway `HOST_RPC_TIMEOUT` (20 s)
/// so a timed-out prompt releases `max_sessions = 1` before the viewer retries.
const ANDROID_CONSENT_TIMEOUT: Duration = Duration::from_secs(18);

/// Grace period for `HostAgent::run_with_registered` to close its control
/// stream and unregister before force-aborting the host task.
const HOST_STOP_GRACE: Duration = Duration::from_secs(3);

/// Viewer admission policy enforced locally by the Android screenshare host.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ScreenshareHostAccess {
    /// Trust the gateway's `[access.screenshare]` admission without a local
    /// per-peer allowlist (still prompts locally when `require_approval` is true).
    AllowAnyGatewayViewer,
    /// Only accept viewers whose 64-hex ML-DSA `PeerId` is in `peer_ids`.
    AllowPeers {
        /// Allowed 64-hex viewer `PeerId`s.
        peer_ids: Vec<String>,
    },
}

/// Configuration for exposing the Android device's screen as a `pqpn screenshare`
/// host over the active VPN tunnel.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ScreenshareHostConfig {
    /// Advertised profile name (e.g. `"android"`).
    pub profile_name: String,
    /// Capture width in pixels (even, `320..=1920`).
    pub width: u16,
    /// Capture height in pixels (even, `240..=1920`).
    pub height: u16,
    /// Enforce view-only mode (drops all remote pointer/keyboard input on host).
    pub view_only: bool,
    /// Allow audio streaming (`AUDIO_PLAYBACK_DVC` / `rdpsnd`).
    pub audio: bool,
    /// Directional clipboard policy ceiling.
    pub clipboard: ScreenshareClipboardPolicy,
    /// Local viewer admission policy.
    pub access: ScreenshareHostAccess,
    /// Prompt the Android user to approve each connecting viewer before any
    /// screen frames or input flow.
    pub require_approval: bool,
}

/// Decoded remote input event received by the Android host for optional
/// `AccessibilityService` injection (only delivered when `view_only == false`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ScreenshareHostInputEvent {
    /// Absolute pointer motion in capture coordinates `(x, y)`.
    MouseMove {
        /// Horizontal pixel coordinate.
        x: u16,
        /// Vertical pixel coordinate.
        y: u16,
    },
    /// Mouse button press or release at `(x, y)`.
    MouseButton {
        /// Which mouse button changed state.
        button: ScreenshareMouseButton,
        /// `true` when pressed, `false` when released.
        pressed: bool,
        /// Horizontal pixel coordinate.
        x: u16,
        /// Vertical pixel coordinate.
        y: u16,
    },
    /// Scroll wheel delta at `(x, y)`.
    Wheel {
        /// `true` for horizontal scroll, `false` for vertical.
        horizontal: bool,
        /// Signed wheel rotation steps.
        steps: i16,
        /// Horizontal pixel coordinate.
        x: u16,
        /// Vertical pixel coordinate.
        y: u16,
    },
    /// AT Set-1 keyboard scancode press or release.
    Key {
        /// Raw AT Set-1 scancode byte.
        scancode: u8,
        /// Whether the `0xE0` extended-key flag is set.
        extended: bool,
        /// `true` when pressed, `false` when released.
        pressed: bool,
    },
}

fn map_decoded_input(ev: DecodedHostInput) -> Option<ScreenshareHostInputEvent> {
    match ev {
        DecodedHostInput::MouseMove { x, y } => Some(ScreenshareHostInputEvent::MouseMove { x, y }),
        DecodedHostInput::MouseButton {
            button,
            state,
            x,
            y,
        } => Some(ScreenshareHostInputEvent::MouseButton {
            button: match button {
                MouseButton::Left => ScreenshareMouseButton::Left,
                MouseButton::Middle => ScreenshareMouseButton::Middle,
                MouseButton::Right => ScreenshareMouseButton::Right,
                MouseButton::X1 => ScreenshareMouseButton::X1,
                MouseButton::X2 => ScreenshareMouseButton::X2,
            },
            pressed: state == PressState::Pressed,
            x,
            y,
        }),
        DecodedHostInput::Wheel { axis, steps, x, y } => Some(ScreenshareHostInputEvent::Wheel {
            horizontal: axis == ScrollAxis::Horizontal,
            steps,
            x,
            y,
        }),
        DecodedHostInput::Key { scancode, state } => Some(ScreenshareHostInputEvent::Key {
            scancode: scancode.code,
            extended: scancode.extended,
            pressed: state == PressState::Pressed,
        }),
        _ => None,
    }
}

/// Foreign callback interface implemented by Android to approve viewers,
/// manage `MediaProjection` capture lifecycle, and inject optional input.
#[uniffi::export(with_foreign)]
pub trait ScreenshareHostListener: Send + Sync {
    /// Blocking consent callback invoked on a background thread when
    /// `require_approval` is enabled. Return `true` to allow or `false` to
    /// deny fail-closed.
    fn on_approve_viewer(
        &self,
        session_id: String,
        viewer_label: String,
        viewer_peer_id: String,
    ) -> bool;

    /// A verified viewer completed the nested E2E `pqpn/v1` handshake and is
    /// ready to receive H.264/RGBA frames (the encoder should emit an IDR
    /// keyframe now).
    fn on_session_started(
        &self,
        session_id: String,
        viewer_label: String,
        viewer_peer_id: String,
        view_only: bool,
        width: u16,
        height: u16,
    );

    /// The active viewer session ended.
    fn on_session_ended(&self, session_id: String);

    /// Decoded pointer or keyboard input event (only delivered when
    /// `view_only == false`).
    fn on_input(&self, event: ScreenshareHostInputEvent);

    /// UTF-8 clipboard text sent from the remote viewer (`CLIPRDR`).
    fn on_clipboard_text(&self, text: String);

    /// The host registration stopped (either explicitly via `stop()` or because
    /// the tunnel/gateway closed).
    fn on_stopped(&self, reason: String);
}

struct ActiveHostChannels {
    session_id: String,
    video_tx: mpsc::Sender<VideoFrame>,
    audio_tx: mpsc::Sender<AudioPacket>,
    clipboard_tx: Option<mpsc::Sender<String>>,
}

enum HostRuntimeState {
    Starting,
    Running {
        task: JoinHandle<()>,
        stop_tx: Option<oneshot::Sender<()>>,
    },
    Stopping,
    Stopped,
}

struct HostStoppedGuard {
    state: Arc<Mutex<HostRuntimeState>>,
}

impl Drop for HostStoppedGuard {
    fn drop(&mut self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = HostRuntimeState::Stopped;
    }
}

/// Active handle to the Android device's registered `pqpn screenshare host`.
#[derive(uniffi::Object)]
pub struct ScreenshareHost {
    host_peer_id: String,
    short_id: String,
    rt: Handle,
    channels: Arc<Mutex<Option<ActiveHostChannels>>>,
    state: Arc<Mutex<HostRuntimeState>>,
}

#[uniffi::export]
impl ScreenshareHost {
    /// Full 64-hex ML-DSA `PeerId` of this Android host.
    #[must_use]
    pub fn host_peer_id(&self) -> String {
        self.host_peer_id.clone()
    }

    /// Human-readable short fingerprint (`XXXX-XXXX-XXXX`) for TOFU checks.
    #[must_use]
    pub fn short_id(&self) -> String {
        self.short_id.clone()
    }

    /// Whether the host agent is currently registered and running.
    #[must_use]
    pub fn is_running(&self) -> bool {
        matches!(
            *self.state.lock().unwrap_or_else(PoisonError::into_inner),
            HostRuntimeState::Running { .. }
        )
    }

    /// Push one encoded Annex-B H.264 access unit from Android `MediaCodec`.
    /// Non-blocking: drops frames cleanly when no viewer is attached or under
    /// backpressure.
    pub fn push_h264_frame(&self, width: u16, height: u16, annex_b: Vec<u8>) {
        if width == 0 || height == 0 || annex_b.is_empty() {
            return;
        }
        let tx = {
            let guard = self.channels.lock().unwrap_or_else(PoisonError::into_inner);
            guard.as_ref().map(|c| c.video_tx.clone())
        };
        if let Some(tx) = tx {
            let _ = tx.try_send(VideoFrame::H264 {
                width,
                height,
                annex_b,
            });
        }
    }

    /// Push one full RGBA8888 frame (software fallback when H.264 is unused).
    pub fn push_rgba_frame(&self, width: u16, height: u16, mut rgba: Vec<u8>) {
        let expected_len = usize::from(width)
            .checked_mul(usize::from(height))
            .and_then(|px| px.checked_mul(4));
        if width == 0 || height == 0 || expected_len != Some(rgba.len()) {
            return;
        }
        let tx = {
            let guard = self.channels.lock().unwrap_or_else(PoisonError::into_inner);
            guard.as_ref().map(|c| c.video_tx.clone())
        };
        if let Some(tx) = tx {
            // Convert tightly packed RGBA -> BGRA in place for IronRDP DisplayFrame.
            for px in rgba.as_chunks_mut::<4>().0 {
                px.swap(0, 2);
            }
            let _ = tx.try_send(VideoFrame::Bgra(DisplayFrame {
                width,
                height,
                bgra32: rgba,
            }));
        }
    }

    /// Push one audio packet (`Pcm` 16-bit LE or `Opus`) from Android
    /// `AudioPlaybackCapture`.
    pub fn push_audio(
        &self,
        codec: ScreenshareAudioCodec,
        sample_rate: u32,
        channels: u16,
        data: Vec<u8>,
    ) {
        if data.is_empty() {
            return;
        }
        let tx = {
            let guard = self.channels.lock().unwrap_or_else(PoisonError::into_inner);
            guard.as_ref().map(|c| c.audio_tx.clone())
        };
        if let Some(tx) = tx {
            let wire_codec = match codec {
                ScreenshareAudioCodec::Pcm => AudioCodec::Pcm,
                ScreenshareAudioCodec::Opus => AudioCodec::Opus,
            };
            let _ = tx.try_send(AudioPacket {
                codec: wire_codec,
                sample_rate,
                channels,
                timestamp_ms: 0,
                data,
            });
        }
    }

    /// Send UTF-8 clipboard text from Android to the connected viewer.
    pub fn send_clipboard_text(&self, text: String) {
        let tx = {
            let guard = self.channels.lock().unwrap_or_else(PoisonError::into_inner);
            guard.as_ref().and_then(|c| c.clipboard_tx.clone())
        };
        if let Some(tx) = tx {
            let _ = tx.try_send(text);
        }
    }

    /// Gracefully stop hosting, disconnect any active viewer, and unregister.
    pub fn stop(&self) {
        {
            let mut ch = self.channels.lock().unwrap_or_else(PoisonError::into_inner);
            *ch = None;
        }
        let running = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if matches!(*guard, HostRuntimeState::Running { .. }) {
                match std::mem::replace(&mut *guard, HostRuntimeState::Stopping) {
                    HostRuntimeState::Running { task, stop_tx } => Some((task, stop_tx)),
                    _ => None,
                }
            } else {
                None
            }
        };
        if let Some((task, mut stop_tx)) = running {
            if let Some(tx) = stop_tx.take() {
                let _ = tx.send(());
            }
            let abort_handle = task.abort_handle();
            self.rt.spawn(async move {
                tokio::select! {
                    _ = task => {}
                    () = tokio::time::sleep(HOST_STOP_GRACE) => {
                        abort_handle.abort();
                    }
                }
            });
        }
    }
}

impl Drop for ScreenshareHost {
    fn drop(&mut self) {
        self.stop();
    }
}

struct AndroidConsentHook {
    rt: Handle,
    listener: Arc<dyn ScreenshareHostListener>,
}

impl HostConsentHook for AndroidConsentHook {
    fn confirm(
        &self,
        session_id: &ScreenshareSessionId,
        viewer_label: Option<&str>,
        viewer_peer_id: PeerId,
    ) -> Pin<Box<dyn Future<Output = pqpn_screenshare::Result<()>> + Send>> {
        let rt = self.rt.clone();
        let listener = Arc::clone(&self.listener);
        let sid = session_id.as_str().to_owned();
        let label = viewer_label
            .filter(|s| !s.is_empty())
            .unwrap_or("remote viewer")
            .to_owned();
        let peer_hex = viewer_peer_id.to_string();
        Box::pin(async move {
            let res = tokio::time::timeout(
                ANDROID_CONSENT_TIMEOUT,
                rt.spawn_blocking(move || listener.on_approve_viewer(sid, label, peer_hex)),
            )
            .await;
            match res {
                Ok(Ok(true)) => Ok(()),
                Ok(Ok(false)) => Err(pqpn_screenshare::Error::Protocol(
                    "declined by Android device user".to_owned(),
                )),
                Ok(Err(_)) => Err(pqpn_screenshare::Error::Protocol(
                    "consent callback aborted".to_owned(),
                )),
                Err(_) => Err(pqpn_screenshare::Error::Protocol(
                    "timed out waiting for Android user approval".to_owned(),
                )),
            }
        })
    }
}

struct AndroidSessionBridge {
    session_id: String,
    channels: Arc<Mutex<Option<ActiveHostChannels>>>,
    listener: Arc<dyn ScreenshareHostListener>,
    rt: Handle,
    clip_task: Option<JoinHandle<()>>,
    input_tx: Option<mpsc::Sender<ScreenshareHostInputEvent>>,
    input_forwarder: Option<JoinHandle<()>>,
    ended: bool,
}

impl AndroidSessionBridge {
    fn cleanup_channels_and_tasks(&mut self) {
        if let Some(task) = self.clip_task.take() {
            task.abort();
        }
        drop(self.input_tx.take());
        let mut guard = self.channels.lock().unwrap_or_else(PoisonError::into_inner);
        if guard
            .as_ref()
            .is_some_and(|c| c.session_id == self.session_id)
        {
            *guard = None;
        }
    }
}

impl DesktopBridge for AndroidSessionBridge {
    fn stop(mut self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(async move {
            self.cleanup_channels_and_tasks();
            if let Some(forwarder) = self.input_forwarder.take() {
                let _ = tokio::time::timeout(Duration::from_secs(1), forwarder).await;
            }
            if !self.ended {
                self.ended = true;
                let listener = Arc::clone(&self.listener);
                let sid = self.session_id.clone();
                let _ = self
                    .rt
                    .spawn_blocking(move || listener.on_session_ended(sid))
                    .await;
            }
        })
    }
}

impl Drop for AndroidSessionBridge {
    fn drop(&mut self) {
        self.cleanup_channels_and_tasks();
        let forwarder = self.input_forwarder.take();
        if !self.ended {
            self.ended = true;
            let listener = Arc::clone(&self.listener);
            let sid = self.session_id.clone();
            let rt = self.rt.clone();
            self.rt.spawn(async move {
                if let Some(fwd) = forwarder {
                    let _ = tokio::time::timeout(Duration::from_secs(1), fwd).await;
                }
                let _ = rt
                    .spawn_blocking(move || listener.on_session_ended(sid))
                    .await;
            });
        }
    }
}

struct AndroidDesktopBridgeFactory {
    rt: Handle,
    capture_width: u16,
    capture_height: u16,
    channels: Arc<Mutex<Option<ActiveHostChannels>>>,
    listener: Arc<dyn ScreenshareHostListener>,
}

type HostInputWiring = (
    Option<mpsc::Sender<ScreenshareHostInputEvent>>,
    Option<JoinHandle<()>>,
    Arc<dyn pqpn_screenshare::InputSink>,
);

fn wire_host_input(
    rt: &Handle,
    listener: &Arc<dyn ScreenshareHostListener>,
    view_only: bool,
) -> HostInputWiring {
    if view_only {
        return (None, None, Arc::new(pqpn_screenshare::NoopInputSink));
    }
    let (tx, mut rx) = mpsc::channel::<ScreenshareHostInputEvent>(256);
    let l = Arc::clone(listener);
    let forwarder = rt.spawn_blocking(move || {
        while let Some(ev) = rx.blocking_recv() {
            l.on_input(ev);
        }
    });
    let tx_for_sink = tx.clone();
    let sink = Arc::new(CallbackInputSink::new(move |decoded: DecodedHostInput| {
        if let Some(mapped) = map_decoded_input(decoded) {
            let _ = tx_for_sink.try_send(mapped);
        }
    }));
    (Some(tx), Some(forwarder), sink)
}

fn wire_viewer_clipboard(
    rt: &Handle,
    listener: &Arc<dyn ScreenshareHostListener>,
    policy: ClipboardPolicy,
) -> (
    Option<mpsc::UnboundedSender<String>>,
    Option<JoinHandle<()>>,
) {
    if !matches!(
        policy,
        ClipboardPolicy::ToHost | ClipboardPolicy::Bidirectional
    ) {
        return (None, None);
    }
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    let l = Arc::clone(listener);
    let rt_clip = rt.clone();
    let task = tokio::spawn(async move {
        while let Some(text) = rx.recv().await {
            let l2 = Arc::clone(&l);
            let _ = rt_clip
                .spawn_blocking(move || l2.on_clipboard_text(text))
                .await;
        }
    });
    (Some(tx), Some(task))
}

impl DesktopBridgeFactory for AndroidDesktopBridgeFactory {
    fn start(
        &self,
        info: DesktopBridgeSessionInfo,
        config: DesktopBridgeConfig,
    ) -> Pin<Box<dyn Future<Output = pqpn_screenshare::Result<StartedDesktopBridge>> + Send>> {
        let rt = self.rt.clone();
        let channels = Arc::clone(&self.channels);
        let listener = Arc::clone(&self.listener);
        let width = self.capture_width;
        let height = self.capture_height;

        Box::pin(async move {
            let (video_tx, video_rx) = mpsc::channel::<VideoFrame>(8);
            let (audio_tx, audio_rx) = mpsc::channel::<AudioPacket>(32);

            let (host_clip_tx, host_clip_rx) = if matches!(
                config.clipboard,
                ClipboardPolicy::FromHost | ClipboardPolicy::Bidirectional
            ) {
                let (tx, rx) = mpsc::channel::<String>(8);
                (Some(tx), Some(rx))
            } else {
                (None, None)
            };
            let (viewer_clip_tx, clip_task) =
                wire_viewer_clipboard(&rt, &listener, config.clipboard);
            let (input_tx, input_forwarder, input_sink) =
                wire_host_input(&rt, &listener, info.view_only);

            let sid = info.session_id.as_str().to_owned();
            {
                let mut guard = channels.lock().unwrap_or_else(PoisonError::into_inner);
                *guard = Some(ActiveHostChannels {
                    session_id: sid.clone(),
                    video_tx,
                    audio_tx,
                    clipboard_tx: host_clip_tx,
                });
            }

            let viewer_label = info
                .viewer_label
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "remote viewer".to_owned());
            let viewer_peer = info.viewer_peer_id.to_string();
            let l_start = Arc::clone(&listener);
            let sid_start = sid.clone();
            let _ = rt
                .spawn_blocking(move || {
                    l_start.on_session_started(
                        sid_start,
                        viewer_label,
                        viewer_peer,
                        info.view_only,
                        width,
                        height,
                    );
                })
                .await;

            Ok(StartedDesktopBridge {
                bridge: Box::new(AndroidSessionBridge {
                    session_id: sid,
                    channels,
                    listener,
                    rt,
                    clip_task,
                    input_tx,
                    input_forwarder,
                    ended: false,
                }),
                streams: LiveSessionStreams {
                    width,
                    height,
                    video_rx,
                    audio_rx,
                    resize_tx: None,
                    clipboard_rx: host_clip_rx,
                    clipboard_tx: viewer_clip_tx,
                    file_transfer: None,
                },
                input_sink,
            })
        })
    }
}

fn validate_host_config(cfg: &ScreenshareHostConfig) -> Result<(HostConfig, u16, u16), VpnError> {
    let profile_name = cfg.profile_name.trim();
    if profile_name.is_empty()
        || profile_name.len() > 64
        || !profile_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(VpnError::Screenshare(
            "invalid host profile_name".to_owned(),
        ));
    }
    let width = cfg.width.clamp(320, 1920) & !1;
    let height = cfg.height.clamp(240, 1920) & !1;

    let (allow_any_gateway_viewer, allow_peers) = match &cfg.access {
        ScreenshareHostAccess::AllowAnyGatewayViewer => (true, Vec::new()),
        ScreenshareHostAccess::AllowPeers { peer_ids } => {
            let mut parsed = Vec::with_capacity(peer_ids.len());
            for raw in peer_ids {
                let peer: PeerId = raw.trim().parse().map_err(|_| {
                    VpnError::Screenshare(format!("invalid allow_peers entry `{raw}`"))
                })?;
                parsed.push(peer);
            }
            (false, parsed)
        }
    };

    let clipboard: ClipboardPolicy = cfg.clipboard.into();
    let mut profiles = BTreeMap::new();
    profiles.insert(
        profile_name.to_owned(),
        ProfileConfig {
            mode: ProfileMode::IronRdp,
            backend: DisplayBackend::IronRdp,
            persistent: false,
            capture: Some("android".to_owned()),
            console_prompt: Some(cfg.require_approval),
            view_only: Some(cfg.view_only),
            audio: Some(cfg.audio),
            clipboard: Some(clipboard),
            ..ProfileConfig::default()
        },
    );

    let host_cfg = HostConfig {
        max_sessions: 1,
        default_idle_timeout_secs: 0,
        allow_peers,
        allow_principals: Vec::new(),
        allow_any_gateway_viewer,
        max_shadow_viewers: 0,
        view_only: cfg.view_only,
        clipboard,
        file_transfer: pqpn_transport::FileTransferPolicy::Disabled,
        max_file_bytes: None,
        transfer_dir: None,
        audio: cfg.audio,
        max_session_secs: DEFAULT_ANDROID_MAX_SESSION_SECS,
        fleet_attest_key: None,
        fleet_seal_id: None,
        runtime_dir: None,
        podman_connection: None,
        profiles,
    };
    Ok((host_cfg, width, height))
}

fn build_android_host_agent(
    rt: &Handle,
    identity: Arc<IdentityKeyPair>,
    suite: CipherSuite,
    config: &ScreenshareHostConfig,
    channels: &Arc<Mutex<Option<ActiveHostChannels>>>,
    listener: &Arc<dyn ScreenshareHostListener>,
) -> Result<Arc<HostAgent>, VpnError> {
    let (host_cfg, width, height) = validate_host_config(config)?;
    let host_kem =
        KemKeyPair::generate(suite.kem()).map_err(|e| VpnError::Screenshare(e.to_string()))?;
    let factory = Arc::new(AndroidDesktopBridgeFactory {
        rt: rt.clone(),
        capture_width: width,
        capture_height: height,
        channels: Arc::clone(channels),
        listener: Arc::clone(listener),
    });

    let mut agent = HostAgent::with_shared_identity(host_cfg, identity, host_kem, None)
        .map_err(|e| VpnError::Screenshare(e.to_string()))?
        .with_desktop_bridge_factory(factory);
    if config.require_approval {
        agent = agent.with_consent_hook(Arc::new(AndroidConsentHook {
            rt: rt.clone(),
            listener: Arc::clone(listener),
        }));
    }
    Ok(Arc::new(agent))
}

pub(crate) fn start_android_host(
    rt: &Handle,
    mux: TunnelMux,
    identity: Arc<IdentityKeyPair>,
    suite: CipherSuite,
    config: &ScreenshareHostConfig,
    listener: Arc<dyn ScreenshareHostListener>,
) -> Result<Arc<ScreenshareHost>, VpnError> {
    let host_peer = identity.peer_id();
    let host_peer_id = host_peer.to_string();
    let short_id = host_peer.short_fingerprint();
    let channels: Arc<Mutex<Option<ActiveHostChannels>>> = Arc::new(Mutex::new(None));
    let agent = build_android_host_agent(rt, identity, suite, config, &channels, &listener)?;

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let (reg_tx, reg_rx) = oneshot::channel::<()>();
    let state = Arc::new(Mutex::new(HostRuntimeState::Starting));
    let task_state = Arc::clone(&state);
    let task_channels = Arc::clone(&channels);
    let task_listener = listener;
    let task_rt = rt.clone();

    let (reg_err_tx, mut reg_err_rx) = oneshot::channel::<String>();

    let task = rt.spawn(async move {
        let _guard = HostStoppedGuard {
            state: Arc::clone(&task_state),
        };
        let stop_fut = Box::pin(async move {
            let _ = stop_rx.await;
        });
        let res = agent.run_with_registered(mux, stop_fut, Some(reg_tx)).await;
        {
            let mut ch = task_channels.lock().unwrap_or_else(PoisonError::into_inner);
            *ch = None;
        }
        let reason = match res {
            Ok(()) => "stopped".to_owned(),
            Err(e) => {
                let msg = e.to_string();
                let _ = reg_err_tx.send(msg.clone());
                msg
            }
        };
        let was_active = {
            let mut guard = task_state.lock().unwrap_or_else(PoisonError::into_inner);
            let active = matches!(
                *guard,
                HostRuntimeState::Running { .. } | HostRuntimeState::Stopping
            );
            *guard = HostRuntimeState::Stopped;
            active
        };
        if was_active {
            let _ = task_rt
                .spawn_blocking(move || task_listener.on_stopped(reason))
                .await;
        }
    });

    // Wait up to 15s for the gateway to accept host registration so errors
    // surface immediately to the Android UI.
    let reg_result = rt.block_on(async {
        match tokio::time::timeout(Duration::from_secs(15), reg_rx).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => {
                let msg = (&mut reg_err_rx)
                    .await
                    .unwrap_or_else(|_| "screenshare host registration failed".to_owned());
                Err(VpnError::Screenshare(msg))
            }
            Err(_) => Err(VpnError::Screenshare(
                "timed out registering as screenshare host".to_owned(),
            )),
        }
    });

    if let Err(e) = reg_result {
        {
            let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
            *guard = HostRuntimeState::Stopped;
        }
        let _ = stop_tx.send(());
        task.abort();
        return Err(e);
    }

    let committed = {
        let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(*guard, HostRuntimeState::Starting) {
            *guard = HostRuntimeState::Running {
                task,
                stop_tx: Some(stop_tx),
            };
            true
        } else {
            false
        }
    };

    if !committed {
        let msg = reg_err_rx
            .try_recv()
            .unwrap_or_else(|_| "screenshare host stopped during startup".to_owned());
        return Err(VpnError::Screenshare(msg));
    }

    Ok(Arc::new(ScreenshareHost {
        host_peer_id,
        short_id,
        rt: rt.clone(),
        channels,
        state,
    }))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use pqpn_screenshare::{
        ConnectParams, EmbeddedRdpViewer, HostTrustMode, HostTrustPolicy, SessionStartReply,
        TofuBackend, TofuDecision, ViewerCommand, ViewerEvent, connect_and_verify, mgmt_call,
    };
    use pqpn_transport::{Gateway, GatewayConfig, PeerAllowlist, ScreenshareConfig, Tunnel};

    use super::*;

    struct RecordingHostListener {
        approve: AtomicBool,
        started: AtomicUsize,
        ended: AtomicUsize,
        stopped: AtomicUsize,
        inputs: Mutex<Vec<ScreenshareHostInputEvent>>,
    }

    impl RecordingHostListener {
        fn new(approve: bool) -> Self {
            Self {
                approve: AtomicBool::new(approve),
                started: AtomicUsize::new(0),
                ended: AtomicUsize::new(0),
                stopped: AtomicUsize::new(0),
                inputs: Mutex::new(Vec::new()),
            }
        }
    }

    impl ScreenshareHostListener for RecordingHostListener {
        fn on_approve_viewer(
            &self,
            _session_id: String,
            _viewer_label: String,
            _viewer_peer_id: String,
        ) -> bool {
            self.approve.load(Ordering::SeqCst)
        }

        fn on_session_started(
            &self,
            _session_id: String,
            _viewer_label: String,
            _viewer_peer_id: String,
            _view_only: bool,
            _width: u16,
            _height: u16,
        ) {
            self.started.fetch_add(1, Ordering::SeqCst);
        }

        fn on_session_ended(&self, _session_id: String) {
            self.ended.fetch_add(1, Ordering::SeqCst);
        }

        fn on_input(&self, event: ScreenshareHostInputEvent) {
            self.inputs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(event);
        }

        fn on_clipboard_text(&self, _text: String) {}

        fn on_stopped(&self, _reason: String) {
            self.stopped.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct TestEnv {
        rt: tokio::runtime::Runtime,
        suite: CipherSuite,
        host_id: Arc<IdentityKeyPair>,
        viewer_id: IdentityKeyPair,
        host_mux: TunnelMux,
        viewer_mux: TunnelMux,
        _tasks: (JoinHandle<()>, JoinHandle<()>),
    }

    fn setup_test_env() -> TestEnv {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");

        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let gw_id = IdentityKeyPair::generate(suite.sig()).expect("gw id");
        let gw_kem = KemKeyPair::generate(suite.kem()).expect("gw kem");
        let gw_peer = gw_id.peer_id();
        let host_id = Arc::new(IdentityKeyPair::generate(suite.sig()).expect("host id"));
        let viewer_id = IdentityKeyPair::generate(suite.sig()).expect("viewer id");

        let mut gw_cfg = GatewayConfig::default();
        gw_cfg.mgmt.admin_peers.insert(viewer_id.peer_id());
        gw_cfg.screenshare = ScreenshareConfig {
            enabled: true,
            allow_any_host: true,
            ..ScreenshareConfig::default()
        };
        let gw = Arc::new(Gateway::with_config(
            gw_id,
            gw_kem,
            PeerAllowlist::AllowAny,
            gw_cfg,
        ));

        let (host_mux, viewer_mux, tasks) = rt.block_on(async {
            let (hc, hs) = tokio::io::duplex(262_144);
            let gw1 = Arc::clone(&gw);
            let t1 = tokio::spawn(async move {
                let _ = gw1.serve_h2_io(hs).await;
            });
            let mut hmux = Tunnel::new()
                .connect_over_io(hc, "gw.test")
                .await
                .expect("h2")
                .handshake(suite, &host_id, gw_peer)
                .await
                .expect("hs")
                .into_multiplexed();
            hmux.wait_route_config().await.expect("route");

            let (vc, vs) = tokio::io::duplex(262_144);
            let gw2 = Arc::clone(&gw);
            let t2 = tokio::spawn(async move {
                let _ = gw2.serve_h2_io(vs).await;
            });
            let mut vmux = Tunnel::new()
                .connect_over_io(vc, "gw.test")
                .await
                .expect("h2")
                .handshake(suite, &viewer_id, gw_peer)
                .await
                .expect("hs")
                .into_multiplexed();
            vmux.wait_route_config().await.expect("route");
            (hmux, vmux, (t1, t2))
        });

        TestEnv {
            rt,
            suite,
            host_id,
            viewer_id,
            host_mux,
            viewer_mux,
            _tasks: tasks,
        }
    }

    fn exercise_viewer_h264_and_click(
        env: &TestEnv,
        host: &Arc<ScreenshareHost>,
        host_peer_str: &str,
        start_reply: SessionStartReply,
    ) {
        let verified = env
            .rt
            .block_on(connect_and_verify(
                &env.viewer_mux,
                ConnectParams {
                    suite: env.suite,
                    client_identity: &env.viewer_id,
                    expected_host_name: Some(host_peer_str),
                    trust: HostTrustPolicy::from_mode(
                        HostTrustMode::Tofu,
                        &[],
                        TofuBackend::in_memory(Some(env.host_id.peer_id()), |_, _| {
                            TofuDecision::Reject
                        }),
                    ),
                    start_reply,
                },
            ))
            .expect("verified session");

        let mut viewer = env
            .rt
            .block_on(EmbeddedRdpViewer::connect_session(verified, 640, 360))
            .expect("connect embedded viewer");

        // Zero-dim and malformed RGBA frames are silently dropped.
        host.push_h264_frame(0, 360, vec![0, 0, 0, 1, 0x65]);
        host.push_rgba_frame(640, 360, vec![0; 12]);

        let host_for_push = Arc::clone(host);
        let pusher = env.rt.spawn(async move {
            let fake_au = vec![0, 0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x65, 0x88];
            for _ in 0..40 {
                host_for_push.push_h264_frame(640, 360, fake_au.clone());
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        });

        env.rt.block_on(async {
            let mut got_h264 = false;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while tokio::time::Instant::now() < deadline && !got_h264 {
                if let Ok(Ok(evs)) =
                    tokio::time::timeout(Duration::from_millis(250), viewer.next_events()).await
                    && evs
                        .iter()
                        .any(|e| matches!(e, ViewerEvent::H264Frame { .. }))
                {
                    got_h264 = true;
                }
            }
            assert!(
                got_h264,
                "viewer must receive H.264 frame from Android host"
            );

            viewer
                .apply_command(ViewerCommand::MouseMove { x: 120, y: 240 })
                .await
                .expect("mouse move");
            viewer
                .apply_command(ViewerCommand::MouseButton {
                    button: MouseButton::Left,
                    state: PressState::Pressed,
                })
                .await
                .expect("mouse press");
            tokio::time::sleep(Duration::from_millis(120)).await;
            let _ = viewer.shutdown().await;
        });
        pusher.abort();
    }

    #[test]
    fn validate_host_config_sets_nonzero_max_session_ceiling() {
        let cfg = ScreenshareHostConfig {
            profile_name: "android".to_owned(),
            width: 640,
            height: 360,
            view_only: true,
            audio: false,
            clipboard: ScreenshareClipboardPolicy::Disabled,
            access: ScreenshareHostAccess::AllowAnyGatewayViewer,
            require_approval: true,
        };
        let (host_cfg, w, h) = validate_host_config(&cfg).expect("valid config");
        assert_eq!((w, h), (640, 360));
        assert_eq!(host_cfg.max_session_secs, DEFAULT_ANDROID_MAX_SESSION_SECS);
    }

    #[test]
    fn android_screenshare_host_enforces_consent_streams_h264_and_receives_input() {
        let env = setup_test_env();
        let host_peer_str = env.host_id.peer_id().to_string();

        let listener = Arc::new(RecordingHostListener::new(false));
        let cfg = ScreenshareHostConfig {
            profile_name: "android".to_owned(),
            width: 640,
            height: 360,
            view_only: false,
            audio: true,
            clipboard: ScreenshareClipboardPolicy::Disabled,
            access: ScreenshareHostAccess::AllowAnyGatewayViewer,
            require_approval: true,
        };
        let listener_dyn: Arc<dyn ScreenshareHostListener> = listener.clone();
        let host = start_android_host(
            env.rt.handle(),
            env.host_mux.clone(),
            Arc::clone(&env.host_id),
            env.suite,
            &cfg,
            listener_dyn,
        )
        .expect("start android host");
        assert!(host.is_running());

        // 1. Declined consent must fail closed.
        let denied = env.rt.block_on(mgmt_call(
            &env.viewer_mux,
            "screenshare.start",
            serde_json::json!({ "host": host_peer_str, "profile": "android" }),
        ));
        assert!(denied.is_err(), "declined viewer must fail closed");

        // 2. Approved consent opens interactive E2E session, streams H.264, and delivers input.
        listener.approve.store(true, Ordering::SeqCst);
        let reply_val = env
            .rt
            .block_on(mgmt_call(
                &env.viewer_mux,
                "screenshare.start",
                serde_json::json!({ "host": host_peer_str, "profile": "android" }),
            ))
            .expect("approved start");
        let start_reply: SessionStartReply =
            serde_json::from_value(reply_val).expect("start reply");
        exercise_viewer_h264_and_click(&env, &host, &host_peer_str, start_reply);

        let recorded = listener
            .inputs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        assert!(
            recorded.iter().any(|e| matches!(
                e,
                ScreenshareHostInputEvent::MouseButton {
                    button: ScreenshareMouseButton::Left,
                    pressed: true,
                    x: 120,
                    y: 240,
                }
            )),
            "Android host must receive decoded click input: {recorded:?}"
        );
        drop(recorded);
        assert_eq!(listener.started.load(Ordering::SeqCst), 1);

        host.stop();
        assert!(!host.is_running());

        // Graceful stop must unregister and invoke `on_stopped`.
        env.rt.block_on(async {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while tokio::time::Instant::now() < deadline
                && listener.stopped.load(Ordering::SeqCst) == 0
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        assert_eq!(listener.stopped.load(Ordering::SeqCst), 1);
    }
}
