//! Native `#![forbid(unsafe_code)]` live desktop bridge abstraction for PQPN's
//! integrated `IronRDP` server (`plain-in-e2e` over post-quantum `pqpn/v1`).
//!
//! - On **Linux**, [`MutterDesktopBridge`] connects directly to
//!   `org.gnome.Mutter.RemoteDesktop` and `org.gnome.Mutter.ScreenCast` via
//!   `zbus`, capturing live H.264 video (`vah264enc` / `openh264enc`) and
//!   48 kHz Opus audio (`pulsesrc ! opusenc ! oggmux`) and injecting Fast-Path
//!   keyboard/pointer/wheel events into Mutter.
//! - On **macOS** and other non-Linux hosts, [`DesktopBridge`] and
//!   [`start_desktop_bridge`] expose the same `LiveSessionStreams` + `InputSink`
//!   contract (plus `pbcopy`/`pbpaste` clipboard helpers and `AnnexBAuSplitter`
//!   / `OggOpusExtractor`) ready for a native `ScreenCaptureKit` +
//!   `VideoToolbox` + `CGEventPost` backend.

#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::OnceLock;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
#[cfg(target_os = "linux")]
use std::time::Instant;

use ironrdp_pdu::input::fast_path::{FastPathInputEvent, KeyboardFlags};
use ironrdp_pdu::input::mouse::PointerFlags;
use ironrdp_pdu::input::mouse_x::PointerXFlags;
#[cfg(target_os = "linux")]
use tokio::io::AsyncReadExt as _;
#[cfg(target_os = "linux")]
use tokio::process::Child;
use tokio::process::Command;
#[cfg(target_os = "linux")]
use tokio::sync::Mutex;
use tokio::sync::mpsc;
#[cfg(target_os = "linux")]
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

use crate::error::{Error, Result};
#[cfg(target_os = "linux")]
use crate::ironrdp_dvc::{AudioCodec, AudioPacket};
#[cfg(target_os = "linux")]
use crate::ironrdp_host::VideoFrame;
use crate::ironrdp_host::{InputSink, LiveSessionStreams};
use crate::ironrdp_viewer::{PressState, ScrollAxis};

#[cfg(target_os = "linux")]
const MUTTER_RD_DEST: &str = "org.gnome.Mutter.RemoteDesktop";
#[cfg(target_os = "linux")]
const MUTTER_RD_PATH: &str = "/org/gnome/Mutter/RemoteDesktop";
#[cfg(target_os = "linux")]
const MUTTER_RD_IFACE: &str = "org.gnome.Mutter.RemoteDesktop";
#[cfg(target_os = "linux")]
const MUTTER_RD_SESSION_IFACE: &str = "org.gnome.Mutter.RemoteDesktop.Session";

#[cfg(target_os = "linux")]
const MUTTER_SC_DEST: &str = "org.gnome.Mutter.ScreenCast";
#[cfg(target_os = "linux")]
const MUTTER_SC_PATH: &str = "/org/gnome/Mutter/ScreenCast";
#[cfg(target_os = "linux")]
const MUTTER_SC_IFACE: &str = "org.gnome.Mutter.ScreenCast";
#[cfg(target_os = "linux")]
const MUTTER_SC_SESSION_IFACE: &str = "org.gnome.Mutter.ScreenCast.Session";
#[cfg(target_os = "linux")]
const MUTTER_SC_STREAM_IFACE: &str = "org.gnome.Mutter.ScreenCast.Stream";

/// Linux evdev button codes (`linux/input-event-codes.h`).
#[cfg(target_os = "linux")]
const BTN_LEFT: i32 = 0x110;
#[cfg(target_os = "linux")]
const BTN_RIGHT: i32 = 0x111;
#[cfg(target_os = "linux")]
const BTN_MIDDLE: i32 = 0x112;
#[cfg(target_os = "linux")]
const BTN_SIDE: i32 = 0x113;
#[cfg(target_os = "linux")]
const BTN_EXTRA: i32 = 0x114;

/// Whether a live desktop bridge captures host audio.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AudioCapture {
    /// Do not spawn host audio capture pipelines.
    #[default]
    Disabled,
    /// Capture host audio (48 kHz stereo Opus) into `AUDIO_PLAYBACK_DVC`.
    Enabled,
}

/// Complete startup configuration for a live [`DesktopBridge`].
///
/// Passing clipboard policy at startup ensures directional clipboard tasks are
/// wired atomically when the bridge starts (no post-construction mutation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopBridgeConfig {
    /// Which monitor or virtual output to capture.
    pub target: DesktopCaptureTarget,
    /// Requested initial framebuffer dimensions.
    pub dimensions: crate::types::FrameDimensions,
    /// Whether to capture live host audio.
    pub audio: AudioCapture,
    /// Directional clipboard policy (`disabled`, `to-host`, `from-host`, `bidirectional`).
    pub clipboard: pqpn_transport::ClipboardPolicy,
}

/// Started live desktop bridge alongside its media streams and input sink.
pub struct StartedDesktopBridge {
    /// Running platform bridge handle; consume via [`DesktopBridge::stop`].
    pub bridge: Box<dyn DesktopBridge>,
    /// Live video, audio, resize, and clipboard channels.
    pub streams: LiveSessionStreams,
    /// Remote input injection sink.
    pub input_sink: Arc<dyn InputSink>,
}

/// Platform-neutral decoded RDP input event delivered to external host bridges
/// (such as Android `AccessibilityService`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodedHostInput {
    /// Absolute pointer move `(x, y)` in desktop pixels.
    MouseMove {
        /// Horizontal pixel coordinate.
        x: u16,
        /// Vertical pixel coordinate.
        y: u16,
    },
    /// Mouse button press or release at `(x, y)`.
    MouseButton {
        /// Which mouse button changed state.
        button: ironrdp_input::MouseButton,
        /// Whether the button was pressed or released.
        state: PressState,
        /// Horizontal pixel coordinate.
        x: u16,
        /// Vertical pixel coordinate.
        y: u16,
    },
    /// Scroll wheel delta at `(x, y)`.
    Wheel {
        /// Scroll axis (horizontal or vertical).
        axis: ScrollAxis,
        /// Signed wheel rotation steps (positive = up/right, negative = down/left).
        steps: i16,
        /// Horizontal pixel coordinate.
        x: u16,
        /// Vertical pixel coordinate.
        y: u16,
    },
    /// Keyboard AT Set-1 scancode press or release.
    Key {
        /// Typed AT Set-1 scancode.
        scancode: RdpScancode,
        /// Whether the key was pressed or released.
        state: PressState,
    },
}

fn decode_wheel_steps(m: &ironrdp_pdu::input::mouse::MousePdu) -> i16 {
    let mag = m.number_of_wheel_rotation_units.unsigned_abs().max(1);
    let units = i16::try_from(mag).unwrap_or(i16::MAX);
    if m.flags.contains(PointerFlags::WHEEL_NEGATIVE) || m.number_of_wheel_rotation_units < 0 {
        -units
    } else {
        units
    }
}

/// Decode one `IronRDP` Fast-Path input PDU into platform-neutral
/// [`DecodedHostInput`] events.
#[must_use]
pub fn decode_fast_path_input(ev: &FastPathInputEvent) -> Vec<DecodedHostInput> {
    let mut out = Vec::new();
    match ev {
        FastPathInputEvent::KeyboardEvent(flags, code) => {
            out.push(DecodedHostInput::Key {
                scancode: RdpScancode::from_fast_path(*flags, *code),
                state: if flags.contains(KeyboardFlags::RELEASE) {
                    PressState::Released
                } else {
                    PressState::Pressed
                },
            });
        }
        FastPathInputEvent::MouseEvent(m) => {
            let x = m.x_position;
            let y = m.y_position;
            let state = if m.flags.contains(PointerFlags::DOWN) {
                PressState::Pressed
            } else {
                PressState::Released
            };
            if m.flags.contains(PointerFlags::MOVE) {
                out.push(DecodedHostInput::MouseMove { x, y });
            }
            if m.flags.contains(PointerFlags::LEFT_BUTTON) {
                out.push(DecodedHostInput::MouseButton {
                    button: ironrdp_input::MouseButton::Left,
                    state,
                    x,
                    y,
                });
            }
            if m.flags.contains(PointerFlags::RIGHT_BUTTON) {
                out.push(DecodedHostInput::MouseButton {
                    button: ironrdp_input::MouseButton::Right,
                    state,
                    x,
                    y,
                });
            }
            if m.flags.contains(PointerFlags::MIDDLE_BUTTON_OR_WHEEL)
                && !m.flags.contains(PointerFlags::VERTICAL_WHEEL)
                && !m.flags.contains(PointerFlags::HORIZONTAL_WHEEL)
            {
                out.push(DecodedHostInput::MouseButton {
                    button: ironrdp_input::MouseButton::Middle,
                    state,
                    x,
                    y,
                });
            }
            if m.flags.contains(PointerFlags::VERTICAL_WHEEL) {
                out.push(DecodedHostInput::Wheel {
                    axis: ScrollAxis::Vertical,
                    steps: decode_wheel_steps(m),
                    x,
                    y,
                });
            }
            if m.flags.contains(PointerFlags::HORIZONTAL_WHEEL) {
                out.push(DecodedHostInput::Wheel {
                    axis: ScrollAxis::Horizontal,
                    steps: decode_wheel_steps(m),
                    x,
                    y,
                });
            }
        }
        FastPathInputEvent::MouseEventEx(mx) => {
            let state = if mx.flags.contains(PointerXFlags::DOWN) {
                PressState::Pressed
            } else {
                PressState::Released
            };
            if mx.flags.contains(PointerXFlags::BUTTON1) {
                out.push(DecodedHostInput::MouseButton {
                    button: ironrdp_input::MouseButton::X1,
                    state,
                    x: mx.x_position,
                    y: mx.y_position,
                });
            }
            if mx.flags.contains(PointerXFlags::BUTTON2) {
                out.push(DecodedHostInput::MouseButton {
                    button: ironrdp_input::MouseButton::X2,
                    state,
                    x: mx.x_position,
                    y: mx.y_position,
                });
            }
        }
        _ => {}
    }
    out
}

/// [`InputSink`] adapter that decodes Fast-Path input events into
/// [`DecodedHostInput`] and forwards them to a callback.
pub struct CallbackInputSink<F>(F);

impl<F> fmt::Debug for CallbackInputSink<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallbackInputSink").finish_non_exhaustive()
    }
}

impl<F> CallbackInputSink<F>
where
    F: Fn(DecodedHostInput) + Send + Sync,
{
    /// Wrap `callback` as an [`InputSink`].
    #[must_use]
    pub const fn new(callback: F) -> Self {
        Self(callback)
    }
}

impl<F> InputSink for CallbackInputSink<F>
where
    F: Fn(DecodedHostInput) + Send + Sync,
{
    fn on_input(&self, event: FastPathInputEvent) {
        for decoded in decode_fast_path_input(&event) {
            (self.0)(decoded);
        }
    }
}

/// Platform-agnostic live desktop capture + input bridge owned by a
/// screenshare host session.
pub trait DesktopBridge: Send {
    /// Consume the bridge and gracefully stop capture pipelines, background
    /// tasks, and compositor sessions.
    fn stop(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>>;
}

/// Verified viewer metadata passed to a custom [`DesktopBridgeFactory`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct DesktopBridgeSessionInfo {
    /// Gateway session identifier.
    pub session_id: crate::types::ScreenshareSessionId,
    /// Optional human-readable viewer label reported by the gateway.
    pub viewer_label: Option<String>,
    /// Cryptographically authenticated viewer `PeerId`.
    pub viewer_peer_id: pqpn_crypto::PeerId,
    /// Effective negotiated view-only flag (`true` = drop all remote input).
    pub view_only: bool,
}

/// Custom platform factory that produces a [`StartedDesktopBridge`] for
/// [`crate::HostAgent`] (for example on Android, where `MediaProjection`,
/// `MediaCodec`, and `AccessibilityService` live across `UniFFI`).
pub trait DesktopBridgeFactory: Send + Sync {
    /// Start a live capture + input bridge for `info` and `config`.
    fn start(
        &self,
        info: DesktopBridgeSessionInfo,
        config: DesktopBridgeConfig,
    ) -> Pin<Box<dyn Future<Output = Result<StartedDesktopBridge>> + Send>>;
}

/// Start the active platform's live desktop capture + input bridge.
///
/// # Errors
///
/// Returns [`Error::Protocol`] if the current OS does not have a live console
/// desktop bridge or if compositor/capture startup fails.
pub async fn start_desktop_bridge(config: DesktopBridgeConfig) -> Result<StartedDesktopBridge> {
    #[cfg(target_os = "linux")]
    {
        let (bridge, streams, input_sink) = MutterDesktopBridge::start(config).await?;
        Ok(StartedDesktopBridge {
            bridge: Box::new(bridge),
            streams,
            input_sink,
        })
    }
    #[cfg(target_os = "macos")]
    {
        let (bridge, streams, input_sink) =
            crate::macos_bridge::MacOsDesktopBridge::start(config).await?;
        Ok(StartedDesktopBridge {
            bridge: Box::new(bridge),
            streams,
            input_sink,
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = config;
        Err(Error::Protocol(format!(
            "native console desktop capture is not yet implemented for `{}`; \
             use `mode = \"container\"` (e.g. via `podman machine`) or `mode = \"local\"`",
            std::env::consts::OS
        )))
    }
}

/// Typed RDP XT/AT Set-1 keyboard scancode (replaces loose `(u8, bool)` pairs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RdpScancode {
    /// Raw Set-1 scancode byte (`0x01..=0x7F`).
    pub code: u8,
    /// Whether the `0xE0` extended-key prefix flag was set.
    pub extended: bool,
}

impl RdpScancode {
    /// Construct a non-extended Set-1 scancode.
    #[must_use]
    pub const fn standard(code: u8) -> Self {
        Self {
            code,
            extended: false,
        }
    }

    /// Construct an extended (`0xE0`) Set-1 scancode.
    #[must_use]
    pub const fn extended(code: u8) -> Self {
        Self {
            code,
            extended: true,
        }
    }

    /// Extract a typed scancode from an `IronRDP` Fast-Path keyboard event.
    #[must_use]
    pub fn from_fast_path(flags: ironrdp_pdu::input::fast_path::KeyboardFlags, code: u8) -> Self {
        Self {
            code,
            extended: flags.contains(ironrdp_pdu::input::fast_path::KeyboardFlags::EXTENDED),
        }
    }
}

/// Which monitor or virtual output a [`DesktopBridge`] attaches to.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DesktopCaptureTarget {
    /// Automatically detect the active primary monitor (fallback `"Meta-0"`).
    PrimaryMonitor,
    /// Explicit monitor connector name (e.g. `"Meta-0"`, `"Virtual-1"`).
    Monitor(String),
    /// Create a fresh headless virtual monitor (`RecordVirtual`).
    Virtual,
}

#[cfg(target_os = "linux")]
type VideoCaptureHandle = Arc<Mutex<Option<(Child, tokio::task::JoinHandle<()>)>>>;

/// Clamp and even-align a viewer `DisplayControl` resize request to valid
/// `OpenH264` / `I420` dimensions (`320..=3840` × `240..=2160`).
#[must_use]
pub fn clamp_resize_dims(width: u16, height: u16) -> (u16, u16) {
    let w = width.clamp(320, 3840) & !1;
    let h = height.clamp(240, 2160) & !1;
    (w, h)
}

pub(crate) fn pack_dims(width: u16, height: u16) -> u32 {
    (u32::from(width) << 16) | u32::from(height)
}

pub(crate) fn unpack_dims(packed: u32) -> (u16, u16) {
    let w = u16::try_from(packed >> 16).unwrap_or(1280).max(1);
    let h = u16::try_from(packed & 0xffff).unwrap_or(720).max(1);
    (w, h)
}

pub(crate) fn scale_pointer_coords(
    x: u16,
    y: u16,
    encoded_dims: (u16, u16),
    mutter_dims: (u16, u16),
) -> (f64, f64) {
    let mx = f64::from(x) * f64::from(mutter_dims.0.max(1)) / f64::from(encoded_dims.0.max(1));
    let my = f64::from(y) * f64::from(mutter_dims.1.max(1)) / f64::from(encoded_dims.1.max(1));
    (mx, my)
}

/// Spawn platform-appropriate host clipboard tasks (`wl-copy`/`wl-paste` on
/// Linux, `pbcopy`/`pbpaste` on macOS) wired to `streams` with echo suppression.
pub fn spawn_host_clipboard_tasks(
    policy: pqpn_transport::ClipboardPolicy,
    streams: &mut LiveSessionStreams,
) -> Vec<tokio::task::JoinHandle<()>> {
    use pqpn_transport::ClipboardPolicy;

    let mut tasks = Vec::new();
    if policy == ClipboardPolicy::Disabled {
        return tasks;
    }
    let last_remote = Arc::new(std::sync::Mutex::new(String::new()));
    if matches!(
        policy,
        ClipboardPolicy::ToHost | ClipboardPolicy::Bidirectional
    ) {
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let last = Arc::clone(&last_remote);
        tasks.push(tokio::spawn(async move {
            while let Some(text) = rx.recv().await {
                if let Ok(mut guard) = last.lock() {
                    guard.clone_from(&text);
                }
                let _ = write_host_clipboard(&text).await;
            }
        }));
        streams.clipboard_tx = Some(tx);
    }
    if matches!(
        policy,
        ClipboardPolicy::FromHost | ClipboardPolicy::Bidirectional
    ) {
        let (tx, rx) = mpsc::channel::<String>(8);
        let last = Arc::clone(&last_remote);
        tasks.push(tokio::spawn(async move {
            let mut prev = read_host_clipboard().await.unwrap_or_default();
            let mut tick = tokio::time::interval(Duration::from_millis(600));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let _ = tick.tick().await;
            loop {
                tick.tick().await;
                let Some(cur) = read_host_clipboard().await else {
                    continue;
                };
                if cur.is_empty() || cur == prev {
                    continue;
                }
                let is_echo = last.lock().is_ok_and(|g| *g == cur);
                prev.clone_from(&cur);
                if is_echo {
                    continue;
                }
                if tx.send(cur).await.is_err() {
                    break;
                }
            }
        }));
        streams.clipboard_rx = Some(rx);
    }
    tasks
}

fn host_clipboard_commands(
    os: &str,
) -> Option<(
    &'static str,
    &'static [&'static str],
    &'static str,
    &'static [&'static str],
)> {
    match os {
        "macos" => Some(("pbcopy", &[], "pbpaste", &[])),
        "linux" => Some((
            "wl-copy",
            &["--type", "text/plain;charset=utf-8"],
            "wl-paste",
            &["--no-newline", "--type", "text/plain;charset=utf-8"],
        )),
        _ => None,
    }
}

async fn write_host_clipboard(text: &str) -> Result<()> {
    use tokio::io::AsyncWriteExt as _;

    if text.len() > crate::ironrdp_clip::MAX_CLIPBOARD_TEXT_BYTES {
        return Ok(());
    }
    let Some((bin, args, _, _)) = host_clipboard_commands(std::env::consts::OS) else {
        return Ok(());
    };
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| Error::Protocol(format!("spawn {bin}: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ =
            tokio::time::timeout(Duration::from_secs(5), stdin.write_all(text.as_bytes())).await;
    }
    let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    Ok(())
}

async fn read_host_clipboard() -> Option<String> {
    let (_, _, bin, args) = host_clipboard_commands(std::env::consts::OS)?;
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(5), cmd.output())
        .await
        .ok()?
        .ok()?;
    if !out.status.success() || out.stdout.len() > crate::ironrdp_clip::MAX_CLIPBOARD_TEXT_BYTES {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

/// Active GNOME/Mutter desktop capture + input injection bridge (Linux).
#[cfg(target_os = "linux")]
pub struct MutterDesktopBridge {
    conn: zbus::Connection,
    rd_session_path: OwnedObjectPath,
    video_handle: VideoCaptureHandle,
    audio_child: Option<Child>,
    bg_tasks: Vec<tokio::task::JoinHandle<()>>,
}

#[cfg(target_os = "linux")]
impl std::fmt::Debug for MutterDesktopBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MutterDesktopBridge")
            .field("rd_session_path", &self.rd_session_path)
            .field("has_audio", &self.audio_child.is_some())
            .field("bg_tasks", &self.bg_tasks.len())
            .finish_non_exhaustive()
    }
}

#[cfg(target_os = "linux")]
impl Drop for MutterDesktopBridge {
    fn drop(&mut self) {
        for task in self.bg_tasks.drain(..) {
            task.abort();
        }
    }
}

#[cfg(target_os = "linux")]
impl DesktopBridge for MutterDesktopBridge {
    fn stop(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(MutterDesktopBridge::stop(*self))
    }
}

#[cfg(target_os = "linux")]
impl MutterDesktopBridge {
    /// Start a Mutter `RemoteDesktop` + `ScreenCast` session and attach `GStreamer`
    /// H.264 video capture, optional 48 kHz Opus audio capture, and directional
    /// Wayland clipboard synchronization.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] if Mutter D-Bus session creation fails, no
    /// `PipeWire` stream node arrives in time, or `gst-launch-1.0` cannot start.
    pub async fn start(
        config: DesktopBridgeConfig,
    ) -> Result<(Self, LiveSessionStreams, Arc<dyn InputSink>)> {
        let (width, height) =
            clamp_resize_dims(config.dimensions.width(), config.dimensions.height());
        let enable_audio = config.audio == AudioCapture::Enabled;
        let conn = zbus::Connection::session()
            .await
            .map_err(|e| Error::Protocol(format!("D-Bus session connect failed: {e}")))?;
        let (rd_session_path, node_id, mapping_id, stream_size) =
            open_mutter_screencast_session(&conn, config.target).await?;
        let mutter_dims = stream_size.unwrap_or((width, height));

        tracing::info!(
            node_id,
            %mapping_id,
            width,
            height,
            mutter_width = mutter_dims.0,
            mutter_height = mutter_dims.1,
            enable_audio,
            "Mutter RemoteDesktop + ScreenCast PipeWire bridge ready"
        );

        let mut bg_tasks = Vec::new();
        let (video_tx, video_rx) = mpsc::channel::<VideoFrame>(8);
        let initial_video = match spawn_h264_capture(node_id, width, height, video_tx.clone()) {
            Ok(v) => v,
            Err(e) => {
                if let Ok(rd_sess) = zbus::Proxy::new(
                    &conn,
                    MUTTER_RD_DEST,
                    rd_session_path.as_str(),
                    MUTTER_RD_SESSION_IFACE,
                )
                .await
                {
                    let _ = rd_sess.call::<_, _, ()>("Stop", &()).await;
                }
                return Err(e);
            }
        };
        let video_handle: VideoCaptureHandle = Arc::new(Mutex::new(Some(initial_video)));
        let encoded_dims = Arc::new(AtomicU32::new(pack_dims(width, height)));

        let (resize_tx, resize_rx) = mpsc::unbounded_channel::<(u16, u16)>();
        bg_tasks.push(tokio::spawn(run_resize_supervisor(
            node_id,
            (width, height),
            resize_rx,
            video_tx,
            Arc::clone(&video_handle),
            Arc::clone(&encoded_dims),
        )));

        let (audio_tx, audio_rx) = mpsc::channel::<AudioPacket>(32);
        let audio_child = if enable_audio {
            match spawn_opus_capture(audio_tx) {
                Ok((child, task)) => {
                    bg_tasks.push(task);
                    Some(child)
                }
                Err(e) => {
                    tracing::warn!(error = %e, "failed to start Opus audio capture; continuing without audio");
                    None
                }
            }
        } else {
            None
        };

        let (input_tx, input_rx) = mpsc::unbounded_channel::<FastPathInputEvent>();
        bg_tasks.push(tokio::spawn(run_mutter_input_loop(
            conn.clone(),
            rd_session_path.clone(),
            mapping_id,
            mutter_dims,
            Arc::clone(&encoded_dims),
            input_rx,
        )));
        let input_sink: Arc<dyn InputSink> = Arc::new(MutterInputSink { tx: input_tx });

        let mut streams = LiveSessionStreams {
            width,
            height,
            video_rx,
            audio_rx,
            resize_tx: Some(resize_tx),
            clipboard_rx: None,
            clipboard_tx: None,
            file_transfer: None,
        };
        bg_tasks.extend(spawn_host_clipboard_tasks(config.clipboard, &mut streams));
        let bridge = Self {
            conn,
            rd_session_path,
            video_handle,
            audio_child,
            bg_tasks,
        };
        Ok((bridge, streams, input_sink))
    }

    /// Consume this handle and gracefully stop `GStreamer` capture pipelines
    /// and close the Mutter session.
    pub async fn stop(mut self) {
        for t in self.bg_tasks.drain(..) {
            t.abort();
        }
        if let Some((mut c, task)) = self.video_handle.lock().await.take() {
            task.abort();
            let _ = c.kill().await;
            let _ = c.wait().await;
        }
        if let Some(mut c) = self.audio_child.take() {
            let _ = c.kill().await;
            let _ = c.wait().await;
        }
        if let Ok(rd_sess) = zbus::Proxy::new(
            &self.conn,
            MUTTER_RD_DEST,
            self.rd_session_path.as_str(),
            MUTTER_RD_SESSION_IFACE,
        )
        .await
        {
            let _ = rd_sess.call::<_, _, ()>("Stop", &()).await;
        }
    }
}

#[cfg(target_os = "linux")]
async fn run_resize_supervisor(
    node_id: u32,
    mut current: (u16, u16),
    mut resize_rx: mpsc::UnboundedReceiver<(u16, u16)>,
    video_tx: mpsc::Sender<VideoFrame>,
    video_handle: VideoCaptureHandle,
    encoded_dims: Arc<AtomicU32>,
) {
    while let Some(first) = resize_rx.recv().await {
        let mut target = clamp_resize_dims(first.0, first.1);
        // Debounce rapid window-drag resize bursts (250 ms).
        let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            match tokio::time::timeout(rem, resize_rx.recv()).await {
                Ok(Some(next)) => target = clamp_resize_dims(next.0, next.1),
                Ok(None) => return,
                Err(_) => break,
            }
        }
        if target == current {
            continue;
        }
        tracing::info!(
            old_w = current.0,
            old_h = current.1,
            new_w = target.0,
            new_h = target.1,
            "applying DisplayControl dynamic resize to PipeWire H.264 capture"
        );
        let mut guard = video_handle.lock().await;
        if let Some((mut old_child, old_task)) = guard.take() {
            old_task.abort();
            let _ = old_child.kill().await;
            let _ = old_child.wait().await;
        }
        match spawn_h264_capture(node_id, target.0, target.1, video_tx.clone()) {
            Ok(new_pair) => {
                *guard = Some(new_pair);
                current = target;
                encoded_dims.store(pack_dims(target.0, target.1), Ordering::Relaxed);
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed to restart H.264 capture after resize");
            }
        }
    }
}

#[cfg(target_os = "linux")]
async fn open_mutter_screencast_session(
    conn: &zbus::Connection,
    target: DesktopCaptureTarget,
) -> Result<(OwnedObjectPath, u32, String, Option<(u16, u16)>)> {
    let rd_proxy = zbus::Proxy::new(conn, MUTTER_RD_DEST, MUTTER_RD_PATH, MUTTER_RD_IFACE)
        .await
        .map_err(|e| Error::Protocol(format!("Mutter RemoteDesktop proxy: {e}")))?;
    let rd_session_path: OwnedObjectPath = rd_proxy
        .call("CreateSession", &())
        .await
        .map_err(|e| Error::Protocol(format!("Mutter RemoteDesktop.CreateSession: {e}")))?;

    let rd_sess = zbus::Proxy::new(
        conn,
        MUTTER_RD_DEST,
        rd_session_path.as_str(),
        MUTTER_RD_SESSION_IFACE,
    )
    .await
    .map_err(|e| Error::Protocol(format!("RemoteDesktop session proxy: {e}")))?;
    let rd_session_id: String = rd_sess
        .get_property("SessionId")
        .await
        .map_err(|e| Error::Protocol(format!("RemoteDesktop SessionId property: {e}")))?;

    let sc_proxy = zbus::Proxy::new(conn, MUTTER_SC_DEST, MUTTER_SC_PATH, MUTTER_SC_IFACE)
        .await
        .map_err(|e| Error::Protocol(format!("Mutter ScreenCast proxy: {e}")))?;
    let mut sc_props: HashMap<&str, Value<'_>> = HashMap::new();
    sc_props.insert("remote-desktop-session-id", Value::from(rd_session_id));
    let sc_session_path: OwnedObjectPath = sc_proxy
        .call("CreateSession", &(sc_props,))
        .await
        .map_err(|e| Error::Protocol(format!("Mutter ScreenCast.CreateSession: {e}")))?;

    let sc_sess = zbus::Proxy::new(
        conn,
        MUTTER_SC_DEST,
        sc_session_path.as_str(),
        MUTTER_SC_SESSION_IFACE,
    )
    .await
    .map_err(|e| Error::Protocol(format!("ScreenCast session proxy: {e}")))?;

    let stream_path = open_screencast_stream(conn, &sc_sess, target).await?;
    let stream_proxy = zbus::Proxy::new(
        conn,
        MUTTER_SC_DEST,
        stream_path.as_str(),
        MUTTER_SC_STREAM_IFACE,
    )
    .await
    .map_err(|e| Error::Protocol(format!("ScreenCast stream proxy: {e}")))?;
    let mut pw_signals = stream_proxy
        .receive_signal("PipeWireStreamAdded")
        .await
        .map_err(|e| Error::Protocol(format!("PipeWireStreamAdded subscribe: {e}")))?;

    rd_sess
        .call::<_, _, ()>("Start", &())
        .await
        .map_err(|e| Error::Protocol(format!("RemoteDesktop.Session.Start: {e}")))?;

    let node_id = tokio::time::timeout(Duration::from_secs(10), async {
        use std::pin::Pin;
        use zbus::export::futures_core::Stream as _;

        while let Some(msg) =
            std::future::poll_fn(|cx| Pin::new(&mut pw_signals).poll_next(cx)).await
        {
            if let Ok((id,)) = msg.body().deserialize::<(u32,)>() {
                return Ok(id);
            }
        }
        Err(Error::Protocol(
            "PipeWireStreamAdded signal stream closed prematurely".to_owned(),
        ))
    })
    .await
    .map_err(|_| Error::Protocol("timed out waiting for PipeWireStreamAdded".to_owned()))??;

    let params: HashMap<String, OwnedValue> = stream_proxy
        .get_property("Parameters")
        .await
        .unwrap_or_default();
    let mapping_id = params
        .get("mapping-id")
        .and_then(|v| <&str>::try_from(v).ok())
        .map_or_else(|| stream_path.as_str().to_owned(), ToOwned::to_owned);
    let stream_size = params
        .get("size")
        .and_then(|v| <(i32, i32)>::try_from(v.clone()).ok())
        .and_then(|(w, h)| {
            let w16 = u16::try_from(w).ok()?;
            let h16 = u16::try_from(h).ok()?;
            (w16 > 0 && h16 > 0).then_some((w16, h16))
        });
    Ok((rd_session_path, node_id, mapping_id, stream_size))
}

#[cfg(target_os = "linux")]
async fn open_screencast_stream(
    conn: &zbus::Connection,
    sc_sess: &zbus::Proxy<'_>,
    target: DesktopCaptureTarget,
) -> Result<OwnedObjectPath> {
    let mut rec_props: HashMap<&str, Value<'_>> = HashMap::new();
    rec_props.insert("cursor-mode", Value::from(1u32)); // embedded cursor
    match target {
        DesktopCaptureTarget::Virtual => sc_sess
            .call("RecordVirtual", &(rec_props,))
            .await
            .map_err(|e| Error::Protocol(format!("ScreenCast.RecordVirtual: {e}"))),
        DesktopCaptureTarget::Monitor(connector) => sc_sess
            .call("RecordMonitor", &(connector.as_str(), rec_props))
            .await
            .map_err(|e| Error::Protocol(format!("ScreenCast.RecordMonitor({connector}): {e}"))),
        DesktopCaptureTarget::PrimaryMonitor => {
            let connector = detect_primary_connector(conn)
                .await
                .unwrap_or_else(|| "Meta-0".to_owned());
            match sc_sess
                .call("RecordMonitor", &(connector.as_str(), rec_props.clone()))
                .await
            {
                Ok(p) => Ok(p),
                Err(_) => sc_sess
                    .call("RecordVirtual", &(rec_props,))
                    .await
                    .map_err(|e| {
                        Error::Protocol(format!(
                            "ScreenCast RecordMonitor({connector}) and RecordVirtual both failed: {e}"
                        ))
                    }),
            }
        }
    }
}

#[cfg(target_os = "linux")]
type DisplayMonitorSpec = (String, String, String, String);
#[cfg(target_os = "linux")]
type DisplayMode = (
    String,
    i32,
    i32,
    f64,
    f64,
    Vec<f64>,
    HashMap<String, OwnedValue>,
);
#[cfg(target_os = "linux")]
type DisplayPhysicalMonitor = (
    DisplayMonitorSpec,
    Vec<DisplayMode>,
    HashMap<String, OwnedValue>,
);
#[cfg(target_os = "linux")]
type DisplayLogicalMonitor = (
    i32,
    i32,
    f64,
    u32,
    bool,
    Vec<DisplayMonitorSpec>,
    HashMap<String, OwnedValue>,
);

#[cfg(target_os = "linux")]
async fn detect_primary_connector(conn: &zbus::Connection) -> Option<String> {
    // Query org.gnome.Mutter.DisplayConfig.GetCurrentState -> logical_monitors[0].monitors[0].connector.
    let proxy = zbus::Proxy::new(
        conn,
        "org.gnome.Mutter.DisplayConfig",
        "/org/gnome/Mutter/DisplayConfig",
        "org.gnome.Mutter.DisplayConfig",
    )
    .await
    .ok()?;
    let msg = proxy.call_method("GetCurrentState", &()).await.ok()?;
    let (_serial, physical, logical, _props): (
        u32,
        Vec<DisplayPhysicalMonitor>,
        Vec<DisplayLogicalMonitor>,
        HashMap<String, OwnedValue>,
    ) = msg.body().deserialize().ok()?;
    if let Some(primary) = logical.iter().find(|lm| lm.4)
        && let Some(spec) = primary.5.first()
    {
        return Some(spec.0.clone());
    }
    physical.first().map(|pm| pm.0.0.clone())
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum H264EncoderKind {
    VaApi,
    OpenH264,
}

#[cfg(target_os = "linux")]
fn detect_h264_encoder() -> H264EncoderKind {
    static ENCODER: OnceLock<H264EncoderKind> = OnceLock::new();
    *ENCODER.get_or_init(|| {
        if std::env::var("PQPN_HW_ENCODE")
            .is_ok_and(|v| v == "0" || v.eq_ignore_ascii_case("false"))
        {
            return H264EncoderKind::OpenH264;
        }
        if std::fs::File::open("/dev/dri/renderD128").is_err() {
            return H264EncoderKind::OpenH264;
        }
        let ok = std::process::Command::new("gst-inspect-1.0")
            .arg("vah264enc")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            tracing::info!("using VA-API hardware H.264 encoder (vah264enc)");
            H264EncoderKind::VaApi
        } else {
            H264EncoderKind::OpenH264
        }
    })
}

#[cfg(target_os = "linux")]
fn gst_h264_capture_args(
    node_id: u32,
    width: u16,
    height: u16,
    encoder: H264EncoderKind,
) -> Vec<String> {
    let mut args = vec![
        "-q".to_owned(),
        "pipewiresrc".to_owned(),
        format!("path={node_id}"),
        "do-timestamp=true".to_owned(),
        "keepalive-time=100".to_owned(),
        "!".to_owned(),
        "videorate".to_owned(),
        "!".to_owned(),
        "video/x-raw,framerate=20/1".to_owned(),
        "!".to_owned(),
        "videoscale".to_owned(),
        "!".to_owned(),
        "videoconvert".to_owned(),
        "!".to_owned(),
    ];
    match encoder {
        H264EncoderKind::VaApi => {
            args.extend([
                format!("video/x-raw,format=NV12,width={width},height={height}"),
                "!".to_owned(),
                "vah264enc".to_owned(),
                "bitrate=3500".to_owned(),
                "key-int-max=25".to_owned(),
                "target-usage=7".to_owned(),
            ]);
        }
        H264EncoderKind::OpenH264 => {
            args.extend([
                format!("video/x-raw,format=I420,width={width},height={height}"),
                "!".to_owned(),
                "openh264enc".to_owned(),
                "bitrate=3500000".to_owned(),
                "complexity=low".to_owned(),
                "gop-size=25".to_owned(),
                "rate-control=bitrate".to_owned(),
            ]);
        }
    }
    args.extend([
        "!".to_owned(),
        "h264parse".to_owned(),
        "config-interval=1".to_owned(),
        "!".to_owned(),
        "video/x-h264,stream-format=byte-stream,alignment=au".to_owned(),
        "!".to_owned(),
        "fdsink".to_owned(),
        "fd=1".to_owned(),
    ]);
    args
}

#[cfg(target_os = "linux")]
async fn pump_h264_stdout(
    mut stdout: tokio::process::ChildStdout,
    width: u16,
    height: u16,
    tx: &mpsc::Sender<VideoFrame>,
) -> usize {
    let mut splitter = AnnexBAuSplitter::default();
    let mut buf = vec![0u8; 65_536];
    let mut emitted = 0usize;
    while let Ok(n) = stdout.read(&mut buf).await {
        if n == 0 {
            break;
        }
        for au in splitter.push(&buf[..n]) {
            emitted += 1;
            if tx
                .send(VideoFrame::H264 {
                    width,
                    height,
                    annex_b: au,
                })
                .await
                .is_err()
            {
                return emitted;
            }
        }
    }
    emitted
}

#[cfg(target_os = "linux")]
fn spawn_h264_capture(
    node_id: u32,
    width: u16,
    height: u16,
    tx: mpsc::Sender<VideoFrame>,
) -> Result<(Child, tokio::task::JoinHandle<()>)> {
    let preferred = detect_h264_encoder();
    let mut cmd = Command::new("gst-launch-1.0");
    cmd.args(gst_h264_capture_args(node_id, width, height, preferred))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(first_err) if preferred == H264EncoderKind::VaApi => {
            tracing::warn!(error = %first_err, "VA-API H.264 spawn failed; retrying with OpenH264");
            Command::new("gst-launch-1.0")
                .args(gst_h264_capture_args(
                    node_id,
                    width,
                    height,
                    H264EncoderKind::OpenH264,
                ))
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .map_err(|e| {
                    Error::Protocol(format!("spawn gst-launch-1.0 H.264 capture failed: {e}"))
                })?
        }
        Err(e) => {
            return Err(Error::Protocol(format!(
                "spawn gst-launch-1.0 H.264 capture failed: {e}"
            )));
        }
    };
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| Error::Protocol("H.264 capture stdout unavailable".to_owned()))?;
    let mut stderr = child.stderr.take();

    let task = tokio::spawn(async move {
        let emitted = pump_h264_stdout(stdout, width, height, &tx).await;
        if emitted == 0 && preferred == H264EncoderKind::VaApi {
            if let Some(mut se) = stderr.take() {
                let mut err_buf = Vec::new();
                let _ = se.read_to_end(&mut err_buf).await;
                let msg = String::from_utf8_lossy(&err_buf);
                tracing::warn!(stderr = %msg.trim(), "VA-API H.264 emitted 0 frames; falling back to OpenH264");
            }
            if let Ok(mut sw_child) = Command::new("gst-launch-1.0")
                .args(gst_h264_capture_args(
                    node_id,
                    width,
                    height,
                    H264EncoderKind::OpenH264,
                ))
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                && let Some(sw_out) = sw_child.stdout.take()
            {
                let _ = pump_h264_stdout(sw_out, width, height, &tx).await;
                let _ = sw_child.kill().await;
            }
        }
    });
    Ok((child, task))
}

#[cfg(target_os = "linux")]
fn spawn_opus_capture(
    tx: mpsc::Sender<AudioPacket>,
) -> Result<(Child, tokio::task::JoinHandle<()>)> {
    let mut cmd = Command::new("gst-launch-1.0");
    cmd.args([
        "-q",
        "pulsesrc",
        "device=@DEFAULT_MONITOR@",
        "!",
        "audio/x-raw,rate=48000,channels=2,format=S16LE",
        "!",
        "opusenc",
        "bitrate=128000",
        "frame-size=20",
        "!",
        "oggmux",
        "max-delay=20000000",
        "max-page-delay=20000000",
        "!",
        "fdsink",
        "fd=1",
    ]);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| Error::Protocol(format!("spawn gst-launch-1.0 Opus capture failed: {e}")))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| Error::Protocol("Opus capture stdout unavailable".to_owned()))?;

    let task = tokio::spawn(async move {
        let mut extractor = OggOpusExtractor::default();
        let started = Instant::now();
        let mut buf = vec![0u8; 16_384];
        while let Ok(n) = stdout.read(&mut buf).await {
            if n == 0 {
                break;
            }
            for opus_frame in extractor.push(&buf[..n]) {
                let ts_ms = u32::try_from(started.elapsed().as_millis() & u128::from(u32::MAX))
                    .unwrap_or(0);
                if tx
                    .send(AudioPacket {
                        codec: AudioCodec::Opus,
                        sample_rate: 48_000,
                        channels: 2,
                        timestamp_ms: ts_ms,
                        data: opus_frame,
                    })
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
    });
    Ok((child, task))
}

// ── Annex-B H.264 Access-Unit Splitter ──────────────────────────────────────

/// Maximum bytes retained in [`AnnexBAuSplitter`] before resetting on malformed streams (16 MiB).
const MAX_ANNEX_B_BUF_BYTES: usize = 16 * 1024 * 1024;

/// Maximum bytes retained in [`OggOpusExtractor`] before resetting on malformed streams (1 MiB).
const MAX_OGG_BUF_BYTES: usize = 1024 * 1024;

#[derive(Debug, Default)]
enum AuBuffer {
    #[default]
    Empty,
    HeaderOnly(Vec<u8>),
    WithVcl(Vec<u8>),
}

impl AuBuffer {
    fn reset(&mut self) {
        *self = Self::Empty;
    }

    fn flush_if_vcl(&mut self, out: &mut Vec<Vec<u8>>) {
        if matches!(self, Self::WithVcl(_))
            && let Self::WithVcl(buf) = std::mem::take(self)
            && !buf.is_empty()
        {
            out.push(buf);
        }
    }
}

/// Incrementally splits a raw Annex-B (`00 00 00 01`) H.264 byte stream into
/// complete Access Units (bundling SPS/PPS/SEI together with their following
/// IDR slice, and emitting each VCL frame cleanly).
#[derive(Debug, Default)]
pub struct AnnexBAuSplitter {
    raw: Vec<u8>,
    cur_au: AuBuffer,
}

impl AnnexBAuSplitter {
    /// Feed newly read Annex-B bytes and return any completed Access Units.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        if self.raw.len().saturating_add(bytes.len()) > MAX_ANNEX_B_BUF_BYTES {
            self.raw.clear();
            self.cur_au.reset();
        }
        self.raw.extend_from_slice(bytes);
        let mut completed = Vec::new();
        let mut starts = find_annex_b_starts(&self.raw);
        if starts.len() < 2 {
            return completed;
        }
        let last_start = starts.pop().unwrap_or(0);
        for pair in starts.windows(2) {
            ingest_complete_nal(
                &mut self.cur_au,
                &self.raw[pair[0]..pair[1]],
                &mut completed,
            );
        }
        if let Some(&prev) = starts.last() {
            ingest_complete_nal(
                &mut self.cur_au,
                &self.raw[prev..last_start],
                &mut completed,
            );
        }
        // Only flush immediately if the trailing start code begins a non-continuation
        // NAL (non-VCL or new slice with first_mb_in_slice == 0).
        if matches!(self.cur_au, AuBuffer::WithVcl(_))
            && starts_new_access_unit(&self.raw[last_start..])
        {
            self.cur_au.flush_if_vcl(&mut completed);
        }
        self.raw.drain(..last_start);
        completed
    }
}

fn starts_new_access_unit(nal: &[u8]) -> bool {
    let sc_len = if nal.starts_with(&[0, 0, 0, 1]) {
        4
    } else if nal.starts_with(&[0, 0, 1]) {
        3
    } else {
        return true;
    };
    if nal.len() <= sc_len {
        return true;
    }
    let nal_type = nal[sc_len] & 0x1f;
    let is_vcl = nal_type == 1 || nal_type == 5;
    if !is_vcl {
        return true;
    }
    // In H.264 Exp-Golomb, `first_mb_in_slice == 0` encodes as leading `1` bit (`0x80`).
    nal.get(sc_len + 1).is_none_or(|&b| (b & 0x80) != 0)
}

fn ingest_complete_nal(cur_au: &mut AuBuffer, nal: &[u8], out: &mut Vec<Vec<u8>>) {
    let sc_len = if nal.starts_with(&[0, 0, 0, 1]) {
        4
    } else if nal.starts_with(&[0, 0, 1]) {
        3
    } else {
        return;
    };
    if nal.len() <= sc_len {
        return;
    }
    let nal_type = nal[sc_len] & 0x1f;
    let is_vcl = nal_type == 1 || nal_type == 5;
    if matches!(cur_au, AuBuffer::WithVcl(_)) && starts_new_access_unit(nal) {
        cur_au.flush_if_vcl(out);
    }
    let (mut buf, had_vcl) = match std::mem::take(cur_au) {
        AuBuffer::Empty => (Vec::new(), false),
        AuBuffer::HeaderOnly(b) => (b, false),
        AuBuffer::WithVcl(b) => (b, true),
    };
    if buf.len().saturating_add(nal.len()) > MAX_ANNEX_B_BUF_BYTES {
        buf.clear();
        if is_vcl {
            buf.extend_from_slice(nal);
            *cur_au = AuBuffer::WithVcl(buf);
        } else {
            buf.extend_from_slice(nal);
            *cur_au = AuBuffer::HeaderOnly(buf);
        }
        return;
    }
    buf.extend_from_slice(nal);
    *cur_au = if had_vcl || is_vcl {
        AuBuffer::WithVcl(buf)
    } else {
        AuBuffer::HeaderOnly(buf)
    };
}

fn find_annex_b_starts(buf: &[u8]) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut i = 0usize;
    while i + 3 < buf.len() {
        if buf[i] == 0 && buf[i + 1] == 0 {
            if buf[i + 2] == 0 && buf[i + 3] == 1 {
                starts.push(i);
                i += 4;
                continue;
            }
            if buf[i + 2] == 1 {
                starts.push(i);
                i += 3;
                continue;
            }
        }
        i += 1;
    }
    starts
}

// ── Ogg-Opus Packet Extractor ───────────────────────────────────────────────

/// Extracts raw Opus packets from an Ogg-Opus byte stream (`oggmux`),
/// automatically skipping the initial `OpusHead` and `OpusTags` header packets.
#[derive(Debug, Default)]
pub struct OggOpusExtractor {
    buf: Vec<u8>,
    partial_packet: Vec<u8>,
}

impl OggOpusExtractor {
    /// Feed newly read Ogg bytes and return every complete raw Opus audio packet.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        if self.buf.len().saturating_add(bytes.len()) > MAX_OGG_BUF_BYTES {
            self.buf.clear();
            self.partial_packet.clear();
        }
        self.buf.extend_from_slice(bytes);
        let mut packets = Vec::new();
        loop {
            // Find "OggS" sync capture pattern.
            let Some(pos) = self.buf.windows(4).position(|w| w == b"OggS") else {
                if self.buf.len() > 3 {
                    let keep = self.buf.len() - 3;
                    self.buf.drain(..keep);
                }
                break;
            };
            if pos > 0 {
                self.buf.drain(..pos);
            }
            if self.buf.len() < 27 {
                break;
            }
            let num_segs = usize::from(self.buf[26]);
            let header_len = 27 + num_segs;
            if self.buf.len() < header_len {
                break;
            }
            let body_len: usize = self.buf[27..header_len]
                .iter()
                .map(|&l| usize::from(l))
                .sum();
            let page_len = header_len + body_len;
            if self.buf.len() < page_len {
                break;
            }
            let page: Vec<u8> = self.buf.drain(..page_len).collect();
            let mut off = header_len;
            for &seg_len_u8 in &page[27..header_len] {
                let seg_len = usize::from(seg_len_u8);
                if self.partial_packet.len().saturating_add(seg_len) > MAX_OGG_BUF_BYTES {
                    self.partial_packet.clear();
                } else {
                    self.partial_packet
                        .extend_from_slice(&page[off..off + seg_len]);
                }
                off += seg_len;
                if seg_len_u8 < 255 {
                    let pkt = std::mem::take(&mut self.partial_packet);
                    if !pkt.is_empty()
                        && !pkt.starts_with(b"OpusHead")
                        && !pkt.starts_with(b"OpusTags")
                    {
                        packets.push(pkt);
                    }
                }
            }
        }
        packets
    }
}

// ── Mutter D-Bus Input Injection ────────────────────────────────────────────

#[cfg(target_os = "linux")]
struct MutterInputSink {
    tx: mpsc::UnboundedSender<FastPathInputEvent>,
}

#[cfg(target_os = "linux")]
impl InputSink for MutterInputSink {
    fn on_input(&self, event: FastPathInputEvent) {
        let _ = self.tx.send(event);
    }
}

#[cfg(target_os = "linux")]
async fn run_mutter_input_loop(
    conn: zbus::Connection,
    rd_session_path: OwnedObjectPath,
    mapping_id: String,
    mutter_dims: (u16, u16),
    encoded_dims: Arc<AtomicU32>,
    mut rx: mpsc::UnboundedReceiver<FastPathInputEvent>,
) {
    let Ok(rd_sess) = zbus::Proxy::new(
        &conn,
        MUTTER_RD_DEST,
        rd_session_path.as_str(),
        MUTTER_RD_SESSION_IFACE,
    )
    .await
    else {
        return;
    };

    while let Some(ev) = rx.recv().await {
        match ev {
            FastPathInputEvent::KeyboardEvent(flags, scancode) => {
                let pressed = !flags.contains(KeyboardFlags::RELEASE);
                if let Some(evdev) =
                    rdp_scancode_to_evdev(RdpScancode::from_fast_path(flags, scancode))
                {
                    let _ = rd_sess
                        .call::<_, _, ()>("NotifyKeyboardKeycode", &(evdev, pressed))
                        .await;
                }
            }
            FastPathInputEvent::MouseEvent(m) => {
                let has_button = m.flags.contains(PointerFlags::LEFT_BUTTON)
                    || m.flags.contains(PointerFlags::RIGHT_BUTTON)
                    || (m.flags.contains(PointerFlags::MIDDLE_BUTTON_OR_WHEEL)
                        && !m.flags.contains(PointerFlags::VERTICAL_WHEEL)
                        && !m.flags.contains(PointerFlags::HORIZONTAL_WHEEL));
                if m.flags.contains(PointerFlags::MOVE) || has_button {
                    let enc = unpack_dims(encoded_dims.load(Ordering::Relaxed));
                    let (mx, my) =
                        scale_pointer_coords(m.x_position, m.y_position, enc, mutter_dims);
                    let _ = rd_sess
                        .call::<_, _, ()>(
                            "NotifyPointerMotionAbsolute",
                            &(mapping_id.as_str(), mx, my),
                        )
                        .await;
                }
                let pressed = m.flags.contains(PointerFlags::DOWN);
                if m.flags.contains(PointerFlags::LEFT_BUTTON) {
                    let _ = rd_sess
                        .call::<_, _, ()>("NotifyPointerButton", &(BTN_LEFT, pressed))
                        .await;
                }
                if m.flags.contains(PointerFlags::RIGHT_BUTTON) {
                    let _ = rd_sess
                        .call::<_, _, ()>("NotifyPointerButton", &(BTN_RIGHT, pressed))
                        .await;
                }
                if m.flags.contains(PointerFlags::MIDDLE_BUTTON_OR_WHEEL)
                    && !m.flags.contains(PointerFlags::VERTICAL_WHEEL)
                    && !m.flags.contains(PointerFlags::HORIZONTAL_WHEEL)
                {
                    let _ = rd_sess
                        .call::<_, _, ()>("NotifyPointerButton", &(BTN_MIDDLE, pressed))
                        .await;
                }
                if m.flags.contains(PointerFlags::VERTICAL_WHEEL) {
                    let steps = if m.flags.contains(PointerFlags::WHEEL_NEGATIVE) {
                        1i32
                    } else {
                        -1i32
                    };
                    let _ = rd_sess
                        .call::<_, _, ()>("NotifyPointerAxisDiscrete", &(0u32, steps))
                        .await;
                }
                if m.flags.contains(PointerFlags::HORIZONTAL_WHEEL) {
                    let steps = if m.flags.contains(PointerFlags::WHEEL_NEGATIVE) {
                        -1i32
                    } else {
                        1i32
                    };
                    let _ = rd_sess
                        .call::<_, _, ()>("NotifyPointerAxisDiscrete", &(1u32, steps))
                        .await;
                }
            }
            FastPathInputEvent::MouseEventEx(mx) => {
                let pressed = mx.flags.contains(PointerXFlags::DOWN);
                if mx.flags.contains(PointerXFlags::BUTTON1) {
                    let _ = rd_sess
                        .call::<_, _, ()>("NotifyPointerButton", &(BTN_SIDE, pressed))
                        .await;
                }
                if mx.flags.contains(PointerXFlags::BUTTON2) {
                    let _ = rd_sess
                        .call::<_, _, ()>("NotifyPointerButton", &(BTN_EXTRA, pressed))
                        .await;
                }
            }
            _ => {}
        }
    }
}

/// Translate a typed [`RdpScancode`] into a Linux evdev keycode (`KEY_*`).
#[must_use]
pub const fn rdp_scancode_to_evdev(scancode: RdpScancode) -> Option<u32> {
    if !scancode.extended {
        // Non-extended AT Set-1 scancodes 0x01..=0x58 map 1:1 to Linux evdev KEY_* codes!
        return match scancode.code {
            0x01..=0x58 => Some(scancode.code as u32),
            _ => None,
        };
    }
    match scancode.code {
        0x1C => Some(96),  // KEY_KPENTER
        0x1D => Some(97),  // KEY_RIGHTCTRL
        0x35 => Some(98),  // KEY_KPSLASH
        0x37 => Some(99),  // KEY_SYSRQ
        0x38 => Some(100), // KEY_RIGHTALT
        0x47 => Some(102), // KEY_HOME
        0x48 => Some(103), // KEY_UP
        0x49 => Some(104), // KEY_PAGEUP
        0x4B => Some(105), // KEY_LEFT
        0x4D => Some(106), // KEY_RIGHT
        0x4F => Some(107), // KEY_END
        0x50 => Some(108), // KEY_DOWN
        0x51 => Some(109), // KEY_PAGEDOWN
        0x52 => Some(110), // KEY_INSERT
        0x53 => Some(111), // KEY_DELETE
        0x5B => Some(125), // KEY_LEFTMETA (Super)
        0x5C => Some(126), // KEY_RIGHTMETA
        0x5D => Some(127), // KEY_COMPOSE (Menu)
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn annex_b_splitter_bundles_sps_pps_idr_and_splits_p_frames() {
        let mut s = AnnexBAuSplitter::default();
        let sps = [0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1e];
        let pps = [0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80];
        let idr = [0, 0, 0, 1, 0x65, 0x88, 0x84, 0x21];
        let p1 = [0, 0, 0, 1, 0x41, 0x9a, 0x01, 0x02];
        let p2 = [0, 0, 0, 1, 0x41, 0x9b, 0x03, 0x04];

        let mut stream = Vec::new();
        stream.extend_from_slice(&sps);
        stream.extend_from_slice(&pps);
        stream.extend_from_slice(&idr);
        stream.extend_from_slice(&p1);
        stream.extend_from_slice(&p2);

        // Feed in tiny 5-byte chunks to verify arbitrary read-boundary resilience.
        let mut aus = Vec::new();
        for chunk in stream.chunks(5) {
            aus.extend(s.push(chunk));
        }
        assert_eq!(aus.len(), 2);
        let mut want_idr = Vec::new();
        want_idr.extend_from_slice(&sps);
        want_idr.extend_from_slice(&pps);
        want_idr.extend_from_slice(&idr);
        assert_eq!(aus[0], want_idr);
        assert_eq!(aus[1], p1);
    }

    #[test]
    fn ogg_opus_extractor_skips_headers_and_extracts_audio_packets() {
        fn make_ogg_page(segments: &[&[u8]]) -> Vec<u8> {
            let mut page = Vec::new();
            page.extend_from_slice(b"OggS");
            page.extend_from_slice(&[0u8; 22]); // version..checksum
            page.push(u8::try_from(segments.len()).expect("seg count"));
            for s in segments {
                page.push(u8::try_from(s.len()).expect("seg len"));
            }
            for s in segments {
                page.extend_from_slice(s);
            }
            page
        }

        let mut stream = Vec::new();
        stream.extend_from_slice(&make_ogg_page(&[b"OpusHead\x01\x02"]));
        stream.extend_from_slice(&make_ogg_page(&[b"OpusTags\x00\x00"]));
        stream.extend_from_slice(&make_ogg_page(&[b"\xf8\x01\x02\x03", b"\xf8\x04\x05"]));

        let mut ex = OggOpusExtractor::default();
        let mut pkts = Vec::new();
        for chunk in stream.chunks(7) {
            pkts.extend(ex.push(chunk));
        }
        assert_eq!(pkts, vec![vec![0xf8, 1, 2, 3], vec![0xf8, 4, 5]]);
    }

    #[test]
    fn scancode_mapping_covers_standard_and_extended_keys() {
        assert_eq!(rdp_scancode_to_evdev(RdpScancode::standard(0x1E)), Some(30)); // A
        assert_eq!(rdp_scancode_to_evdev(RdpScancode::standard(0x1C)), Some(28)); // Enter
        assert_eq!(
            rdp_scancode_to_evdev(RdpScancode::extended(0x48)),
            Some(103)
        ); // Up Arrow
        assert_eq!(
            rdp_scancode_to_evdev(RdpScancode::extended(0x5B)),
            Some(125)
        ); // Super
    }

    #[test]
    fn clamp_resize_dims_enforces_even_bounds_and_scales_pointer_coords() {
        assert_eq!(clamp_resize_dims(100, 100), (320, 240));
        assert_eq!(clamp_resize_dims(1921, 1081), (1920, 1080));
        assert_eq!(clamp_resize_dims(5000, 4000), (3840, 2160));
        assert_eq!(unpack_dims(pack_dims(1600, 900)), (1600, 900));

        let (mx, my) = scale_pointer_coords(320, 180, (640, 360), (1280, 720));
        assert!((mx - 640.0).abs() < 1e-6);
        assert!((my - 360.0).abs() < 1e-6);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn gst_h264_capture_args_builds_vaapi_and_openh264_pipelines() {
        let va = gst_h264_capture_args(42, 1280, 720, H264EncoderKind::VaApi);
        assert!(va.iter().any(|a| a == "vah264enc"));
        assert!(
            va.iter()
                .any(|a| a.contains("format=NV12,width=1280,height=720"))
        );

        let sw = gst_h264_capture_args(42, 1280, 720, H264EncoderKind::OpenH264);
        assert!(sw.iter().any(|a| a == "openh264enc"));
        assert!(
            sw.iter()
                .any(|a| a.contains("format=I420,width=1280,height=720"))
        );
    }

    #[test]
    fn host_clipboard_commands_select_platform_tools() {
        let (w_lin, _, r_lin, _) = host_clipboard_commands("linux").expect("linux clipboard");
        assert_eq!((w_lin, r_lin), ("wl-copy", "wl-paste"));

        let (w_mac, _, r_mac, _) = host_clipboard_commands("macos").expect("macos clipboard");
        assert_eq!((w_mac, r_mac), ("pbcopy", "pbpaste"));

        assert!(host_clipboard_commands("unknown").is_none());
    }

    #[test]
    fn decode_fast_path_input_preserves_wheel_magnitude_and_typed_states() {
        use ironrdp_pdu::input::mouse::MousePdu;

        let wheel = FastPathInputEvent::MouseEvent(MousePdu {
            flags: PointerFlags::VERTICAL_WHEEL | PointerFlags::WHEEL_NEGATIVE,
            number_of_wheel_rotation_units: 3,
            x_position: 100,
            y_position: 200,
        });
        assert_eq!(
            decode_fast_path_input(&wheel),
            vec![DecodedHostInput::Wheel {
                axis: ScrollAxis::Vertical,
                steps: -3,
                x: 100,
                y: 200,
            }]
        );

        let key = FastPathInputEvent::KeyboardEvent(
            KeyboardFlags::EXTENDED | KeyboardFlags::RELEASE,
            0x5B,
        );
        assert_eq!(
            decode_fast_path_input(&key),
            vec![DecodedHostInput::Key {
                scancode: RdpScancode::extended(0x5B),
                state: PressState::Released,
            }]
        );

        let sink = CallbackInputSink::new(|_| {});
        assert!(format!("{sink:?}").contains("CallbackInputSink"));
    }
}
