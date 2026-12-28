//! Native `#![forbid(unsafe_code)]` macOS desktop capture + input bridge
//! (`MacOsDesktopBridge`) for PQPN's integrated `IronRDP` server
//! (`mode = "console"`, `backend = "ironrdp"`, `plain-in-e2e`).
//!
//! - **Video capture + H.264:** spawns `gst-launch-1.0` using `AVFoundation`
//!   screen capture (`avfvideosrc capture-screen=true capture-screen-cursor=true`)
//!   with Apple `VideoToolbox` hardware H.264 encoding (`vtenc_h264`, falling
//!   back to `openh264enc`), feeding [`AnnexBAuSplitter`] into `MS-RDPEGFX`
//!   `AVC420` and supporting debounced `DisplayControl` dynamic resize.
//! - **Audio capture + Opus:** spawns `gst-launch-1.0` with `osxaudiosrc`
//!   (optional `PQPN_MACOS_AUDIO_DEVICE`) → 48 kHz stereo `opusenc` → `oggmux`,
//!   feeding [`OggOpusExtractor`] into `AUDIO_PLAYBACK_DVC`.
//! - **Input injection (`CGEventPost`):** spawns the companion
//!   `pqpn-macos-input` helper (`contrib/macos/pqpn-macos-input.swift`,
//!   requiring macOS Accessibility permission) and streams newline-delimited
//!   `key`/`move`/`button`/`wheel` commands translated from `IronRDP`
//!   Fast-Path events — preserving `#![forbid(unsafe_code)]` in Rust.
//! - **Clipboard (`CLIPRDR`):** reuses [`spawn_host_clipboard_tasks`]
//!   (`pbcopy` / `pbpaste`).

use std::future::Future;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use ironrdp_pdu::input::fast_path::{FastPathInputEvent, KeyboardFlags};
use ironrdp_pdu::input::mouse::PointerFlags;
use ironrdp_pdu::input::mouse_x::PointerXFlags;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, mpsc};

use crate::desktop_bridge::{
    AnnexBAuSplitter, AudioCapture, DesktopBridge, DesktopBridgeConfig, DesktopCaptureTarget,
    OggOpusExtractor, RdpScancode, clamp_resize_dims, pack_dims, scale_pointer_coords,
    spawn_host_clipboard_tasks, unpack_dims,
};
use crate::error::{Error, Result};
use crate::ironrdp_dvc::{AudioCodec, AudioPacket};
use crate::ironrdp_host::{InputSink, LiveSessionStreams, VideoFrame};

type VideoCaptureHandle = Arc<Mutex<Option<(Child, tokio::task::JoinHandle<()>)>>>;

/// Preferred `GStreamer` H.264 encoder element on macOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MacOsH264EncoderKind {
    /// Apple `VideoToolbox` hardware H.264 encoder (`vtenc_h264`).
    VideoToolbox,
    /// Software `OpenH264` fallback (`openh264enc`).
    OpenH264,
}

/// Active macOS desktop capture + input injection bridge (`mode = "console"`).
pub struct MacOsDesktopBridge {
    video_handle: VideoCaptureHandle,
    audio_child: Option<Child>,
    input_child: Option<Child>,
    bg_tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl std::fmt::Debug for MacOsDesktopBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacOsDesktopBridge")
            .field("has_audio", &self.audio_child.is_some())
            .field("has_input", &self.input_child.is_some())
            .field("bg_tasks", &self.bg_tasks.len())
            .finish_non_exhaustive()
    }
}

impl Drop for MacOsDesktopBridge {
    fn drop(&mut self) {
        for task in self.bg_tasks.drain(..) {
            task.abort();
        }
    }
}

impl DesktopBridge for MacOsDesktopBridge {
    fn stop(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(MacOsDesktopBridge::stop(*self))
    }
}

impl MacOsDesktopBridge {
    /// Start a live macOS desktop capture, input injection, and clipboard session.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] if `gst-launch-1.0` H.264 capture cannot
    /// be spawned.
    pub async fn start(
        config: DesktopBridgeConfig,
    ) -> Result<(Self, LiveSessionStreams, Arc<dyn InputSink>)> {
        let (width, height) =
            clamp_resize_dims(config.dimensions.width(), config.dimensions.height());
        let enable_audio = config.audio == AudioCapture::Enabled;
        let display_index = parse_macos_display_index(&config.target);

        let mut bg_tasks = Vec::new();
        let (video_tx, video_rx) = mpsc::channel::<VideoFrame>(8);
        let initial_video =
            spawn_macos_h264_capture(display_index, width, height, video_tx.clone())?;
        let video_handle: VideoCaptureHandle = Arc::new(Mutex::new(Some(initial_video)));
        let encoded_dims = Arc::new(AtomicU32::new(pack_dims(width, height)));

        let (resize_tx, resize_rx) = mpsc::unbounded_channel::<(u16, u16)>();
        bg_tasks.push(tokio::spawn(run_macos_resize_supervisor(
            display_index,
            (width, height),
            resize_rx,
            video_tx,
            Arc::clone(&video_handle),
            Arc::clone(&encoded_dims),
        )));

        let (audio_tx, audio_rx) = mpsc::channel::<AudioPacket>(32);
        let audio_child = if enable_audio {
            match spawn_macos_opus_capture(audio_tx) {
                Ok((child, task)) => {
                    bg_tasks.push(task);
                    Some(child)
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "failed to start macOS Opus audio capture; continuing without audio"
                    );
                    None
                }
            }
        } else {
            None
        };

        let (input_tx, input_rx) = mpsc::unbounded_channel::<FastPathInputEvent>();
        let input_child = match spawn_macos_input_helper(display_index).await {
            Ok((child, stdin, display_dims, stdout_drain)) => {
                bg_tasks.push(stdout_drain);
                let dims = display_dims.unwrap_or((width, height));
                bg_tasks.push(tokio::spawn(run_macos_input_loop(
                    stdin,
                    dims,
                    Arc::clone(&encoded_dims),
                    input_rx,
                )));
                Some(child)
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "pqpn-macos-input helper unavailable; remote keyboard/pointer input disabled"
                );
                None
            }
        };

        let input_sink: Arc<dyn InputSink> = Arc::new(MacOsInputSink { tx: input_tx });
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
            video_handle,
            audio_child,
            input_child,
            bg_tasks,
        };
        Ok((bridge, streams, input_sink))
    }

    /// Consume this handle and gracefully stop video/audio capture pipelines
    /// and the input helper.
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
        if let Some(mut c) = self.input_child.take() {
            let _ = c.kill().await;
            let _ = c.wait().await;
        }
    }
}

struct MacOsInputSink {
    tx: mpsc::UnboundedSender<FastPathInputEvent>,
}

impl InputSink for MacOsInputSink {
    fn on_input(&self, event: FastPathInputEvent) {
        let _ = self.tx.send(event);
    }
}

/// Parse an optional `AVFoundation` display index from [`DesktopCaptureTarget`].
///
/// Accepts numeric strings like `"0"`, `"1"`, or `"display:1"`.
#[must_use]
pub fn parse_macos_display_index(target: &DesktopCaptureTarget) -> Option<u32> {
    match target {
        DesktopCaptureTarget::PrimaryMonitor | DesktopCaptureTarget::Virtual => None,
        DesktopCaptureTarget::Monitor(name) => {
            let s = name.strip_prefix("display:").unwrap_or(name).trim();
            s.parse::<u32>().ok()
        }
    }
}

/// Probe whether `vtenc_h264` (`VideoToolbox`) is available in `GStreamer`.
#[must_use]
pub fn detect_macos_h264_encoder() -> MacOsH264EncoderKind {
    static ENCODER: OnceLock<MacOsH264EncoderKind> = OnceLock::new();
    *ENCODER.get_or_init(|| {
        if std::env::var("PQPN_HW_ENCODE")
            .is_ok_and(|v| v == "0" || v.eq_ignore_ascii_case("false"))
        {
            return MacOsH264EncoderKind::OpenH264;
        }
        let ok = std::process::Command::new("gst-inspect-1.0")
            .arg("vtenc_h264")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            MacOsH264EncoderKind::VideoToolbox
        } else {
            MacOsH264EncoderKind::OpenH264
        }
    })
}

/// Build `gst-launch-1.0` arguments for macOS `AVFoundation` screen capture
/// encoded to Annex-B H.264 (`vtenc_h264` or `openh264enc`).
#[must_use]
pub fn gst_macos_h264_capture_args(
    display_index: Option<u32>,
    width: u16,
    height: u16,
    encoder: MacOsH264EncoderKind,
) -> Vec<String> {
    let mut args = vec![
        "-q".to_owned(),
        "avfvideosrc".to_owned(),
        "capture-screen=true".to_owned(),
        "capture-screen-cursor=true".to_owned(),
        "do-timestamp=true".to_owned(),
    ];
    if let Some(idx) = display_index {
        args.push(format!("device-index={idx}"));
    }
    args.extend([
        "!".to_owned(),
        "videorate".to_owned(),
        "!".to_owned(),
        "video/x-raw,framerate=20/1".to_owned(),
        "!".to_owned(),
        "videoscale".to_owned(),
        "!".to_owned(),
        "videoconvert".to_owned(),
        "!".to_owned(),
    ]);
    match encoder {
        MacOsH264EncoderKind::VideoToolbox => {
            args.extend([
                format!("video/x-raw,format=NV12,width={width},height={height}"),
                "!".to_owned(),
                "vtenc_h264".to_owned(),
                "realtime=true".to_owned(),
                "bitrate=3500".to_owned(),
                "max-keyframe-interval=25".to_owned(),
                "allow-frame-reordering=false".to_owned(),
            ]);
        }
        MacOsH264EncoderKind::OpenH264 => {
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

/// Build `gst-launch-1.0` arguments for macOS `CoreAudio` 48 kHz stereo Opus capture.
#[must_use]
pub fn gst_macos_opus_capture_args(device: Option<&str>) -> Vec<String> {
    let mut args = vec!["-q".to_owned(), "osxaudiosrc".to_owned()];
    if let Some(dev) = device
        .map(str::trim)
        .filter(|d| !d.is_empty() && !d.contains('\0') && !d.contains('\n'))
    {
        if dev.chars().all(|c| c.is_ascii_digit()) {
            args.push(format!("device={dev}"));
        } else {
            let escaped = dev.replace('\\', "\\\\").replace('"', "\\\"");
            args.push(format!("device-name=\"{escaped}\""));
        }
    }
    args.extend([
        "!".to_owned(),
        "audioresample".to_owned(),
        "!".to_owned(),
        "audioconvert".to_owned(),
        "!".to_owned(),
        "audio/x-raw,rate=48000,channels=2,format=S16LE".to_owned(),
        "!".to_owned(),
        "opusenc".to_owned(),
        "bitrate=128000".to_owned(),
        "frame-size=20".to_owned(),
        "!".to_owned(),
        "oggmux".to_owned(),
        "max-delay=20000000".to_owned(),
        "max-page-delay=20000000".to_owned(),
        "!".to_owned(),
        "fdsink".to_owned(),
        "fd=1".to_owned(),
    ]);
    args
}

async fn pump_macos_h264_stdout(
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

fn spawn_macos_h264_capture(
    display_index: Option<u32>,
    width: u16,
    height: u16,
    tx: mpsc::Sender<VideoFrame>,
) -> Result<(Child, tokio::task::JoinHandle<()>)> {
    let preferred = detect_macos_h264_encoder();
    let mut cmd = Command::new("gst-launch-1.0");
    cmd.args(gst_macos_h264_capture_args(
        display_index,
        width,
        height,
        preferred,
    ))
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(first_err) if preferred == MacOsH264EncoderKind::VideoToolbox => {
            tracing::warn!(error = %first_err, "VideoToolbox H.264 spawn failed; retrying with OpenH264");
            Command::new("gst-launch-1.0")
                .args(gst_macos_h264_capture_args(
                    display_index,
                    width,
                    height,
                    MacOsH264EncoderKind::OpenH264,
                ))
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .map_err(|e| {
                    Error::Protocol(format!(
                        "spawn gst-launch-1.0 macOS H.264 capture failed: {e}"
                    ))
                })?
        }
        Err(e) => {
            return Err(Error::Protocol(format!(
                "spawn gst-launch-1.0 macOS H.264 capture failed: {e}"
            )));
        }
    };
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| Error::Protocol("macOS H.264 capture stdout unavailable".to_owned()))?;
    let mut stderr = child.stderr.take();

    let task = tokio::spawn(async move {
        let emitted = pump_macos_h264_stdout(stdout, width, height, &tx).await;
        if emitted == 0 && preferred == MacOsH264EncoderKind::VideoToolbox {
            if let Some(mut se) = stderr.take() {
                let mut err_buf = Vec::new();
                let _ = se.read_to_end(&mut err_buf).await;
                let msg = String::from_utf8_lossy(&err_buf);
                tracing::warn!(stderr = %msg.trim(), "VideoToolbox H.264 emitted 0 frames; falling back to OpenH264");
            }
            if let Ok(mut sw_child) = Command::new("gst-launch-1.0")
                .args(gst_macos_h264_capture_args(
                    display_index,
                    width,
                    height,
                    MacOsH264EncoderKind::OpenH264,
                ))
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                && let Some(sw_out) = sw_child.stdout.take()
            {
                let _ = pump_macos_h264_stdout(sw_out, width, height, &tx).await;
                let _ = sw_child.kill().await;
            }
        }
    });
    Ok((child, task))
}

async fn run_macos_resize_supervisor(
    display_index: Option<u32>,
    mut current: (u16, u16),
    mut resize_rx: mpsc::UnboundedReceiver<(u16, u16)>,
    video_tx: mpsc::Sender<VideoFrame>,
    video_handle: VideoCaptureHandle,
    encoded_dims: Arc<AtomicU32>,
) {
    while let Some(first) = resize_rx.recv().await {
        let mut target = clamp_resize_dims(first.0, first.1);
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
        let mut guard = video_handle.lock().await;
        if let Some((mut old_child, old_task)) = guard.take() {
            old_task.abort();
            let _ = old_child.kill().await;
            let _ = old_child.wait().await;
        }
        match spawn_macos_h264_capture(display_index, target.0, target.1, video_tx.clone()) {
            Ok(new_pair) => {
                *guard = Some(new_pair);
                current = target;
                encoded_dims.store(pack_dims(target.0, target.1), Ordering::Relaxed);
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed to restart macOS H.264 capture after resize");
            }
        }
    }
}

fn spawn_macos_opus_capture(
    tx: mpsc::Sender<AudioPacket>,
) -> Result<(Child, tokio::task::JoinHandle<()>)> {
    let device = std::env::var("PQPN_MACOS_AUDIO_DEVICE").ok();
    let mut cmd = Command::new("gst-launch-1.0");
    cmd.args(gst_macos_opus_capture_args(device.as_deref()));
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| Error::Protocol(format!("spawn gst-launch-1.0 macOS Opus failed: {e}")))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| Error::Protocol("macOS Opus capture stdout unavailable".to_owned()))?;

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

fn find_macos_input_helper() -> (String, Vec<String>) {
    if let Ok(explicit) = std::env::var("PQPN_MACOS_INPUT_HELPER")
        && !explicit.trim().is_empty()
    {
        return (explicit, Vec::new());
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("pqpn-macos-input");
        if sibling.is_file() {
            return (sibling.to_string_lossy().into_owned(), Vec::new());
        }
        if let Some(repo) = dir.parent().and_then(|p| p.parent()) {
            let swift_src = repo.join("contrib/macos/pqpn-macos-input.swift");
            if swift_src.is_file() {
                return (
                    "swift".to_owned(),
                    vec![swift_src.to_string_lossy().into_owned()],
                );
            }
        }
    }
    ("pqpn-macos-input".to_owned(), Vec::new())
}

/// Parse the startup `dims <width> <height>` handshake line from `pqpn-macos-input`.
#[must_use]
pub fn parse_display_dims_line(line: &str) -> Option<(u16, u16)> {
    let mut parts = line.split_whitespace();
    if parts.next()? != "dims" {
        return None;
    }
    let w: u16 = parts.next()?.parse().ok()?;
    let h: u16 = parts.next()?.parse().ok()?;
    (w > 0 && h > 0).then_some((w, h))
}

async fn spawn_macos_input_helper(
    display_index: Option<u32>,
) -> Result<(
    Child,
    tokio::process::ChildStdin,
    Option<(u16, u16)>,
    tokio::task::JoinHandle<()>,
)> {
    let (bin, mut args) = find_macos_input_helper();
    if let Some(idx) = display_index {
        args.push("--display".to_owned());
        args.push(idx.to_string());
    }
    let mut child = Command::new(&bin)
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| Error::Protocol(format!("spawn `{bin}` failed: {e}")))?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| Error::Protocol("pqpn-macos-input stdin unavailable".to_owned()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| Error::Protocol("pqpn-macos-input stdout unavailable".to_owned()))?;
    let mut line = String::new();
    let mut reader = BufReader::new(stdout);
    let dims = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line))
        .await
        .ok()
        .and_then(std::result::Result::ok)
        .and_then(|n| (n > 0).then(|| parse_display_dims_line(&line)).flatten());
    // Keep stdout open and drained so late startup output never triggers SIGPIPE.
    let stdout_drain = tokio::spawn(async move {
        let mut discard = String::new();
        while reader.read_line(&mut discard).await.is_ok_and(|n| n > 0) {
            discard.clear();
        }
    });
    Ok((child, stdin, dims, stdout_drain))
}

async fn run_macos_input_loop(
    mut stdin: tokio::process::ChildStdin,
    display_dims: (u16, u16),
    encoded_dims: Arc<AtomicU32>,
    mut rx: mpsc::UnboundedReceiver<FastPathInputEvent>,
) {
    while let Some(ev) = rx.recv().await {
        let enc = unpack_dims(encoded_dims.load(Ordering::Relaxed));
        for line in format_macos_input_commands(&ev, enc, display_dims) {
            if stdin.write_all(line.as_bytes()).await.is_err()
                || stdin.write_all(b"\n").await.is_err()
            {
                return;
            }
        }
        if stdin.flush().await.is_err() {
            return;
        }
    }
}

/// Format one `IronRDP` Fast-Path input event into newline-delimited commands
/// for `pqpn-macos-input` (`CGEventPost`), scaling pointer coordinates from
/// `encoded_dims` to logical macOS `display_dims`.
#[must_use]
pub fn format_macos_input_commands(
    ev: &FastPathInputEvent,
    encoded_dims: (u16, u16),
    display_dims: (u16, u16),
) -> Vec<String> {
    let mut out = Vec::new();
    match ev {
        FastPathInputEvent::KeyboardEvent(flags, scancode) => {
            let pressed = u8::from(!flags.contains(KeyboardFlags::RELEASE));
            if let Some(vk) =
                rdp_scancode_to_macos_vk(RdpScancode::from_fast_path(*flags, *scancode))
            {
                out.push(format!("key {vk} {pressed}"));
            }
        }
        FastPathInputEvent::MouseEvent(m) => {
            let (mx, my) =
                scale_pointer_coords(m.x_position, m.y_position, encoded_dims, display_dims);
            if m.flags.contains(PointerFlags::MOVE) {
                out.push(format!("move {mx:.1} {my:.1}"));
            }
            let pressed = u8::from(m.flags.contains(PointerFlags::DOWN));
            if m.flags.contains(PointerFlags::LEFT_BUTTON) {
                out.push(format!("button 1 {pressed} {mx:.1} {my:.1}"));
            }
            if m.flags.contains(PointerFlags::RIGHT_BUTTON) {
                out.push(format!("button 3 {pressed} {mx:.1} {my:.1}"));
            }
            if m.flags.contains(PointerFlags::MIDDLE_BUTTON_OR_WHEEL)
                && !m.flags.contains(PointerFlags::VERTICAL_WHEEL)
                && !m.flags.contains(PointerFlags::HORIZONTAL_WHEEL)
            {
                out.push(format!("button 2 {pressed} {mx:.1} {my:.1}"));
            }
            if m.flags.contains(PointerFlags::VERTICAL_WHEEL) {
                let steps = if m.flags.contains(PointerFlags::WHEEL_NEGATIVE) {
                    -1i32
                } else {
                    1i32
                };
                out.push(format!("wheel v {steps}"));
            }
            if m.flags.contains(PointerFlags::HORIZONTAL_WHEEL) {
                let steps = if m.flags.contains(PointerFlags::WHEEL_NEGATIVE) {
                    -1i32
                } else {
                    1i32
                };
                out.push(format!("wheel h {steps}"));
            }
        }
        FastPathInputEvent::MouseEventEx(mx_ev) => {
            let (mx, my) = scale_pointer_coords(
                mx_ev.x_position,
                mx_ev.y_position,
                encoded_dims,
                display_dims,
            );
            let pressed = u8::from(mx_ev.flags.contains(PointerXFlags::DOWN));
            if mx_ev.flags.contains(PointerXFlags::BUTTON1) {
                out.push(format!("button 4 {pressed} {mx:.1} {my:.1}"));
            }
            if mx_ev.flags.contains(PointerXFlags::BUTTON2) {
                out.push(format!("button 5 {pressed} {mx:.1} {my:.1}"));
            }
        }
        _ => {}
    }
    out
}

/// Translate a typed [`RdpScancode`] into a macOS Carbon / `CGKeyCode` (`kVK_*`).
#[must_use]
pub const fn rdp_scancode_to_macos_vk(scancode: RdpScancode) -> Option<u16> {
    if scancode.extended {
        return match scancode.code {
            0x1C => Some(0x4C), // kVK_ANSI_KeypadEnter
            0x1D => Some(0x3E), // kVK_RightControl
            0x35 => Some(0x4B), // kVK_ANSI_KeypadDivide
            0x38 => Some(0x3D), // kVK_RightOption
            0x47 => Some(0x73), // kVK_Home
            0x48 => Some(0x7E), // kVK_UpArrow
            0x49 => Some(0x74), // kVK_PageUp
            0x4B => Some(0x7B), // kVK_LeftArrow
            0x4D => Some(0x7C), // kVK_RightArrow
            0x4F => Some(0x77), // kVK_End
            0x50 => Some(0x7D), // kVK_DownArrow
            0x51 => Some(0x79), // kVK_PageDown
            0x52 => Some(0x72), // kVK_Help (Insert)
            0x53 => Some(0x75), // kVK_ForwardDelete
            0x5B => Some(0x37), // kVK_Command
            0x5C => Some(0x36), // kVK_RightCommand
            _ => None,
        };
    }
    match scancode.code {
        0x01 => Some(0x35), // Escape
        0x02 => Some(0x12), // 1
        0x03 => Some(0x13), // 2
        0x04 => Some(0x14), // 3
        0x05 => Some(0x15), // 4
        0x06 => Some(0x17), // 5
        0x07 => Some(0x16), // 6
        0x08 => Some(0x1A), // 7
        0x09 => Some(0x1C), // 8
        0x0A => Some(0x19), // 9
        0x0B => Some(0x1D), // 0
        0x0C => Some(0x1B), // Minus
        0x0D => Some(0x18), // Equal
        0x0E => Some(0x33), // Delete (Backspace)
        0x0F => Some(0x30), // Tab
        0x10 => Some(0x0C), // Q
        0x11 => Some(0x0D), // W
        0x12 => Some(0x0E), // E
        0x13 => Some(0x0F), // R
        0x14 => Some(0x11), // T
        0x15 => Some(0x10), // Y
        0x16 => Some(0x20), // U
        0x17 => Some(0x22), // I
        0x18 => Some(0x1F), // O
        0x19 => Some(0x23), // P
        0x1A => Some(0x21), // LeftBracket
        0x1B => Some(0x1E), // RightBracket
        0x1C => Some(0x24), // Return
        0x1D => Some(0x3B), // Control
        0x1E => Some(0x00), // A
        0x1F => Some(0x01), // S
        0x20 => Some(0x02), // D
        0x21 => Some(0x03), // F
        0x22 => Some(0x05), // G
        0x23 => Some(0x04), // H
        0x24 => Some(0x26), // J
        0x25 => Some(0x28), // K
        0x26 => Some(0x25), // L
        0x27 => Some(0x29), // Semicolon
        0x28 => Some(0x27), // Quote
        0x29 => Some(0x32), // Grave
        0x2A => Some(0x38), // Shift
        0x2B => Some(0x2A), // Backslash
        0x2C => Some(0x06), // Z
        0x2D => Some(0x07), // X
        0x2E => Some(0x08), // C
        0x2F => Some(0x09), // V
        0x30 => Some(0x0B), // B
        0x31 => Some(0x2D), // N
        0x32 => Some(0x2E), // M
        0x33 => Some(0x2B), // Comma
        0x34 => Some(0x2F), // Period
        0x35 => Some(0x2C), // Slash
        0x36 => Some(0x3C), // RightShift
        0x37 => Some(0x43), // KeypadMultiply
        0x38 => Some(0x3A), // Option (LeftAlt)
        0x39 => Some(0x31), // Space
        0x3A => Some(0x39), // CapsLock
        0x3B => Some(0x7A), // F1
        0x3C => Some(0x78), // F2
        0x3D => Some(0x63), // F3
        0x3E => Some(0x76), // F4
        0x3F => Some(0x60), // F5
        0x40 => Some(0x61), // F6
        0x41 => Some(0x62), // F7
        0x42 => Some(0x64), // F8
        0x43 => Some(0x65), // F9
        0x44 => Some(0x6D), // F10
        0x57 => Some(0x67), // F11
        0x58 => Some(0x6F), // F12
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use ironrdp_pdu::input::mouse::MousePdu;

    use super::*;

    #[test]
    fn macos_gstreamer_pipelines_build_videotoolbox_openh264_and_opus() {
        let vt =
            gst_macos_h264_capture_args(Some(1), 1440, 900, MacOsH264EncoderKind::VideoToolbox);
        assert!(vt.iter().any(|a| a == "avfvideosrc"));
        assert!(vt.iter().any(|a| a == "device-index=1"));
        assert!(vt.iter().any(|a| a == "vtenc_h264"));
        assert!(
            vt.iter()
                .any(|a| a.contains("format=NV12,width=1440,height=900"))
        );

        let sw = gst_macos_h264_capture_args(None, 1280, 720, MacOsH264EncoderKind::OpenH264);
        assert!(sw.iter().any(|a| a == "openh264enc"));
        assert!(!sw.iter().any(|a| a.starts_with("device-index=")));

        let audio = gst_macos_opus_capture_args(Some("BlackHole 2ch"));
        assert!(audio.iter().any(|a| a == "osxaudiosrc"));
        assert!(audio.iter().any(|a| a == "device-name=\"BlackHole 2ch\""));
        assert!(audio.iter().any(|a| a == "max-delay=20000000"));
        assert!(audio.iter().any(|a| a == "opusenc"));
        let audio_id = gst_macos_opus_capture_args(Some("42"));
        assert!(audio_id.iter().any(|a| a == "device=42"));
    }

    #[test]
    fn macos_scancode_and_input_command_formatting() {
        assert_eq!(
            rdp_scancode_to_macos_vk(RdpScancode::standard(0x1E)),
            Some(0x00)
        ); // A
        assert_eq!(
            rdp_scancode_to_macos_vk(RdpScancode::standard(0x1C)),
            Some(0x24)
        ); // Return
        assert_eq!(
            rdp_scancode_to_macos_vk(RdpScancode::extended(0x48)),
            Some(0x7E)
        ); // UpArrow
        assert_eq!(
            rdp_scancode_to_macos_vk(RdpScancode::extended(0x5B)),
            Some(0x37)
        ); // Command

        let key_ev = FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x1E);
        assert_eq!(
            format_macos_input_commands(&key_ev, (1280, 720), (2560, 1440)),
            vec!["key 0 1"]
        );

        let click_ev = FastPathInputEvent::MouseEvent(MousePdu {
            flags: PointerFlags::MOVE | PointerFlags::LEFT_BUTTON | PointerFlags::DOWN,
            number_of_wheel_rotation_units: 0,
            x_position: 320,
            y_position: 180,
        });
        assert_eq!(
            format_macos_input_commands(&click_ev, (640, 360), (1440, 900)),
            vec!["move 720.0 450.0", "button 1 1 720.0 450.0"]
        );

        assert_eq!(
            parse_display_dims_line("dims 1728 1117\n"),
            Some((1728, 1117))
        );
        assert_eq!(parse_display_dims_line("invalid"), None);
        assert_eq!(
            parse_macos_display_index(&DesktopCaptureTarget::Monitor("display:2".to_owned())),
            Some(2)
        );
        assert_eq!(
            parse_macos_display_index(&DesktopCaptureTarget::PrimaryMonitor),
            None
        );
    }
}
