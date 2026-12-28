//! Native, `#![forbid(unsafe_code)]`, zero-`aws-lc-rs` Rust `IronRDP` host
//! server (`mode = "ironrdp"`).
//!
//! Built directly on Fedora 45's pure-protocol `ironrdp-pdu` and
//! `ironrdp-graphics` crates, running directly over the mandatory nested E2E
//! `pqpn/v1` channel (`plain-in-e2e` — zero inner CredSSP/NTLM overhead, zero
//! loopback TCP port, zero `unsafe` code).
//!
//! Security properties enforced by construction:
//! - When `caps.view_only` is true, **every** Client→Host Fast-Path and
//!   Slow-Path input event is dropped before reaching [`InputSink`].
//! - Static virtual channels (`cliprdr`, `rdpdr`, `rdpsnd`) are filtered
//!   through [`RdpPolicyFilter`] according to `caps`.

use std::borrow::Cow;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ironrdp_core::{Encode, decode, encode_vec};
use ironrdp_displaycontrol::server::DisplayControlServer;
use ironrdp_dvc::{DrdynvcServer, encode_dvc_messages};
use ironrdp_pdu::bitmap::{BitmapData, BitmapUpdateData, Compression};
use ironrdp_pdu::fast_path::{
    EncryptionFlags, FastPathHeader, FastPathUpdatePdu, Fragmentation, UpdateCode,
};
use ironrdp_pdu::gcc::{
    ConferenceCreateResponse, EncryptionLevel, EncryptionMethod, RdpVersion, ServerCoreData,
    ServerCoreOptionalData, ServerGccBlocks, ServerNetworkData, ServerSecurityData,
};
use ironrdp_pdu::geometry::InclusiveRectangle;
use ironrdp_pdu::input::fast_path::{FastPathInput, FastPathInputEvent};
use ironrdp_pdu::mcs::{
    AttachUserConfirm, AttachUserRequest, ChannelJoinConfirm, ChannelJoinRequest, ConnectInitial,
    ConnectResponse, DomainParameters, ErectDomainPdu, SendDataIndication, SendDataRequest,
};
use ironrdp_pdu::nego::{ConnectionConfirm, ConnectionRequest, ResponseFlags, SecurityProtocol};
use ironrdp_pdu::rdp::capability_sets::{
    Bitmap, BitmapDrawingFlags, CapabilitySet, DemandActive, General, GeneralExtraFlags, Input,
    InputFlags, MajorPlatformType, MinorPlatformType, PROTOCOL_VER, SERVER_CHANNEL_ID,
    ServerDemandActive,
};
use ironrdp_pdu::rdp::client_info::CompressionType;
use ironrdp_pdu::rdp::finalization_messages::{ControlAction, ControlPdu, FontPdu, SynchronizePdu};
use ironrdp_pdu::rdp::headers::{
    CompressionFlags, ShareControlHeader, ShareControlPdu, ShareDataHeader, ShareDataPdu,
    StreamPriority,
};
use ironrdp_pdu::x224::{X224, X224Data};
use ironrdp_pdu::{Action, find_size};
use ironrdp_svc::ChannelFlags;
use ironrdp_svc::SvcProcessor as _;
use pqpn_transport::ScreenshareCaps;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::error::{Error, Result};
use crate::file_transfer::{
    ActiveFileTransferPolicy, FileTransferCommand, FileTransferDestination, FileTransferDvcServer,
    FileTransferDvcState, FileTransferEvent, FileTransferSession, TransferFrame, TransferLimits,
    TransferRole,
};
use crate::ironrdp_audio::{
    AudioSource, HostAudioChannel, SilenceAudioSource, SvcDefragmenter, SvcSender,
    pcm_44100_stereo_format, send_svc_messages,
};
use crate::ironrdp_clip::{ActiveClipboardPolicy, ClipboardChannel};
use crate::ironrdp_dvc::{
    AudioCodec, AudioDvcServer, AudioDvcServerState, AudioPacket, EgfxServer, EgfxServerState,
    ResizeChannelHandler, encode_egfx_avc420_frame, encode_egfx_reset_and_surface,
    encode_egfx_uncompressed_rect, opus_48000_stereo_format, pcm_48000_stereo_format,
};
use crate::rdp_filter::{FilterDecision, RdpPolicyFilter};

const SERVER_SVC_SENDER: SvcSender = SvcSender::Server {
    io_channel: IRONRDP_IO_CHANNEL,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionControl {
    Continue,
    Shutdown,
}

#[derive(Debug, Default)]
enum H264StreamState {
    #[default]
    AwaitingFirstKeyframe,
    CachedBeforeEgfxReady {
        width: u16,
        height: u16,
        annex_b: Vec<u8>,
    },
    Streaming,
}

/// Main MCS I/O channel ID assigned by this server.
pub const IRONRDP_IO_CHANNEL: u16 = 1003;
/// Initiator user channel ID assigned on `AttachUserConfirm`.
pub const IRONRDP_USER_ID: u16 = 1004;
/// Maximum single PDU accepted from a client (1 MiB).
const MAX_CLIENT_PDU: usize = 1024 * 1024;
/// Tile height (in pixels) used when slicing 32bpp frames into <64 KiB RDP bitmaps.
const TILE_ROWS: u16 = 16;

/// One uncompressed 32bpp BGRA display frame (top-down row order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayFrame {
    /// Frame width in pixels.
    pub width: u16,
    /// Frame height in pixels.
    pub height: u16,
    /// Tightly packed BGRA pixels (`width * height * 4` bytes, top-down).
    pub bgra32: Vec<u8>,
}

/// Pluggable framebuffer producer for [`serve_ironrdp_session`].
pub trait DisplaySource: Send + Sync {
    /// Reported desktop dimensions `(width, height)`.
    fn dimensions(&self) -> (u16, u16);
    /// Capture or render the current 32bpp BGRA frame.
    fn capture_frame(&self) -> DisplayFrame;
}

/// Pluggable remote input consumer for [`serve_ironrdp_session`].
pub trait InputSink: Send + Sync {
    /// Handle one decoded Fast-Path keyboard or pointer input event.
    fn on_input(&self, event: FastPathInputEvent);
}

/// Built-in deterministic SMPTE-style color-bar test display source (useful for
/// smoke tests, CI verification, and headless diagnostics).
#[derive(Debug, Clone, Copy)]
pub struct TestPatternDisplay {
    /// Desktop width in pixels.
    pub width: u16,
    /// Desktop height in pixels.
    pub height: u16,
}

impl DisplaySource for TestPatternDisplay {
    fn dimensions(&self) -> (u16, u16) {
        (self.width, self.height)
    }

    fn capture_frame(&self) -> DisplayFrame {
        let w = usize::from(self.width);
        let h = usize::from(self.height);
        let mut bgra32 = vec![0u8; w * h * 4];
        // 4 vertical stripes (blue, green, red, dark slate) in BGRA byte order.
        let palette: [[u8; 4]; 4] = [
            [0xdd, 0x77, 0x22, 0xff],
            [0x44, 0xbb, 0x44, 0xff],
            [0x33, 0x44, 0xdd, 0xff],
            [0x30, 0x24, 0x1b, 0xff],
        ];
        for y in 0..h {
            for x in 0..w {
                let band = (x * 4 / w.max(1)).min(3);
                let px = palette[band];
                let off = (y * w + x) * 4;
                bgra32[off..off + 4].copy_from_slice(&px);
            }
        }
        DisplayFrame {
            width: self.width,
            height: self.height,
            bgra32,
        }
    }
}

/// Thread-safe mutable framebuffer that an external compositor/PipeWire hook
/// can update live while [`serve_ironrdp_session`] streams frames.
#[derive(Debug, Clone)]
pub struct SharedFramebuffer {
    inner: Arc<Mutex<DisplayFrame>>,
}

impl SharedFramebuffer {
    /// Create a framebuffer initialized with `initial`.
    #[must_use]
    pub fn new(initial: DisplayFrame) -> Self {
        Self {
            inner: Arc::new(Mutex::new(initial)),
        }
    }

    /// Replace the current frame.
    pub fn update(&self, frame: DisplayFrame) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = frame;
    }
}

impl DisplaySource for SharedFramebuffer {
    fn dimensions(&self) -> (u16, u16) {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (guard.width, guard.height)
    }

    fn capture_frame(&self) -> DisplayFrame {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// Input sink that discards all events.
#[derive(Debug, Default)]
pub struct NoopInputSink;

impl InputSink for NoopInputSink {
    fn on_input(&self, _event: FastPathInputEvent) {}
}

/// Input sink that records received events (useful for tests and auditing).
#[derive(Debug, Default)]
pub struct RecordingInputSink {
    events: Mutex<Vec<FastPathInputEvent>>,
}

impl RecordingInputSink {
    /// Snapshot every event delivered so far.
    #[must_use]
    pub fn snapshot(&self) -> Vec<FastPathInputEvent> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl InputSink for RecordingInputSink {
    fn on_input(&self, event: FastPathInputEvent) {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event);
    }
}

/// Serve one native `IronRDP` session directly over `io` (typically an
/// [`E2eChannel::into_duplex`](crate::E2eChannel::into_duplex) stream using
/// `plain-in-e2e`), enforcing `caps` on every input and virtual-channel PDU.
///
/// # Errors
///
/// Returns [`Error::Protocol`] if the client violates the RDP handshake or
/// sends an oversized PDU, or [`Error::Io`] on stream error.
pub async fn serve_ironrdp_session<IO>(
    io: IO,
    caps: ScreenshareCaps,
    display: Arc<dyn DisplaySource>,
    input_sink: Arc<dyn InputSink>,
) -> Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    serve_ironrdp_session_with_audio(io, caps, display, input_sink, Arc::new(SilenceAudioSource))
        .await
}

/// One encoded or raw video frame fed into [`serve_ironrdp_live_session`].
#[derive(Debug, Clone)]
pub enum VideoFrame {
    /// Complete Annex-B H.264 access unit for `MS-RDPEGFX` `AVC420`.
    H264 {
        /// Frame width in pixels.
        width: u16,
        /// Frame height in pixels.
        height: u16,
        /// Annex-B H.264 NAL units (`00 00 00 01 ...`).
        annex_b: Vec<u8>,
    },
    /// Top-down 32bpp BGRA framebuffer.
    Bgra(DisplayFrame),
}

/// Host-side configuration for the `PQPN_FILE_TRANSFER` DVC inside
/// [`serve_ironrdp_live_session`].
#[derive(Debug)]
pub struct HostFileTransferConfig {
    /// Staging directory for incoming viewer uploads when `event_tx` is `None`.
    pub transfer_dir: PathBuf,
    /// Size, quota, and flow-control bounds.
    pub limits: TransferLimits,
    /// Optional host-initiated command channel (`SendFile`, custom `Accept`/`Reject`/`Cancel`).
    pub cmd_rx: Option<mpsc::Receiver<FileTransferCommand>>,
    /// Optional custom event channel; when `None`, incoming offers are
    /// automatically accepted into `transfer_dir`.
    pub event_tx: Option<mpsc::Sender<FileTransferEvent>>,
}

/// Live video, audio, resize, clipboard, and file-transfer channels consumed by
/// [`serve_ironrdp_live_session`].
pub struct LiveSessionStreams {
    /// Initial desktop width in pixels.
    pub width: u16,
    /// Initial desktop height in pixels.
    pub height: u16,
    /// Live video frames (`H264` or `Bgra`).
    pub video_rx: mpsc::Receiver<VideoFrame>,
    /// Live audio packets (`Opus` 48 kHz or `Pcm`).
    pub audio_rx: mpsc::Receiver<AudioPacket>,
    /// Optional receiver for viewer dynamic resize requests (`DisplayControl`).
    pub resize_tx: Option<mpsc::UnboundedSender<(u16, u16)>>,
    /// Optional host clipboard UTF-8 text updates (`CLIPRDR`, Host → Viewer).
    pub clipboard_rx: Option<mpsc::Receiver<String>>,
    /// Optional sink receiving viewer clipboard UTF-8 text (`CLIPRDR`, Viewer → Host).
    pub clipboard_tx: Option<mpsc::UnboundedSender<String>>,
    /// Optional `PQPN_FILE_TRANSFER` DVC configuration (honored only when
    /// `caps.file_transfer != FileTransferPolicy::Disabled`).
    pub file_transfer: Option<HostFileTransferConfig>,
}

struct HostChannels<'a> {
    audio_ch: Option<&'a mut HostAudioChannel>,
    dvc: Option<&'a mut HostDvcState>,
    clip: Option<&'a mut ClipboardChannel>,
    clip_sink: Option<&'a mpsc::UnboundedSender<String>>,
}

struct HostDvcState {
    channel_id: u16,
    server: DrdynvcServer,
    defrag: SvcDefragmenter,
    egfx: Arc<EgfxServerState>,
    audio: Arc<AudioDvcServerState>,
    file_transfer: Option<Arc<FileTransferDvcState>>,
}

fn effective_host_ft_policy(caps: ScreenshareCaps) -> pqpn_transport::FileTransferPolicy {
    if caps.view_only {
        caps.file_transfer
            .intersect(pqpn_transport::FileTransferPolicy::FromHost)
    } else {
        caps.file_transfer
    }
}

impl HostDvcState {
    fn new(
        channel_id: u16,
        caps: ScreenshareCaps,
        resize_tx: Option<mpsc::UnboundedSender<(u16, u16)>>,
    ) -> (Self, Option<mpsc::Receiver<TransferFrame>>) {
        let egfx = Arc::new(EgfxServerState::default());
        let audio = Arc::new(AudioDvcServerState::default());
        let mut server =
            DrdynvcServer::new().with_dynamic_channel(EgfxServer::new(Arc::clone(&egfx)));
        if caps.audio {
            server = server.with_dynamic_channel(AudioDvcServer::new(
                vec![
                    opus_48000_stereo_format(),
                    pcm_48000_stereo_format(),
                    pcm_44100_stereo_format(),
                ],
                Arc::clone(&audio),
            ));
        }
        if !caps.view_only
            && let Some(rtx) = resize_tx
        {
            server = server.with_dynamic_channel(DisplayControlServer::new(Box::new(
                ResizeChannelHandler::new(rtx),
            )));
        }
        let ft_policy = effective_host_ft_policy(caps);
        let (file_transfer, ft_in_rx) = if ActiveFileTransferPolicy::try_from_policy(ft_policy)
            .is_some()
        {
            let (ft_state, rx) = FileTransferDvcState::new();
            server = server.with_dynamic_channel(FileTransferDvcServer::new(Arc::clone(&ft_state)));
            (Some(ft_state), Some(rx))
        } else {
            (None, None)
        };
        (
            Self {
                channel_id,
                server,
                defrag: SvcDefragmenter::default(),
                egfx,
                audio,
                file_transfer,
            },
            ft_in_rx,
        )
    }

    fn ft_channel(&self) -> Option<(u16, u32)> {
        let ft = self.file_transfer.as_ref()?;
        if !ft.is_open() {
            return None;
        }
        ft.channel_id().map(|cid| (self.channel_id, cid))
    }
}

struct HostFileTransferRuntime {
    wire_out_rx: mpsc::Receiver<TransferFrame>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for HostFileTransferRuntime {
    fn drop(&mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
        }
    }
}

async fn handle_host_ft_event(
    ev: FileTransferEvent,
    session_cmd_tx: &mpsc::Sender<FileTransferCommand>,
    transfer_dir: &Path,
) {
    match ev {
        FileTransferEvent::IncomingOffer {
            transfer_id,
            name,
            size_bytes,
        } => {
            tracing::info!(
                transfer_id,
                name = %name,
                size_bytes,
                dir = %transfer_dir.display(),
                "accepting screenshare file upload"
            );
            let _ = session_cmd_tx
                .send(FileTransferCommand::Accept {
                    transfer_id,
                    destination: FileTransferDestination::Directory(transfer_dir.to_path_buf()),
                })
                .await;
        }
        FileTransferEvent::Completed {
            transfer_id,
            outbound,
            name,
            size_bytes,
            saved_path,
            ..
        } => {
            tracing::info!(
                transfer_id,
                outbound,
                name = %name,
                size_bytes,
                saved_path = ?saved_path,
                "screenshare file transfer completed"
            );
        }
        FileTransferEvent::Failed {
            transfer_id,
            outbound,
            reason,
        } => {
            tracing::warn!(
                transfer_id,
                outbound,
                %reason,
                "screenshare file transfer failed"
            );
        }
        FileTransferEvent::Progress { .. } => {}
    }
}

fn spawn_host_file_transfer_runtime(
    policy: ActiveFileTransferPolicy,
    mut inbound_rx: mpsc::Receiver<TransferFrame>,
    cfg: Option<HostFileTransferConfig>,
) -> HostFileTransferRuntime {
    let (wire_out_tx, wire_out_rx) = mpsc::channel::<TransferFrame>(32);
    let (wire_in_tx, wire_in_rx) = mpsc::channel::<TransferFrame>(32);
    let (session_cmd_tx, session_cmd_rx) = mpsc::channel::<FileTransferCommand>(32);
    let (session_ev_tx, mut session_ev_rx) = mpsc::channel::<FileTransferEvent>(64);

    let (transfer_dir, limits, caller_cmd_rx, caller_ev_tx) = match cfg {
        Some(c) => (c.transfer_dir, c.limits, c.cmd_rx, c.event_tx),
        None => (
            default_host_transfer_dir(),
            TransferLimits::default(),
            None,
            None,
        ),
    };

    let mut tasks = Vec::new();
    let session = FileTransferSession::new(
        TransferRole::Host,
        policy,
        limits,
        wire_out_tx,
        session_ev_tx,
    );
    tasks.push(tokio::spawn(session.run(session_cmd_rx, wire_in_rx)));

    tasks.push(tokio::spawn(async move {
        while let Some(frame) = inbound_rx.recv().await {
            if wire_in_tx.send(frame).await.is_err() {
                break;
            }
        }
    }));

    if let Some(mut cmd_rx) = caller_cmd_rx {
        let tx = session_cmd_tx.clone();
        tasks.push(tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                if tx.send(cmd).await.is_err() {
                    break;
                }
            }
        }));
    }

    tasks.push(tokio::spawn(async move {
        while let Some(ev) = session_ev_rx.recv().await {
            if let Some(tx) = &caller_ev_tx {
                if tx.send(ev).await.is_err() {
                    break;
                }
            } else {
                handle_host_ft_event(ev, &session_cmd_tx, &transfer_dir).await;
            }
        }
    }));

    HostFileTransferRuntime { wire_out_rx, tasks }
}

/// Default staging directory for host-side screenshare file transfers.
#[must_use]
pub fn default_host_transfer_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_DOWNLOAD_DIR") {
        let p = PathBuf::from(dir);
        if p.is_absolute() {
            return p.join("pqpn-transfers");
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let p = PathBuf::from(home);
        if p.is_absolute() {
            return p.join("Downloads").join("pqpn-transfers");
        }
    }
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
        let p = PathBuf::from(runtime);
        if p.is_absolute() {
            return p.join("pqpn-transfers");
        }
    }
    let user = std::env::var("USER")
        .ok()
        .filter(|u| {
            !u.is_empty()
                && u.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
        .unwrap_or_else(|| std::process::id().to_string());
    std::env::temp_dir().join(format!("pqpn-transfers-{user}"))
}

type StartedLiveChannels = (
    Option<HostDvcState>,
    Option<HostAudioChannel>,
    Option<ClipboardChannel>,
    Option<mpsc::Receiver<TransferFrame>>,
);

fn maybe_spawn_host_file_transfer(
    caps: ScreenshareCaps,
    ft_in_rx: Option<mpsc::Receiver<TransferFrame>>,
    cfg: Option<HostFileTransferConfig>,
) -> Option<HostFileTransferRuntime> {
    let active_ft = ActiveFileTransferPolicy::try_from_policy(effective_host_ft_policy(caps))?;
    let in_rx = ft_in_rx?;
    Some(spawn_host_file_transfer_runtime(active_ft, in_rx, cfg))
}

async fn start_live_channels<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    filter: &RdpPolicyFilter,
    caps: ScreenshareCaps,
    resize_tx: Option<mpsc::UnboundedSender<(u16, u16)>>,
) -> Result<StartedLiveChannels> {
    let (mut dvc, ft_in_rx) = match filter.drdynvc_channel() {
        Some(cid) => {
            let (d, rx) = HostDvcState::new(cid, caps, resize_tx);
            (Some(d), rx)
        }
        None => (None, None),
    };
    if let Some(d) = &mut dvc {
        let start_msgs = d
            .server
            .start()
            .map_err(|e| Error::Protocol(format!("drdynvc server start: {e}")))?;
        send_svc_messages(io, SERVER_SVC_SENDER, d.channel_id, start_msgs).await?;
    }

    let mut audio_svc = if caps.audio {
        filter.learned_channels().3.map(HostAudioChannel::new)
    } else {
        None
    };
    if let Some(ch) = &mut audio_svc {
        let msgs = ch.start_messages()?;
        send_svc_messages(io, SERVER_SVC_SENDER, ch.channel_id(), msgs).await?;
    }

    let clip_ch = if let Some(active_policy) =
        ActiveClipboardPolicy::try_from_policy(caps.clipboard)
        && let Some(cid) = filter.learned_channels().1
    {
        let (ch, start_msgs) = ClipboardChannel::server(cid, active_policy);
        if !start_msgs.is_empty() {
            send_svc_messages(io, SERVER_SVC_SENDER, ch.channel_id(), start_msgs).await?;
        }
        Some(ch)
    } else {
        None
    };
    Ok((dvc, audio_svc, clip_ch, ft_in_rx))
}

/// Serve one live `IronRDP` session with `MS-RDPEGFX` (`AVC420` H.264 +
/// uncompressed BGRA), `AUDIO_PLAYBACK_DVC` (48 kHz Opus / PCM),
/// `DisplayControl`, and Fast-Path input directly over `io` (`plain-in-e2e`).
///
/// # Errors
///
/// Returns [`Error::Protocol`] if the client violates the RDP handshake or
/// sends an oversized PDU, or [`Error::Io`] on stream error.
pub async fn serve_ironrdp_live_session<IO>(
    mut io: IO,
    caps: ScreenshareCaps,
    mut streams: LiveSessionStreams,
    input_sink: Arc<dyn InputSink>,
) -> Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let mut read_buf = Vec::with_capacity(8192);
    let mut filter = RdpPolicyFilter::new(caps);
    complete_server_handshake(
        &mut io,
        &mut read_buf,
        &mut filter,
        streams.width,
        streams.height,
    )
    .await?;

    let (mut dvc, mut audio_svc, mut clip_ch, ft_in_rx) =
        start_live_channels(&mut io, &filter, caps, streams.resize_tx.take()).await?;
    let mut ft_rt = maybe_spawn_host_file_transfer(caps, ft_in_rx, streams.file_transfer.take());

    let mut h264_state = H264StreamState::AwaitingFirstKeyframe;
    let mut audio_rx = caps.audio.then_some(streams.audio_rx);
    let clip_sink = streams.clipboard_tx.take();
    let mut clip_rx = streams.clipboard_rx.take();

    loop {
        let ft_channel = dvc.as_ref().and_then(HostDvcState::ft_channel);
        tokio::select! {
            maybe_video = streams.video_rx.recv() => {
                let Some(vframe) = maybe_video else { break };
                let egfx_ref = dvc.as_ref().map(|d| (d.channel_id, d.egfx.as_ref()));
                if send_live_video_frame(
                    &mut io,
                    egfx_ref,
                    &vframe,
                    &mut h264_state,
                ).await.is_err() {
                    break;
                }
            }
            maybe_audio = recv_opt(&mut audio_rx), if audio_rx.is_some() => {
                let Some(pkt) = maybe_audio else {
                    audio_rx = None;
                    continue;
                };
                let dvc_audio = dvc.as_ref().map(|d| (d.channel_id, d.audio.as_ref()));
                if send_live_audio_packet(&mut io, dvc_audio, audio_svc.as_mut(), pkt).await.is_err() {
                    break;
                }
            }
            maybe_clip = recv_opt(&mut clip_rx), if clip_rx.is_some() && clip_ch.is_some() => {
                let Some(text) = maybe_clip else {
                    clip_rx = None;
                    continue;
                };
                if let Some(ch) = &mut clip_ch
                    && send_host_clip_update(&mut io, ch, text).await.is_err()
                {
                    break;
                }
            }
            maybe_ft = recv_ft_opt(ft_rt.as_mut()), if ft_rt.is_some() && ft_channel.is_some() => {
                let Some(frame) = maybe_ft else {
                    ft_rt = None;
                    continue;
                };
                if let Some(ch) = ft_channel
                    && send_host_ft_dvc_frame(&mut io, ch, &frame).await.is_err()
                {
                    break;
                }
            }
            pdu_res = read_next_pdu(&mut io, &mut read_buf) => {
                let Ok(pdu) = pdu_res else { break };
                let was_ready = dvc.as_ref().is_some_and(|d| d.egfx.is_ready());
                let mut channels = HostChannels {
                    audio_ch: audio_svc.as_mut(),
                    dvc: dvc.as_mut(),
                    clip: clip_ch.as_mut(),
                    clip_sink: clip_sink.as_ref(),
                };
                if handle_client_pdu(
                    &mut io,
                    &pdu,
                    caps,
                    &mut filter,
                    &*input_sink,
                    &mut channels,
                ).await? == SessionControl::Shutdown {
                    break;
                }
                flush_cached_keyframe_if_ready(
                    &mut io,
                    was_ready,
                    dvc.as_ref().map(|d| (d.channel_id, d.egfx.as_ref())),
                    &mut h264_state,
                )
                .await;
            }
        }
    }
    Ok(())
}

async fn send_host_clip_update<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    ch: &mut ClipboardChannel,
    text: String,
) -> Result<()> {
    let msgs = ch.announce_local_text(text)?;
    if !msgs.is_empty() {
        send_svc_messages(io, SERVER_SVC_SENDER, ch.channel_id(), msgs).await?;
    }
    Ok(())
}

async fn send_host_ft_dvc_frame<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    (svc_cid, dvc_cid): (u16, u32),
    frame: &TransferFrame,
) -> Result<()> {
    let svc_msgs = encode_dvc_messages(
        dvc_cid,
        vec![FileTransferDvcState::encode_dvc_message(frame)],
        ChannelFlags::empty(),
    )
    .map_err(|e| Error::Protocol(format!("encode file transfer DVC: {e}")))?;
    send_svc_messages(io, SERVER_SVC_SENDER, svc_cid, svc_msgs).await
}

async fn recv_ft_opt(rt: Option<&mut HostFileTransferRuntime>) -> Option<TransferFrame> {
    match rt {
        Some(r) => r.wire_out_rx.recv().await,
        None => std::future::pending().await,
    }
}

async fn flush_cached_keyframe_if_ready<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    was_ready: bool,
    egfx_ctx: Option<(u16, &EgfxServerState)>,
    h264_state: &mut H264StreamState,
) {
    if !was_ready
        && let Some((dvc_cid, egfx)) = egfx_ctx
        && egfx.is_ready()
        && matches!(h264_state, H264StreamState::CachedBeforeEgfxReady { .. })
    {
        let H264StreamState::CachedBeforeEgfxReady {
            width,
            height,
            annex_b,
        } = std::mem::take(h264_state)
        else {
            return;
        };
        let vf = VideoFrame::H264 {
            width,
            height,
            annex_b,
        };
        let _ = send_live_video_frame(io, Some((dvc_cid, egfx)), &vf, h264_state).await;
    }
}

async fn send_live_audio_packet<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    dvc_audio: Option<(u16, &AudioDvcServerState)>,
    audio_svc: Option<&mut HostAudioChannel>,
    pkt: AudioPacket,
) -> Result<()> {
    if let Some((dvc_cid, audio_state)) = dvc_audio
        && let Some(msgs) = audio_state.try_encode_wave(&pkt)?
    {
        if !msgs.is_empty() {
            send_svc_messages(io, SERVER_SVC_SENDER, dvc_cid, msgs).await?;
        }
        return Ok(());
    }
    if let Some(ch) = audio_svc
        && ch.is_ready()
        && pkt.codec == AudioCodec::Pcm
    {
        let msgs = ch.encode_wave(crate::ironrdp_audio::AudioChunk {
            pcm_s16le: pkt.data,
            timestamp_ms: pkt.timestamp_ms,
        })?;
        send_svc_messages(io, SERVER_SVC_SENDER, ch.channel_id(), msgs).await?;
    }
    Ok(())
}

fn is_h264_keyframe(annex_b: &[u8]) -> bool {
    let mut i = 0usize;
    while i + 4 < annex_b.len() {
        if annex_b[i] == 0 && annex_b[i + 1] == 0 {
            let sc = if annex_b[i + 2] == 0 && annex_b[i + 3] == 1 {
                4
            } else if annex_b[i + 2] == 1 {
                3
            } else {
                0
            };
            if sc > 0 && i + sc < annex_b.len() {
                let ntype = annex_b[i + sc] & 0x1f;
                if ntype == 5 || ntype == 7 {
                    return true;
                }
                i += sc;
                continue;
            }
        }
        i += 1;
    }
    false
}

async fn send_live_video_frame<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    egfx_ctx: Option<(u16, &EgfxServerState)>,
    frame: &VideoFrame,
    h264_state: &mut H264StreamState,
) -> Result<()> {
    match frame {
        VideoFrame::H264 {
            width,
            height,
            annex_b,
        } => {
            let is_kf = is_h264_keyframe(annex_b);
            let Some((dvc_cid, egfx)) = egfx_ctx else {
                if is_kf {
                    *h264_state = H264StreamState::CachedBeforeEgfxReady {
                        width: *width,
                        height: *height,
                        annex_b: annex_b.clone(),
                    };
                }
                return Ok(());
            };
            if !egfx.is_ready() {
                if is_kf {
                    *h264_state = H264StreamState::CachedBeforeEgfxReady {
                        width: *width,
                        height: *height,
                        annex_b: annex_b.clone(),
                    };
                }
                return Ok(());
            }
            if !matches!(h264_state, H264StreamState::Streaming) && !is_kf {
                return Ok(());
            }
            // Drop non-keyframes only if the viewer falls far behind (>8 unacked frames).
            let max_in_flight = (!is_kf).then_some(8);
            let Some(prep) = egfx.prepare_frame(*width, *height, true, max_in_flight) else {
                return Ok(());
            };
            if prep.needs_surface_reset {
                let reset_msgs = encode_egfx_reset_and_surface(prep.channel_id, *width, *height)?;
                send_svc_messages(io, SERVER_SVC_SENDER, dvc_cid, reset_msgs).await?;
            }
            let msgs =
                encode_egfx_avc420_frame(prep.channel_id, prep.frame_id, *width, *height, annex_b)?;
            send_svc_messages(io, SERVER_SVC_SENDER, dvc_cid, msgs).await?;
            if is_kf {
                *h264_state = H264StreamState::Streaming;
            }
            Ok(())
        }
        VideoFrame::Bgra(df) => {
            if let Some((dvc_cid, egfx)) = egfx_ctx
                && egfx.is_ready()
            {
                if let Some(prep) = egfx.prepare_frame(df.width, df.height, false, Some(4)) {
                    if prep.needs_surface_reset {
                        let reset_msgs =
                            encode_egfx_reset_and_surface(prep.channel_id, df.width, df.height)?;
                        send_svc_messages(io, SERVER_SVC_SENDER, dvc_cid, reset_msgs).await?;
                    }
                    let msgs = encode_egfx_uncompressed_rect(
                        prep.channel_id,
                        prep.frame_id,
                        0,
                        0,
                        df.width,
                        df.height,
                        &df.bgra32,
                    )?;
                    send_svc_messages(io, SERVER_SVC_SENDER, dvc_cid, msgs).await?;
                }
                return Ok(());
            }
            send_bitmap_frame(io, df).await
        }
    }
}

/// Serve one native `IronRDP` session with both framebuffer output and an
/// optional `rdpsnd` PCM [`AudioSource`] (strictly gated by `caps.audio`).
///
/// # Errors
///
/// Returns [`Error::Protocol`] if the client violates the RDP handshake or
/// sends an oversized PDU, or [`Error::Io`] on stream error.
pub async fn serve_ironrdp_session_with_audio<IO>(
    mut io: IO,
    caps: ScreenshareCaps,
    display: Arc<dyn DisplaySource>,
    input_sink: Arc<dyn InputSink>,
    audio_source: Arc<dyn AudioSource>,
) -> Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let mut read_buf = Vec::with_capacity(8192);
    let mut filter = RdpPolicyFilter::new(caps);
    let (width, height) = display.dimensions();
    complete_server_handshake(&mut io, &mut read_buf, &mut filter, width, height).await?;

    let dvc_caps = ScreenshareCaps {
        file_transfer: pqpn_transport::FileTransferPolicy::Disabled,
        ..caps
    };
    let mut dvc = filter
        .drdynvc_channel()
        .map(|cid| HostDvcState::new(cid, dvc_caps, None).0);
    if let Some(d) = &mut dvc {
        let start_msgs = d
            .server
            .start()
            .map_err(|e| Error::Protocol(format!("drdynvc server start: {e}")))?;
        send_svc_messages(&mut io, SERVER_SVC_SENDER, d.channel_id, start_msgs).await?;
    }

    // Immediately push initial frame, then optionally start rdpsnd channel.
    let initial = display.capture_frame();
    send_bitmap_frame(&mut io, &initial).await?;

    let mut audio_ch = if caps.audio {
        filter.learned_channels().3.map(HostAudioChannel::new)
    } else {
        None
    };
    if let Some(ch) = &mut audio_ch {
        let msgs = ch.start_messages()?;
        send_svc_messages(&mut io, SERVER_SVC_SENDER, ch.channel_id(), msgs).await?;
    }

    let mut refresh = tokio::time::interval(Duration::from_millis(250));
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let _ = refresh.tick().await;

    let mut audio_tick = tokio::time::interval(Duration::from_millis(20));
    audio_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let _ = audio_tick.tick().await;

    let mut h264_state = H264StreamState::AwaitingFirstKeyframe;
    loop {
        tokio::select! {
            _ = refresh.tick() => {
                let frame = display.capture_frame();
                let egfx_ref = dvc.as_ref().map(|d| (d.channel_id, d.egfx.as_ref()));
                if send_live_video_frame(&mut io, egfx_ref, &VideoFrame::Bgra(frame), &mut h264_state).await.is_err() {
                    break;
                }
            }
            _ = audio_tick.tick(), if audio_ch.as_ref().is_some_and(HostAudioChannel::is_ready) || dvc.as_ref().is_some_and(|d| d.audio.is_ready()) => {
                if let Some(chunk) = audio_source.next_chunk() {
                    let dvc_audio = dvc.as_ref().map(|d| (d.channel_id, d.audio.as_ref()));
                    let pkt = AudioPacket {
                        codec: AudioCodec::Pcm,
                        sample_rate: crate::ironrdp_audio::RDPSND_SAMPLE_RATE,
                        channels: crate::ironrdp_audio::RDPSND_CHANNELS,
                        timestamp_ms: chunk.timestamp_ms,
                        data: chunk.pcm_s16le,
                    };
                    if send_live_audio_packet(&mut io, dvc_audio, audio_ch.as_mut(), pkt).await.is_err() {
                        break;
                    }
                }
            }
            pdu_res = read_next_pdu(&mut io, &mut read_buf) => {
                let Ok(pdu) = pdu_res else { break };
                let mut channels = HostChannels {
                    audio_ch: audio_ch.as_mut(),
                    dvc: dvc.as_mut(),
                    clip: None,
                    clip_sink: None,
                };
                if handle_client_pdu(&mut io, &pdu, caps, &mut filter, &*input_sink, &mut channels).await? == SessionControl::Shutdown {
                    break;
                }
            }
        }
    }
    Ok(())
}

async fn recv_opt<T>(rx: &mut Option<mpsc::Receiver<T>>) -> Option<T> {
    match rx {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

async fn handle_client_pdu<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    pdu: &[u8],
    caps: ScreenshareCaps,
    filter: &mut RdpPolicyFilter,
    input_sink: &dyn InputSink,
    channels: &mut HostChannels<'_>,
) -> Result<SessionControl> {
    if matches!(filter.filter_client_pdu(pdu), FilterDecision::Drop { .. }) {
        return Ok(SessionControl::Continue);
    }
    if let Ok(Some(info)) = find_size(pdu)
        && info.action == Action::FastPath
    {
        if !caps.view_only
            && let Ok(fp_in) = decode::<FastPathInput>(pdu)
        {
            for ev in fp_in.0 {
                input_sink.on_input(ev);
            }
        }
        return Ok(SessionControl::Continue);
    }
    if let Ok(X224(req)) = decode::<X224<SendDataRequest<'_>>>(pdu) {
        if let Some(d) = channels.dvc.as_deref_mut()
            && req.channel_id == d.channel_id
        {
            if let Some(complete) = d.defrag.push(&req.user_data)? {
                let replies = d
                    .server
                    .process(&complete)
                    .map_err(|e| Error::Protocol(format!("drdynvc server process: {e}")))?;
                if !replies.is_empty() {
                    send_svc_messages(io, SERVER_SVC_SENDER, d.channel_id, replies).await?;
                }
            }
            return Ok(SessionControl::Continue);
        }
        if let Some(ch) = channels.audio_ch.as_deref_mut()
            && req.channel_id == ch.channel_id()
        {
            let replies = ch.process_client_chunk(&req.user_data)?;
            if !replies.is_empty() {
                send_svc_messages(io, SERVER_SVC_SENDER, ch.channel_id(), replies).await?;
            }
            return Ok(SessionControl::Continue);
        }
        if let Some(clip) = channels.clip.as_deref_mut()
            && req.channel_id == clip.channel_id()
        {
            let (replies, received) = clip.process_chunk(&req.user_data)?;
            if !replies.is_empty() {
                send_svc_messages(io, SERVER_SVC_SENDER, clip.channel_id(), replies).await?;
            }
            if let Some(text) = received
                && let Some(sink) = channels.clip_sink
            {
                let _ = sink.send(text);
            }
            return Ok(SessionControl::Continue);
        }
        if req.channel_id == IRONRDP_IO_CHANNEL
            && let Ok(hdr) = decode::<ShareControlHeader>(&req.user_data)
            && let ShareControlPdu::Data(data) = hdr.share_control_pdu
            && matches!(data.share_data_pdu, ShareDataPdu::ShutdownRequest)
        {
            return Ok(SessionControl::Shutdown);
        }
    }
    Ok(SessionControl::Continue)
}

async fn complete_server_handshake<IO: AsyncRead + AsyncWrite + Unpin>(
    io: &mut IO,
    read_buf: &mut Vec<u8>,
    filter: &mut RdpPolicyFilter,
    width: u16,
    height: u16,
) -> Result<()> {
    // 1. X.224 Connection Request -> Confirm (plain-in-e2e).
    let req_pdu = read_next_pdu(io, read_buf).await?;
    let X224(_conn_req) = decode::<X224<ConnectionRequest>>(&req_pdu)
        .map_err(|e| Error::Protocol(format!("invalid X.224 ConnectionRequest: {e}")))?;
    let confirm = X224(ConnectionConfirm::Response {
        flags: ResponseFlags::empty(),
        protocol: SecurityProtocol::empty(),
    });
    write_encoded(io, &confirm).await?;

    // 2. MCS ConnectInitial -> ConnectResponse.
    let ci_pdu = read_next_pdu(io, read_buf).await?;
    let _ = filter.filter_client_pdu(&ci_pdu);
    let X224(ci_x224) = decode::<X224<X224Data<'_>>>(&ci_pdu)
        .map_err(|e| Error::Protocol(format!("expected X.224 ConnectInitial: {e}")))?;
    let ci = decode::<ConnectInitial>(&ci_x224.data)
        .map_err(|e| Error::Protocol(format!("invalid MCS ConnectInitial: {e}")))?;
    let channel_count = ci.channel_names().map_or(0, |v| v.len());
    let channel_ids: Vec<u16> = (0..channel_count)
        .map(|i| IRONRDP_USER_ID + 1 + u16::try_from(i).unwrap_or(0))
        .collect();
    let cr = build_server_connect_response(channel_ids.clone());
    let cr_bytes = encode_vec(&cr).map_err(|e| Error::Protocol(format!("encode CR: {e}")))?;
    let resp_x224 = encode_vec(&X224(X224Data {
        data: Cow::Owned(cr_bytes),
    }))
    .map_err(|e| Error::Protocol(format!("encode X224 CR: {e}")))?;
    let _ = filter.filter_server_pdu(&resp_x224);
    io.write_all(&resp_x224).await?;
    io.flush().await?;

    // 3. Strict sequential MCS ErectDomain -> AttachUser -> ChannelJoin (draining exact set).
    let erect_pdu = tokio::time::timeout(Duration::from_secs(30), read_next_pdu(io, read_buf))
        .await
        .map_err(|_| Error::Protocol("timed out waiting for MCS ErectDomainPdu".to_owned()))??;
    decode::<X224<ErectDomainPdu>>(&erect_pdu)
        .map_err(|e| Error::Protocol(format!("expected MCS ErectDomainPdu: {e}")))?;

    let attach_pdu = tokio::time::timeout(Duration::from_secs(30), read_next_pdu(io, read_buf))
        .await
        .map_err(|_| Error::Protocol("timed out waiting for MCS AttachUserRequest".to_owned()))??;
    decode::<X224<AttachUserRequest>>(&attach_pdu)
        .map_err(|e| Error::Protocol(format!("expected MCS AttachUserRequest: {e}")))?;
    write_encoded(
        io,
        &X224(AttachUserConfirm {
            result: 0,
            initiator_id: IRONRDP_USER_ID,
        }),
    )
    .await?;

    let mut pending_joins: HashSet<u16> = HashSet::with_capacity(2 + channel_ids.len());
    pending_joins.insert(IRONRDP_USER_ID);
    pending_joins.insert(IRONRDP_IO_CHANNEL);
    pending_joins.extend(channel_ids.iter().copied());

    while !pending_joins.is_empty() {
        let pdu = tokio::time::timeout(Duration::from_secs(30), read_next_pdu(io, read_buf))
            .await
            .map_err(|_| Error::Protocol("timed out during MCS channel join".to_owned()))??;
        let X224(join) = decode::<X224<ChannelJoinRequest>>(&pdu)
            .map_err(|e| Error::Protocol(format!("expected MCS ChannelJoinRequest: {e}")))?;
        if !pending_joins.remove(&join.channel_id) {
            return Err(Error::Protocol(format!(
                "duplicate or unexpected MCS ChannelJoinRequest for channel {}",
                join.channel_id
            )));
        }
        write_encoded(
            io,
            &X224(ChannelJoinConfirm {
                result: 0,
                initiator_id: join.initiator_id,
                requested_channel_id: join.channel_id,
                channel_id: join.channel_id,
            }),
        )
        .await?;
    }

    // 4. Capabilities exchange + ordered finalization.
    send_share_control(io, build_server_demand_active(width, height)).await?;
    complete_server_finalization(io, read_buf).await
}

fn build_server_connect_response(channel_ids: Vec<u16>) -> ConnectResponse {
    ConnectResponse {
        conference_create_response: ConferenceCreateResponse {
            user_id: IRONRDP_IO_CHANNEL,
            gcc_blocks: ServerGccBlocks {
                core: ServerCoreData {
                    version: RdpVersion::V5_PLUS,
                    optional_data: ServerCoreOptionalData::default(),
                },
                network: ServerNetworkData {
                    io_channel: IRONRDP_IO_CHANNEL,
                    channel_ids,
                },
                security: ServerSecurityData {
                    encryption_method: EncryptionMethod::empty(),
                    encryption_level: EncryptionLevel::None,
                    server_random: None,
                    server_cert: Vec::new(),
                },
                message_channel: None,
                multi_transport_channel: None,
            },
        },
        called_connect_id: 0,
        domain_parameters: DomainParameters::target(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CapexStage {
    AwaitingConfirmActive,
    AwaitingSynchronize,
    AwaitingRequestControl,
    AwaitingFontList,
    Finalized,
}

async fn complete_server_finalization<IO: AsyncRead + AsyncWrite + Unpin>(
    io: &mut IO,
    read_buf: &mut Vec<u8>,
) -> Result<()> {
    let mut stage = CapexStage::AwaitingConfirmActive;
    let mut iters = 0usize;
    while stage != CapexStage::Finalized {
        iters += 1;
        if iters > 32 {
            return Err(Error::Protocol(
                "RDP capability finalization exceeded PDU limit".to_owned(),
            ));
        }
        let pdu = tokio::time::timeout(Duration::from_secs(30), read_next_pdu(io, read_buf))
            .await
            .map_err(|_| {
                Error::Protocol("timed out during RDP capability finalization".to_owned())
            })??;
        let X224(req) = decode::<X224<SendDataRequest<'_>>>(&pdu)
            .map_err(|e| Error::Protocol(format!("expected SendDataRequest in capex: {e}")))?;
        if req.channel_id != IRONRDP_IO_CHANNEL {
            continue;
        }
        let hdr = decode::<ShareControlHeader>(&req.user_data)
            .map_err(|e| Error::Protocol(format!("invalid ShareControlHeader: {e}")))?;
        match (stage, hdr.share_control_pdu) {
            (CapexStage::AwaitingConfirmActive, ShareControlPdu::ClientConfirmActive(_)) => {
                stage = CapexStage::AwaitingSynchronize;
            }
            (CapexStage::AwaitingSynchronize, ShareControlPdu::Data(data))
                if matches!(data.share_data_pdu, ShareDataPdu::Synchronize(_)) =>
            {
                send_share_data(
                    io,
                    ShareDataPdu::Synchronize(SynchronizePdu {
                        target_user_id: IRONRDP_USER_ID,
                    }),
                )
                .await?;
                send_share_data(
                    io,
                    ShareDataPdu::Control(ControlPdu {
                        action: ControlAction::Cooperate,
                        grant_id: 0,
                        control_id: 0,
                    }),
                )
                .await?;
                stage = CapexStage::AwaitingRequestControl;
            }
            (CapexStage::AwaitingRequestControl, ShareControlPdu::Data(data)) => {
                if let ShareDataPdu::Control(ref ctrl) = data.share_data_pdu
                    && ctrl.action == ControlAction::RequestControl
                {
                    send_share_data(
                        io,
                        ShareDataPdu::Control(ControlPdu {
                            action: ControlAction::GrantedControl,
                            grant_id: IRONRDP_USER_ID,
                            control_id: u32::from(SERVER_CHANNEL_ID),
                        }),
                    )
                    .await?;
                    stage = CapexStage::AwaitingFontList;
                } else if matches!(data.share_data_pdu, ShareDataPdu::FontList(_)) {
                    return Err(Error::Protocol(
                        "premature FontList before Control(RequestControl)".to_owned(),
                    ));
                }
            }
            (CapexStage::AwaitingFontList, ShareControlPdu::Data(data)) => {
                if matches!(data.share_data_pdu, ShareDataPdu::FontList(_)) {
                    send_share_data(io, ShareDataPdu::FontMap(FontPdu::default())).await?;
                    stage = CapexStage::Finalized;
                }
            }
            (_, ShareControlPdu::Data(data))
                if matches!(data.share_data_pdu, ShareDataPdu::FontList(_)) =>
            {
                return Err(Error::Protocol(format!(
                    "premature FontList during capability exchange stage {stage:?}"
                )));
            }
            _ => {}
        }
    }
    Ok(())
}

fn build_server_demand_active(width: u16, height: u16) -> ShareControlPdu {
    let caps = vec![
        CapabilitySet::General(General {
            major_platform_type: MajorPlatformType::UNIX,
            minor_platform_type: MinorPlatformType::NATIVE_XSERVER,
            protocol_version: PROTOCOL_VER,
            extra_flags: GeneralExtraFlags::FASTPATH_OUTPUT_SUPPORTED,
            refresh_rect_support: true,
            suppress_output_support: false,
        }),
        CapabilitySet::Bitmap(Bitmap {
            pref_bits_per_pix: 32,
            desktop_width: width,
            desktop_height: height,
            desktop_resize_flag: false,
            drawing_flags: BitmapDrawingFlags::empty(),
        }),
        CapabilitySet::Input(Input {
            input_flags: InputFlags::FASTPATH_INPUT_2 | InputFlags::SCANCODES,
            keyboard_layout: 0x0409,
            keyboard_type: None,
            keyboard_subtype: 0,
            keyboard_function_key: 12,
            keyboard_ime_filename: String::new(),
        }),
    ];
    ShareControlPdu::ServerDemandActive(ServerDemandActive {
        pdu: DemandActive {
            source_descriptor: "pqpn-ironrdp".to_owned(),
            capability_sets: caps,
        },
    })
}

async fn send_share_control<W: AsyncWrite + Unpin>(
    writer: &mut W,
    pdu: ShareControlPdu,
) -> Result<()> {
    let hdr = ShareControlHeader {
        share_id: 0x0001_03ea,
        pdu_source: SERVER_CHANNEL_ID,
        share_control_pdu: pdu,
    };
    let payload =
        encode_vec(&hdr).map_err(|e| Error::Protocol(format!("encode share ctrl: {e}")))?;
    let ind = X224(SendDataIndication {
        initiator_id: IRONRDP_IO_CHANNEL,
        channel_id: IRONRDP_IO_CHANNEL,
        user_data: Cow::Owned(payload),
    });
    write_encoded(writer, &ind).await
}

async fn send_share_data<W: AsyncWrite + Unpin>(writer: &mut W, pdu: ShareDataPdu) -> Result<()> {
    send_share_control(
        writer,
        ShareControlPdu::Data(ShareDataHeader {
            share_data_pdu: pdu,
            stream_priority: StreamPriority::Medium,
            compression_flags: CompressionFlags::empty(),
            compression_type: CompressionType::K8,
        }),
    )
    .await
}

/// Maximum uncompressed pixel bytes per RDP Fast-Path bitmap update tile.
///
/// MS-RDPBCGR §2.2.9.1.2 encodes `FastPathHeader.length` as a 15-bit PER
/// integer (max 32,767 bytes total including headers), so keeping each tile's
/// pixel payload at or below 24 KiB guarantees every Fast-Path PDU stays well
/// inside the wire framing limit at any desktop resolution.
const MAX_FASTPATH_TILE_BYTES: usize = 24 * 1024;

/// Slice a top-down 32bpp BGRA [`DisplayFrame`] into bottom-up RDP Fast-Path
/// bitmap update tiles (each strictly under the 32,767-byte Fast-Path PDU
/// limit) and transmit them over `writer`.
///
/// # Errors
///
/// Returns an error on encoding or I/O failure.
pub async fn send_bitmap_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &DisplayFrame,
) -> Result<()> {
    let w = usize::from(frame.width);
    let h = usize::from(frame.height);
    if w == 0 || h == 0 || frame.bgra32.len() < w * h * 4 {
        return Ok(());
    }
    let full_stride = w * 4;
    let max_tile_w = (MAX_FASTPATH_TILE_BYTES / 4).max(1).min(w);
    let max_rows = (MAX_FASTPATH_TILE_BYTES / (max_tile_w * 4)).clamp(1, usize::from(TILE_ROWS));
    let mut y = 0usize;
    while y < h {
        let tile_h = (h - y).min(max_rows);
        let mut x = 0usize;
        while x < w {
            let tile_w = (w - x).min(max_tile_w);
            let tile_stride = tile_w * 4;
            // Uncompressed RDP BitmapData expects bottom-up scanlines.
            let mut tile_bytes = Vec::with_capacity(tile_stride * tile_h);
            for row in (y..y + tile_h).rev() {
                let start = row * full_stride + x * 4;
                tile_bytes.extend_from_slice(&frame.bgra32[start..start + tile_stride]);
            }
            let rect = InclusiveRectangle {
                left: u16::try_from(x).unwrap_or(0),
                top: u16::try_from(y).unwrap_or(0),
                right: u16::try_from(x + tile_w - 1).unwrap_or(0),
                bottom: u16::try_from(y + tile_h - 1).unwrap_or(0),
            };
            let update = BitmapUpdateData {
                rectangles: vec![BitmapData {
                    rectangle: rect,
                    width: u16::try_from(tile_w).unwrap_or(1),
                    height: u16::try_from(tile_h).unwrap_or(1),
                    bits_per_pixel: 32,
                    compression_flags: Compression::empty(),
                    compressed_data_header: None,
                    bitmap_data: &tile_bytes,
                }],
            };
            let body = encode_vec(&update)
                .map_err(|e| Error::Protocol(format!("encode bitmap update: {e}")))?;
            let fp_update = FastPathUpdatePdu {
                fragmentation: Fragmentation::Single,
                update_code: UpdateCode::Bitmap,
                compression_flags: None,
                compression_type: None,
                data: &body,
            };
            let fp_body = encode_vec(&fp_update)
                .map_err(|e| Error::Protocol(format!("encode fp update: {e}")))?;
            let fp_hdr = FastPathHeader::new(EncryptionFlags::empty(), fp_body.len());
            let mut wire =
                encode_vec(&fp_hdr).map_err(|e| Error::Protocol(format!("encode fp hdr: {e}")))?;
            wire.extend_from_slice(&fp_body);
            writer.write_all(&wire).await?;
            x += tile_w;
        }
        y += tile_h;
    }
    writer.flush().await?;
    Ok(())
}

pub(crate) async fn write_encoded<W: AsyncWrite + Unpin, T: Encode>(
    writer: &mut W,
    pdu: &T,
) -> Result<()> {
    let bytes =
        encode_vec(pdu).map_err(|e| Error::Protocol(format!("encode {}: {e}", pdu.name())))?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

pub(crate) async fn read_next_pdu<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<Vec<u8>> {
    let mut tmp = [0u8; 8192];
    loop {
        if !buf.is_empty()
            && let Some(info) =
                find_size(buf).map_err(|e| Error::Protocol(format!("RDP framing error: {e}")))?
        {
            if info.length == 0 || info.length > MAX_CLIENT_PDU {
                return Err(Error::Protocol(format!(
                    "RDP PDU length {} out of bounds",
                    info.length
                )));
            }
            if buf.len() >= info.length {
                return Ok(buf.drain(..info.length).collect());
            }
        }
        let n = reader.read(&mut tmp).await?;
        if n == 0 {
            return Err(Error::Protocol("RDP peer closed connection".to_owned()));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}
