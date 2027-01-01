//! Embedded, `#![forbid(unsafe_code)]`, zero-`aws-lc-rs` Rust `IronRDP` viewer
//! client (`--viewer embedded`).
//!
//! Runs directly over [`E2eChannel::into_duplex`](crate::E2eChannel::into_duplex)
//! with **zero local `127.0.0.1` TCP port exposed**:
//! - Supports `rdp_transport == "plain-in-e2e"` (native Stage 2 `mode = "ironrdp"`
//!   hosts — zero double-TLS overhead inside the nested E2E `pqpn/v1` tunnel).
//! - Supports `rdp_transport == "rdp-tls"` (`PROTOCOL_SSL` over OpenSSL via
//!   `rustls-native-ossl`, strictly pinning the server X.509 certificate's
//!   SHA-256 against [`E2eHandoff::rdp_tls_sha256`]).
//! - Decodes Fast-Path `Bitmap` updates (uncompressed 24/32bpp and interleaved
//!   RLE via `ironrdp-graphics::rle::decompress`) into a top-down RGBA
//!   [`DecodedFrame`] suitable for GUI widgets (`pqpn-editor`), headless
//!   snapshot capture (`--snapshot OUT.ppm`), or CI verification.

use std::borrow::Cow;
use std::io::Write as _;
use std::path::Path;
use std::sync::{Arc, Mutex};

use ironrdp_core::{Decode, ReadCursor, decode, encode_vec};
use ironrdp_displaycontrol::client::DisplayControlClient;
use ironrdp_displaycontrol::pdu::MonitorLayoutEntry;
use ironrdp_dvc::{DrdynvcClient, encode_dvc_messages};
use ironrdp_graphics::rle::{RlePixelFormat, decompress as rle_decompress};
use ironrdp_input::{
    Database as InputDatabase, MouseButton, MousePosition, Operation, Scancode, WheelRotations,
};
use ironrdp_pdu::bitmap::{BitmapData, BitmapUpdateData, Compression};
use ironrdp_pdu::fast_path::{FastPathHeader, FastPathUpdatePdu, UpdateCode};
use ironrdp_pdu::gcc::{
    ChannelDef, ChannelName, ChannelOptions, ClientCoreData, ClientCoreOptionalData,
    ClientGccBlocks, ClientNetworkData, ClientSecurityData, ColorDepth, EncryptionMethod,
    HighColorDepth, KeyboardType, RdpVersion, SecureAccessSequence, SupportedColorDepths,
};
use ironrdp_pdu::input::fast_path::FastPathInput;
use ironrdp_pdu::mcs::{
    AttachUserConfirm, AttachUserRequest, ChannelJoinConfirm, ChannelJoinRequest, ConnectInitial,
    ConnectResponse, ErectDomainPdu, SendDataIndication, SendDataRequest,
};
use ironrdp_pdu::nego::{ConnectionConfirm, ConnectionRequest, RequestFlags, SecurityProtocol};
use ironrdp_pdu::rdp::capability_sets::{
    Bitmap, BitmapDrawingFlags, CapabilitySet, ClientConfirmActive, DemandActive, General,
    GeneralExtraFlags, Input, InputFlags, MajorPlatformType, MinorPlatformType, PROTOCOL_VER,
    SERVER_CHANNEL_ID,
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
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

use crate::desktop_bridge::RdpScancode;
use crate::e2e::E2eHandoff;
use crate::error::{Error, Result};
use crate::file_transfer::{
    ActiveFileTransferPolicy, FileTransferCommand, FileTransferDvcClient, FileTransferDvcState,
    FileTransferEvent, FileTransferSession, TransferFrame, TransferLimits, TransferRole,
};
use crate::ironrdp_audio::{
    AudioSink, NoopAudioSink, RDPSND_CHANNELS, RDPSND_SAMPLE_RATE, SvcDefragmenter, SvcSender,
    ViewerAudioChannel, send_svc_messages,
};
use crate::ironrdp_clip::{ActiveClipboardPolicy, ClipboardChannel};
use crate::ironrdp_dvc::{AudioCodec, AudioDvcClient, AudioPacket, EgfxClient, EgfxEvent};
use crate::ironrdp_host::{read_next_pdu, write_encoded};
use crate::types::{
    FrameDimensions, MAX_FRAME_HEIGHT, MAX_FRAME_WIDTH, RdpTransportMode, Sha256Pin,
};
use crate::viewer::VerifiedViewerSession;

/// Decoded top-down RGBA framebuffer owned by [`EmbeddedRdpViewer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedFrame {
    /// Desktop width in pixels.
    pub width: u16,
    /// Desktop height in pixels.
    pub height: u16,
    /// Tightly packed RGBA8888 pixels (`width * height * 4` bytes, top-down).
    pub rgba: Vec<u8>,
}

fn validate_frame_dims(width: u16, height: u16) -> Result<FrameDimensions> {
    FrameDimensions::try_new(width, height).map_err(|_| {
        Error::Protocol(format!(
            "remote frame dimensions {width}x{height} out of allowed bounds (1..={MAX_FRAME_WIDTH} x 1..={MAX_FRAME_HEIGHT})"
        ))
    })
}

impl DecodedFrame {
    /// Allocate a blank black opaque RGBA frame.
    #[must_use]
    pub fn new(width: u16, height: u16) -> Self {
        let w = width.min(MAX_FRAME_WIDTH);
        let h = height.min(MAX_FRAME_HEIGHT);
        let len = usize::from(w)
            .checked_mul(usize::from(h))
            .and_then(|n| n.checked_mul(4))
            .unwrap_or(0);
        let mut rgba = vec![0u8; len];
        for px in rgba.as_chunks_mut::<4>().0 {
            px[3] = 0xff;
        }
        Self {
            width: w,
            height: h,
            rgba,
        }
    }

    /// Read pixel `(x, y)` as `[R, G, B, A]`.
    #[must_use]
    pub fn pixel(&self, x: u16, y: u16) -> Option<[u8; 4]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let off = usize::from(y)
            .checked_mul(usize::from(self.width))?
            .checked_add(usize::from(x))?
            .checked_mul(4)?;
        let px = self.rgba.get(off..off + 4)?;
        Some([px[0], px[1], px[2], px[3]])
    }

    /// Write the decoded frame as a binary PPM (`P6`) image (RGB, 8-bit).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] on write failure.
    pub fn write_ppm(&self, path: &Path) -> Result<()> {
        let mut out =
            Vec::with_capacity(32 + usize::from(self.width) * usize::from(self.height) * 3);
        let _ = write!(out, "P6\n{} {}\n255\n", self.width, self.height);
        for px in self.rgba.as_chunks::<4>().0 {
            out.push(px[0]);
            out.push(px[1]);
            out.push(px[2]);
        }
        std::fs::write(path, out)?;
        Ok(())
    }
}

/// Event emitted by [`EmbeddedRdpViewer`] for an integrated GUI or binary
/// pipe frontend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewerEvent {
    /// Desktop dimensions changed (`RESET_GRAPHICS` or initial session size).
    Resize {
        /// New width in pixels.
        width: u16,
        /// New height in pixels.
        height: u16,
    },
    /// Top-down RGBA8888 rectangle update (from Fast-Path Bitmap or EGFX).
    RgbaRect {
        /// Destination X offset.
        x: u16,
        /// Destination Y offset.
        y: u16,
        /// Rectangle width.
        width: u16,
        /// Rectangle height.
        height: u16,
        /// Tightly packed RGBA bytes (`width * height * 4`).
        rgba: Vec<u8>,
    },
    /// Annex-B H.264 access unit from `MS-RDPEGFX` `AVC420`.
    H264Frame {
        /// Surface width in pixels.
        width: u16,
        /// Surface height in pixels.
        height: u16,
        /// Raw Annex-B NAL bitstream bytes.
        nal_data: Vec<u8>,
    },
    /// Audio packet (`Opus` 48 kHz or `Pcm`) from `AUDIO_PLAYBACK_DVC` or `rdpsnd`.
    Audio(AudioPacket),
    /// UTF-8 text received from the remote host's clipboard (`CLIPRDR`).
    ClipboardText(String),
    /// File transfer lifecycle event (`PQPN_FILE_TRANSFER` DVC).
    FileTransfer(FileTransferEvent),
}

/// Key or mouse button transition state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PressState {
    /// Key or button pressed down.
    Pressed,
    /// Key or button released.
    Released,
}

/// Mouse wheel scroll axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrollAxis {
    /// Standard vertical scroll wheel.
    Vertical,
    /// Horizontal tilt/trackpad scroll wheel.
    Horizontal,
}

/// Input capability mode for [`EmbeddedRdpViewer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ViewerInputMode {
    /// Interactive session: pointer, keyboard, and `DisplayControl` resize enabled.
    #[default]
    Interactive,
    /// Read-only observation: input and `DisplayControl` resize disabled by construction.
    ViewOnly,
}

/// Audio configuration for [`EmbeddedRdpViewer`].
#[derive(Default)]
pub enum ViewerAudioConfig {
    /// Disable `rdpsnd` and `AUDIO_PLAYBACK_DVC`.
    #[default]
    Disabled,
    /// Enable audio delivery into the supplied [`AudioSink`].
    Enabled(Arc<dyn AudioSink>),
}

/// Typed options for [`EmbeddedRdpViewer::connect_plain_with_options`].
pub struct ViewerConnectOptions {
    /// Requested initial desktop dimensions.
    pub dimensions: FrameDimensions,
    /// Interactive vs view-only input mode.
    pub input: ViewerInputMode,
    /// Audio channel enablement and sink.
    pub audio: ViewerAudioConfig,
    /// Directional clipboard policy.
    pub clipboard: pqpn_transport::ClipboardPolicy,
    /// Directional file transfer policy (`PQPN_FILE_TRANSFER` DVC).
    pub file_transfer: pqpn_transport::FileTransferPolicy,
}

impl Default for ViewerConnectOptions {
    fn default() -> Self {
        Self {
            dimensions: FrameDimensions::DEFAULT_HD,
            input: ViewerInputMode::Interactive,
            audio: ViewerAudioConfig::Disabled,
            clipboard: pqpn_transport::ClipboardPolicy::Disabled,
            file_transfer: pqpn_transport::FileTransferPolicy::Disabled,
        }
    }
}

/// Outcome of applying one [`ViewerCommand`] to [`EmbeddedRdpViewer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewerSessionControl {
    /// Continue running the viewer session.
    Continue,
    /// Viewer requested graceful disconnect (`ViewerCommand::Quit`).
    Quit,
}

/// Interactive input, clipboard, or resize command sent from a GUI frontend into
/// [`EmbeddedRdpViewer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewerCommand {
    /// Absolute pointer move `(x, y)` in desktop pixel coordinates.
    MouseMove {
        /// X coordinate.
        x: u16,
        /// Y coordinate.
        y: u16,
    },
    /// Mouse button press or release.
    MouseButton {
        /// Which mouse button changed state.
        button: MouseButton,
        /// Press or release transition.
        state: PressState,
    },
    /// Mouse scroll wheel delta.
    Wheel {
        /// Vertical or horizontal scroll axis.
        axis: ScrollAxis,
        /// Signed wheel rotation steps.
        steps: i16,
    },
    /// Keyboard AT-Set1 scancode press or release.
    Key {
        /// Typed AT-Set1 scancode (code + extended flag).
        scancode: RdpScancode,
        /// Press or release transition.
        state: PressState,
    },
    /// Request dynamic server monitor resize via `DisplayControl`.
    ResizeRequest {
        /// Desired desktop width.
        width: u16,
        /// Desired desktop height.
        height: u16,
    },
    /// Announce new local UTF-8 clipboard text to the remote host (`CLIPRDR`).
    SetClipboardText(String),
    /// Issue a file transfer command (`SendFile`, `Accept`, `Reject`, `Cancel`).
    FileTransfer(FileTransferCommand),
    /// Gracefully disconnect the session.
    Quit,
}

enum ViewerInputState {
    ViewOnly,
    Interactive(InputDatabase),
}

struct ViewerAudioState {
    channel: ViewerAudioChannel,
    queue: Arc<Mutex<Vec<AudioPacket>>>,
}

struct ViewerFileTransferState {
    dvc_state: Arc<FileTransferDvcState>,
    cmd_tx: mpsc::Sender<FileTransferCommand>,
    wire_out_rx: mpsc::Receiver<TransferFrame>,
    event_rx: mpsc::Receiver<FileTransferEvent>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for ViewerFileTransferState {
    fn drop(&mut self) {
        for t in self.tasks.drain(..) {
            t.abort();
        }
    }
}

struct ViewerDvcState {
    channel_id: u16,
    client: DrdynvcClient,
    defrag: SvcDefragmenter,
    egfx_events: Arc<Mutex<Vec<EgfxEvent>>>,
    audio_packets: Arc<Mutex<Vec<AudioPacket>>>,
    file_transfer: Option<ViewerFileTransferState>,
}

/// Audio sink adapter that mirrors static `rdpsnd` PCM frames into both an
/// optional caller-supplied [`AudioSink`] and the [`ViewerEvent`] queue.
struct ForwardingAudioSink {
    outer: Arc<dyn AudioSink>,
    queue: Arc<Mutex<Vec<AudioPacket>>>,
}

impl AudioSink for ForwardingAudioSink {
    fn on_wave(&self, pcm_s16le: &[u8], timestamp_ms: u32) {
        self.outer.on_wave(pcm_s16le, timestamp_ms);
        self.queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(AudioPacket {
                codec: AudioCodec::Pcm,
                sample_rate: RDPSND_SAMPLE_RATE,
                channels: RDPSND_CHANNELS,
                timestamp_ms,
                data: pcm_s16le.to_vec(),
            });
    }
}

/// Embedded in-memory `IronRDP` viewer session (zero loopback TCP port).
pub struct EmbeddedRdpViewer<IO> {
    io: IO,
    buf: Vec<u8>,
    io_channel: u16,
    user_id: u16,
    share_id: u32,
    input: ViewerInputState,
    frame: DecodedFrame,
    audio: Option<ViewerAudioState>,
    dvc: Option<ViewerDvcState>,
    clip: Option<ClipboardChannel>,
}

impl EmbeddedRdpViewer<Box<dyn crate::backend::AsyncDuplex + Send + Unpin>> {
    /// Connect an embedded viewer directly over a trust-verified
    /// [`VerifiedViewerSession`] (no loopback `127.0.0.1` port bound).
    ///
    /// # Errors
    ///
    /// Returns an error if the RDP handshake, optional pinned `PROTOCOL_SSL`
    /// OpenSSL TLS upgrade, or capabilities exchange fails.
    pub async fn connect_session(
        session: VerifiedViewerSession,
        width: u16,
        height: u16,
    ) -> Result<Self> {
        let (_, handoff, _, channel) = session.into_parts();
        let duplex = channel.into_duplex();
        Self::connect_with_handoff(duplex, &handoff, width, height).await
    }

    /// Connect an embedded viewer over any `AsyncRead + AsyncWrite` stream
    /// according to `handoff` (`plain-in-e2e` or pinned `rdp-tls`).
    ///
    /// # Errors
    ///
    /// Fails closed if TLS fingerprint verification or RDP handshake fails.
    pub async fn connect_with_handoff<S>(
        mut stream: S,
        handoff: &E2eHandoff,
        width: u16,
        height: u16,
    ) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let tls_pin = match &handoff.transport {
            RdpTransportMode::PlainInE2e => None,
            RdpTransportMode::RdpTls { cert_sha256, .. } => Some(cert_sha256.ok_or_else(|| {
                Error::Protocol(
                    "rdp-tls requires a valid 64-hex rdp_tls_sha256 certificate pin".to_owned(),
                )
            })?),
        };
        let protocol = if tls_pin.is_some() {
            SecurityProtocol::SSL
        } else {
            SecurityProtocol::empty()
        };
        let req = X224(ConnectionRequest {
            nego_data: None,
            flags: RequestFlags::empty(),
            protocol,
        });
        write_encoded(&mut stream, &req).await?;

        let mut buf = Vec::with_capacity(8192);
        let confirm_pdu = read_next_pdu(&mut stream, &mut buf).await?;
        let X224(confirm) = decode::<X224<ConnectionConfirm>>(&confirm_pdu)
            .map_err(|e| Error::Protocol(format!("invalid X.224 ConnectionConfirm: {e}")))?;
        let selected = match confirm {
            ConnectionConfirm::Response { protocol, .. } => protocol,
            ConnectionConfirm::Failure { code } => {
                return Err(Error::Protocol(format!(
                    "RDP server rejected connection negotiation: {code:?}"
                )));
            }
        };

        let boxed: Box<dyn crate::backend::AsyncDuplex + Send + Unpin> =
            if selected.contains(SecurityProtocol::SSL) {
                let pin = tls_pin.ok_or_else(|| {
                    Error::Protocol(
                        "RDP host forced PROTOCOL_SSL when plain-in-e2e was negotiated".to_owned(),
                    )
                })?;
                let tls_cfg = build_pinned_rdp_tls_config(pin)?;
                let connector = TlsConnector::from(Arc::new(tls_cfg));
                let server_name = ServerName::try_from("pqpn-screenshare.local")
                    .map_err(|e| Error::Protocol(format!("invalid SNI: {e}")))?;
                let tls_stream = connector
                    .connect(server_name, stream)
                    .await
                    .map_err(|e| Error::Protocol(format!("inner RDP TLS failed: {e}")))?;
                Box::new(tls_stream)
            } else if tls_pin.is_some() {
                return Err(Error::Protocol(
                    "RDP host refused PROTOCOL_SSL when rdp-tls was required".to_owned(),
                ));
            } else {
                Box::new(stream)
            };

        let dimensions = validate_frame_dims(width, height)?;
        let input = if handoff.caps.view_only {
            ViewerInputMode::ViewOnly
        } else {
            ViewerInputMode::Interactive
        };
        let audio = if handoff.caps.audio {
            ViewerAudioConfig::Enabled(Arc::new(NoopAudioSink))
        } else {
            ViewerAudioConfig::Disabled
        };

        let effective_ft = if handoff.caps.view_only {
            handoff
                .file_transfer_policy()
                .intersect(pqpn_transport::FileTransferPolicy::FromHost)
        } else {
            handoff.file_transfer_policy()
        };

        Self::finish_handshake(
            boxed,
            buf,
            ViewerConnectOptions {
                dimensions,
                input,
                audio,
                clipboard: handoff.clipboard_policy(),
                file_transfer: effective_ft,
            },
        )
        .await
    }

    /// Connect to a verified screenshare session in non-interactive headless
    /// mode (disabling `PQPN_FILE_TRANSFER` DVC so unpolled file transfer
    /// queues cannot accumulate).
    ///
    /// # Errors
    ///
    /// Returns an error if the RDP handshake fails.
    pub async fn connect_session_headless(
        verified: VerifiedViewerSession,
        width: u16,
        height: u16,
    ) -> Result<Self> {
        let mut viewer = Self::connect_session(verified, width, height).await?;
        if let Some(dvc) = &mut viewer.dvc {
            dvc.file_transfer = None;
        }
        Ok(viewer)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> EmbeddedRdpViewer<IO> {
    /// Connect an embedded viewer over a plaintext RDP stream (`plain-in-e2e`)
    /// with typed [`ViewerConnectOptions`].
    ///
    /// # Errors
    ///
    /// Returns an error if any stage of the RDP handshake fails.
    pub async fn connect_plain_with_options(
        mut io: IO,
        opts: ViewerConnectOptions,
    ) -> Result<Self> {
        let req = X224(ConnectionRequest {
            nego_data: None,
            flags: RequestFlags::empty(),
            protocol: SecurityProtocol::empty(),
        });
        write_encoded(&mut io, &req).await?;
        let mut buf = Vec::with_capacity(8192);
        let confirm_pdu = read_next_pdu(&mut io, &mut buf).await?;
        let X224(confirm) = decode::<X224<ConnectionConfirm>>(&confirm_pdu)
            .map_err(|e| Error::Protocol(format!("invalid X.224 ConnectionConfirm: {e}")))?;
        if let ConnectionConfirm::Failure { code } = confirm {
            return Err(Error::Protocol(format!(
                "RDP server refused negotiation: {code:?}"
            )));
        }
        Self::finish_handshake(io, buf, opts).await
    }

    async fn finish_handshake(
        mut io: IO,
        mut buf: Vec<u8>,
        opts: ViewerConnectOptions,
    ) -> Result<Self> {
        let ViewerConnectOptions {
            dimensions,
            input,
            audio,
            clipboard,
            file_transfer,
        } = opts;
        let width = dimensions.width();
        let height = dimensions.height();
        let enable_audio = matches!(audio, ViewerAudioConfig::Enabled(_));
        let active_clip = ActiveClipboardPolicy::try_from_policy(clipboard);

        // 1. MCS ConnectInitial -> ConnectResponse.
        let (ci, requested_names) =
            build_client_connect_initial(width, height, enable_audio, active_clip.is_some());
        let ci_bytes = encode_vec(&ci).map_err(|e| Error::Protocol(format!("encode CI: {e}")))?;
        write_encoded(
            &mut io,
            &X224(X224Data {
                data: Cow::Owned(ci_bytes),
            }),
        )
        .await?;

        let cr_pdu = read_next_pdu(&mut io, &mut buf).await?;
        let X224(cr_data) = decode::<X224<X224Data<'_>>>(&cr_pdu)
            .map_err(|e| Error::Protocol(format!("expected X224 ConnectResponse: {e}")))?;
        let cr = decode::<ConnectResponse>(&cr_data.data)
            .map_err(|e| Error::Protocol(format!("invalid MCS ConnectResponse: {e}")))?;
        let io_channel = cr.global_channel_id();
        let extra_channels = cr.channel_ids();

        let mut drdynvc_cid: Option<u16> = None;
        let mut rdpsnd_cid: Option<u16> = None;
        let mut cliprdr_cid: Option<u16> = None;
        for (name, &cid) in requested_names.iter().zip(&extra_channels) {
            match *name {
                "drdynvc" => drdynvc_cid = Some(cid),
                "rdpsnd" => rdpsnd_cid = Some(cid),
                "cliprdr" => cliprdr_cid = Some(cid),
                _ => {}
            }
        }

        // 2. ErectDomain + AttachUser + ChannelJoin.
        let user_id = mcs_join_channels(&mut io, &mut buf, io_channel, &extra_channels).await?;

        // 3. Receive ServerDemandActive -> send ClientConfirmActive + Finalization.
        let da_pdu = read_next_pdu(&mut io, &mut buf).await?;
        let X224(da_ind) = decode::<X224<SendDataIndication<'_>>>(&da_pdu)
            .map_err(|e| Error::Protocol(format!("expected DemandActive indication: {e}")))?;
        let da_hdr = decode::<ShareControlHeader>(&da_ind.user_data)
            .map_err(|e| Error::Protocol(format!("invalid DemandActive header: {e}")))?;
        let share_id = da_hdr.share_id;
        let (srv_w, srv_h) = match da_hdr.share_control_pdu {
            ShareControlPdu::ServerDemandActive(sda) => sda
                .pdu
                .capability_sets
                .iter()
                .find_map(|c| match c {
                    CapabilitySet::Bitmap(b) => Some((b.desktop_width, b.desktop_height)),
                    _ => None,
                })
                .unwrap_or((width, height)),
            _ => (width, height),
        };

        let srv_dims = validate_frame_dims(srv_w, srv_h)?;
        let confirm_active = build_client_confirm_active(srv_dims.width(), srv_dims.height());
        send_client_finalization(&mut io, user_id, io_channel, share_id, confirm_active).await?;

        let (audio_state, dvc) =
            build_viewer_channels(input, audio, file_transfer, rdpsnd_cid, drdynvc_cid);
        let clip = active_clip
            .and_then(|policy| cliprdr_cid.map(|cid| ClipboardChannel::client(cid, policy)));
        let input_state = match input {
            ViewerInputMode::Interactive => ViewerInputState::Interactive(InputDatabase::new()),
            ViewerInputMode::ViewOnly => ViewerInputState::ViewOnly,
        };

        Ok(Self {
            io,
            buf,
            io_channel,
            user_id,
            share_id,
            input: input_state,
            frame: DecodedFrame::new(srv_dims.width(), srv_dims.height()),
            audio: audio_state,
            dvc,
            clip,
        })
    }

    /// Current decoded framebuffer.
    #[must_use]
    pub const fn frame(&self) -> &DecodedFrame {
        &self.frame
    }

    /// Process one incoming server PDU and return all resulting [`ViewerEvent`]s
    /// (Fast-Path RGBA rects, EGFX RGBA/H.264 frames, resize notifications, and
    /// Opus/PCM audio packets).
    ///
    /// # Errors
    ///
    /// Returns an error if the host closes the stream or sends a malformed PDU.
    pub async fn next_events(&mut self) -> Result<Vec<ViewerEvent>> {
        let pdu = read_next_pdu(&mut self.io, &mut self.buf).await?;
        self.handle_server_pdu_events(&pdu).await
    }

    /// Process one incoming server PDU (bitmap update or `rdpsnd` audio chunk),
    /// returning the number of bitmap rectangles applied (`0` for non-bitmap
    /// PDUs such as `rdpsnd` audio frames).
    ///
    /// # Errors
    ///
    /// Returns an error if the host closes the stream or sends a malformed PDU.
    pub async fn process_next_pdu(&mut self) -> Result<usize> {
        let events = self.next_events().await?;
        Ok(events
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    ViewerEvent::RgbaRect { .. } | ViewerEvent::H264Frame { .. }
                )
            })
            .count())
    }

    async fn handle_server_pdu_events(&mut self, pdu: &[u8]) -> Result<Vec<ViewerEvent>> {
        let mut out = Vec::new();
        let Some(info) =
            find_size(pdu).map_err(|e| Error::Protocol(format!("RDP framing: {e}")))?
        else {
            return Ok(out);
        };
        if info.action == Action::FastPath {
            let mut cur = ReadCursor::new(pdu);
            let _hdr = FastPathHeader::decode(&mut cur)
                .map_err(|e| Error::Protocol(format!("FastPathHeader: {e}")))?;
            let update_pdu = FastPathUpdatePdu::decode(&mut cur)
                .map_err(|e| Error::Protocol(format!("FastPathUpdatePdu: {e}")))?;
            if update_pdu.update_code == UpdateCode::Bitmap {
                let bmp = decode::<BitmapUpdateData<'_>>(update_pdu.data)
                    .map_err(|e| Error::Protocol(format!("BitmapUpdateData: {e}")))?;
                for rect in &bmp.rectangles {
                    if let Some(ev) = apply_bitmap_rect(&mut self.frame, rect)? {
                        out.push(ev);
                    }
                }
            }
            return Ok(out);
        }

        if let Ok(X224(ind)) = decode::<X224<SendDataIndication<'_>>>(pdu) {
            if self
                .dvc
                .as_ref()
                .is_some_and(|d| d.channel_id == ind.channel_id)
            {
                self.process_dvc_indication(&ind.user_data, &mut out)
                    .await?;
                return Ok(out);
            }
            if let Some(audio) = &mut self.audio
                && ind.channel_id == audio.channel.channel_id()
            {
                let replies = audio.channel.process_server_chunk(&ind.user_data)?;
                let audio_cid = audio.channel.channel_id();
                if !replies.is_empty() {
                    send_svc_messages(
                        &mut self.io,
                        SvcSender::Client {
                            user_id: self.user_id,
                        },
                        audio_cid,
                        replies,
                    )
                    .await?;
                }
                let pkts: Vec<AudioPacket> = std::mem::take(
                    &mut *audio
                        .queue
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                );
                for pkt in pkts {
                    out.push(ViewerEvent::Audio(pkt));
                }
                return Ok(out);
            }
            if let Some(clip) = &mut self.clip
                && ind.channel_id == clip.channel_id()
            {
                let (replies, received) = clip.process_chunk(&ind.user_data)?;
                let clip_cid = clip.channel_id();
                if !replies.is_empty() {
                    send_svc_messages(
                        &mut self.io,
                        SvcSender::Client {
                            user_id: self.user_id,
                        },
                        clip_cid,
                        replies,
                    )
                    .await?;
                }
                if let Some(text) = received {
                    out.push(ViewerEvent::ClipboardText(text));
                }
            }
        }
        Ok(out)
    }

    async fn process_dvc_indication(
        &mut self,
        user_data: &[u8],
        out: &mut Vec<ViewerEvent>,
    ) -> Result<()> {
        let Some(d) = &mut self.dvc else {
            return Ok(());
        };
        let Some(complete) = d.defrag.push(user_data)? else {
            return Ok(());
        };
        let replies = d
            .client
            .process(&complete)
            .map_err(|e| Error::Protocol(format!("drdynvc client process: {e}")))?;
        let dvc_cid = d.channel_id;
        let egfx_evs: Vec<EgfxEvent> = std::mem::take(
            &mut *d
                .egfx_events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let pkts: Vec<AudioPacket> = std::mem::take(
            &mut *d
                .audio_packets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        if !replies.is_empty() {
            send_svc_messages(
                &mut self.io,
                SvcSender::Client {
                    user_id: self.user_id,
                },
                dvc_cid,
                replies,
            )
            .await?;
        }
        for ev in egfx_evs {
            match ev {
                EgfxEvent::Resize { width, height } => {
                    if let Ok(dims) = validate_frame_dims(width, height) {
                        let (w, h) = (dims.width(), dims.height());
                        if (self.frame.width, self.frame.height) != (w, h) {
                            self.frame = DecodedFrame::new(w, h);
                        }
                        out.push(ViewerEvent::Resize {
                            width: w,
                            height: h,
                        });
                    }
                }
                EgfxEvent::RgbaRect {
                    x,
                    y,
                    width,
                    height,
                    rgba,
                } => {
                    blit_rgba_rect(&mut self.frame, x, y, width, height, &rgba);
                    out.push(ViewerEvent::RgbaRect {
                        x,
                        y,
                        width,
                        height,
                        rgba,
                    });
                }
                EgfxEvent::H264Frame {
                    width,
                    height,
                    nal_data,
                } => {
                    out.push(ViewerEvent::H264Frame {
                        width,
                        height,
                        nal_data,
                    });
                }
            }
        }
        for pkt in pkts {
            out.push(ViewerEvent::Audio(pkt));
        }
        Ok(())
    }

    /// Request a dynamic server monitor resize over `DisplayControl` DVC.
    ///
    /// No-op when the viewer is in [`ViewerInputMode::ViewOnly`].
    ///
    /// # Errors
    ///
    /// Returns an error on encoding or I/O failure.
    pub async fn request_resize(&mut self, width: u16, height: u16) -> Result<()> {
        if !matches!(self.input, ViewerInputState::Interactive(_)) {
            return Ok(());
        }
        let Some(d) = &self.dvc else {
            return Ok(());
        };
        let Some(disp_dvc) = d.client.get_dvc_by_type_id::<DisplayControlClient>() else {
            return Ok(());
        };
        let Some(disp_cid) = disp_dvc.channel_id() else {
            return Ok(());
        };
        let Some(disp_client) = disp_dvc.channel_processor_downcast_ref::<DisplayControlClient>()
        else {
            return Ok(());
        };
        let (adj_w, adj_h) =
            MonitorLayoutEntry::adjust_display_size(u32::from(width), u32::from(height));
        let msgs = disp_client
            .encode_single_primary_monitor(disp_cid, adj_w, adj_h, None, None)
            .map_err(|e| Error::Protocol(format!("encode DisplayControl resize: {e}")))?;
        let dvc_cid = d.channel_id;
        send_svc_messages(
            &mut self.io,
            SvcSender::Client {
                user_id: self.user_id,
            },
            dvc_cid,
            msgs,
        )
        .await
    }

    /// Apply one [`ViewerCommand`] from a GUI frontend, returning
    /// [`ViewerSessionControl::Quit`] when [`ViewerCommand::Quit`] was requested.
    ///
    /// # Errors
    ///
    /// Returns an error on encoding or I/O failure.
    pub async fn apply_command(&mut self, cmd: ViewerCommand) -> Result<ViewerSessionControl> {
        match cmd {
            ViewerCommand::Quit => return Ok(ViewerSessionControl::Quit),
            ViewerCommand::ResizeRequest { width, height } => {
                self.request_resize(width, height).await?;
            }
            ViewerCommand::SetClipboardText(text) => {
                if let Some(clip) = &mut self.clip {
                    let msgs = clip.announce_local_text(text)?;
                    let clip_cid = clip.channel_id();
                    if !msgs.is_empty() {
                        send_svc_messages(
                            &mut self.io,
                            SvcSender::Client {
                                user_id: self.user_id,
                            },
                            clip_cid,
                            msgs,
                        )
                        .await?;
                    }
                }
            }
            ViewerCommand::FileTransfer(cmd) => {
                if let Some(ft) = self.dvc.as_ref().and_then(|d| d.file_transfer.as_ref()) {
                    let _ = ft.cmd_tx.send(cmd).await;
                }
            }
            ViewerCommand::MouseMove { x, y } => {
                let _ = self
                    .send_input([Operation::MouseMove(MousePosition { x, y })])
                    .await?;
            }
            ViewerCommand::MouseButton { button, state } => {
                let op = match state {
                    PressState::Pressed => Operation::MouseButtonPressed(button),
                    PressState::Released => Operation::MouseButtonReleased(button),
                };
                let _ = self.send_input([op]).await?;
            }
            ViewerCommand::Wheel { axis, steps } => {
                let _ = self
                    .send_input([Operation::WheelRotations(WheelRotations {
                        is_vertical: axis == ScrollAxis::Vertical,
                        rotation_units: steps,
                    })])
                    .await?;
            }
            ViewerCommand::Key { scancode, state } => {
                let sc = Scancode::from_u8(scancode.extended, scancode.code);
                let op = match state {
                    PressState::Pressed => Operation::KeyPressed(sc),
                    PressState::Released => Operation::KeyReleased(sc),
                };
                let _ = self.send_input([op]).await?;
            }
        }
        Ok(ViewerSessionControl::Continue)
    }

    /// Run a concurrent full-duplex loop forwarding incoming server
    /// [`ViewerEvent`]s to `event_tx` and applying outbound [`ViewerCommand`]s
    /// from `cmd_rx` until either side closes or `Quit` is received.
    ///
    /// # Errors
    ///
    /// Returns an error on unexpected stream failure.
    pub async fn run_event_loop(
        &mut self,
        mut cmd_rx: mpsc::Receiver<ViewerCommand>,
        event_tx: mpsc::Sender<ViewerEvent>,
    ) -> Result<()> {
        // Only cancel-safe reads and channel receives live inside select!;
        // PDU processing and outbound writes run to completion afterward.
        enum Step {
            Pdu(Result<Vec<u8>>),
            Cmd(Option<ViewerCommand>),
            FtWireOut(Option<TransferFrame>),
            FtEvent(Option<FileTransferEvent>),
        }
        loop {
            let ft_open_channel = self.dvc.as_ref().and_then(|d| {
                let ft = d.file_transfer.as_ref()?;
                if ft.dvc_state.is_open() {
                    ft.dvc_state.channel_id().map(|cid| (d.channel_id, cid))
                } else {
                    None
                }
            });
            let has_ft = self.dvc.as_ref().is_some_and(|d| d.file_transfer.is_some());

            let step = {
                let ft_ref = self.dvc.as_mut().and_then(|d| d.file_transfer.as_mut());
                let (ft_wire_rx, ft_ev_rx) = match ft_ref {
                    Some(ft) => (Some(&mut ft.wire_out_rx), Some(&mut ft.event_rx)),
                    None => (None, None),
                };
                tokio::select! {
                    pdu = read_next_pdu(&mut self.io, &mut self.buf) => Step::Pdu(pdu),
                    cmd = cmd_rx.recv() => Step::Cmd(cmd),
                    wire = recv_opt_ref(ft_wire_rx), if ft_open_channel.is_some() => Step::FtWireOut(wire),
                    ev = recv_opt_ref(ft_ev_rx), if has_ft => Step::FtEvent(ev),
                }
            };
            match step {
                Step::Pdu(pdu_res) => {
                    let pdu = pdu_res?;
                    for ev in self.handle_server_pdu_events(&pdu).await? {
                        if event_tx.send(ev).await.is_err() {
                            return Ok(());
                        }
                    }
                }
                Step::Cmd(Some(cmd)) => {
                    if !has_ft && let ViewerCommand::FileTransfer(ref ft_cmd) = cmd {
                        let _ = event_tx.send(disabled_ft_event(ft_cmd)).await;
                        continue;
                    }
                    if self.apply_command(cmd).await? == ViewerSessionControl::Quit {
                        return Ok(());
                    }
                }
                Step::Cmd(None) => return Ok(()),
                Step::FtWireOut(Some(frame)) => {
                    if let Some((svc_cid, dvc_cid)) = ft_open_channel {
                        let svc_msgs = encode_dvc_messages(
                            dvc_cid,
                            vec![FileTransferDvcState::encode_dvc_message(&frame)],
                            ChannelFlags::empty(),
                        )
                        .map_err(|e| {
                            Error::Protocol(format!("encode viewer file transfer DVC: {e}"))
                        })?;
                        send_svc_messages(
                            &mut self.io,
                            SvcSender::Client {
                                user_id: self.user_id,
                            },
                            svc_cid,
                            svc_msgs,
                        )
                        .await?;
                    }
                }
                Step::FtWireOut(None) | Step::FtEvent(None) => {
                    if let Some(d) = &mut self.dvc {
                        d.file_transfer = None;
                    }
                }
                Step::FtEvent(Some(ev)) => {
                    if event_tx.send(ViewerEvent::FileTransfer(ev)).await.is_err() {
                        return Ok(());
                    }
                }
            }
        }
    }

    /// Read and apply RDP updates until at least one bitmap tile updates the
    /// framebuffer (returning the number of bitmap rectangles applied).
    ///
    /// # Errors
    ///
    /// Returns an error if the host closes the stream or sends a malformed PDU.
    pub async fn read_next_bitmap_update(&mut self) -> Result<usize> {
        loop {
            let count = self.process_next_pdu().await?;
            if count > 0 {
                return Ok(count);
            }
        }
    }

    /// Read bitmap updates until every pixel of the framebuffer has been
    /// painted at least once (useful for `--snapshot` and deterministic
    /// verification, including horizontally tiled RDP backends).
    ///
    /// # Errors
    ///
    /// Returns an error on premature disconnect or decode failure.
    pub async fn capture_complete_frame(&mut self) -> Result<&DecodedFrame> {
        let w = usize::from(self.frame.width);
        let h = usize::from(self.frame.height);
        let mut painted = vec![false; w * h];
        let mut remaining = painted.len();
        while remaining > 0 {
            let events = self.next_events().await?;
            for ev in events {
                if let ViewerEvent::RgbaRect {
                    x,
                    y,
                    width,
                    height,
                    ..
                } = ev
                {
                    mark_painted_bounds(
                        &mut painted,
                        &mut remaining,
                        (w, h),
                        (usize::from(x), usize::from(y)),
                        (usize::from(width), usize::from(height)),
                    );
                }
            }
        }
        Ok(&self.frame)
    }

    /// Encode and send input operations (`ironrdp-input`) as a Fast-Path Input
    /// PDU. No-op if the session is `view_only`.
    ///
    /// # Errors
    ///
    /// Returns an error on encoding or I/O failure.
    pub async fn send_input(&mut self, ops: impl IntoIterator<Item = Operation>) -> Result<usize> {
        let ViewerInputState::Interactive(input_db) = &mut self.input else {
            return Ok(0);
        };
        let events: Vec<_> = input_db.apply(ops).into_iter().collect();
        let count = events.len();
        if count > 0 {
            let pdu = FastPathInput(events);
            write_encoded(&mut self.io, &pdu).await?;
        }
        Ok(count)
    }

    /// Send a graceful `ShutdownRequest` and close the underlying stream.
    ///
    /// # Errors
    ///
    /// Returns an error on I/O failure.
    pub async fn shutdown(mut self) -> Result<()> {
        let _ = send_client_share_data(
            &mut self.io,
            self.user_id,
            self.io_channel,
            self.share_id,
            ShareDataPdu::ShutdownRequest,
        )
        .await;
        let _ = self.io.shutdown().await;
        Ok(())
    }
}

fn disabled_ft_event(cmd: &FileTransferCommand) -> ViewerEvent {
    let (transfer_id, outbound) = match cmd {
        FileTransferCommand::SendFile { transfer_id, .. } => (*transfer_id, true),
        FileTransferCommand::Accept { transfer_id, .. }
        | FileTransferCommand::Reject { transfer_id, .. }
        | FileTransferCommand::Cancel { transfer_id, .. } => (*transfer_id, false),
    };
    ViewerEvent::FileTransfer(FileTransferEvent::Failed {
        transfer_id,
        outbound,
        reason: "file transfer is disabled for this session".to_owned(),
    })
}

async fn recv_opt_ref<T>(rx: Option<&mut mpsc::Receiver<T>>) -> Option<T> {
    match rx {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

fn build_viewer_channels(
    input: ViewerInputMode,
    audio: ViewerAudioConfig,
    file_transfer: pqpn_transport::FileTransferPolicy,
    rdpsnd_cid: Option<u16>,
    drdynvc_cid: Option<u16>,
) -> (Option<ViewerAudioState>, Option<ViewerDvcState>) {
    let enable_audio = matches!(audio, ViewerAudioConfig::Enabled(_));
    let audio_state = match (audio, rdpsnd_cid) {
        (ViewerAudioConfig::Enabled(outer), Some(ch)) => {
            let queue = Arc::new(Mutex::new(Vec::new()));
            let fwd = Arc::new(ForwardingAudioSink {
                outer,
                queue: Arc::clone(&queue),
            });
            Some(ViewerAudioState {
                channel: ViewerAudioChannel::new(ch, fwd),
                queue,
            })
        }
        _ => None,
    };

    let dvc = drdynvc_cid.map(|cid| {
        let egfx_events = Arc::new(Mutex::new(Vec::new()));
        let audio_packets = Arc::new(Mutex::new(Vec::new()));
        let mut client =
            DrdynvcClient::new().with_dynamic_channel(EgfxClient::new(Arc::clone(&egfx_events)));
        if input == ViewerInputMode::Interactive {
            client = client.with_dynamic_channel(DisplayControlClient::new(|_| Ok(Vec::new())));
        }
        if enable_audio {
            client = client.with_dynamic_channel(AudioDvcClient::new(Arc::clone(&audio_packets)));
        }
        let effective_ft = if input == ViewerInputMode::ViewOnly {
            file_transfer.intersect(pqpn_transport::FileTransferPolicy::FromHost)
        } else {
            file_transfer
        };
        let ft_state = if let Some(policy) = ActiveFileTransferPolicy::try_from_policy(effective_ft)
        {
            let (dvc_state, mut dvc_in_rx) = FileTransferDvcState::new();
            client =
                client.with_dynamic_channel(FileTransferDvcClient::new(Arc::clone(&dvc_state)));
            let (cmd_tx, cmd_rx) = mpsc::channel::<FileTransferCommand>(32);
            let (wire_out_tx, wire_out_rx) = mpsc::channel::<TransferFrame>(32);
            let (wire_in_tx, wire_in_rx) = mpsc::channel::<TransferFrame>(32);
            let (event_tx, event_rx) = mpsc::channel::<FileTransferEvent>(64);
            let session = FileTransferSession::new(
                TransferRole::Viewer,
                policy,
                TransferLimits::default(),
                wire_out_tx,
                event_tx,
            );
            let t_sess = tokio::spawn(session.run(cmd_rx, wire_in_rx));
            let t_in = tokio::spawn(async move {
                while let Some(frame) = dvc_in_rx.recv().await {
                    if wire_in_tx.send(frame).await.is_err() {
                        break;
                    }
                }
            });
            Some(ViewerFileTransferState {
                dvc_state,
                cmd_tx,
                wire_out_rx,
                event_rx,
                tasks: vec![t_sess, t_in],
            })
        } else {
            None
        };
        ViewerDvcState {
            channel_id: cid,
            client,
            defrag: SvcDefragmenter::default(),
            egfx_events,
            audio_packets,
            file_transfer: ft_state,
        }
    });
    (audio_state, dvc)
}

fn apply_bitmap_rect(
    frame: &mut DecodedFrame,
    rect: &BitmapData<'_>,
) -> Result<Option<ViewerEvent>> {
    let dst_w = usize::from(frame.width);
    let dst_h = usize::from(frame.height);
    let src_w = usize::from(rect.width);
    let src_h = usize::from(rect.height);
    let left = usize::from(rect.rectangle.left);
    let top = usize::from(rect.rectangle.top);
    if src_w == 0
        || src_h == 0
        || src_w > usize::from(MAX_FRAME_WIDTH)
        || src_h > usize::from(MAX_FRAME_HEIGHT)
        || left >= dst_w
        || top >= dst_h
    {
        return Ok(None);
    }

    let mut decompressed = Vec::new();
    let (pixels, bpp_bytes, is_bottom_up) = if rect
        .compression_flags
        .contains(Compression::BITMAP_COMPRESSION)
    {
        let fmt = rle_decompress(
            rect.bitmap_data,
            &mut decompressed,
            src_w,
            src_h,
            usize::from(rect.bits_per_pixel),
        )
        .map_err(|e| Error::Protocol(format!("RLE bitmap decompress failed: {e}")))?;
        let bpp = match fmt {
            RlePixelFormat::Rgb24 => 3,
            RlePixelFormat::Rgb16 | RlePixelFormat::Rgb15 => 2,
            RlePixelFormat::Rgb8 => 1,
        };
        (decompressed.as_slice(), bpp, false)
    } else {
        let bpp = usize::from(rect.bits_per_pixel / 8).max(1);
        (rect.bitmap_data, bpp, true)
    };

    let clip_w = src_w.min(dst_w - left);
    let clip_h = src_h.min(dst_h - top);
    let mut rect_rgba = vec![0u8; clip_w * clip_h * 4];
    let src_stride = src_w * bpp_bytes;
    for row in 0..clip_h {
        let dst_y = top + row;
        let src_row = if is_bottom_up { src_h - 1 - row } else { row };
        let src_off = src_row * src_stride;
        if src_off + src_stride > pixels.len() {
            break;
        }
        for col in 0..clip_w {
            let dst_x = left + col;
            let src_idx = src_off + col * bpp_bytes;
            let dst_idx = (dst_y * dst_w + dst_x) * 4;
            let rect_idx = (row * clip_w + col) * 4;
            if bpp_bytes == 4 || bpp_bytes == 3 {
                let px = [
                    pixels[src_idx + 2],
                    pixels[src_idx + 1],
                    pixels[src_idx],
                    0xff,
                ];
                frame.rgba[dst_idx..dst_idx + 4].copy_from_slice(&px);
                rect_rgba[rect_idx..rect_idx + 4].copy_from_slice(&px);
            }
        }
    }
    Ok(Some(ViewerEvent::RgbaRect {
        x: rect.rectangle.left,
        y: rect.rectangle.top,
        width: u16::try_from(clip_w).unwrap_or(1),
        height: u16::try_from(clip_h).unwrap_or(1),
        rgba: rect_rgba,
    }))
}

fn blit_rgba_rect(frame: &mut DecodedFrame, x: u16, y: u16, w: u16, h: u16, rgba: &[u8]) {
    let dst_w = usize::from(frame.width);
    let dst_h = usize::from(frame.height);
    let left = usize::from(x);
    let top = usize::from(y);
    let rw = usize::from(w);
    let rh = usize::from(h);
    if left >= dst_w || top >= dst_h || rw == 0 || rh == 0 {
        return;
    }
    let copy_w = rw.min(dst_w - left);
    let copy_h = rh.min(dst_h - top);
    for row in 0..copy_h {
        let src_off = row * rw * 4;
        let dst_off = ((top + row) * dst_w + left) * 4;
        let bytes = copy_w * 4;
        if src_off + bytes <= rgba.len() && dst_off + bytes <= frame.rgba.len() {
            frame.rgba[dst_off..dst_off + bytes].copy_from_slice(&rgba[src_off..src_off + bytes]);
        }
    }
}

fn mark_painted_bounds(
    painted: &mut [bool],
    remaining: &mut usize,
    frame_dims: (usize, usize),
    origin: (usize, usize),
    rect_dims: (usize, usize),
) {
    let (w, h) = frame_dims;
    let (left, top) = origin;
    let (rect_w, rect_h) = rect_dims;
    let x_end = left.saturating_add(rect_w).min(w);
    let y_end = top.saturating_add(rect_h).min(h);
    for y in top.min(h)..y_end {
        let row_off = y * w;
        for slot in &mut painted[row_off + left.min(w)..row_off + x_end] {
            if !*slot {
                *slot = true;
                *remaining -= 1;
            }
        }
    }
}

async fn mcs_join_channels<IO: AsyncRead + AsyncWrite + Unpin>(
    io: &mut IO,
    buf: &mut Vec<u8>,
    io_channel: u16,
    extra_channels: &[u16],
) -> Result<u16> {
    write_encoded(
        io,
        &X224(ErectDomainPdu {
            sub_height: 0,
            sub_interval: 0,
        }),
    )
    .await?;
    write_encoded(io, &X224(AttachUserRequest)).await?;
    let auc_pdu = read_next_pdu(io, buf).await?;
    let X224(auc) = decode::<X224<AttachUserConfirm>>(&auc_pdu)
        .map_err(|e| Error::Protocol(format!("invalid AttachUserConfirm: {e}")))?;
    let user_id = auc.initiator_id;

    let mut to_join = vec![user_id, io_channel];
    to_join.extend_from_slice(extra_channels);
    for chan in to_join {
        write_encoded(
            io,
            &X224(ChannelJoinRequest {
                initiator_id: user_id,
                channel_id: chan,
            }),
        )
        .await?;
        let cjc_pdu = read_next_pdu(io, buf).await?;
        let X224(cjc) = decode::<X224<ChannelJoinConfirm>>(&cjc_pdu)
            .map_err(|e| Error::Protocol(format!("invalid ChannelJoinConfirm: {e}")))?;
        if cjc.result != 0 {
            return Err(Error::Protocol(format!(
                "MCS ChannelJoin failed for channel {chan} (result={})",
                cjc.result
            )));
        }
    }
    Ok(user_id)
}

fn build_client_connect_initial(
    width: u16,
    height: u16,
    enable_audio: bool,
    enable_clip: bool,
) -> (ConnectInitial, Vec<&'static str>) {
    let mut channels = vec![ChannelDef {
        name: ChannelName::from_static(b"drdynvc\0"),
        options: ChannelOptions::INITIALIZED,
    }];
    let mut names = vec!["drdynvc"];
    if enable_audio {
        channels.push(ChannelDef {
            name: ChannelName::from_static(b"rdpsnd\0\0"),
            options: ChannelOptions::INITIALIZED,
        });
        names.push("rdpsnd");
    }
    if enable_clip {
        channels.push(ChannelDef {
            name: ChannelName::from_static(b"cliprdr\0"),
            options: ChannelOptions::INITIALIZED,
        });
        names.push("cliprdr");
    }
    let ci = ConnectInitial::with_gcc_blocks(ClientGccBlocks {
        core: ClientCoreData {
            version: RdpVersion::V5_PLUS,
            desktop_width: width,
            desktop_height: height,
            color_depth: ColorDepth::Bpp8,
            sec_access_sequence: SecureAccessSequence::Del,
            keyboard_layout: 0x0409,
            client_build: 1,
            client_name: "pqpn-embedded".to_owned(),
            keyboard_type: KeyboardType::IbmEnhanced,
            keyboard_subtype: 0,
            keyboard_functional_keys_count: 12,
            ime_file_name: String::new(),
            optional_data: ClientCoreOptionalData {
                post_beta2_color_depth: Some(ColorDepth::Bpp8),
                client_product_id: Some(1),
                serial_number: Some(0),
                high_color_depth: Some(HighColorDepth::Bpp24),
                supported_color_depths: Some(SupportedColorDepths::BPP24),
                early_capability_flags: None,
                dig_product_id: None,
                connection_type: None,
                server_selected_protocol: None,
                desktop_physical_width: None,
                desktop_physical_height: None,
                desktop_orientation: None,
                desktop_scale_factor: None,
                device_scale_factor: None,
            },
        },
        security: ClientSecurityData {
            encryption_methods: EncryptionMethod::empty(),
            ext_encryption_methods: 0,
        },
        network: Some(ClientNetworkData { channels }),
        cluster: None,
        monitor: None,
        message_channel: None,
        multi_transport_channel: None,
        monitor_extended: None,
    });
    (ci, names)
}

fn build_client_confirm_active(width: u16, height: u16) -> ShareControlPdu {
    ShareControlPdu::ClientConfirmActive(ClientConfirmActive {
        originator_id: SERVER_CHANNEL_ID,
        pdu: DemandActive {
            source_descriptor: "pqpn-embedded".to_owned(),
            capability_sets: vec![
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
            ],
        },
    })
}

async fn send_client_finalization<W: AsyncWrite + Unpin>(
    io: &mut W,
    user_id: u16,
    io_channel: u16,
    share_id: u32,
    confirm_active: ShareControlPdu,
) -> Result<()> {
    send_client_share_control(io, user_id, io_channel, share_id, confirm_active).await?;
    send_client_share_data(
        io,
        user_id,
        io_channel,
        share_id,
        ShareDataPdu::Synchronize(SynchronizePdu {
            target_user_id: user_id,
        }),
    )
    .await?;
    send_client_share_data(
        io,
        user_id,
        io_channel,
        share_id,
        ShareDataPdu::Control(ControlPdu {
            action: ControlAction::Cooperate,
            grant_id: 0,
            control_id: 0,
        }),
    )
    .await?;
    send_client_share_data(
        io,
        user_id,
        io_channel,
        share_id,
        ShareDataPdu::Control(ControlPdu {
            action: ControlAction::RequestControl,
            grant_id: 0,
            control_id: 0,
        }),
    )
    .await?;
    send_client_share_data(
        io,
        user_id,
        io_channel,
        share_id,
        ShareDataPdu::FontList(FontPdu::default()),
    )
    .await
}

async fn send_client_share_control<W: AsyncWrite + Unpin>(
    writer: &mut W,
    user_id: u16,
    io_channel: u16,
    share_id: u32,
    pdu: ShareControlPdu,
) -> Result<()> {
    let hdr = ShareControlHeader {
        share_id,
        pdu_source: user_id,
        share_control_pdu: pdu,
    };
    let payload =
        encode_vec(&hdr).map_err(|e| Error::Protocol(format!("encode share ctrl: {e}")))?;
    write_encoded(
        writer,
        &X224(SendDataRequest {
            initiator_id: user_id,
            channel_id: io_channel,
            user_data: Cow::Owned(payload),
        }),
    )
    .await
}

async fn send_client_share_data<W: AsyncWrite + Unpin>(
    writer: &mut W,
    user_id: u16,
    io_channel: u16,
    share_id: u32,
    pdu: ShareDataPdu,
) -> Result<()> {
    send_client_share_control(
        writer,
        user_id,
        io_channel,
        share_id,
        ShareControlPdu::Data(ShareDataHeader {
            share_data_pdu: pdu,
            stream_priority: StreamPriority::Medium,
            compression_flags: CompressionFlags::empty(),
            compression_type: CompressionType::K8,
        }),
    )
    .await
}

#[derive(Debug)]
struct PinnedRdpCertVerifier {
    expected_pin: Sha256Pin,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinnedRdpCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let digest = pqpn_transport::cert_der_sha256(end_entity.as_ref())
            .map_err(|e| rustls::Error::General(format!("failed to hash RDP TLS cert: {e}")))?;
        let got = Sha256Pin::from_bytes(digest);
        if got != self.expected_pin {
            return Err(rustls::Error::General(format!(
                "inner RDP TLS certificate SHA-256 mismatch: expected {}, got {got}",
                self.expected_pin
            )));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_pinned_rdp_tls_config(expected_pin: Sha256Pin) -> Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls_native_ossl::default_provider());
    let verifier = Arc::new(PinnedRdpCertVerifier {
        expected_pin,
        provider: Arc::clone(&provider),
    });
    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Protocol(format!("rustls protocol versions: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth()
        .pipe(Ok)
}

trait PipeExt: Sized {
    fn pipe<R>(self, f: impl FnOnce(Self) -> R) -> R {
        f(self)
    }
}
impl<T> PipeExt for T {}

#[cfg(test)]
mod tests {
    use ironrdp_input::{MouseButton, MousePosition, Scancode};
    use pqpn_transport::ScreenshareCaps;

    use super::*;
    use crate::ironrdp_host::{RecordingInputSink, TestPatternDisplay, serve_ironrdp_session};

    #[tokio::test]
    async fn embedded_viewer_and_native_host_exchange_pixels_and_enforce_view_only() {
        // 1. Interactive mode: pixels decode accurately and input arrives at host.
        let (client_io, server_io) = tokio::io::duplex(262_144);
        let display = Arc::new(TestPatternDisplay {
            width: 64,
            height: 32,
        });
        let input_sink = Arc::new(RecordingInputSink::default());
        let srv = tokio::spawn(serve_ironrdp_session(
            server_io,
            ScreenshareCaps::default(),
            display,
            Arc::clone(&input_sink) as Arc<dyn crate::ironrdp_host::InputSink>,
        ));

        let mut viewer = EmbeddedRdpViewer::connect_plain_with_options(
            client_io,
            ViewerConnectOptions {
                dimensions: FrameDimensions::try_new(64, 32).unwrap(),
                ..ViewerConnectOptions::default()
            },
        )
        .await
        .expect("embedded viewer connect");
        let frame = viewer
            .capture_complete_frame()
            .await
            .expect("capture complete frame");
        assert_eq!((frame.width, frame.height), (64, 32));
        // Band 0 (x=4): BGRA [0xdd, 0x77, 0x22, 0xff] -> RGBA [0x22, 0x77, 0xdd, 0xff].
        assert_eq!(frame.pixel(4, 10), Some([0x22, 0x77, 0xdd, 0xff]));
        // Band 1 (x=20): BGRA [0x44, 0xbb, 0x44, 0xff] -> RGBA [0x44, 0xbb, 0x44, 0xff].
        assert_eq!(frame.pixel(20, 10), Some([0x44, 0xbb, 0x44, 0xff]));
        // Band 2 (x=36): BGRA [0x33, 0x44, 0xdd, 0xff] -> RGBA [0xdd, 0x44, 0x33, 0xff].
        assert_eq!(frame.pixel(36, 10), Some([0xdd, 0x44, 0x33, 0xff]));

        // Verify PPM export works cleanly.
        let ppm_path =
            std::env::temp_dir().join(format!("pqpn-ironrdp-{}.ppm", std::process::id()));
        frame.write_ppm(&ppm_path).expect("write ppm");
        let ppm_bytes = std::fs::read(&ppm_path).expect("read ppm");
        assert!(ppm_bytes.starts_with(b"P6\n64 32\n255\n"));
        let _ = std::fs::remove_file(&ppm_path);

        // Send keyboard + mouse input and verify host receives them.
        let sent = viewer
            .send_input([
                Operation::MouseMove(MousePosition { x: 10, y: 12 }),
                Operation::MouseButtonPressed(MouseButton::Left),
                Operation::KeyPressed(Scancode::from_u8(false, 0x1e)),
            ])
            .await
            .expect("send input");
        assert_eq!(sent, 3);
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        assert_eq!(input_sink.snapshot().len(), 3);
        viewer.shutdown().await.expect("shutdown");
        let _ = srv.await;

        // 2. Host-side view_only drops ALL input even if a modified client sends raw FastPathInput!
        let (client_io, server_io) = tokio::io::duplex(262_144);
        let ro_sink = Arc::new(RecordingInputSink::default());
        let srv_ro = tokio::spawn(serve_ironrdp_session(
            server_io,
            ScreenshareCaps {
                view_only: true,
                ..ScreenshareCaps::default()
            },
            Arc::new(TestPatternDisplay {
                width: 32,
                height: 16,
            }),
            Arc::clone(&ro_sink) as Arc<dyn crate::ironrdp_host::InputSink>,
        ));
        // Pretend viewer ignores view_only (passes Interactive) and tries to inject keystrokes.
        let mut rogue_viewer = EmbeddedRdpViewer::connect_plain_with_options(
            client_io,
            ViewerConnectOptions {
                dimensions: FrameDimensions::try_new(32, 16).unwrap(),
                ..ViewerConnectOptions::default()
            },
        )
        .await
        .expect("connect");
        let _ = rogue_viewer.capture_complete_frame().await.expect("frame");
        let _ = rogue_viewer
            .send_input([Operation::KeyPressed(Scancode::from_u8(false, 0x1e))])
            .await
            .expect("send rogue key");
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        assert!(
            ro_sink.snapshot().is_empty(),
            "host must drop all input when view_only=true"
        );
        rogue_viewer.shutdown().await.expect("shutdown");
        let _ = srv_ro.await;
    }

    #[tokio::test]
    async fn rdpsnd_streams_pcm_when_audio_enabled_and_blocks_when_disabled() {
        use crate::ironrdp_audio::{RecordingAudioSink, SineToneAudioSource};
        use crate::ironrdp_host::serve_ironrdp_session_with_audio;

        // 1. audio = true: 440 Hz stereo PCM streams over rdpsnd and exports valid WAV.
        let (client_io, server_io) = tokio::io::duplex(262_144);
        let srv = tokio::spawn(serve_ironrdp_session_with_audio(
            server_io,
            ScreenshareCaps {
                audio: true,
                ..ScreenshareCaps::default()
            },
            Arc::new(TestPatternDisplay {
                width: 32,
                height: 16,
            }),
            Arc::new(crate::ironrdp_host::NoopInputSink),
            Arc::new(SineToneAudioSource::new(440)),
        ));

        let sink = Arc::new(RecordingAudioSink::default());
        let mut viewer = EmbeddedRdpViewer::connect_plain_with_options(
            client_io,
            ViewerConnectOptions {
                dimensions: FrameDimensions::try_new(32, 16).unwrap(),
                audio: ViewerAudioConfig::Enabled(Arc::clone(&sink) as Arc<dyn AudioSink>),
                ..ViewerConnectOptions::default()
            },
        )
        .await
        .expect("connect with audio");
        let _ = viewer.capture_complete_frame().await.expect("frame");
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while sink.chunk_count() < 3 && tokio::time::Instant::now() < deadline {
            let _ = tokio::time::timeout(
                std::time::Duration::from_millis(200),
                viewer.process_next_pdu(),
            )
            .await;
        }
        assert!(
            sink.chunk_count() >= 3,
            "expected >=3 rdpsnd audio chunks, got {}",
            sink.chunk_count()
        );
        assert!(
            sink.rms_amplitude() > 5_000.0,
            "expected audible 440 Hz PCM signal, rms={}",
            sink.rms_amplitude()
        );
        let wav_path = std::env::temp_dir().join(format!("pqpn-rdpsnd-{}.wav", std::process::id()));
        sink.write_wav(&wav_path).expect("write wav");
        let wav = std::fs::read(&wav_path).expect("read wav");
        assert!(wav.starts_with(b"RIFF") && &wav[8..12] == b"WAVE");
        let _ = std::fs::remove_file(&wav_path);
        viewer.shutdown().await.expect("shutdown");
        let _ = srv.await;

        // 2. audio = false: host refuses to start rdpsnd even if viewer asks for it.
        let (client_io, server_io) = tokio::io::duplex(262_144);
        let srv_muted = tokio::spawn(serve_ironrdp_session_with_audio(
            server_io,
            ScreenshareCaps {
                audio: false,
                ..ScreenshareCaps::default()
            },
            Arc::new(TestPatternDisplay {
                width: 32,
                height: 16,
            }),
            Arc::new(crate::ironrdp_host::NoopInputSink),
            Arc::new(SineToneAudioSource::new(440)),
        ));
        let muted_sink = Arc::new(RecordingAudioSink::default());
        let mut muted_viewer = EmbeddedRdpViewer::connect_plain_with_options(
            client_io,
            ViewerConnectOptions {
                dimensions: FrameDimensions::try_new(32, 16).unwrap(),
                audio: ViewerAudioConfig::Enabled(Arc::clone(&muted_sink) as Arc<dyn AudioSink>),
                ..ViewerConnectOptions::default()
            },
        )
        .await
        .expect("connect muted");
        let _ = muted_viewer.capture_complete_frame().await.expect("frame");
        let _ = tokio::time::timeout(
            std::time::Duration::from_millis(120),
            muted_viewer.process_next_pdu(),
        )
        .await;
        assert_eq!(
            muted_sink.chunk_count(),
            0,
            "host must not send audio when audio=false"
        );
        muted_viewer.shutdown().await.expect("shutdown muted");
        let _ = srv_muted.await;
    }

    #[tokio::test]
    async fn live_ironrdp_session_streams_egfx_h264_opus_audio_resize_and_input() {
        use crate::ironrdp_host::{LiveSessionStreams, VideoFrame, serve_ironrdp_live_session};

        let (client_io, server_io) = tokio::io::duplex(262_144);
        let (video_tx, video_rx) = mpsc::channel(8);
        let (audio_tx, audio_rx) = mpsc::channel(8);
        let (resize_tx, mut resize_rx) = mpsc::unbounded_channel();
        let input_sink = Arc::new(RecordingInputSink::default());

        let srv = tokio::spawn(serve_ironrdp_live_session(
            server_io,
            ScreenshareCaps {
                audio: true,
                ..ScreenshareCaps::default()
            },
            LiveSessionStreams {
                width: 1280,
                height: 720,
                video_rx,
                audio_rx,
                resize_tx: Some(resize_tx),
                clipboard_rx: None,
                clipboard_tx: None,
                file_transfer: None,
            },
            Arc::clone(&input_sink) as Arc<dyn crate::ironrdp_host::InputSink>,
        ));

        let mut viewer = EmbeddedRdpViewer::connect_plain_with_options(
            client_io,
            ViewerConnectOptions {
                dimensions: FrameDimensions::DEFAULT_HD,
                audio: ViewerAudioConfig::Enabled(Arc::new(NoopAudioSink)),
                ..ViewerConnectOptions::default()
            },
        )
        .await
        .expect("connect live");

        let fake_idr = vec![0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1e, 0, 0, 0, 1, 0x65, 0x88];
        let opus_pkt = AudioPacket {
            codec: AudioCodec::Opus,
            sample_rate: 48_000,
            channels: 2,
            timestamp_ms: 100,
            data: vec![0xf8, 0xff, 0xfe, 0x42],
        };
        video_tx
            .send(VideoFrame::H264 {
                width: 1280,
                height: 720,
                annex_b: fake_idr.clone(),
            })
            .await
            .expect("send h264");

        let (mut got_h264, mut got_opus) = (false, false);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while (!got_h264 || !got_opus) && tokio::time::Instant::now() < deadline {
            if got_h264 && !got_opus {
                let _ = audio_tx.try_send(opus_pkt.clone());
            }
            if let Ok(Ok(events)) =
                tokio::time::timeout(std::time::Duration::from_millis(50), viewer.next_events())
                    .await
            {
                for ev in events {
                    match ev {
                        ViewerEvent::H264Frame { nal_data, .. } => {
                            assert_eq!(nal_data, fake_idr);
                            got_h264 = true;
                        }
                        ViewerEvent::Audio(pkt) if pkt.codec == AudioCodec::Opus => {
                            assert_eq!(pkt, opus_pkt);
                            got_opus = true;
                        }
                        _ => {}
                    }
                }
            }
        }
        assert!(got_h264 && got_opus, "expected EGFX H.264 and Opus DVC");

        viewer
            .apply_command(ViewerCommand::ResizeRequest {
                width: 1600,
                height: 900,
            })
            .await
            .expect("resize");
        viewer
            .apply_command(ViewerCommand::MouseMove { x: 120, y: 240 })
            .await
            .expect("move");
        let new_size = tokio::time::timeout(std::time::Duration::from_secs(1), resize_rx.recv())
            .await
            .expect("resize recv")
            .expect("some size");
        assert_eq!(new_size, (1600, 900));
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert_eq!(input_sink.snapshot().len(), 1);

        viewer.shutdown().await.expect("shutdown");
        drop((video_tx, audio_tx));
        let _ = srv.await;
    }

    #[tokio::test]
    async fn live_ironrdp_session_exchanges_bidirectional_clipboard_text() {
        use crate::ironrdp_host::{LiveSessionStreams, serve_ironrdp_live_session};
        use pqpn_transport::ClipboardPolicy;

        let (client_io, server_io) = tokio::io::duplex(262_144);
        let (_video_tx, video_rx) = mpsc::channel(4);
        let (_audio_tx, audio_rx) = mpsc::channel(4);
        let (clip_host_tx, clip_host_rx) = mpsc::channel(4);
        let (clip_sink_tx, mut clip_sink_rx) = mpsc::unbounded_channel();
        let input_sink = Arc::new(RecordingInputSink::default());

        let srv = tokio::spawn(serve_ironrdp_live_session(
            server_io,
            ScreenshareCaps {
                clipboard: ClipboardPolicy::Bidirectional,
                ..ScreenshareCaps::default()
            },
            LiveSessionStreams {
                width: 640,
                height: 360,
                video_rx,
                audio_rx,
                resize_tx: None,
                clipboard_rx: Some(clip_host_rx),
                clipboard_tx: Some(clip_sink_tx),
                file_transfer: None,
            },
            input_sink as Arc<dyn crate::ironrdp_host::InputSink>,
        ));

        let mut viewer = EmbeddedRdpViewer::connect_plain_with_options(
            client_io,
            ViewerConnectOptions {
                dimensions: FrameDimensions::try_new(640, 360).unwrap(),
                clipboard: ClipboardPolicy::Bidirectional,
                ..ViewerConnectOptions::default()
            },
        )
        .await
        .expect("connect cliprdr");

        // Send viewer -> host text (queued until MonitorReady, then announced).
        viewer
            .apply_command(ViewerCommand::SetClipboardText("from-viewer-pq".to_owned()))
            .await
            .expect("set viewer clip");

        // Send host -> viewer text.
        clip_host_tx
            .send("from-host-pq".to_owned())
            .await
            .expect("send host clip");

        let mut viewer_got = None;
        for _ in 0..32 {
            let evs = tokio::time::timeout(std::time::Duration::from_secs(2), viewer.next_events())
                .await
                .expect("clip timeout")
                .expect("next events");
            for ev in evs {
                if let ViewerEvent::ClipboardText(txt) = ev {
                    viewer_got = Some(txt);
                }
            }
            if viewer_got.is_some() {
                break;
            }
        }
        assert_eq!(viewer_got.as_deref(), Some("from-host-pq"));

        // Drive one more pump so host's FormatDataRequest is answered by viewer.
        let host_got = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                if let Ok(txt) = clip_sink_rx.try_recv() {
                    return txt;
                }
                let _ = tokio::time::timeout(
                    std::time::Duration::from_millis(100),
                    viewer.next_events(),
                )
                .await;
            }
        })
        .await
        .expect("host clip recv");
        assert_eq!(host_got, "from-viewer-pq");

        viewer.shutdown().await.expect("shutdown");
        drop(clip_host_tx);
        let _ = srv.await;
    }

    #[tokio::test]
    async fn view_only_viewer_disables_input_and_display_control_resize() {
        use crate::ironrdp_host::{LiveSessionStreams, serve_ironrdp_live_session};

        let (client_io, server_io) = tokio::io::duplex(262_144);
        let (_video_tx, video_rx) = mpsc::channel(4);
        let (_audio_tx, audio_rx) = mpsc::channel(4);
        let (resize_tx, mut resize_rx) = mpsc::unbounded_channel();
        let input_sink = Arc::new(RecordingInputSink::default());

        let srv = tokio::spawn(serve_ironrdp_live_session(
            server_io,
            ScreenshareCaps::default(),
            LiveSessionStreams {
                width: 640,
                height: 360,
                video_rx,
                audio_rx,
                resize_tx: Some(resize_tx),
                clipboard_rx: None,
                clipboard_tx: None,
                file_transfer: None,
            },
            Arc::clone(&input_sink) as Arc<dyn crate::ironrdp_host::InputSink>,
        ));

        let mut viewer = EmbeddedRdpViewer::connect_plain_with_options(
            client_io,
            ViewerConnectOptions {
                dimensions: FrameDimensions::try_new(640, 360).unwrap(),
                input: ViewerInputMode::ViewOnly,
                ..ViewerConnectOptions::default()
            },
        )
        .await
        .expect("connect view-only");

        assert_eq!(
            viewer
                .send_input([Operation::MouseMove(MousePosition { x: 10, y: 20 })])
                .await
                .unwrap(),
            0
        );
        viewer.request_resize(1600, 900).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            resize_rx.try_recv().is_err(),
            "view_only must not send resize"
        );
        assert!(
            input_sink.snapshot().is_empty(),
            "view_only must not send input"
        );

        viewer.shutdown().await.expect("shutdown");
        let _ = srv.await;
    }

    /// Live host session with two-way file transfer and no media, saving into `dir`.
    fn spawn_file_transfer_host(
        io: tokio::io::DuplexStream,
        dir: std::path::PathBuf,
        cmd_rx: mpsc::Receiver<crate::file_transfer::FileTransferCommand>,
    ) -> tokio::task::JoinHandle<Result<()>> {
        use crate::ironrdp_host::{
            HostFileTransferConfig, LiveSessionStreams, serve_ironrdp_live_session,
        };

        tokio::spawn(async move {
            // Held so that the session does not see its media sources end.
            let (_video_tx, video_rx) = mpsc::channel(4);
            let (_audio_tx, audio_rx) = mpsc::channel(4);
            serve_ironrdp_live_session(
                io,
                ScreenshareCaps {
                    file_transfer: pqpn_transport::FileTransferPolicy::Bidirectional,
                    ..ScreenshareCaps::default()
                },
                LiveSessionStreams {
                    width: 640,
                    height: 360,
                    video_rx,
                    audio_rx,
                    resize_tx: None,
                    clipboard_rx: None,
                    clipboard_tx: None,
                    file_transfer: Some(HostFileTransferConfig {
                        transfer_dir: dir,
                        limits: crate::file_transfer::TransferLimits::default(),
                        cmd_rx: Some(cmd_rx),
                        event_tx: None,
                    }),
                },
                Arc::new(RecordingInputSink::default()),
            )
            .await
        })
    }

    /// Waits until the host confirms upload 1; returns the digest it confirmed.
    async fn wait_uploaded(events: &mut mpsc::Receiver<ViewerEvent>) -> [u8; 32] {
        use crate::file_transfer::FileTransferEvent;

        loop {
            let ev = tokio::time::timeout(std::time::Duration::from_secs(5), events.recv())
                .await
                .expect("upload timeout")
                .expect("viewer ended before the upload");
            if let ViewerEvent::FileTransfer(FileTransferEvent::Completed {
                transfer_id: 1,
                outbound: true,
                sha256,
                ..
            }) = ev
            {
                return sha256;
            }
        }
    }

    #[tokio::test]
    async fn live_ironrdp_session_transfers_files_bidirectionally_over_dvc() {
        use crate::file_transfer::{
            FileTransferCommand, FileTransferDestination, FileTransferEvent, FileTransferSource,
            SanitizedFileName,
        };
        use pqpn_transport::FileTransferPolicy;

        let dir = std::env::temp_dir().join(format!("pqpn-dvc-ft-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let (client_io, server_io) = tokio::io::duplex(262_144);
        let (host_cmd_tx, host_cmd_rx) = mpsc::channel(16);
        let srv = spawn_file_transfer_host(server_io, dir.clone(), host_cmd_rx);

        let mut viewer = EmbeddedRdpViewer::connect_plain_with_options(
            client_io,
            ViewerConnectOptions {
                dimensions: FrameDimensions::try_new(640, 360).unwrap(),
                file_transfer: FileTransferPolicy::Bidirectional,
                ..ViewerConnectOptions::default()
            },
        )
        .await
        .expect("connect file transfer viewer");

        let (v_cmd_tx, v_cmd_rx) = mpsc::channel(32);
        let (v_ev_tx, mut v_ev_rx) = mpsc::channel(64);
        let viewer_loop = tokio::spawn(async move {
            let res = viewer.run_event_loop(v_cmd_rx, v_ev_tx).await;
            let _ = viewer.shutdown().await;
            res
        });

        // 1. Viewer uploads 120 KiB file to host over PQPN_FILE_TRANSFER DVC.
        let upload_bytes: Vec<u8> = (0..199).cycle().take(120_000).collect();
        let upload_sha = pqpn_crypto::kdf::sha256(&[&upload_bytes]).expect("sha");
        v_cmd_tx
            .send(ViewerCommand::FileTransfer(FileTransferCommand::SendFile {
                transfer_id: 1,
                name: SanitizedFileName::try_new("upload.bin").expect("name"),
                source: FileTransferSource::Bytes(upload_bytes.clone()),
            }))
            .await
            .expect("send upload");

        assert_eq!(wait_uploaded(&mut v_ev_rx).await, upload_sha);
        assert_eq!(
            std::fs::read(dir.join("upload.bin")).expect("read uploaded"),
            upload_bytes
        );

        // 2. Host pushes 90 KiB file down to viewer over the same DVC.
        let download_bytes: Vec<u8> = (0..173).cycle().take(90_000).collect();
        let download_sha = pqpn_crypto::kdf::sha256(&[&download_bytes]).expect("sha");
        host_cmd_tx
            .send(FileTransferCommand::SendFile {
                transfer_id: 2,
                name: SanitizedFileName::try_new("from-host.bin").expect("name"),
                source: FileTransferSource::Bytes(download_bytes.clone()),
            })
            .await
            .expect("send download");

        let mut downloaded: Option<Vec<u8>> = None;
        while let Some(ev) = tokio::time::timeout(std::time::Duration::from_secs(5), v_ev_rx.recv())
            .await
            .expect("download timeout")
        {
            match ev {
                ViewerEvent::FileTransfer(FileTransferEvent::IncomingOffer {
                    transfer_id: 2,
                    size_bytes: 90_000,
                    ..
                }) => {
                    v_cmd_tx
                        .send(ViewerCommand::FileTransfer(FileTransferCommand::Accept {
                            transfer_id: 2,
                            destination: FileTransferDestination::InMemory,
                        }))
                        .await
                        .expect("accept download");
                }
                ViewerEvent::FileTransfer(FileTransferEvent::Completed {
                    transfer_id: 2,
                    outbound: false,
                    sha256,
                    bytes,
                    ..
                }) => {
                    assert_eq!(sha256, download_sha);
                    downloaded = bytes;
                    break;
                }
                _ => {}
            }
        }
        assert_eq!(downloaded.as_deref(), Some(download_bytes.as_slice()));

        let _ = v_cmd_tx.send(ViewerCommand::Quit).await;
        let _ = viewer_loop.await;
        drop(host_cmd_tx);
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
