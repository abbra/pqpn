//! Dynamic Virtual Channels (`drdynvc`) for PQPN's native `#![forbid(unsafe_code)]`
//! `IronRDP` server and viewer client (`plain-in-e2e` over post-quantum `pqpn/v1`):
//!
//! - **`Microsoft::Windows::RDS::Graphics` (`MS-RDPEGFX`)**:
//!   - Advertises and negotiates `RDPGFX_CAPVERSION_107` with `AVC420` H.264 and
//!     uncompressed 32bpp surface updates.
//!   - Server wraps outbound EGFX PDUs in ZGFX single-segment framing; client
//!     decompresses via `ironrdp_graphics::zgfx::Decompressor` (supporting both
//!     uncompressed and ZGFX-compressed streams).
//!   - Tracks `StartFrame`/`EndFrame` ↔ `FrameAcknowledge` for low-latency
//!     backpressure.
//! - **`AUDIO_PLAYBACK_DVC` (`MS-RDPEA` v8 over DVC)**:
//!   - Built on `ironrdp-rdpsnd::pdu`, preferring **48 kHz stereo Opus**
//!     (`WaveFormat::OPUS`) with automatic **48 kHz / 44.1 kHz stereo PCM**
//!     fallback and `WaveConfirm` acknowledgements.
//! - **`Microsoft::Windows::RDS::DisplayControl` (`MS-RDPEDISP`)**:
//!   - Uses `ironrdp-displaycontrol 0.3.0` (`DisplayControlServer` /
//!     `DisplayControlClient`) for live dynamic monitor resize.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use ironrdp_core::{
    Encode, EncodeResult, WriteCursor, decode, encode_vec, ensure_size, impl_as_any,
};
use ironrdp_displaycontrol::pdu::DisplayControlMonitorLayout;
use ironrdp_displaycontrol::server::DisplayControlHandler;
use ironrdp_dvc::{
    DvcClientProcessor, DvcEncode, DvcMessage, DvcProcessor, DvcServerProcessor,
    encode_dvc_messages,
};
use ironrdp_graphics::zgfx::Decompressor as ZgfxDecompressor;
use ironrdp_pdu::PduResult;
use ironrdp_rdpsnd::pdu::{
    AudioFormat, AudioFormatFlags, ClientAudioFormatPdu, ClientAudioOutputPdu, QualityMode,
    QualityModePdu, ServerAudioFormatPdu, ServerAudioOutputPdu, TrainingConfirmPdu, Version,
    Wave2Pdu, WaveConfirmPdu, WaveFormat,
};
use ironrdp_svc::{ChannelFlags, SvcMessage};

use crate::error::{Error, Result};

/// MS-RDPEGFX Dynamic Virtual Channel name.
pub const EGFX_CHANNEL_NAME: &str = "Microsoft::Windows::RDS::Graphics";
/// MS-RDPEA Dynamic Virtual Channel name for audio playback.
pub const AUDIO_PLAYBACK_DVC_NAME: &str = "AUDIO_PLAYBACK_DVC";

// MS-RDPEGFX command IDs (section 2.2.2).
const CMD_WIRE_TO_SURFACE_1: u16 = 0x0001;
const CMD_CREATE_SURFACE: u16 = 0x0009;
const CMD_DELETE_SURFACE: u16 = 0x000A;
const CMD_START_FRAME: u16 = 0x000B;
const CMD_END_FRAME: u16 = 0x000C;
const CMD_FRAME_ACKNOWLEDGE: u16 = 0x000D;
const CMD_RESET_GRAPHICS: u16 = 0x000E;
const CMD_MAP_SURFACE_TO_OUTPUT: u16 = 0x000F;
const CMD_CAPS_ADVERTISE: u16 = 0x0012;
const CMD_CAPS_CONFIRM: u16 = 0x0013;

// MS-RDPEGFX capability version & flags.
const CAPVERSION_107: u32 = 0x000A_0007;
const CAPVERSION_8: u32 = 0x0008_0004;
const CAPS_FLAG_AVC420_ENABLED: u32 = 0x0000_0010;

// MS-RDPEGFX codec & pixel format constants.
const CODEC_UNCOMPRESSED: u16 = 0x0000;
const CODEC_AVC420: u16 = 0x000B;
const PIXEL_FORMAT_XRGB_8888: u8 = 0x20;
const PIXEL_FORMAT_ARGB_8888: u8 = 0x21;

// ZGFX single uncompressed segment header (MS-RDPEGFX 2.2.1.1).
const ZGFX_SEGMENTED_SINGLE: u8 = 0xE0;
const ZGFX_COMPR_TYPE_RDP8: u8 = 0x04;

// MS-RDPEGFX ResetGraphics fixed padding total size (340 bytes).
const RESET_GRAPHICS_TOTAL_SIZE: usize = 340;

/// Raw bytes wrapper implementing [`DvcEncode`].
#[derive(Debug, Clone)]
struct RawDvcBytes(Vec<u8>);

impl Encode for RawDvcBytes {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_size!(in: dst, size: self.0.len());
        dst.write_slice(&self.0);
        Ok(())
    }

    fn name(&self) -> &'static str {
        "RawDvcBytes"
    }

    fn size(&self) -> usize {
        self.0.len()
    }
}

impl DvcEncode for RawDvcBytes {}

// ── EGFX Events & Shared State ──────────────────────────────────────────────

/// Graphics update event emitted by [`EgfxClient`] to the viewer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgfxEvent {
    /// Desktop dimensions changed (`RESET_GRAPHICS`).
    Resize {
        /// New desktop width in pixels.
        width: u16,
        /// New desktop height in pixels.
        height: u16,
    },
    /// Uncompressed top-down RGBA8888 rectangle (`WIRE_TO_SURFACE_1 / UNCOMPRESSED`).
    RgbaRect {
        /// Destination X offset in pixels.
        x: u16,
        /// Destination Y offset in pixels.
        y: u16,
        /// Rectangle width in pixels.
        width: u16,
        /// Rectangle height in pixels.
        height: u16,
        /// Tightly packed top-down RGBA pixels (`width * height * 4` bytes).
        rgba: Vec<u8>,
    },
    /// H.264 Annex-B access unit (`WIRE_TO_SURFACE_1 / AVC420`).
    H264Frame {
        /// Destination surface width in pixels.
        width: u16,
        /// Destination surface height in pixels.
        height: u16,
        /// Raw Annex-B H.264 bitstream bytes (`00 00 00 01 ...`).
        nal_data: Vec<u8>,
    },
}

/// Codec capabilities negotiated on `MS-RDPEGFX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgfxCodecSupport {
    /// Only uncompressed 32bpp surface rectangles are supported.
    UncompressedOnly,
    /// Client advertised `AVC420` H.264 support.
    Avc420,
}

/// Atomic frame allocation returned by [`EgfxServerState::prepare_frame`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreparedEgfxFrame {
    /// Assigned EGFX dynamic virtual channel ID.
    pub channel_id: u32,
    /// Allocated monotonic frame ID.
    pub frame_id: u32,
    /// Whether `RESET_GRAPHICS` + `CREATE_SURFACE` + `MAP_SURFACE_TO_OUTPUT`
    /// must precede this frame for the requested dimensions.
    pub needs_surface_reset: bool,
}

#[derive(Debug, Default)]
enum EgfxPhase {
    #[default]
    Closed,
    AwaitingCaps {
        channel_id: u32,
    },
    Ready {
        channel_id: u32,
        codec: EgfxCodecSupport,
        surface: Option<(u16, u16)>,
        next_frame_id: u32,
        last_acked_frame_id: u32,
    },
}

/// Shared state for [`EgfxServer`] read by the host's main streaming loop.
#[derive(Debug, Default)]
pub struct EgfxServerState {
    inner: Mutex<EgfxPhase>,
}

impl EgfxServerState {
    /// Whether the client has completed `CAPS_ADVERTISE` ↔ `CAPS_CONFIRM`.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        matches!(
            *self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            EgfxPhase::Ready { .. }
        )
    }

    /// Dynamic virtual channel ID assigned by `DrdynvcServer`.
    #[must_use]
    pub fn channel_id(&self) -> Option<u32> {
        match *self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            EgfxPhase::Closed => None,
            EgfxPhase::AwaitingCaps { channel_id } | EgfxPhase::Ready { channel_id, .. } => {
                Some(channel_id)
            }
        }
    }

    /// Whether the client advertised `AVC420` H.264 support.
    #[must_use]
    pub fn avc420_enabled(&self) -> bool {
        matches!(
            *self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            EgfxPhase::Ready {
                codec: EgfxCodecSupport::Avc420,
                ..
            }
        )
    }

    /// Number of frames sent and not yet acknowledged by the viewer.
    #[must_use]
    pub fn in_flight_frames(&self) -> u32 {
        match *self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            EgfxPhase::Ready {
                next_frame_id,
                last_acked_frame_id,
                ..
            } => next_frame_id.saturating_sub(last_acked_frame_id),
            EgfxPhase::Closed | EgfxPhase::AwaitingCaps { .. } => 0,
        }
    }

    /// Current surface dimensions `(width, height)`, if initialized.
    #[must_use]
    pub fn surface_dims(&self) -> Option<(u16, u16)> {
        match *self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            EgfxPhase::Ready { surface, .. } => surface,
            EgfxPhase::Closed | EgfxPhase::AwaitingCaps { .. } => None,
        }
    }

    /// Atomically check readiness, codec support, backpressure, and surface
    /// dimensions under a single lock, reserving the next frame ID if the
    /// frame should be sent.
    #[must_use]
    pub fn prepare_frame(
        &self,
        width: u16,
        height: u16,
        require_avc420: bool,
        max_in_flight: Option<u32>,
    ) -> Option<PreparedEgfxFrame> {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let EgfxPhase::Ready {
            channel_id,
            codec,
            surface,
            next_frame_id,
            last_acked_frame_id,
        } = &mut *g
        else {
            return None;
        };
        if require_avc420 && *codec != EgfxCodecSupport::Avc420 {
            return None;
        }
        if let Some(limit) = max_in_flight
            && next_frame_id.saturating_sub(*last_acked_frame_id) > limit
        {
            return None;
        }
        let needs_surface_reset = *surface != Some((width, height));
        if needs_surface_reset {
            *surface = Some((width, height));
        }
        *next_frame_id = next_frame_id.wrapping_add(1);
        Some(PreparedEgfxFrame {
            channel_id: *channel_id,
            frame_id: *next_frame_id,
            needs_surface_reset,
        })
    }
}

/// Server-side `MS-RDPEGFX` DVC processor.
#[derive(Debug)]
pub struct EgfxServer {
    state: Arc<EgfxServerState>,
}

impl EgfxServer {
    /// Create a new EGFX server processor sharing `state`.
    #[must_use]
    pub fn new(state: Arc<EgfxServerState>) -> Self {
        Self { state }
    }
}

impl_as_any!(EgfxServer);

impl DvcProcessor for EgfxServer {
    fn channel_name(&self) -> &str {
        EGFX_CHANNEL_NAME
    }

    fn start(&mut self, channel_id: u32) -> PduResult<Vec<DvcMessage>> {
        *self
            .state
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            EgfxPhase::AwaitingCaps { channel_id };
        Ok(Vec::new())
    }

    fn process(&mut self, channel_id: u32, payload: &[u8]) -> PduResult<Vec<DvcMessage>> {
        let mut off = 0usize;
        let mut replies: Vec<DvcMessage> = Vec::new();
        let mut cmd_count = 0usize;
        while off.checked_add(8).is_some_and(|h| h <= payload.len()) && cmd_count < 256 {
            cmd_count += 1;
            let cmd_id = u16::from_le_bytes([payload[off], payload[off + 1]]);
            let pdu_len = usize::try_from(u32::from_le_bytes([
                payload[off + 4],
                payload[off + 5],
                payload[off + 6],
                payload[off + 7],
            ]))
            .unwrap_or(0);
            let Some(end) = off.checked_add(pdu_len) else {
                break;
            };
            if pdu_len < 8 || end > payload.len() {
                break;
            }
            let body = &payload[off + 8..end];
            off = end;

            match cmd_id {
                CMD_CAPS_ADVERTISE => {
                    let (version, flags, avc420) = parse_caps_advertise(body);
                    let codec = if avc420 {
                        EgfxCodecSupport::Avc420
                    } else {
                        EgfxCodecSupport::UncompressedOnly
                    };
                    *self
                        .state
                        .inner
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = EgfxPhase::Ready {
                        channel_id,
                        codec,
                        surface: None,
                        next_frame_id: 0,
                        last_acked_frame_id: 0,
                    };
                    let confirm_pdu = encode_caps_confirm(version, flags);
                    replies.push(Box::new(RawDvcBytes(wrap_zgfx_single_uncompressed(
                        &confirm_pdu,
                    ))));
                }
                CMD_FRAME_ACKNOWLEDGE if body.len() >= 12 => {
                    let frame_id = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
                    let mut g = self
                        .state
                        .inner
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let EgfxPhase::Ready {
                        last_acked_frame_id,
                        ..
                    } = &mut *g
                        && frame_id > *last_acked_frame_id
                    {
                        *last_acked_frame_id = frame_id;
                    }
                }
                _ => {}
            }
        }
        Ok(replies)
    }

    fn close(&mut self, _channel_id: u32) {
        *self
            .state
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = EgfxPhase::Closed;
    }
}

impl DvcServerProcessor for EgfxServer {}

/// Encode `RESET_GRAPHICS` + `CREATE_SURFACE(0)` + `MAP_SURFACE_TO_OUTPUT(0)`
/// as `drdynvc` SVC messages ready to transmit to the viewer.
///
/// # Errors
///
/// Returns [`Error::Protocol`] if DVC message encoding fails.
pub fn encode_egfx_reset_and_surface(
    channel_id: u32,
    width: u16,
    height: u16,
) -> Result<Vec<SvcMessage>> {
    let mut batch = Vec::with_capacity(400);
    batch.extend_from_slice(&encode_reset_graphics(width, height));
    batch.extend_from_slice(&encode_create_surface(0, width, height));
    batch.extend_from_slice(&encode_map_surface_to_output(0, 0, 0));
    let wrapped = wrap_zgfx_single_uncompressed(&batch);
    encode_dvc_messages(
        channel_id,
        vec![Box::new(RawDvcBytes(wrapped))],
        ChannelFlags::SHOW_PROTOCOL,
    )
    .map_err(|e| Error::Protocol(format!("encode EGFX reset/surface: {e}")))
}

/// Encode one complete H.264 Annex-B access unit as a `START_FRAME` +
/// `WIRE_TO_SURFACE_1(AVC420)` + `END_FRAME` EGFX batch.
///
/// # Errors
///
/// Returns [`Error::Protocol`] if DVC message encoding fails.
pub fn encode_egfx_avc420_frame(
    channel_id: u32,
    frame_id: u32,
    width: u16,
    height: u16,
    h264_annex_b: &[u8],
) -> Result<Vec<SvcMessage>> {
    let mut batch = Vec::with_capacity(h264_annex_b.len() + 96);
    batch.extend_from_slice(&encode_start_frame(frame_id));
    batch.extend_from_slice(&encode_wire_to_surface_avc420(
        0,
        width,
        height,
        h264_annex_b,
    ));
    batch.extend_from_slice(&encode_end_frame(frame_id));
    let wrapped = wrap_zgfx_single_uncompressed(&batch);
    encode_dvc_messages(
        channel_id,
        vec![Box::new(RawDvcBytes(wrapped))],
        ChannelFlags::SHOW_PROTOCOL,
    )
    .map_err(|e| Error::Protocol(format!("encode EGFX AVC420 frame: {e}")))
}

/// Encode one uncompressed top-down 32bpp BGRA rectangle as a `START_FRAME` +
/// `WIRE_TO_SURFACE_1(UNCOMPRESSED)` + `END_FRAME` EGFX batch.
///
/// # Errors
///
/// Returns [`Error::Protocol`] if DVC message encoding fails.
pub fn encode_egfx_uncompressed_rect(
    channel_id: u32,
    frame_id: u32,
    x: u16,
    y: u16,
    width: u16,
    height: u16,
    bgra32: &[u8],
) -> Result<Vec<SvcMessage>> {
    let mut batch = Vec::with_capacity(bgra32.len() + 64);
    batch.extend_from_slice(&encode_start_frame(frame_id));
    batch.extend_from_slice(&encode_wire_to_surface_uncompressed(
        0, x, y, width, height, bgra32,
    ));
    batch.extend_from_slice(&encode_end_frame(frame_id));
    let wrapped = wrap_zgfx_single_uncompressed(&batch);
    encode_dvc_messages(
        channel_id,
        vec![Box::new(RawDvcBytes(wrapped))],
        ChannelFlags::SHOW_PROTOCOL,
    )
    .map_err(|e| Error::Protocol(format!("encode EGFX uncompressed rect: {e}")))
}

/// Client-side `MS-RDPEGFX` DVC processor.
pub struct EgfxClient {
    zgfx: ZgfxDecompressor,
    surfaces: HashMap<u16, (u16, u16)>,
    total_frames_decoded: u32,
    events: Arc<Mutex<Vec<EgfxEvent>>>,
}

impl std::fmt::Debug for EgfxClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgfxClient")
            .field("surfaces", &self.surfaces)
            .field("total_frames_decoded", &self.total_frames_decoded)
            .finish_non_exhaustive()
    }
}

impl EgfxClient {
    /// Create a new EGFX client pushing decoded events into `events`.
    #[must_use]
    pub fn new(events: Arc<Mutex<Vec<EgfxEvent>>>) -> Self {
        Self {
            zgfx: ZgfxDecompressor::new(),
            surfaces: HashMap::new(),
            total_frames_decoded: 0,
            events,
        }
    }
}

impl_as_any!(EgfxClient);

impl DvcProcessor for EgfxClient {
    fn channel_name(&self) -> &str {
        EGFX_CHANNEL_NAME
    }

    fn start(&mut self, _channel_id: u32) -> PduResult<Vec<DvcMessage>> {
        Ok(vec![Box::new(RawDvcBytes(encode_caps_advertise()))])
    }

    fn process(&mut self, _channel_id: u32, payload: &[u8]) -> PduResult<Vec<DvcMessage>> {
        let mut decompressed = Vec::with_capacity(payload.len().min(65_536));
        self.zgfx
            .decompress(payload, &mut decompressed)
            .map_err(|e| ironrdp_pdu::pdu_other_err!("ZGFX decompress failed", source: e))?;
        if decompressed.len() > 16 * 1024 * 1024 {
            return Err(ironrdp_pdu::pdu_other_err!(
                "ZGFX decompressed EGFX payload exceeds 16 MiB limit"
            ));
        }

        let mut replies: Vec<DvcMessage> = Vec::new();
        let mut out_events: Vec<EgfxEvent> = Vec::new();
        let mut off = 0usize;
        let mut cmd_count = 0usize;

        while off.checked_add(8).is_some_and(|h| h <= decompressed.len()) && cmd_count < 256 {
            cmd_count += 1;
            let cmd_id = u16::from_le_bytes([decompressed[off], decompressed[off + 1]]);
            let pdu_len = usize::try_from(u32::from_le_bytes([
                decompressed[off + 4],
                decompressed[off + 5],
                decompressed[off + 6],
                decompressed[off + 7],
            ]))
            .unwrap_or(0);
            let Some(end) = off.checked_add(pdu_len) else {
                break;
            };
            if pdu_len < 8 || end > decompressed.len() {
                break;
            }
            let body = &decompressed[off + 8..end];
            off = end;

            match cmd_id {
                CMD_RESET_GRAPHICS if body.len() >= 8 => {
                    let width =
                        u16::try_from(u32::from_le_bytes([body[0], body[1], body[2], body[3]]))
                            .unwrap_or(1280);
                    let height =
                        u16::try_from(u32::from_le_bytes([body[4], body[5], body[6], body[7]]))
                            .unwrap_or(720);
                    out_events.push(EgfxEvent::Resize { width, height });
                }
                CMD_CREATE_SURFACE if body.len() >= 7 => {
                    let surface_id = u16::from_le_bytes([body[0], body[1]]);
                    let width = u16::from_le_bytes([body[2], body[3]]);
                    let height = u16::from_le_bytes([body[4], body[5]]);
                    self.surfaces.insert(surface_id, (width, height));
                }
                CMD_DELETE_SURFACE if body.len() >= 2 => {
                    let surface_id = u16::from_le_bytes([body[0], body[1]]);
                    self.surfaces.remove(&surface_id);
                }
                CMD_WIRE_TO_SURFACE_1 if body.len() >= 17 => {
                    if let Some(ev) = decode_wire_to_surface_1(&self.surfaces, body) {
                        out_events.push(ev);
                    }
                }
                CMD_END_FRAME if body.len() >= 4 => {
                    let frame_id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                    self.total_frames_decoded = self.total_frames_decoded.wrapping_add(1);
                    replies.push(Box::new(RawDvcBytes(encode_frame_acknowledge(
                        0,
                        frame_id,
                        self.total_frames_decoded,
                    ))));
                }
                _ => {}
            }
        }

        if !out_events.is_empty() {
            self.events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend(out_events);
        }
        Ok(replies)
    }
}

impl DvcClientProcessor for EgfxClient {}

fn wrap_zgfx_single_uncompressed(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + data.len());
    out.push(ZGFX_SEGMENTED_SINGLE);
    out.push(ZGFX_COMPR_TYPE_RDP8);
    out.extend_from_slice(data);
    out
}

fn push_egfx_header(buf: &mut Vec<u8>, cmd_id: u16, body_len: usize) {
    let total = u32::try_from(8 + body_len).unwrap_or(u32::MAX);
    buf.extend_from_slice(&cmd_id.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes()); // flags
    buf.extend_from_slice(&total.to_le_bytes());
}

fn encode_caps_advertise() -> Vec<u8> {
    // 2 capability sets: CAPVERSION_107 (AVC420 enabled) and CAPVERSION_8 fallback.
    let mut body = Vec::with_capacity(2 + 2 * 12);
    body.extend_from_slice(&2u16.to_le_bytes()); // capsSetCount
    // CapSet 1: V10.7 with AVC420
    body.extend_from_slice(&CAPVERSION_107.to_le_bytes());
    body.extend_from_slice(&4u32.to_le_bytes());
    body.extend_from_slice(&CAPS_FLAG_AVC420_ENABLED.to_le_bytes());
    // CapSet 2: V8 fallback
    body.extend_from_slice(&CAPVERSION_8.to_le_bytes());
    body.extend_from_slice(&4u32.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());

    let mut out = Vec::with_capacity(8 + body.len());
    push_egfx_header(&mut out, CMD_CAPS_ADVERTISE, body.len());
    out.extend_from_slice(&body);
    out
}

fn parse_caps_advertise(body: &[u8]) -> (u32, u32, bool) {
    if body.len() < 2 {
        return (CAPVERSION_8, 0, false);
    }
    let count = usize::from(u16::from_le_bytes([body[0], body[1]]));
    let mut off = 2usize;
    let mut best_ver = CAPVERSION_8;
    let mut best_flags = 0u32;
    let mut avc420 = false;
    for _ in 0..count.min(64) {
        let Some(hdr_end) = off.checked_add(8) else {
            break;
        };
        if hdr_end > body.len() {
            break;
        }
        let ver = u32::from_le_bytes([body[off], body[off + 1], body[off + 2], body[off + 3]]);
        let data_len = usize::try_from(u32::from_le_bytes([
            body[off + 4],
            body[off + 5],
            body[off + 6],
            body[off + 7],
        ]))
        .unwrap_or(0);
        off = hdr_end;
        let Some(data_end) = off.checked_add(data_len) else {
            break;
        };
        if data_end > body.len() {
            break;
        }
        let flags = if data_len >= 4 {
            u32::from_le_bytes([body[off], body[off + 1], body[off + 2], body[off + 3]])
        } else {
            0
        };
        off = data_end;
        if ver >= CAPVERSION_107 || (flags & CAPS_FLAG_AVC420_ENABLED) != 0 {
            best_ver = ver;
            best_flags = flags;
            avc420 = (flags & CAPS_FLAG_AVC420_ENABLED) != 0;
            if avc420 {
                break;
            }
        }
    }
    (best_ver, best_flags, avc420)
}

fn encode_caps_confirm(version: u32, flags: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    push_egfx_header(&mut out, CMD_CAPS_CONFIRM, 12);
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out
}

fn encode_reset_graphics(width: u16, height: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(RESET_GRAPHICS_TOTAL_SIZE);
    push_egfx_header(&mut out, CMD_RESET_GRAPHICS, RESET_GRAPHICS_TOTAL_SIZE - 8);
    out.extend_from_slice(&u32::from(width).to_le_bytes());
    out.extend_from_slice(&u32::from(height).to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // monitorCount = 1
    // Single MONITOR_DEF (20 bytes): left=0, top=0, right=w-1, bottom=h-1, flags=1 (primary)
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&(i32::from(width.max(1)) - 1).to_le_bytes());
    out.extend_from_slice(&(i32::from(height.max(1)) - 1).to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    // Pad to 340 bytes per MS-RDPEGFX 2.2.2.16.
    out.resize(RESET_GRAPHICS_TOTAL_SIZE, 0);
    out
}

fn encode_create_surface(surface_id: u16, width: u16, height: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(15);
    push_egfx_header(&mut out, CMD_CREATE_SURFACE, 7);
    out.extend_from_slice(&surface_id.to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.push(PIXEL_FORMAT_XRGB_8888);
    out
}

fn encode_map_surface_to_output(surface_id: u16, origin_x: u32, origin_y: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    push_egfx_header(&mut out, CMD_MAP_SURFACE_TO_OUTPUT, 12);
    out.extend_from_slice(&surface_id.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&origin_x.to_le_bytes());
    out.extend_from_slice(&origin_y.to_le_bytes());
    out
}

fn encode_start_frame(frame_id: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    push_egfx_header(&mut out, CMD_START_FRAME, 8);
    out.extend_from_slice(&0u32.to_le_bytes()); // timestamp
    out.extend_from_slice(&frame_id.to_le_bytes());
    out
}

fn encode_end_frame(frame_id: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    push_egfx_header(&mut out, CMD_END_FRAME, 4);
    out.extend_from_slice(&frame_id.to_le_bytes());
    out
}

fn encode_frame_acknowledge(queue_depth: u32, frame_id: u32, total_decoded: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    push_egfx_header(&mut out, CMD_FRAME_ACKNOWLEDGE, 12);
    out.extend_from_slice(&queue_depth.to_le_bytes());
    out.extend_from_slice(&frame_id.to_le_bytes());
    out.extend_from_slice(&total_decoded.to_le_bytes());
    out
}

fn encode_wire_to_surface_uncompressed(
    surface_id: u16,
    x: u16,
    y: u16,
    width: u16,
    height: u16,
    bgra32: &[u8],
) -> Vec<u8> {
    let body_len = 17 + bgra32.len();
    let mut out = Vec::with_capacity(8 + body_len);
    push_egfx_header(&mut out, CMD_WIRE_TO_SURFACE_1, body_len);
    out.extend_from_slice(&surface_id.to_le_bytes());
    out.extend_from_slice(&CODEC_UNCOMPRESSED.to_le_bytes());
    out.push(PIXEL_FORMAT_XRGB_8888);
    out.extend_from_slice(&x.to_le_bytes());
    out.extend_from_slice(&y.to_le_bytes());
    out.extend_from_slice(&x.saturating_add(width).to_le_bytes());
    out.extend_from_slice(&y.saturating_add(height).to_le_bytes());
    out.extend_from_slice(&u32::try_from(bgra32.len()).unwrap_or(0).to_le_bytes());
    out.extend_from_slice(bgra32);
    out
}

fn encode_wire_to_surface_avc420(
    surface_id: u16,
    width: u16,
    height: u16,
    h264_annex_b: &[u8],
) -> Vec<u8> {
    // RDPGFX_AVC420_METABLOCK: numRegionRects (4) + 1 rect (8) + 1 quantQualityVal (2) = 14 bytes.
    let bitmap_len = 14 + h264_annex_b.len();
    let body_len = 17 + bitmap_len;
    let mut out = Vec::with_capacity(8 + body_len);
    push_egfx_header(&mut out, CMD_WIRE_TO_SURFACE_1, body_len);
    out.extend_from_slice(&surface_id.to_le_bytes());
    out.extend_from_slice(&CODEC_AVC420.to_le_bytes());
    out.push(PIXEL_FORMAT_XRGB_8888);
    out.extend_from_slice(&0u16.to_le_bytes()); // left
    out.extend_from_slice(&0u16.to_le_bytes()); // top
    out.extend_from_slice(&width.to_le_bytes()); // right (exclusive)
    out.extend_from_slice(&height.to_le_bytes()); // bottom (exclusive)
    out.extend_from_slice(&u32::try_from(bitmap_len).unwrap_or(0).to_le_bytes());
    // Metablock
    out.extend_from_slice(&1u32.to_le_bytes()); // numRegionRects = 1
    out.extend_from_slice(&0u16.to_le_bytes()); // left
    out.extend_from_slice(&0u16.to_le_bytes()); // top
    out.extend_from_slice(&width.to_le_bytes()); // right
    out.extend_from_slice(&height.to_le_bytes()); // bottom
    out.push(22); // qp
    out.push(100); // qualityVal
    out.extend_from_slice(h264_annex_b);
    out
}

fn decode_wire_to_surface_1(surfaces: &HashMap<u16, (u16, u16)>, body: &[u8]) -> Option<EgfxEvent> {
    let surface_id = u16::from_le_bytes([body[0], body[1]]);
    let codec_id = u16::from_le_bytes([body[2], body[3]]);
    let pixel_format = body[4];
    let left = u16::from_le_bytes([body[5], body[6]]);
    let top = u16::from_le_bytes([body[7], body[8]]);
    let right = u16::from_le_bytes([body[9], body[10]]);
    let bottom = u16::from_le_bytes([body[11], body[12]]);
    let data_len =
        usize::try_from(u32::from_le_bytes([body[13], body[14], body[15], body[16]])).unwrap_or(0);
    let data_end = 17usize.checked_add(data_len)?;
    if data_end > body.len() {
        return None;
    }
    let data = &body[17..data_end];
    let rect_w = right.saturating_sub(left);
    let rect_h = bottom.saturating_sub(top);

    match codec_id {
        CODEC_UNCOMPRESSED
            if (pixel_format == PIXEL_FORMAT_XRGB_8888
                || pixel_format == PIXEL_FORMAT_ARGB_8888)
                && rect_w > 0
                && rect_h > 0
                && rect_w <= 7680
                && rect_h <= 4320 =>
        {
            let expected = usize::from(rect_w)
                .checked_mul(usize::from(rect_h))?
                .checked_mul(4)?;
            if data.len() < expected {
                return None;
            }
            let mut rgba = Vec::with_capacity(expected);
            for px in data[..expected].as_chunks::<4>().0 {
                // BGRA -> RGBA
                rgba.push(px[2]);
                rgba.push(px[1]);
                rgba.push(px[0]);
                rgba.push(0xff);
            }
            Some(EgfxEvent::RgbaRect {
                x: left,
                y: top,
                width: rect_w,
                height: rect_h,
                rgba,
            })
        }
        CODEC_AVC420 if data.len() >= 4 => {
            let num_rects =
                usize::try_from(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
                    .unwrap_or(0);
            // Each rect is 8 bytes + 2 bytes quantQualityVal = 10 bytes.
            let meta_bytes = 4usize.checked_add(num_rects.checked_mul(10)?)?;
            if meta_bytes >= data.len() {
                return None;
            }
            let (surf_w, surf_h) = surfaces
                .get(&surface_id)
                .copied()
                .unwrap_or((rect_w, rect_h));
            Some(EgfxEvent::H264Frame {
                width: surf_w,
                height: surf_h,
                nal_data: data[meta_bytes..].to_vec(),
            })
        }
        _ => None,
    }
}

// ── AUDIO_PLAYBACK_DVC (Opus 48 kHz + PCM 48/44.1 kHz over DVC) ────────────

/// Negotiated audio payload codec carried over `AUDIO_PLAYBACK_DVC` or `rdpsnd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioCodec {
    /// 16-bit signed little-endian interleaved stereo PCM (`WaveFormat::PCM`).
    Pcm,
    /// Raw Opus packet frames (`WaveFormat::OPUS`, 48 kHz stereo).
    Opus,
}

/// One decoded/encoded audio packet transferred between host and viewer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioPacket {
    /// Codec of `data`.
    pub codec: AudioCodec,
    /// Sample rate in Hz (48000 for Opus, 48000 or 44100 for PCM).
    pub sample_rate: u32,
    /// Number of channels (2 for stereo).
    pub channels: u16,
    /// Monotonic presentation timestamp in milliseconds.
    pub timestamp_ms: u32,
    /// Raw Opus frame or interleaved S16LE PCM bytes.
    pub data: Vec<u8>,
}

/// Canonical 48 kHz stereo Opus format (`WaveFormat::OPUS = 0x704F`).
#[must_use]
pub fn opus_48000_stereo_format() -> AudioFormat {
    AudioFormat {
        format: WaveFormat::OPUS,
        n_channels: 2,
        n_samples_per_sec: 48_000,
        n_avg_bytes_per_sec: 0,
        n_block_align: 4,
        bits_per_sample: 16,
        data: None,
    }
}

/// Canonical 48 kHz, 16-bit signed LE, stereo PCM format.
#[must_use]
pub fn pcm_48000_stereo_format() -> AudioFormat {
    AudioFormat {
        format: WaveFormat::PCM,
        n_channels: 2,
        n_samples_per_sec: 48_000,
        n_avg_bytes_per_sec: 48_000 * 4,
        n_block_align: 4,
        bits_per_sample: 16,
        data: None,
    }
}

#[derive(Debug, Default)]
enum AudioDvcPhase {
    #[default]
    Closed,
    Negotiating {
        channel_id: u32,
    },
    Ready {
        channel_id: u32,
        format_no: u16,
        codec: AudioCodec,
        next_block_no: u8,
    },
}

/// Shared state for [`AudioDvcServer`].
#[derive(Debug, Default)]
pub struct AudioDvcServerState {
    inner: Mutex<AudioDvcPhase>,
}

impl AudioDvcServerState {
    /// Whether the client completed audio format negotiation.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        matches!(
            *self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            AudioDvcPhase::Ready { .. }
        )
    }

    /// Negotiated codec (`Opus` or `Pcm`), once ready.
    #[must_use]
    pub fn negotiated_codec(&self) -> Option<AudioCodec> {
        match *self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            AudioDvcPhase::Ready { codec, .. } => Some(codec),
            AudioDvcPhase::Closed | AudioDvcPhase::Negotiating { .. } => None,
        }
    }

    /// Atomically verify that the channel is ready with a matching codec and
    /// encode one [`AudioPacket`] as `drdynvc` `Wave2` SVC messages.
    ///
    /// Returns `Ok(None)` if the channel is not ready or negotiated a different codec.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] if encoding fails.
    pub fn try_encode_wave(&self, packet: &AudioPacket) -> Result<Option<Vec<SvcMessage>>> {
        let (channel_id, format_no, block_no) = {
            let mut g = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let AudioDvcPhase::Ready {
                channel_id,
                format_no,
                codec,
                next_block_no,
            } = &mut *g
            else {
                return Ok(None);
            };
            if *codec != packet.codec {
                return Ok(None);
            }
            let bno = *next_block_no;
            *next_block_no = next_block_no.wrapping_add(1);
            (*channel_id, *format_no, bno)
        };
        let pdu = ServerAudioOutputPdu::Wave2(Wave2Pdu {
            timestamp: u16::try_from(packet.timestamp_ms & 0xffff).unwrap_or(0),
            format_no,
            block_no,
            audio_timestamp: packet.timestamp_ms,
            data: Cow::Borrowed(&packet.data),
        });
        let raw = encode_vec(&pdu).map_err(|e| Error::Protocol(format!("encode Wave2: {e}")))?;
        let msgs = encode_dvc_messages(
            channel_id,
            vec![Box::new(RawDvcBytes(raw))],
            ChannelFlags::SHOW_PROTOCOL,
        )
        .map_err(|e| Error::Protocol(format!("encode audio DVC Wave2: {e}")))?;
        Ok(Some(msgs))
    }
}

/// Server-side `AUDIO_PLAYBACK_DVC` processor (`Opus` 48 kHz + `PCM` 48/44.1 kHz).
#[derive(Debug)]
pub struct AudioDvcServer {
    offered_formats: Vec<AudioFormat>,
    state: Arc<AudioDvcServerState>,
}

impl AudioDvcServer {
    /// Create a new audio DVC server offering `formats`.
    #[must_use]
    pub fn new(offered_formats: Vec<AudioFormat>, state: Arc<AudioDvcServerState>) -> Self {
        Self {
            offered_formats,
            state,
        }
    }
}

impl_as_any!(AudioDvcServer);

impl DvcProcessor for AudioDvcServer {
    fn channel_name(&self) -> &str {
        AUDIO_PLAYBACK_DVC_NAME
    }

    fn start(&mut self, channel_id: u32) -> PduResult<Vec<DvcMessage>> {
        *self
            .state
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            AudioDvcPhase::Negotiating { channel_id };
        let pdu = ServerAudioOutputPdu::AudioFormat(ServerAudioFormatPdu {
            version: Version::V8,
            formats: self.offered_formats.clone(),
        });
        let raw = encode_vec(&pdu).map_err(|e| ironrdp_pdu::encode_err!(e))?;
        Ok(vec![Box::new(RawDvcBytes(raw))])
    }

    fn process(&mut self, channel_id: u32, payload: &[u8]) -> PduResult<Vec<DvcMessage>> {
        let pdu =
            decode::<ClientAudioOutputPdu>(payload).map_err(|e| ironrdp_pdu::decode_err!(e))?;
        if let ClientAudioOutputPdu::AudioFormat(client_fmt) = pdu {
            // Prefer Opus 48 kHz if offered by client; otherwise fall back to PCM.
            let chosen = client_fmt
                .formats
                .iter()
                .enumerate()
                .find(|(_, f)| f.format == WaveFormat::OPUS && f.n_samples_per_sec == 48_000)
                .or_else(|| {
                    client_fmt
                        .formats
                        .iter()
                        .enumerate()
                        .find(|(_, f)| f.format == WaveFormat::PCM)
                });
            if let Some((idx, fmt)) = chosen {
                let codec = if fmt.format == WaveFormat::OPUS {
                    AudioCodec::Opus
                } else {
                    AudioCodec::Pcm
                };
                let mut g = self
                    .state
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let expected = match *g {
                    AudioDvcPhase::Negotiating { channel_id: id }
                    | AudioDvcPhase::Ready { channel_id: id, .. } => id,
                    AudioDvcPhase::Closed => return Ok(Vec::new()),
                };
                if expected == channel_id {
                    *g = AudioDvcPhase::Ready {
                        channel_id,
                        format_no: u16::try_from(idx).unwrap_or(0),
                        codec,
                        next_block_no: 0,
                    };
                }
            }
        }
        Ok(Vec::new())
    }

    fn close(&mut self, _channel_id: u32) {
        *self
            .state
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = AudioDvcPhase::Closed;
    }
}

impl DvcServerProcessor for AudioDvcServer {}

#[derive(Debug, Default)]
enum AudioDvcClientPhase {
    #[default]
    AwaitingServerFormats,
    Active {
        negotiated_formats: Vec<AudioFormat>,
    },
}

/// Client-side `AUDIO_PLAYBACK_DVC` processor accepting 48 kHz Opus and 48/44.1 kHz PCM.
pub struct AudioDvcClient {
    phase: AudioDvcClientPhase,
    packets: Arc<Mutex<Vec<AudioPacket>>>,
}

impl std::fmt::Debug for AudioDvcClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AudioDvcClient")
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}

impl AudioDvcClient {
    /// Create a new audio DVC client pushing received packets into `packets`.
    #[must_use]
    pub fn new(packets: Arc<Mutex<Vec<AudioPacket>>>) -> Self {
        Self {
            phase: AudioDvcClientPhase::AwaitingServerFormats,
            packets,
        }
    }
}

impl_as_any!(AudioDvcClient);

impl DvcProcessor for AudioDvcClient {
    fn channel_name(&self) -> &str {
        AUDIO_PLAYBACK_DVC_NAME
    }

    fn start(&mut self, _channel_id: u32) -> PduResult<Vec<DvcMessage>> {
        Ok(Vec::new())
    }

    fn process(&mut self, _channel_id: u32, payload: &[u8]) -> PduResult<Vec<DvcMessage>> {
        let pdu =
            decode::<ServerAudioOutputPdu<'_>>(payload).map_err(|e| ironrdp_pdu::decode_err!(e))?;
        match pdu {
            ServerAudioOutputPdu::AudioFormat(server_fmt) => {
                let mut accepted: Vec<AudioFormat> = server_fmt
                    .formats
                    .into_iter()
                    .filter(|f| {
                        (f.format == WaveFormat::OPUS && f.n_samples_per_sec == 48_000)
                            || (f.format == WaveFormat::PCM
                                && f.bits_per_sample == 16
                                && (f.n_samples_per_sec == 48_000 || f.n_samples_per_sec == 44_100))
                    })
                    .collect();
                // Sort Opus ahead of PCM so the server picks Opus by default.
                accepted.sort_by_key(|f| u8::from(f.format != WaveFormat::OPUS));
                self.phase = AudioDvcClientPhase::Active {
                    negotiated_formats: accepted.clone(),
                };
                let reply = ClientAudioOutputPdu::AudioFormat(ClientAudioFormatPdu {
                    version: server_fmt.version,
                    flags: AudioFormatFlags::ALIVE,
                    formats: accepted,
                    volume_left: 0xFFFF,
                    volume_right: 0xFFFF,
                    pitch: 0x0001_0000,
                    dgram_port: 0,
                });
                let qm = ClientAudioOutputPdu::QualityMode(QualityModePdu {
                    quality_mode: QualityMode::High,
                });
                let mut replies: Vec<DvcMessage> = Vec::with_capacity(2);
                replies.push(Box::new(RawDvcBytes(
                    encode_vec(&reply).map_err(|e| ironrdp_pdu::encode_err!(e))?,
                )));
                if server_fmt.version >= Version::V6 {
                    replies.push(Box::new(RawDvcBytes(
                        encode_vec(&qm).map_err(|e| ironrdp_pdu::encode_err!(e))?,
                    )));
                }
                Ok(replies)
            }
            ServerAudioOutputPdu::Training(t) => {
                let pack_size = u16::try_from(t.data.len()).unwrap_or(0);
                let reply = ClientAudioOutputPdu::TrainingConfirm(TrainingConfirmPdu {
                    timestamp: t.timestamp,
                    pack_size,
                });
                Ok(vec![Box::new(RawDvcBytes(
                    encode_vec(&reply).map_err(|e| ironrdp_pdu::encode_err!(e))?,
                ))])
            }
            ServerAudioOutputPdu::Wave2(w) => {
                if let AudioDvcClientPhase::Active { negotiated_formats } = &self.phase
                    && let Some(fmt) = negotiated_formats.get(usize::from(w.format_no))
                {
                    let codec = if fmt.format == WaveFormat::OPUS {
                        AudioCodec::Opus
                    } else {
                        AudioCodec::Pcm
                    };
                    self.packets
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(AudioPacket {
                            codec,
                            sample_rate: fmt.n_samples_per_sec,
                            channels: fmt.n_channels,
                            timestamp_ms: w.audio_timestamp,
                            data: w.data.into_owned(),
                        });
                }
                let confirm = ClientAudioOutputPdu::WaveConfirm(WaveConfirmPdu {
                    timestamp: w.timestamp,
                    block_no: w.block_no,
                });
                Ok(vec![Box::new(RawDvcBytes(
                    encode_vec(&confirm).map_err(|e| ironrdp_pdu::encode_err!(e))?,
                ))])
            }
            _ => Ok(Vec::new()),
        }
    }

    fn close(&mut self, _channel_id: u32) {
        self.phase = AudioDvcClientPhase::AwaitingServerFormats;
    }
}

impl DvcClientProcessor for AudioDvcClient {}

// ── DisplayControl server handler ───────────────────────────────────────────

/// Shared handler receiving dynamic resize requests from [`DisplayControlServer`].
pub struct ResizeChannelHandler {
    tx: tokio::sync::mpsc::UnboundedSender<(u16, u16)>,
}

impl ResizeChannelHandler {
    /// Create a handler forwarding primary monitor resize requests to `tx`.
    #[must_use]
    pub fn new(tx: tokio::sync::mpsc::UnboundedSender<(u16, u16)>) -> Self {
        Self { tx }
    }
}

impl DisplayControlHandler for ResizeChannelHandler {
    fn monitor_layout(&self, layout: DisplayControlMonitorLayout) {
        if let Some(mon) = layout.monitors().iter().find(|m| m.is_primary()) {
            let (w, h) = mon.dimensions();
            let w = u16::try_from(w.clamp(320, 7680)).unwrap_or(1280);
            let h = u16::try_from(h.clamp(240, 4320)).unwrap_or(720);
            let _ = self.tx.send((w, h));
        }
    }
}

#[cfg(test)]
mod tests {
    use ironrdp_displaycontrol::client::DisplayControlClient;
    use ironrdp_displaycontrol::server::DisplayControlServer;
    use ironrdp_dvc::{DrdynvcClient, DrdynvcServer};
    use ironrdp_pdu::mcs::{SendDataIndication, SendDataRequest};
    use ironrdp_pdu::x224::X224;
    use ironrdp_svc::{SvcProcessor as _, client_encode_svc_messages, server_encode_svc_messages};

    use super::*;
    use crate::ironrdp_audio::SvcDefragmenter;

    fn deliver_wire_chunks(
        wire: &[u8],
        from_server: bool,
        defrag: &mut SvcDefragmenter,
        proc: &mut dyn ironrdp_svc::SvcProcessor,
    ) -> Vec<SvcMessage> {
        let mut out = Vec::new();
        let mut off = 0usize;
        while off < wire.len() {
            let info = ironrdp_pdu::find_size(&wire[off..])
                .expect("find_size")
                .expect("complete pdu");
            let pdu = &wire[off..off + info.length];
            off += info.length;
            let chunk = if from_server {
                let X224(ind) = decode::<X224<SendDataIndication<'_>>>(pdu).expect("ind");
                ind.user_data.into_owned()
            } else {
                let X224(req) = decode::<X224<SendDataRequest<'_>>>(pdu).expect("req");
                req.user_data.into_owned()
            };
            if let Some(complete) = defrag.push(&chunk).expect("defrag") {
                out.extend(proc.process(&complete).expect("proc"));
            }
        }
        out
    }

    fn pump_dvc_exchange(
        server: &mut DrdynvcServer,
        client: &mut DrdynvcClient,
        initial: Vec<SvcMessage>,
    ) {
        let mut srv_defrag = SvcDefragmenter::default();
        let mut cli_defrag = SvcDefragmenter::default();
        let mut s2c = initial;
        for _ in 0..8 {
            if s2c.is_empty() {
                break;
            }
            let wire_s2c = server_encode_svc_messages(std::mem::take(&mut s2c), 1005, 1003)
                .expect("srv encode");
            let c2s = deliver_wire_chunks(&wire_s2c, true, &mut cli_defrag, client);
            if c2s.is_empty() {
                break;
            }
            let wire_c2s = client_encode_svc_messages(c2s, 1005, 1004).expect("cli encode");
            s2c = deliver_wire_chunks(&wire_c2s, false, &mut srv_defrag, server);
        }
    }

    /// Client and server with EGFX, audio and display control negotiated together.
    struct DvcRig {
        server: DrdynvcServer,
        client: DrdynvcClient,
        egfx_state: Arc<EgfxServerState>,
        egfx_events: Arc<Mutex<Vec<EgfxEvent>>>,
        audio_state: Arc<AudioDvcServerState>,
        audio_packets: Arc<Mutex<Vec<AudioPacket>>>,
        resize_rx: tokio::sync::mpsc::UnboundedReceiver<(u16, u16)>,
    }

    impl DvcRig {
        fn negotiated() -> Self {
            let egfx_state = Arc::new(EgfxServerState::default());
            let audio_state = Arc::new(AudioDvcServerState::default());
            let (resize_tx, resize_rx) = tokio::sync::mpsc::unbounded_channel();
            let server = DrdynvcServer::new()
                .with_dynamic_channel(EgfxServer::new(Arc::clone(&egfx_state)))
                .with_dynamic_channel(AudioDvcServer::new(
                    vec![opus_48000_stereo_format(), pcm_48000_stereo_format()],
                    Arc::clone(&audio_state),
                ))
                .with_dynamic_channel(DisplayControlServer::new(Box::new(
                    ResizeChannelHandler::new(resize_tx),
                )));

            let egfx_events = Arc::new(Mutex::new(Vec::new()));
            let audio_packets = Arc::new(Mutex::new(Vec::new()));
            let client = DrdynvcClient::new()
                .with_dynamic_channel(EgfxClient::new(Arc::clone(&egfx_events)))
                .with_dynamic_channel(AudioDvcClient::new(Arc::clone(&audio_packets)))
                .with_dynamic_channel(DisplayControlClient::new(|_| Ok(Vec::new())));

            let mut rig = Self {
                server,
                client,
                egfx_state,
                egfx_events,
                audio_state,
                audio_packets,
                resize_rx,
            };
            let start = rig.server.start().expect("server start");
            rig.send(start);
            rig
        }

        /// Delivers server messages, then every reply they cause.
        fn send(&mut self, msgs: Vec<SvcMessage>) {
            pump_dvc_exchange(&mut self.server, &mut self.client, msgs);
        }
    }

    #[test]
    fn egfx_negotiates_delivers_frames_and_resets_on_close() {
        let mut rig = DvcRig::negotiated();
        let egfx_state = Arc::clone(&rig.egfx_state);
        assert!(egfx_state.is_ready());
        assert!(egfx_state.avc420_enabled());

        // 1. Server sends EGFX ResetGraphics + Surface + AVC420 H.264 NAL frame.
        let prep1 = egfx_state
            .prepare_frame(1280, 720, true, Some(8))
            .expect("egfx prepare 1");
        assert!(prep1.needs_surface_reset);
        let reset_msgs = encode_egfx_reset_and_surface(prep1.channel_id, 1280, 720).expect("reset");
        rig.send(reset_msgs);

        let fake_nal = [0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1e];
        let h264_msgs =
            encode_egfx_avc420_frame(prep1.channel_id, prep1.frame_id, 1280, 720, &fake_nal)
                .expect("avc420");
        rig.send(h264_msgs);
        // FrameAcknowledge from client must have brought in_flight back to 0.
        assert_eq!(egfx_state.in_flight_frames(), 0);

        // 2. Server sends EGFX Uncompressed BGRA tile -> client receives RGBA rect.
        let prep2 = egfx_state
            .prepare_frame(1280, 720, false, Some(4))
            .expect("egfx prepare 2");
        assert!(!prep2.needs_surface_reset);
        let bgra = [0x33, 0x66, 0x99, 0xff, 0x11, 0x22, 0x44, 0xff];
        let rect_msgs =
            encode_egfx_uncompressed_rect(prep2.channel_id, prep2.frame_id, 10, 20, 2, 1, &bgra)
                .expect("rect");
        rig.send(rect_msgs);

        let evs = rig.egfx_events.lock().expect("events").clone();
        assert_eq!(evs.len(), 3);
        assert_eq!(
            evs[0],
            EgfxEvent::Resize {
                width: 1280,
                height: 720
            }
        );
        assert_eq!(
            evs[1],
            EgfxEvent::H264Frame {
                width: 1280,
                height: 720,
                nal_data: fake_nal.to_vec()
            }
        );
        assert_eq!(
            evs[2],
            EgfxEvent::RgbaRect {
                x: 10,
                y: 20,
                width: 2,
                height: 1,
                rgba: vec![0x99, 0x66, 0x33, 0xff, 0x44, 0x22, 0x11, 0xff],
            }
        );

        // 3. Closing the EGFX DVC resets all phase-owned state atomically.
        let mut egfx_srv = EgfxServer::new(Arc::clone(&egfx_state));
        egfx_srv.close(prep1.channel_id);
        assert!(!egfx_state.is_ready());
        assert!(!egfx_state.avc420_enabled());
        assert_eq!(egfx_state.surface_dims(), None);
        assert_eq!(egfx_state.in_flight_frames(), 0);
    }

    #[test]
    fn audio_dvc_negotiates_opus_delivers_packets_and_resets_on_close() {
        let mut rig = DvcRig::negotiated();
        let audio_state = Arc::clone(&rig.audio_state);
        assert!(audio_state.is_ready());
        assert_eq!(audio_state.negotiated_codec(), Some(AudioCodec::Opus));

        // Server streams an Opus audio packet over AUDIO_PLAYBACK_DVC.
        let pkt = AudioPacket {
            codec: AudioCodec::Opus,
            sample_rate: 48_000,
            channels: 2,
            timestamp_ms: 42,
            data: vec![0xf8, 0xff, 0xfe, 0x01, 0x02],
        };
        let audio_msgs = audio_state
            .try_encode_wave(&pkt)
            .expect("wave")
            .expect("opus ready");
        rig.send(audio_msgs);
        let rx_pkts = rig.audio_packets.lock().expect("pkts").clone();
        assert_eq!(rx_pkts, vec![pkt]);

        // Closing the audio DVC resets all phase-owned state atomically.
        let mut audio_srv = AudioDvcServer::new(Vec::new(), Arc::clone(&audio_state));
        audio_srv.close(0);
        assert!(!audio_state.is_ready());
        assert_eq!(audio_state.negotiated_codec(), None);
    }

    #[test]
    fn display_control_resize_reaches_the_server_handler() {
        let mut rig = DvcRig::negotiated();
        let disp_dvc = rig
            .client
            .get_dvc_by_type_id::<DisplayControlClient>()
            .expect("disp dvc");
        let disp_cid = disp_dvc.channel_id().expect("disp cid");
        let disp_client = disp_dvc
            .channel_processor_downcast_ref::<DisplayControlClient>()
            .expect("disp client");
        let resize_msgs = disp_client
            .encode_single_primary_monitor(disp_cid, 1600, 900, None, None)
            .expect("resize encode");
        let wire_resize =
            client_encode_svc_messages(resize_msgs, 1005, 1004).expect("encode resize");
        let mut srv_defrag = SvcDefragmenter::default();
        let _ = deliver_wire_chunks(&wire_resize, false, &mut srv_defrag, &mut rig.server);
        assert_eq!(rig.resize_rx.try_recv().ok(), Some((1600, 900)));
    }
}
