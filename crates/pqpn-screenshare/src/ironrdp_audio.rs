//! Native `#![forbid(unsafe_code)]` RDP audio output (`rdpsnd` / MS-RDPEA v8)
//! built on Fedora 45's `ironrdp-rdpsnd 0.5.0` and `ironrdp-svc 0.4.1` crates
//! (zero `aws-lc-rs`, zero `sspi`).
//!
//! Provides pluggable [`AudioSource`] and [`AudioSink`] traits, a deterministic
//! [`SineToneAudioSource`] for end-to-end verification, [`RecordingAudioSink`]
//! with PCM RMS inspection and WAV export, and static virtual channel chunking
//! / defragmentation compatible with `FreeRDP` 3 and [`crate::EmbeddedRdpViewer`].

use std::borrow::Cow;
use std::fs::File;
use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use ironrdp_core::{Decode as _, ReadCursor};
use ironrdp_pdu::rdp::vc::{ChannelControlFlags, ChannelPduHeader};
use ironrdp_rdpsnd::client::{Rdpsnd, RdpsndClientHandler};
use ironrdp_rdpsnd::pdu::{
    AudioFormat, AudioFormatFlags, ClientAudioFormatPdu, PitchPdu, VolumePdu, WaveFormat,
};
use ironrdp_rdpsnd::server::{RdpsndServer, RdpsndServerHandler};
use ironrdp_svc::{
    SvcMessage, SvcProcessor, client_encode_svc_messages, server_encode_svc_messages,
};
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::error::{Error, Result};

/// Maximum reassembled single SVC PDU size (1 MiB).
const MAX_SVC_PDU_BYTES: usize = 1024 * 1024;
/// Standard PCM sample rate negotiated over `rdpsnd`.
pub const RDPSND_SAMPLE_RATE: u32 = 44_100;
/// Standard PCM channel count (stereo).
pub const RDPSND_CHANNELS: u16 = 2;
/// Standard PCM bit depth (16-bit signed little-endian).
pub const RDPSND_BITS_PER_SAMPLE: u16 = 16;

/// Canonical 44.1 kHz, 16-bit signed LE, stereo PCM format offered over `rdpsnd`.
#[must_use]
pub fn pcm_44100_stereo_format() -> AudioFormat {
    let block_align = RDPSND_CHANNELS * (RDPSND_BITS_PER_SAMPLE / 8);
    AudioFormat {
        format: WaveFormat::PCM,
        n_channels: RDPSND_CHANNELS,
        n_samples_per_sec: RDPSND_SAMPLE_RATE,
        n_avg_bytes_per_sec: RDPSND_SAMPLE_RATE * u32::from(block_align),
        n_block_align: block_align,
        bits_per_sample: RDPSND_BITS_PER_SAMPLE,
        data: None,
    }
}

/// One PCM audio chunk (16-bit signed little-endian stereo at 44.1 kHz).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioChunk {
    /// Interleaved 16-bit signed little-endian PCM bytes (`L0, R0, L1, R1, ...`).
    pub pcm_s16le: Vec<u8>,
    /// Monotonic audio timestamp in milliseconds.
    pub timestamp_ms: u32,
}

/// Pluggable PCM audio producer for native `IronRDP` host sessions.
pub trait AudioSource: Send + Sync {
    /// Produce the next PCM chunk, or `None` when silent/idle.
    fn next_chunk(&self) -> Option<AudioChunk>;
}

/// Pluggable PCM audio consumer for [`crate::EmbeddedRdpViewer`].
pub trait AudioSink: Send + Sync {
    /// Receive decoded PCM bytes (`pcm_s16le`) at `timestamp_ms`.
    fn on_wave(&self, pcm_s16le: &[u8], timestamp_ms: u32);
}

/// Silent audio source that produces no audio chunks.
#[derive(Debug, Default)]
pub struct SilenceAudioSource;

impl AudioSource for SilenceAudioSource {
    fn next_chunk(&self) -> Option<AudioChunk> {
        None
    }
}

/// Quarter-wave sine lookup table (65 entries covering `0..=pi/2`, scaled to
/// `0..=16_000` for comfortable 16-bit PCM headroom with zero float casts).
const QUARTER_SINE: [i16; 65] = [
    0, 393, 785, 1177, 1568, 1958, 2347, 2734, 3120, 3504, 3886, 4265, 4642, 5016, 5387, 5754,
    6118, 6479, 6835, 7187, 7534, 7877, 8214, 8547, 8873, 9195, 9510, 9820, 10123, 10420, 10710,
    10993, 11269, 11538, 11800, 12054, 12301, 12540, 12770, 12993, 13207, 13413, 13610, 13799,
    13979, 14150, 14312, 14465, 14608, 14742, 14867, 14982, 15088, 15184, 15270, 15346, 15413,
    15470, 15517, 15554, 15581, 15598, 15605, 15602, 16000,
];

fn sine_sample_from_phase(phase_256: usize) -> i16 {
    let p = phase_256 & 0xff;
    match p {
        0..=63 => QUARTER_SINE[p],
        64..=127 => QUARTER_SINE[128 - p],
        128..=191 => -QUARTER_SINE[p - 128],
        _ => -QUARTER_SINE[256 - p],
    }
}

/// Deterministic stereo sine-wave PCM generator (useful for verifying live
/// `rdpsnd` audio streaming end-to-end without hardware sound cards).
#[derive(Debug)]
pub struct SineToneAudioSource {
    freq_hz: u32,
    frames_per_chunk: usize,
    sample_cursor: AtomicU32,
}

impl SineToneAudioSource {
    /// Create a sine-wave generator at `freq_hz` (e.g. `440`), generating
    /// ~20 ms stereo PCM chunks at 44.1 kHz.
    #[must_use]
    pub const fn new(freq_hz: u32) -> Self {
        Self {
            freq_hz,
            frames_per_chunk: 882, // 20 ms at 44.1 kHz
            sample_cursor: AtomicU32::new(0),
        }
    }
}

impl AudioSource for SineToneAudioSource {
    fn next_chunk(&self) -> Option<AudioChunk> {
        let step = u32::try_from(self.frames_per_chunk).unwrap_or(882);
        let start_frame = self.sample_cursor.fetch_add(step, Ordering::Relaxed);
        let mut pcm = Vec::with_capacity(self.frames_per_chunk * 4);
        let rate = u64::from(RDPSND_SAMPLE_RATE);
        let freq = u64::from(self.freq_hz);
        for i in 0..self.frames_per_chunk {
            let idx = u64::from(start_frame).saturating_add(u64::try_from(i).unwrap_or(0));
            let phase =
                usize::try_from((idx.saturating_mul(freq).saturating_mul(256) / rate) & 0xff)
                    .unwrap_or(0);
            let sample = sine_sample_from_phase(phase);
            let bytes = sample.to_le_bytes();
            pcm.extend_from_slice(&bytes);
            pcm.extend_from_slice(&bytes);
        }
        let timestamp_ms =
            u32::try_from(u64::from(start_frame).saturating_mul(1000) / rate).unwrap_or(0);
        Some(AudioChunk {
            pcm_s16le: pcm,
            timestamp_ms,
        })
    }
}

/// Audio sink that discards all received PCM frames.
#[derive(Debug, Default)]
pub struct NoopAudioSink;

impl AudioSink for NoopAudioSink {
    fn on_wave(&self, _pcm_s16le: &[u8], _timestamp_ms: u32) {}
}

/// Thread-safe audio sink that captures received 16-bit stereo PCM for
/// inspection, RMS amplitude verification, or WAV export.
#[derive(Debug, Default)]
pub struct RecordingAudioSink {
    pcm_s16le: Mutex<Vec<u8>>,
    chunks: AtomicU32,
}

impl RecordingAudioSink {
    /// Number of `Wave2` chunks delivered so far.
    #[must_use]
    pub fn chunk_count(&self) -> u32 {
        self.chunks.load(Ordering::Relaxed)
    }

    /// Snapshot all recorded PCM bytes.
    #[must_use]
    pub fn pcm_bytes(&self) -> Vec<u8> {
        self.pcm_s16le
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Compute the root-mean-square amplitude (`0.0..=32768.0`) of recorded samples.
    #[must_use]
    pub fn rms_amplitude(&self) -> f64 {
        let bytes = self.pcm_bytes();
        let (pairs, _) = bytes.as_chunks::<2>();
        if pairs.is_empty() {
            return 0.0;
        }
        let mut sum_sq = 0.0_f64;
        for pair in pairs {
            let s = f64::from(i16::from_le_bytes(*pair));
            sum_sq += s * s;
        }
        let count = u32::try_from(pairs.len()).unwrap_or(u32::MAX);
        (sum_sq / f64::from(count)).sqrt()
    }

    /// Write all recorded 44.1 kHz stereo 16-bit PCM samples as a standard WAV file.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the file cannot be created or written.
    pub fn write_wav(&self, path: &Path) -> Result<()> {
        let pcm = self.pcm_bytes();
        let data_len = u32::try_from(pcm.len())
            .map_err(|_| Error::Protocol("recorded WAV exceeds 4 GiB".to_owned()))?;
        let riff_len = 36u32.saturating_add(data_len);
        let byte_rate = RDPSND_SAMPLE_RATE * u32::from(RDPSND_CHANNELS) * 2;
        let block_align = RDPSND_CHANNELS * 2;

        let mut file = File::create(path)?;
        file.write_all(b"RIFF")?;
        file.write_all(&riff_len.to_le_bytes())?;
        file.write_all(b"WAVEfmt ")?;
        file.write_all(&16u32.to_le_bytes())?;
        file.write_all(&1u16.to_le_bytes())?; // PCM
        file.write_all(&RDPSND_CHANNELS.to_le_bytes())?;
        file.write_all(&RDPSND_SAMPLE_RATE.to_le_bytes())?;
        file.write_all(&byte_rate.to_le_bytes())?;
        file.write_all(&block_align.to_le_bytes())?;
        file.write_all(&RDPSND_BITS_PER_SAMPLE.to_le_bytes())?;
        file.write_all(b"data")?;
        file.write_all(&data_len.to_le_bytes())?;
        file.write_all(&pcm)?;
        file.flush()?;
        Ok(())
    }
}

/// Maximum PCM bytes retained by [`RecordingAudioSink`] (64 MiB).
const MAX_RECORDED_AUDIO_BYTES: usize = 64 * 1024 * 1024;

impl AudioSink for RecordingAudioSink {
    fn on_wave(&self, pcm_s16le: &[u8], _timestamp_ms: u32) {
        let mut buf = self
            .pcm_s16le
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let remaining = MAX_RECORDED_AUDIO_BYTES.saturating_sub(buf.len());
        if remaining > 0 {
            let take = pcm_s16le.len().min(remaining);
            buf.extend_from_slice(&pcm_s16le[..take]);
        }
        self.chunks.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Default)]
enum DefragState {
    #[default]
    Idle,
    Assembling(Vec<u8>),
}

/// Defragmenter for multi-chunk RDP static virtual channel PDUs.
#[derive(Debug, Default)]
pub(crate) struct SvcDefragmenter {
    state: DefragState,
}

impl SvcDefragmenter {
    /// Feed one SVC chunk (`ChannelPduHeader` + payload) and return the
    /// complete reassembled SVC payload once `ChannelControlFlags::FLAG_LAST` arrives.
    ///
    /// Rejects orphan continuation chunks (missing `FLAG_FIRST` while idle).
    pub(crate) fn push(&mut self, svc_data: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut cur = ReadCursor::new(svc_data);
        let hdr = ChannelPduHeader::decode(&mut cur)
            .map_err(|e| Error::Protocol(format!("invalid SVC ChannelPduHeader: {e}")))?;
        let chunk = cur.remaining();
        let is_first = hdr.flags.contains(ChannelControlFlags::FLAG_FIRST);
        let is_last = hdr.flags.contains(ChannelControlFlags::FLAG_LAST);

        if is_first && is_last {
            self.state = DefragState::Idle;
            if chunk.len() > MAX_SVC_PDU_BYTES {
                return Err(Error::Protocol(
                    "reassembled SVC PDU exceeds limit".to_owned(),
                ));
            }
            return Ok(Some(chunk.to_vec()));
        }

        if is_first {
            if chunk.len() > MAX_SVC_PDU_BYTES {
                self.state = DefragState::Idle;
                return Err(Error::Protocol(
                    "reassembled SVC PDU exceeds limit".to_owned(),
                ));
            }
            self.state = DefragState::Assembling(chunk.to_vec());
            return Ok(None);
        }

        let DefragState::Assembling(buf) = &mut self.state else {
            return Err(Error::Protocol(
                "orphan SVC continuation chunk without FLAG_FIRST".to_owned(),
            ));
        };
        if buf.len().saturating_add(chunk.len()) > MAX_SVC_PDU_BYTES {
            self.state = DefragState::Idle;
            return Err(Error::Protocol(
                "reassembled SVC PDU exceeds limit".to_owned(),
            ));
        }
        buf.extend_from_slice(chunk);
        if is_last {
            let DefragState::Assembling(complete) = std::mem::take(&mut self.state) else {
                unreachable!("state checked Assembling above");
            };
            return Ok(Some(complete));
        }
        Ok(None)
    }
}

/// Which endpoint is sending an RDP static virtual channel message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SvcSender {
    /// Server sending `SendDataIndication` from `io_channel`.
    Server { io_channel: u16 },
    /// Client sending `SendDataRequest` from `user_id`.
    Client { user_id: u16 },
}

/// Encode and send `messages` over an RDP static virtual channel (`channel_id`),
/// delegating chunkification and TPKT/X.224/MCS framing to `ironrdp-svc`.
pub(crate) async fn send_svc_messages<W: AsyncWrite + Unpin>(
    writer: &mut W,
    sender: SvcSender,
    channel_id: u16,
    messages: Vec<SvcMessage>,
) -> Result<()> {
    if messages.is_empty() {
        return Ok(());
    }
    let wire = match sender {
        SvcSender::Server { io_channel } => {
            server_encode_svc_messages(messages, channel_id, io_channel)
        }
        SvcSender::Client { user_id } => client_encode_svc_messages(messages, channel_id, user_id),
    }
    .map_err(|e| Error::Protocol(format!("encode SVC messages: {e}")))?;
    writer.write_all(&wire).await?;
    writer.flush().await?;
    Ok(())
}

#[derive(Debug)]
struct PqpnRdpsndServerHandler {
    formats: Vec<AudioFormat>,
    ready: Arc<AtomicBool>,
}

impl RdpsndServerHandler for PqpnRdpsndServerHandler {
    fn get_formats(&self) -> &[AudioFormat] {
        &self.formats
    }

    fn start(&mut self, client_format: &ClientAudioFormatPdu) -> Option<u16> {
        let selected = client_format
            .formats
            .iter()
            .position(|f| f.format == WaveFormat::PCM)
            .and_then(|idx| u16::try_from(idx).ok());
        if selected.is_some() {
            self.ready.store(true, Ordering::Release);
        }
        selected
    }

    fn stop(&mut self) {
        self.ready.store(false, Ordering::Release);
    }
}

/// Server-side `rdpsnd` virtual-channel driver for [`crate::ironrdp_host`].
pub(crate) struct HostAudioChannel {
    channel_id: u16,
    server: RdpsndServer,
    ready: Arc<AtomicBool>,
    defrag: SvcDefragmenter,
}

impl HostAudioChannel {
    pub(crate) fn new(channel_id: u16) -> Self {
        let ready = Arc::new(AtomicBool::new(false));
        let handler = PqpnRdpsndServerHandler {
            formats: vec![pcm_44100_stereo_format()],
            ready: Arc::clone(&ready),
        };
        Self {
            channel_id,
            server: RdpsndServer::new(Box::new(handler)),
            ready,
            defrag: SvcDefragmenter::default(),
        }
    }

    pub(crate) const fn channel_id(&self) -> u16 {
        self.channel_id
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    pub(crate) fn start_messages(&mut self) -> Result<Vec<SvcMessage>> {
        self.server
            .start()
            .map_err(|e| Error::Protocol(format!("rdpsnd server start: {e}")))
    }

    pub(crate) fn process_client_chunk(&mut self, svc_data: &[u8]) -> Result<Vec<SvcMessage>> {
        let Some(payload) = self.defrag.push(svc_data)? else {
            return Ok(Vec::new());
        };
        self.server
            .process(&payload)
            .map_err(|e| Error::Protocol(format!("rdpsnd server process: {e}")))
    }

    pub(crate) fn encode_wave(&mut self, chunk: AudioChunk) -> Result<Vec<SvcMessage>> {
        let msgs = self
            .server
            .wave(chunk.pcm_s16le, chunk.timestamp_ms)
            .map_err(|e| Error::Protocol(format!("rdpsnd server wave: {e}")))?;
        Ok(msgs.into())
    }
}

struct PqpnRdpsndClientHandler {
    formats: Vec<AudioFormat>,
    sink: Arc<dyn AudioSink>,
}

impl std::fmt::Debug for PqpnRdpsndClientHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqpnRdpsndClientHandler")
            .field("formats", &self.formats)
            .finish_non_exhaustive()
    }
}

impl RdpsndClientHandler for PqpnRdpsndClientHandler {
    fn get_flags(&self) -> AudioFormatFlags {
        AudioFormatFlags::ALIVE
    }

    fn get_formats(&self) -> &[AudioFormat] {
        &self.formats
    }

    fn wave(&mut self, _format_no: usize, ts: u32, data: Cow<'_, [u8]>) {
        self.sink.on_wave(&data, ts);
    }

    fn set_volume(&mut self, _volume: VolumePdu) {}

    fn set_pitch(&mut self, _pitch: PitchPdu) {}

    fn close(&mut self) {}
}

/// Client-side `rdpsnd` virtual-channel driver for [`crate::EmbeddedRdpViewer`].
pub(crate) struct ViewerAudioChannel {
    channel_id: u16,
    client: Rdpsnd,
    defrag: SvcDefragmenter,
}

impl ViewerAudioChannel {
    pub(crate) fn new(channel_id: u16, sink: Arc<dyn AudioSink>) -> Self {
        let handler = PqpnRdpsndClientHandler {
            formats: vec![pcm_44100_stereo_format()],
            sink,
        };
        Self {
            channel_id,
            client: Rdpsnd::new(Box::new(handler)),
            defrag: SvcDefragmenter::default(),
        }
    }

    pub(crate) const fn channel_id(&self) -> u16 {
        self.channel_id
    }

    pub(crate) fn process_server_chunk(&mut self, svc_data: &[u8]) -> Result<Vec<SvcMessage>> {
        let Some(payload) = self.defrag.push(svc_data)? else {
            return Ok(Vec::new());
        };
        self.client
            .process(&payload)
            .map_err(|e| Error::Protocol(format!("rdpsnd client process: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use ironrdp_core::encode_vec;

    use super::*;

    #[test]
    fn defragmenter_rejects_orphan_continuation_and_reassembles_valid_sequence() {
        let mut defrag = SvcDefragmenter::default();
        let make_chunk = |flags: ChannelControlFlags, body: &[u8]| {
            let hdr = ChannelPduHeader {
                length: u32::try_from(body.len()).unwrap(),
                flags,
            };
            let mut out = encode_vec(&hdr).unwrap();
            out.extend_from_slice(body);
            out
        };

        // Continuation chunk while idle must fail closed.
        assert!(
            defrag
                .push(&make_chunk(ChannelControlFlags::FLAG_LAST, b"orphan"))
                .is_err()
        );
        assert!(
            defrag
                .push(&make_chunk(ChannelControlFlags::empty(), b"mid"))
                .is_err()
        );

        // Multi-chunk sequence succeeds cleanly.
        assert_eq!(
            defrag
                .push(&make_chunk(ChannelControlFlags::FLAG_FIRST, b"hel"))
                .unwrap(),
            None
        );
        assert_eq!(
            defrag
                .push(&make_chunk(ChannelControlFlags::FLAG_LAST, b"lo"))
                .unwrap(),
            Some(b"hello".to_vec())
        );
    }
}
