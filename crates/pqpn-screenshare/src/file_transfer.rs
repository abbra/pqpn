//! Shared post-quantum file transfer protocol engine (`pqpn-file-transfer/v1`).
//!
//! Used identically across both:
//! - **Scope A (in-session screenshare):** carried over the `PQPN_FILE_TRANSFER`
//!   Dynamic Virtual Channel (`drdynvc`) inside `plain-in-e2e` `IronRDP` (zero
//!   `MS-RDPDR` drive mounting).
//! - **Scope B (standalone peer-to-peer `pqpn send` / `pqpn receive`):** carried
//!   over a length-prefixed nested E2E `pqpn/v1` duplex stream.
//!
//! Security and integrity invariants enforced by construction:
//! - [`ActiveFileTransferPolicy`] makes disabled-channel leakage unrepresentable.
//! - [`SanitizedFileName`] strips/rejects traversal, separators, NUL, and control chars.
//! - [`StagedFileWriter`] verifies directory ownership (not a symlink), stages into
//!   a random `0600` `.part` file created with `create_new`, checks exact byte length
//!   and constant-time OpenSSL SHA-256 digest before atomic non-clobbering commit,
//!   and deletes uncommitted `.part` files automatically on `Drop`.
//! - Windowed credit flow control bounds in-flight memory so large transfers never
//!   starve interactive video/audio or exhaust RAM.

use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ironrdp_core::{Encode, EncodeResult, WriteCursor, ensure_size, impl_as_any};
use ironrdp_dvc::{DvcClientProcessor, DvcEncode, DvcMessage, DvcProcessor, DvcServerProcessor};
use ironrdp_pdu::PduResult;
use pqpn_crypto::kdf::{SHA256_LEN, Sha256Hasher, fill_random};
use pqpn_transport::FileTransferPolicy;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::mpsc;

use crate::error::{Error, Result};

/// Dynamic Virtual Channel name for in-session screenshare file transfers.
pub const FILE_TRANSFER_DVC_NAME: &str = "PQPN_FILE_TRANSFER";

/// Wire protocol version for `pqpn-file-transfer/v1`.
pub const FILE_TRANSFER_PROTO_VERSION: u8 = 1;

/// Default maximum size of a single transferred file (256 MiB).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Default maximum cumulative bytes received in one session (1 GiB).
pub const DEFAULT_MAX_SESSION_BYTES: u64 = 1024 * 1024 * 1024;

/// Default chunk payload size (48 KiB — fits comfortably in a single 64 KiB E2E frame).
pub const DEFAULT_CHUNK_BYTES: usize = 48 * 1024;

/// Minimum negotiable chunk payload size (4 KiB).
pub const MIN_CHUNK_BYTES: usize = 4 * 1024;

/// Maximum negotiable chunk payload size (256 KiB).
pub const MAX_CHUNK_BYTES: usize = 256 * 1024;

/// Default in-flight credit window per transfer (8 chunks ≈ 384 KiB).
pub const DEFAULT_WINDOW_CHUNKS: u16 = 8;

/// Maximum concurrent active transfers per direction.
pub const MAX_CONCURRENT_TRANSFERS: usize = 4;

/// Maximum UTF-8 byte length for a reject/cancel reason string.
const MAX_REASON_BYTES: usize = 512;

/// Maximum length of a single length-prefixed stream frame (`MAX_CHUNK_BYTES` + header).
const MAX_STREAM_FRAME_BYTES: usize = MAX_CHUNK_BYTES + 1024;

/// Maximum in-memory receive buffer size when [`FileTransferDestination::InMemory`] is used (64 MiB).
pub const MAX_IN_MEMORY_FILE_BYTES: u64 = 64 * 1024 * 1024;

// Wire message tags.
const TAG_OFFER: u8 = 0x01;
const TAG_ACCEPT: u8 = 0x02;
const TAG_REJECT: u8 = 0x03;
const TAG_CHUNK: u8 = 0x04;
const TAG_CREDIT: u8 = 0x05;
const TAG_FINISH: u8 = 0x06;
const TAG_COMPLETE: u8 = 0x07;
const TAG_CANCEL: u8 = 0x08;

/// Non-disabled directional file transfer policy.
///
/// Converting from [`FileTransferPolicy`] returns `None` for
/// [`FileTransferPolicy::Disabled`], so callers cannot construct an active file
/// transfer channel or DVC when file transfer is disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveFileTransferPolicy {
    /// Viewer may upload files to the host; host cannot push files to viewer.
    ToHost,
    /// Host may push files to the viewer; viewer cannot upload files to host.
    FromHost,
    /// Both peers may offer and receive files.
    Bidirectional,
}

impl ActiveFileTransferPolicy {
    /// Convert a [`FileTransferPolicy`] into an active policy (`None` if disabled).
    #[must_use]
    pub const fn try_from_policy(policy: FileTransferPolicy) -> Option<Self> {
        match policy {
            FileTransferPolicy::Disabled => None,
            FileTransferPolicy::ToHost => Some(Self::ToHost),
            FileTransferPolicy::FromHost => Some(Self::FromHost),
            FileTransferPolicy::Bidirectional => Some(Self::Bidirectional),
        }
    }

    /// Whether a peer acting in `role` is allowed to send outbound file offers.
    #[must_use]
    pub const fn can_send(self, role: TransferRole) -> bool {
        match (self, role) {
            (Self::Bidirectional, _)
            | (Self::ToHost, TransferRole::Viewer)
            | (Self::FromHost, TransferRole::Host) => true,
            (Self::ToHost, TransferRole::Host | TransferRole::Peer)
            | (Self::FromHost, TransferRole::Viewer | TransferRole::Peer) => false,
        }
    }

    /// Whether a peer acting in `role` is allowed to accept inbound file offers.
    #[must_use]
    pub const fn can_receive(self, role: TransferRole) -> bool {
        match (self, role) {
            (Self::Bidirectional, _)
            | (Self::ToHost, TransferRole::Host)
            | (Self::FromHost, TransferRole::Viewer) => true,
            (Self::ToHost, TransferRole::Viewer | TransferRole::Peer)
            | (Self::FromHost, TransferRole::Host | TransferRole::Peer) => false,
        }
    }
}

/// Endpoint role for directional DLP checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferRole {
    /// Screenshare host side.
    Host,
    /// Screenshare viewer side.
    Viewer,
    /// Symmetric peer in standalone P2P `pqpn send` / `pqpn receive`.
    Peer,
}

/// Resource and flow-control bounds enforced by a [`FileTransferSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferLimits {
    /// Maximum size in bytes of a single file.
    pub max_file_bytes: u64,
    /// Maximum cumulative received bytes across one session.
    pub max_session_bytes: u64,
    /// Maximum concurrent active transfers per direction.
    pub max_concurrent: usize,
    /// Chunk payload size proposed by receiver in `Accept`.
    pub chunk_bytes: usize,
    /// In-flight credit window granted by receiver in `Accept`.
    pub window_chunks: u16,
}

impl Default for TransferLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_session_bytes: DEFAULT_MAX_SESSION_BYTES,
            max_concurrent: MAX_CONCURRENT_TRANSFERS,
            chunk_bytes: DEFAULT_CHUNK_BYTES,
            window_chunks: DEFAULT_WINDOW_CHUNKS,
        }
    }
}

/// Strictly validated single-component file basename (no paths, no traversal,
/// no control chars, `1..=255` UTF-8 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SanitizedFileName(String);

impl SanitizedFileName {
    /// Validate `raw` as a safe single-component file name.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] if `raw` is empty, exceeds 255 UTF-8 bytes,
    /// is `"."` or `".."`, has leading/trailing whitespace, or contains path
    /// separators, `:`, NUL, or ASCII control characters.
    pub fn try_new(raw: impl AsRef<str>) -> Result<Self> {
        let s = raw.as_ref();
        if s.is_empty() || s.len() > 255 {
            return Err(Error::Protocol(
                "file name must be between 1 and 255 UTF-8 bytes".to_owned(),
            ));
        }
        if s == "."
            || s == ".."
            || s.trim() != s
            || s.ends_with('.')
            || (s
                .get(..11)
                .is_some_and(|p| p.eq_ignore_ascii_case(".pqpn-xfer-"))
                && Path::new(s)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("part")))
        {
            return Err(Error::Protocol(format!("unsafe file name `{s}`")));
        }
        if s.chars().any(is_forbidden_filename_char) {
            return Err(Error::Protocol(format!(
                "file name `{s}` contains forbidden characters"
            )));
        }
        if is_windows_reserved_stem(s) {
            return Err(Error::Protocol(format!(
                "file name `{s}` uses a reserved device name"
            )));
        }
        Ok(Self(s.to_owned()))
    }

    /// Extract and validate the final basename component of `path`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] if `path` has no valid UTF-8 basename.
    pub fn from_path(path: &Path) -> Result<Self> {
        let name = path.file_name().and_then(|os| os.to_str()).ok_or_else(|| {
            Error::Protocol(format!(
                "path `{}` has no valid UTF-8 file name",
                path.display()
            ))
        })?;
        Self::try_new(name)
    }

    /// Borrow the validated file name as `&str`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for SanitizedFileName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SanitizedFileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for SanitizedFileName {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::try_new(s)
    }
}

fn is_forbidden_filename_char(c: char) -> bool {
    matches!(
        c,
        '/' | '\\'
            | '\0'
            | ':'
            | '<'
            | '>'
            | '"'
            | '|'
            | '?'
            | '*'
            | '\u{200B}'..='\u{200F}'
            | '\u{061C}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    ) || c.is_control()
}

fn is_windows_reserved_stem(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Wire frame for `pqpn-file-transfer/v1`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransferFrame {
    /// Sender offers a file with sanitized basename and exact byte size.
    Offer {
        /// Unique transfer identifier chosen by the sender.
        transfer_id: u32,
        /// Exact byte length of the offered file.
        size_bytes: u64,
        /// Sanitized basename.
        name: SanitizedFileName,
    },
    /// Receiver approves the offer and negotiates chunk size and initial credits.
    Accept {
        /// Transfer identifier being accepted.
        transfer_id: u32,
        /// Maximum payload bytes per `Chunk` frame.
        chunk_bytes: u32,
        /// Initial in-flight chunk credits granted to sender.
        window_chunks: u16,
    },
    /// Receiver declines an offer before any chunks are sent.
    Reject {
        /// Transfer identifier being declined.
        transfer_id: u32,
        /// Short human-readable rejection reason.
        reason: String,
    },
    /// Ordered data chunk (`seq` increments `0, 1, 2, ...`).
    Chunk {
        /// Transfer identifier.
        transfer_id: u32,
        /// Zero-based sequence number.
        seq: u32,
        /// Raw chunk bytes (`1..=chunk_bytes`).
        data: Vec<u8>,
    },
    /// Receiver grants additional flow-control chunk credits.
    Credit {
        /// Transfer identifier.
        transfer_id: u32,
        /// Number of additional chunks sender may transmit.
        granted_chunks: u16,
    },
    /// Sender announces EOF along with the SHA-256 digest of all transmitted bytes.
    Finish {
        /// Transfer identifier.
        transfer_id: u32,
        /// SHA-256 digest over the complete file contents.
        sha256: [u8; SHA256_LEN],
    },
    /// Receiver confirms SHA-256 verification and atomic commit succeeded.
    Complete {
        /// Transfer identifier.
        transfer_id: u32,
    },
    /// Either side aborts an in-flight transfer; receiver removes partial state.
    Cancel {
        /// Transfer identifier.
        transfer_id: u32,
        /// Short cancellation reason.
        reason: String,
    },
}

impl TransferFrame {
    /// Return the `transfer_id` carried by this frame.
    #[must_use]
    pub const fn transfer_id(&self) -> u32 {
        match self {
            Self::Offer { transfer_id, .. }
            | Self::Accept { transfer_id, .. }
            | Self::Reject { transfer_id, .. }
            | Self::Chunk { transfer_id, .. }
            | Self::Credit { transfer_id, .. }
            | Self::Finish { transfer_id, .. }
            | Self::Complete { transfer_id }
            | Self::Cancel { transfer_id, .. } => *transfer_id,
        }
    }

    /// Encode this frame into its compact big-endian binary representation.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.push(FILE_TRANSFER_PROTO_VERSION);
        match self {
            Self::Offer {
                transfer_id,
                size_bytes,
                name,
            } => {
                out.push(TAG_OFFER);
                out.extend_from_slice(&transfer_id.to_be_bytes());
                out.extend_from_slice(&size_bytes.to_be_bytes());
                let name_bytes = name.as_str().as_bytes();
                let name_len = u16::try_from(name_bytes.len()).unwrap_or(255);
                out.extend_from_slice(&name_len.to_be_bytes());
                out.extend_from_slice(&name_bytes[..usize::from(name_len)]);
            }
            Self::Accept {
                transfer_id,
                chunk_bytes,
                window_chunks,
            } => {
                out.push(TAG_ACCEPT);
                out.extend_from_slice(&transfer_id.to_be_bytes());
                out.extend_from_slice(&chunk_bytes.to_be_bytes());
                out.extend_from_slice(&window_chunks.to_be_bytes());
            }
            Self::Reject {
                transfer_id,
                reason,
            } => {
                out.push(TAG_REJECT);
                out.extend_from_slice(&transfer_id.to_be_bytes());
                encode_bounded_str(&mut out, reason, MAX_REASON_BYTES);
            }
            Self::Chunk {
                transfer_id,
                seq,
                data,
            } => {
                out.reserve(10 + data.len());
                out.push(TAG_CHUNK);
                out.extend_from_slice(&transfer_id.to_be_bytes());
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(data);
            }
            Self::Credit {
                transfer_id,
                granted_chunks,
            } => {
                out.push(TAG_CREDIT);
                out.extend_from_slice(&transfer_id.to_be_bytes());
                out.extend_from_slice(&granted_chunks.to_be_bytes());
            }
            Self::Finish {
                transfer_id,
                sha256,
            } => {
                out.push(TAG_FINISH);
                out.extend_from_slice(&transfer_id.to_be_bytes());
                out.extend_from_slice(sha256);
            }
            Self::Complete { transfer_id } => {
                out.push(TAG_COMPLETE);
                out.extend_from_slice(&transfer_id.to_be_bytes());
            }
            Self::Cancel {
                transfer_id,
                reason,
            } => {
                out.push(TAG_CANCEL);
                out.extend_from_slice(&transfer_id.to_be_bytes());
                encode_bounded_str(&mut out, reason, MAX_REASON_BYTES);
            }
        }
        out
    }

    /// Decode one binary frame, validating version, lengths, and file name.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] if the frame is truncated, oversized, has
    /// an unsupported version/tag, or contains invalid UTF-8 / unsafe file name.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 6 {
            return Err(Error::Protocol(
                "truncated file transfer frame header".to_owned(),
            ));
        }
        let version = bytes[0];
        if version != FILE_TRANSFER_PROTO_VERSION {
            return Err(Error::Protocol(format!(
                "unsupported file transfer protocol version {version}"
            )));
        }
        let tag = bytes[1];
        let transfer_id = u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
        if transfer_id == 0 {
            return Err(Error::Protocol(
                "file transfer_id must be non-zero".to_owned(),
            ));
        }
        let body = &bytes[6..];
        match tag {
            TAG_OFFER => decode_offer_body(transfer_id, body),
            TAG_ACCEPT => decode_accept_body(transfer_id, body),
            TAG_REJECT => Ok(Self::Reject {
                transfer_id,
                reason: decode_bounded_str(body, MAX_REASON_BYTES)?,
            }),
            TAG_CHUNK => {
                if body.len() <= 4 || body.len() - 4 > MAX_CHUNK_BYTES {
                    return Err(Error::Protocol("invalid Chunk frame length".to_owned()));
                }
                let seq = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                Ok(Self::Chunk {
                    transfer_id,
                    seq,
                    data: body[4..].to_vec(),
                })
            }
            TAG_CREDIT => {
                if body.len() != 2 {
                    return Err(Error::Protocol("invalid Credit frame length".to_owned()));
                }
                let granted_chunks = u16::from_be_bytes([body[0], body[1]]);
                if granted_chunks == 0 {
                    return Err(Error::Protocol("zero Credit grant".to_owned()));
                }
                Ok(Self::Credit {
                    transfer_id,
                    granted_chunks,
                })
            }
            TAG_FINISH => {
                if body.len() != SHA256_LEN {
                    return Err(Error::Protocol("invalid Finish digest length".to_owned()));
                }
                let mut sha256 = [0u8; SHA256_LEN];
                sha256.copy_from_slice(body);
                Ok(Self::Finish {
                    transfer_id,
                    sha256,
                })
            }
            TAG_COMPLETE => {
                if !body.is_empty() {
                    return Err(Error::Protocol("unexpected Complete payload".to_owned()));
                }
                Ok(Self::Complete { transfer_id })
            }
            TAG_CANCEL => Ok(Self::Cancel {
                transfer_id,
                reason: decode_bounded_str(body, MAX_REASON_BYTES)?,
            }),
            other => Err(Error::Protocol(format!(
                "unknown file transfer frame tag {other:#04x}"
            ))),
        }
    }
}

fn decode_offer_body(transfer_id: u32, body: &[u8]) -> Result<TransferFrame> {
    if body.len() < 10 {
        return Err(Error::Protocol("truncated Offer frame".to_owned()));
    }
    let size_bytes = u64::from_be_bytes(body[..8].try_into().unwrap_or([0; 8]));
    let name_len = usize::from(u16::from_be_bytes([body[8], body[9]]));
    if body.len() != 10 + name_len {
        return Err(Error::Protocol("Offer frame length mismatch".to_owned()));
    }
    let name_str = std::str::from_utf8(&body[10..])
        .map_err(|_| Error::Protocol("non-UTF-8 Offer file name".to_owned()))?;
    let name = SanitizedFileName::try_new(name_str)?;
    Ok(TransferFrame::Offer {
        transfer_id,
        size_bytes,
        name,
    })
}

fn decode_accept_body(transfer_id: u32, body: &[u8]) -> Result<TransferFrame> {
    if body.len() != 6 {
        return Err(Error::Protocol("invalid Accept frame length".to_owned()));
    }
    let chunk_bytes = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    let window_chunks = u16::from_be_bytes([body[4], body[5]]);
    if window_chunks == 0
        || (chunk_bytes as usize) < MIN_CHUNK_BYTES
        || (chunk_bytes as usize) > MAX_CHUNK_BYTES
    {
        return Err(Error::Protocol(format!(
            "out-of-range Accept parameters (chunk={chunk_bytes}, window={window_chunks})"
        )));
    }
    Ok(TransferFrame::Accept {
        transfer_id,
        chunk_bytes,
        window_chunks,
    })
}

fn encode_bounded_str(out: &mut Vec<u8>, s: &str, max_bytes: usize) {
    let mut end = s.len().min(max_bytes);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let slice = &s.as_bytes()[..end];
    let len = u16::try_from(slice.len()).unwrap_or(0);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&slice[..usize::from(len)]);
}

fn decode_bounded_str(body: &[u8], max_bytes: usize) -> Result<String> {
    if body.len() < 2 {
        return Err(Error::Protocol("truncated string payload".to_owned()));
    }
    let len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    if len > max_bytes || body.len() != 2 + len {
        return Err(Error::Protocol("invalid string payload length".to_owned()));
    }
    let s = std::str::from_utf8(&body[2..])
        .map_err(|_| Error::Protocol("non-UTF-8 string payload".to_owned()))?;
    Ok(s.to_owned())
}

/// Write one length-prefixed [`TransferFrame`] to an async stream (used by Scope B).
///
/// # Errors
///
/// Returns [`Error::Protocol`] if the encoded frame exceeds the hard wire limit
/// or [`Error::Io`] on write failure.
pub async fn write_stream_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &TransferFrame,
) -> Result<()> {
    let encoded = frame.encode();
    if encoded.len() > MAX_STREAM_FRAME_BYTES {
        return Err(Error::Protocol(format!(
            "file transfer frame too large ({} bytes)",
            encoded.len()
        )));
    }
    let len = u32::try_from(encoded.len())
        .map_err(|_| Error::Protocol("file transfer frame length overflow".to_owned()))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

/// Read one length-prefixed [`TransferFrame`] from an async stream (`Ok(None)` on clean EOF).
///
/// # Errors
///
/// Returns [`Error::Protocol`] on truncated/oversized/invalid frames or [`Error::Io`] on I/O error.
pub async fn read_stream_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<TransferFrame>> {
    let mut len_buf = [0u8; 4];
    let mut got = 0usize;
    while got < 4 {
        let n = reader.read(&mut len_buf[got..]).await?;
        if n == 0 {
            if got == 0 {
                return Ok(None);
            }
            return Err(Error::Protocol(
                "unexpected EOF reading file transfer frame length".to_owned(),
            ));
        }
        got += n;
    }
    let len = usize::try_from(u32::from_be_bytes(len_buf))
        .map_err(|_| Error::Protocol("frame length overflow".to_owned()))?;
    if len == 0 || len > MAX_STREAM_FRAME_BYTES {
        return Err(Error::Protocol(format!(
            "invalid file transfer stream frame length {len}"
        )));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(Some(TransferFrame::decode(&buf)?))
}

// ── Safe Symlink-Resistant Staging Writer ───────────────────────────────────

/// Constant-time comparison for 32-byte SHA-256 digests.
fn ct_eq_32(a: &[u8; SHA256_LEN], b: &[u8; SHA256_LEN]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Split `name` into `(stem, suffix_with_dot)` for non-clobbering conflict
/// numbering (`report.pdf` -> `("report", ".pdf")`, `README` -> `("README", "")`).
fn split_stem_ext(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(idx) if idx > 0 => (&name[..idx], &name[idx..]),
        _ => (name, ""),
    }
}

/// Symlink-safe, SHA-256-verifying staging writer for incoming files.
///
/// Writes into a random `0600` `.pqpn-xfer-*.part` file inside a verified
/// non-symlink directory, verifies exact byte count and SHA-256 digest before
/// committing atomically without clobbering existing files, and automatically
/// deletes the `.part` file on `Drop` if never committed.
pub struct StagedFileWriter {
    dir: PathBuf,
    target_name: SanitizedFileName,
    temp_path: PathBuf,
    file: Option<File>,
    hasher: Option<Sha256Hasher>,
    expected_size: u64,
    written: u64,
    committed: bool,
}

impl fmt::Debug for StagedFileWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StagedFileWriter")
            .field("dir", &self.dir)
            .field("target_name", &self.target_name)
            .field("written", &self.written)
            .field("expected_size", &self.expected_size)
            .field("committed", &self.committed)
            .finish_non_exhaustive()
    }
}

impl StagedFileWriter {
    /// Prepare a fresh staged `.part` file inside `dir` for `target_name`.
    ///
    /// # Errors
    ///
    /// Returns an error if `dir` is a symlink or cannot be created, or if
    /// creating the `0600` staging file fails.
    pub fn create(dir: &Path, target_name: SanitizedFileName, expected_size: u64) -> Result<Self> {
        ensure_safe_dir(dir)?;
        let mut rnd = [0u8; 8];
        fill_random(&mut rnd)?;
        let mut hex = String::with_capacity(16);
        for b in rnd {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let temp_path = dir.join(format!(".pqpn-xfer-{hex}.part"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let file = opts.open(&temp_path)?;
        let hasher = Some(Sha256Hasher::new()?);
        Ok(Self {
            dir: dir.to_path_buf(),
            target_name,
            temp_path,
            file: Some(file),
            hasher,
            expected_size,
            written: 0,
            committed: false,
        })
    }

    /// Append one verified chunk to the staging file and update the SHA-256 hash.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] if the chunk would exceed `expected_size`,
    /// or [`Error::Io`] / [`Error::Crypto`] on write or hash failure.
    pub fn write_chunk(&mut self, data: &[u8]) -> Result<()> {
        let next = self
            .written
            .checked_add(data.len() as u64)
            .ok_or_else(|| Error::Protocol("file size overflow".to_owned()))?;
        if next > self.expected_size {
            return Err(Error::Protocol(format!(
                "received bytes ({next}) exceed offered size ({})",
                self.expected_size
            )));
        }
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| Error::Protocol("staged file already closed".to_owned()))?;
        let hasher = self
            .hasher
            .as_mut()
            .ok_or_else(|| Error::Protocol("staged file hasher already finished".to_owned()))?;
        file.write_all(data)?;
        hasher.update(data)?;
        self.written = next;
        Ok(())
    }

    /// Return the number of bytes written so far.
    #[must_use]
    pub const fn written(&self) -> u64 {
        self.written
    }

    /// Flush, verify exact length and SHA-256 digest, and atomically commit
    /// into the destination directory without clobbering existing files.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] on length/SHA-256 mismatch or destination
    /// slot exhaustion; the `.part` file is automatically unlinked on failure.
    pub fn commit(mut self, expected_sha256: &[u8; SHA256_LEN]) -> Result<PathBuf> {
        if self.written != self.expected_size {
            return Err(Error::Protocol(format!(
                "incomplete file transfer: got {} of {} bytes",
                self.written, self.expected_size
            )));
        }
        if let Some(mut file) = self.file.take() {
            file.flush()?;
            file.sync_all()?;
        }
        let hasher = self
            .hasher
            .take()
            .ok_or_else(|| Error::Protocol("staged file hasher already finished".to_owned()))?;
        let actual = hasher.finish()?;
        if !ct_eq_32(&actual, expected_sha256) {
            return Err(Error::Protocol(
                "file SHA-256 verification failed; discarding corrupted transfer".to_owned(),
            ));
        }

        ensure_safe_dir(&self.dir)?;
        let final_path =
            commit_without_clobber(&self.dir, self.target_name.as_str(), &self.temp_path)?;
        self.committed = true;
        Ok(final_path)
    }
}

impl Drop for StagedFileWriter {
    fn drop(&mut self) {
        drop(self.file.take());
        if !self.committed {
            let _ = fs::remove_file(&self.temp_path);
        }
    }
}

fn ensure_safe_dir(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(Error::Protocol(format!(
                    "transfer directory `{}` must be a real directory (not a symlink)",
                    dir.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
                let mode = meta.permissions().mode();
                // Always reject world-writable directories; allow group-writable
                // only for standard User Private Groups (`uid == gid`, umask 0002).
                if mode & 0o002 != 0 || (mode & 0o020 != 0 && meta.uid() != meta.gid()) {
                    return Err(Error::Protocol(format!(
                        "transfer directory `{}` must not be world- or shared-group-writable (mode {:04o})",
                        dir.display(),
                        mode & 0o7777
                    )));
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            builder.create(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        }
        Err(e) => Err(Error::Io(e)),
    }
}

fn truncate_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn format_numbered_candidate(name: &str, attempt: u32) -> String {
    if attempt == 0 {
        return name.to_owned();
    }
    let (stem, ext) = split_stem_ext(name);
    let suffix = format!(" ({attempt}){ext}");
    let max_stem = 255usize.saturating_sub(suffix.len());
    let truncated = truncate_utf8_prefix(stem, max_stem);
    format!("{truncated}{suffix}")
}

fn commit_without_clobber(dir: &Path, name: &str, temp_path: &Path) -> Result<PathBuf> {
    for attempt in 0u32..1000 {
        let candidate_name = format_numbered_candidate(name, attempt);
        let dest = dir.join(&candidate_name);
        match fs::hard_link(temp_path, &dest) {
            Ok(()) => {
                let _ = fs::remove_file(temp_path);
                return Ok(dest);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied
                ) =>
            {
                // Fallback for filesystems without hard links (e.g. FAT/exFAT/SAF):
                // only rename when destination is confirmed NotFound.
                match fs::symlink_metadata(&dest) {
                    Ok(_) => {}
                    Err(me) if me.kind() == std::io::ErrorKind::NotFound => {
                        fs::rename(temp_path, &dest)?;
                        return Ok(dest);
                    }
                    Err(me) => return Err(Error::Io(me)),
                }
            }
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Err(Error::Protocol(format!(
        "too many conflicting files named `{name}` in `{}`",
        dir.display()
    )))
}

// ── Shared Async File Transfer Session Engine (Scope A + Scope B) ───────────

/// Source payload for an outbound file transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileTransferSource {
    /// Stream directly from a local filesystem path in constant memory.
    Path(PathBuf),
    /// Stream from an in-memory buffer (e.g. Android SAF / browser / tests).
    Bytes(Vec<u8>),
}

/// Destination for an accepted inbound file transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileTransferDestination {
    /// Commit safely into a staging directory via [`StagedFileWriter`].
    Directory(PathBuf),
    /// Collect verified bytes in RAM (bounded by [`MAX_IN_MEMORY_FILE_BYTES`]).
    InMemory,
}

/// Control commands submitted to a running [`FileTransferSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileTransferCommand {
    /// Offer and stream a file to the remote peer.
    SendFile {
        /// Caller-assigned unique transfer ID (must be non-zero).
        transfer_id: u32,
        /// Sanitized file name presented to the remote peer.
        name: SanitizedFileName,
        /// File data source.
        source: FileTransferSource,
    },
    /// Accept a previously announced inbound offer.
    Accept {
        /// Transfer ID from [`FileTransferEvent::IncomingOffer`].
        transfer_id: u32,
        /// Where to store the verified file.
        destination: FileTransferDestination,
    },
    /// Reject a previously announced inbound offer.
    Reject {
        /// Transfer ID to reject.
        transfer_id: u32,
        /// Reason reported to the sender.
        reason: String,
    },
    /// Cancel an active inbound or outbound transfer.
    Cancel {
        /// Transfer ID to cancel.
        transfer_id: u32,
        /// Reason reported to the remote peer.
        reason: String,
    },
}

/// High-level lifecycle events emitted by a [`FileTransferSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileTransferEvent {
    /// Remote peer offered a file; respond with `Accept` or `Reject`.
    IncomingOffer {
        /// Sender's transfer ID.
        transfer_id: u32,
        /// Validated basename.
        name: SanitizedFileName,
        /// Offered byte size.
        size_bytes: u64,
    },
    /// Progress update for an inbound or outbound transfer.
    Progress {
        /// Transfer ID.
        transfer_id: u32,
        /// `true` for outbound upload, `false` for inbound download.
        outbound: bool,
        /// Bytes transferred so far.
        transferred_bytes: u64,
        /// Total expected bytes.
        total_bytes: u64,
    },
    /// Transfer finished and passed SHA-256 verification.
    Completed {
        /// Transfer ID.
        transfer_id: u32,
        /// `true` for outbound upload confirmed by peer, `false` for inbound commit.
        outbound: bool,
        /// File basename.
        name: SanitizedFileName,
        /// Verified total byte count.
        size_bytes: u64,
        /// Verified SHA-256 digest.
        sha256: [u8; SHA256_LEN],
        /// Final path on disk (for inbound [`FileTransferDestination::Directory`]).
        saved_path: Option<PathBuf>,
        /// Verified raw bytes (for inbound [`FileTransferDestination::InMemory`]).
        bytes: Option<Vec<u8>>,
    },
    /// Transfer was declined, cancelled, or failed verification/policy.
    Failed {
        /// Transfer ID.
        transfer_id: u32,
        /// `true` for outbound, `false` for inbound.
        outbound: bool,
        /// Human-readable error/rejection/cancel reason.
        reason: String,
    },
}

enum OutboundReader {
    File(File),
    Memory { data: Vec<u8>, pos: usize },
}

impl OutboundReader {
    fn open(source: FileTransferSource) -> Result<(Self, u64)> {
        match source {
            FileTransferSource::Path(path) => {
                // Reject symlinks and non-regular files before opening, then
                // verify `fstat` on the opened descriptor so size matches the FD.
                let link_meta = fs::symlink_metadata(&path)?;
                if link_meta.file_type().is_symlink() || !link_meta.is_file() {
                    return Err(Error::Protocol(format!(
                        "`{}` must be a regular file (not a symlink or special file)",
                        path.display()
                    )));
                }
                let file = File::open(&path)?;
                let fd_meta = file.metadata()?;
                if !fd_meta.is_file() {
                    return Err(Error::Protocol(format!(
                        "`{}` is not a regular file",
                        path.display()
                    )));
                }
                let size = fd_meta.len();
                Ok((Self::File(file), size))
            }
            FileTransferSource::Bytes(data) => {
                let size = data.len() as u64;
                Ok((Self::Memory { data, pos: 0 }, size))
            }
        }
    }

    fn read_chunk(&mut self, max_len: usize) -> Result<Vec<u8>> {
        match self {
            Self::File(file) => {
                let mut buf = vec![0u8; max_len];
                let n = file.read(&mut buf)?;
                buf.truncate(n);
                Ok(buf)
            }
            Self::Memory { data, pos } => {
                if *pos >= data.len() {
                    return Ok(Vec::new());
                }
                let end = (*pos + max_len).min(data.len());
                let slice = data[*pos..end].to_vec();
                *pos = end;
                Ok(slice)
            }
        }
    }
}

/// Typestate phase of an outbound file transfer (`AwaitingAccept` -> `Streaming` -> `AwaitingComplete`).
///
/// Prevents premature `Complete` before `Finish`, duplicate `Accept`, or
/// unsolicited `Credit` before `Accept`.
enum OutboundPhase {
    AwaitingAccept {
        reader: OutboundReader,
        hasher: Sha256Hasher,
    },
    Streaming {
        reader: OutboundReader,
        hasher: Sha256Hasher,
        sent_bytes: u64,
        next_seq: u32,
        chunk_bytes: usize,
        credits: u32,
    },
    AwaitingComplete {
        sha256: [u8; SHA256_LEN],
    },
}

struct OutboundState {
    name: SanitizedFileName,
    size_bytes: u64,
    phase: OutboundPhase,
}

impl OutboundState {
    const fn has_ready_work(&self) -> bool {
        match self.phase {
            OutboundPhase::Streaming {
                sent_bytes,
                credits,
                ..
            } => sent_bytes >= self.size_bytes || credits > 0,
            OutboundPhase::AwaitingAccept { .. } | OutboundPhase::AwaitingComplete { .. } => false,
        }
    }
}

enum InboundSink {
    Staged(StagedFileWriter),
    Memory {
        buf: Vec<u8>,
        hasher: Sha256Hasher,
        expected_size: u64,
    },
}

impl InboundSink {
    fn create(
        dest: FileTransferDestination,
        name: SanitizedFileName,
        size_bytes: u64,
    ) -> Result<Self> {
        match dest {
            FileTransferDestination::Directory(dir) => Ok(Self::Staged(StagedFileWriter::create(
                &dir, name, size_bytes,
            )?)),
            FileTransferDestination::InMemory => {
                if size_bytes > MAX_IN_MEMORY_FILE_BYTES {
                    return Err(Error::Protocol(format!(
                        "file size ({size_bytes} bytes) exceeds in-memory limit ({MAX_IN_MEMORY_FILE_BYTES} bytes)"
                    )));
                }
                let cap = usize::try_from(size_bytes)
                    .unwrap_or(0)
                    .min(DEFAULT_CHUNK_BYTES);
                Ok(Self::Memory {
                    buf: Vec::with_capacity(cap),
                    hasher: Sha256Hasher::new()?,
                    expected_size: size_bytes,
                })
            }
        }
    }

    fn write_chunk(&mut self, data: &[u8]) -> Result<u64> {
        match self {
            Self::Staged(w) => {
                w.write_chunk(data)?;
                Ok(w.written())
            }
            Self::Memory {
                buf,
                hasher,
                expected_size,
            } => {
                let next = (buf.len() as u64)
                    .checked_add(data.len() as u64)
                    .ok_or_else(|| Error::Protocol("file size overflow".to_owned()))?;
                if next > *expected_size {
                    return Err(Error::Protocol(
                        "received bytes exceed offered size".to_owned(),
                    ));
                }
                buf.extend_from_slice(data);
                hasher.update(data)?;
                Ok(next)
            }
        }
    }

    fn commit(
        self,
        expected_sha256: &[u8; SHA256_LEN],
    ) -> Result<(Option<PathBuf>, Option<Vec<u8>>)> {
        match self {
            Self::Staged(w) => Ok((Some(w.commit(expected_sha256)?), None)),
            Self::Memory {
                buf,
                hasher,
                expected_size,
            } => {
                if (buf.len() as u64) != expected_size {
                    return Err(Error::Protocol(format!(
                        "incomplete file transfer: got {} of {expected_size} bytes",
                        buf.len()
                    )));
                }
                let actual = hasher.finish()?;
                if !ct_eq_32(&actual, expected_sha256) {
                    return Err(Error::Protocol(
                        "file SHA-256 verification failed".to_owned(),
                    ));
                }
                Ok((None, Some(buf)))
            }
        }
    }
}

struct PendingInboundOffer {
    name: SanitizedFileName,
    size_bytes: u64,
}

struct ActiveInbound {
    name: SanitizedFileName,
    size_bytes: u64,
    chunk_bytes: usize,
    next_seq: u32,
    received_bytes: u64,
    chunks_since_credit: u16,
    window_chunks: u16,
    sink: InboundSink,
}

/// Core policy-enforcing file transfer state machine shared by Scope A (DVC)
/// and Scope B (standalone E2E streams).
pub struct FileTransferSession {
    role: TransferRole,
    policy: ActiveFileTransferPolicy,
    limits: TransferLimits,
    wire_tx: mpsc::Sender<TransferFrame>,
    event_tx: mpsc::Sender<FileTransferEvent>,
    outbound: HashMap<u32, OutboundState>,
    pending_inbound: HashMap<u32, PendingInboundOffer>,
    active_inbound: HashMap<u32, ActiveInbound>,
    session_received_bytes: u64,
}

async fn open_outbound_source(source: FileTransferSource) -> Result<(OutboundReader, u64)> {
    match source {
        FileTransferSource::Path(_) => {
            tokio::task::spawn_blocking(move || OutboundReader::open(source))
                .await
                .unwrap_or_else(|e| Err(Error::Protocol(format!("file open worker failed: {e}"))))
        }
        FileTransferSource::Bytes(_) => OutboundReader::open(source),
    }
}

impl FileTransferSession {
    /// Construct a new session enforcing `policy` for `role` under `limits`.
    #[must_use]
    pub fn new(
        role: TransferRole,
        policy: ActiveFileTransferPolicy,
        limits: TransferLimits,
        wire_tx: mpsc::Sender<TransferFrame>,
        event_tx: mpsc::Sender<FileTransferEvent>,
    ) -> Self {
        Self {
            role,
            policy,
            limits,
            wire_tx,
            event_tx,
            outbound: HashMap::new(),
            pending_inbound: HashMap::new(),
            active_inbound: HashMap::new(),
            session_received_bytes: 0,
        }
    }

    /// Drive commands, inbound wire frames, and outbound chunks concurrently
    /// without blocking on full outbound queues.
    pub async fn run(
        mut self,
        mut cmd_rx: mpsc::Receiver<FileTransferCommand>,
        mut wire_rx: mpsc::Receiver<TransferFrame>,
    ) {
        enum SessionStep {
            Cmd(Option<FileTransferCommand>),
            Wire(Option<TransferFrame>),
            OutboundPermit(Option<mpsc::OwnedPermit<TransferFrame>>),
        }
        loop {
            let ready_id = self.next_ready_outbound_id();
            let wire_tx_clone = self.wire_tx.clone();
            let step = tokio::select! {
                biased;
                cmd = cmd_rx.recv() => SessionStep::Cmd(cmd),
                frame = wire_rx.recv() => SessionStep::Wire(frame),
                permit = wire_tx_clone.reserve_owned(), if ready_id.is_some() => {
                    SessionStep::OutboundPermit(permit.ok())
                }
            };
            match step {
                SessionStep::Cmd(Some(cmd)) => self.handle_command(cmd).await,
                SessionStep::Wire(Some(frame)) => self.handle_frame(frame).await,
                SessionStep::OutboundPermit(Some(permit)) => {
                    if let Some(tid) = ready_id {
                        self.send_one_outbound_step(tid, permit).await;
                    }
                }
                SessionStep::Cmd(None)
                | SessionStep::Wire(None)
                | SessionStep::OutboundPermit(None) => break,
            }
        }
    }

    fn next_ready_outbound_id(&self) -> Option<u32> {
        self.outbound
            .iter()
            .filter(|(_, st)| st.has_ready_work())
            .map(|(&id, _)| id)
            .min()
    }

    fn emit_progress(&self, ev: FileTransferEvent) {
        let _ = self.event_tx.try_send(ev);
    }

    async fn emit(&self, ev: FileTransferEvent) {
        let _ = self.event_tx.send(ev).await;
    }

    async fn send_wire(&self, frame: TransferFrame) {
        let _ = self.wire_tx.send(frame).await;
    }

    async fn handle_command(&mut self, cmd: FileTransferCommand) {
        match cmd {
            FileTransferCommand::SendFile {
                transfer_id,
                name,
                source,
            } => self.cmd_send_file(transfer_id, name, source).await,
            FileTransferCommand::Accept {
                transfer_id,
                destination,
            } => self.cmd_accept(transfer_id, destination).await,
            FileTransferCommand::Reject {
                transfer_id,
                reason,
            } => {
                if self.pending_inbound.remove(&transfer_id).is_some() {
                    self.send_wire(TransferFrame::Reject {
                        transfer_id,
                        reason,
                    })
                    .await;
                }
            }
            FileTransferCommand::Cancel {
                transfer_id,
                reason,
            } => self.cmd_cancel(transfer_id, reason).await,
        }
    }

    async fn cmd_send_file(
        &mut self,
        transfer_id: u32,
        name: SanitizedFileName,
        source: FileTransferSource,
    ) {
        if transfer_id == 0 {
            self.emit(FileTransferEvent::Failed {
                transfer_id,
                outbound: true,
                reason: "transfer_id must be non-zero".to_owned(),
            })
            .await;
            return;
        }
        if !self.policy.can_send(self.role) {
            self.emit(FileTransferEvent::Failed {
                transfer_id,
                outbound: true,
                reason: "outbound file transfer blocked by session policy".to_owned(),
            })
            .await;
            return;
        }
        if self.outbound.len() >= self.limits.max_concurrent
            || self.outbound.contains_key(&transfer_id)
        {
            self.emit(FileTransferEvent::Failed {
                transfer_id,
                outbound: true,
                reason: "too many concurrent transfers or duplicate transfer_id".to_owned(),
            })
            .await;
            return;
        }
        let (reader, size_bytes) = match open_outbound_source(source).await {
            Ok(pair) => pair,
            Err(e) => {
                self.emit(FileTransferEvent::Failed {
                    transfer_id,
                    outbound: true,
                    reason: e.to_string(),
                })
                .await;
                return;
            }
        };
        if size_bytes > self.limits.max_file_bytes {
            self.emit(FileTransferEvent::Failed {
                transfer_id,
                outbound: true,
                reason: format!(
                    "file size ({size_bytes} bytes) exceeds limit ({} bytes)",
                    self.limits.max_file_bytes
                ),
            })
            .await;
            return;
        }
        let hasher = match Sha256Hasher::new() {
            Ok(h) => h,
            Err(e) => {
                self.emit(FileTransferEvent::Failed {
                    transfer_id,
                    outbound: true,
                    reason: e.to_string(),
                })
                .await;
                return;
            }
        };
        self.outbound.insert(
            transfer_id,
            OutboundState {
                name: name.clone(),
                size_bytes,
                phase: OutboundPhase::AwaitingAccept { reader, hasher },
            },
        );
        self.send_wire(TransferFrame::Offer {
            transfer_id,
            size_bytes,
            name,
        })
        .await;
    }

    async fn cmd_accept(&mut self, transfer_id: u32, destination: FileTransferDestination) {
        let Some(offer) = self.pending_inbound.remove(&transfer_id) else {
            return;
        };
        let offer_name = offer.name.clone();
        let offer_size = offer.size_bytes;
        let sink_res = match destination {
            FileTransferDestination::Directory(_) => tokio::task::spawn_blocking(move || {
                InboundSink::create(destination, offer_name, offer_size)
            })
            .await
            .unwrap_or_else(|e| Err(Error::Protocol(format!("staging worker failed: {e}")))),
            FileTransferDestination::InMemory => {
                InboundSink::create(destination, offer_name, offer_size)
            }
        };
        let sink = match sink_res {
            Ok(s) => s,
            Err(e) => {
                let reason = e.to_string();
                self.send_wire(TransferFrame::Reject {
                    transfer_id,
                    reason: reason.clone(),
                })
                .await;
                self.emit(FileTransferEvent::Failed {
                    transfer_id,
                    outbound: false,
                    reason,
                })
                .await;
                return;
            }
        };
        let chunk_bytes = self
            .limits
            .chunk_bytes
            .clamp(MIN_CHUNK_BYTES, MAX_CHUNK_BYTES);
        let window_chunks = self.limits.window_chunks.max(1);
        self.active_inbound.insert(
            transfer_id,
            ActiveInbound {
                name: offer.name,
                size_bytes: offer.size_bytes,
                chunk_bytes,
                next_seq: 0,
                received_bytes: 0,
                chunks_since_credit: 0,
                window_chunks,
                sink,
            },
        );
        self.send_wire(TransferFrame::Accept {
            transfer_id,
            chunk_bytes: u32::try_from(chunk_bytes).unwrap_or(48 * 1024),
            window_chunks,
        })
        .await;
    }

    async fn cmd_cancel(&mut self, transfer_id: u32, reason: String) {
        let was_outbound = self.outbound.remove(&transfer_id).is_some();
        let was_inbound = self.pending_inbound.remove(&transfer_id).is_some()
            || self.active_inbound.remove(&transfer_id).is_some();
        if was_outbound || was_inbound {
            self.send_wire(TransferFrame::Cancel {
                transfer_id,
                reason: reason.clone(),
            })
            .await;
        }
        if was_outbound {
            self.emit(FileTransferEvent::Failed {
                transfer_id,
                outbound: true,
                reason: reason.clone(),
            })
            .await;
        }
        if was_inbound {
            self.emit(FileTransferEvent::Failed {
                transfer_id,
                outbound: false,
                reason,
            })
            .await;
        }
    }

    async fn handle_frame(&mut self, frame: TransferFrame) {
        match frame {
            TransferFrame::Offer {
                transfer_id,
                size_bytes,
                name,
            } => self.on_offer(transfer_id, size_bytes, name).await,
            TransferFrame::Accept {
                transfer_id,
                chunk_bytes,
                window_chunks,
            } => self.on_accept(transfer_id, chunk_bytes, window_chunks),
            TransferFrame::Reject {
                transfer_id,
                reason,
            } => {
                if self.outbound.remove(&transfer_id).is_some() {
                    self.emit(FileTransferEvent::Failed {
                        transfer_id,
                        outbound: true,
                        reason,
                    })
                    .await;
                }
            }
            TransferFrame::Chunk {
                transfer_id,
                seq,
                data,
            } => self.on_chunk(transfer_id, seq, &data).await,
            TransferFrame::Credit {
                transfer_id,
                granted_chunks,
            } => {
                let max_credits = u32::from(self.limits.window_chunks.max(1)).saturating_mul(2);
                if let Some(st) = self.outbound.get_mut(&transfer_id)
                    && let OutboundPhase::Streaming { credits, .. } = &mut st.phase
                {
                    *credits = credits
                        .saturating_add(u32::from(granted_chunks))
                        .min(max_credits);
                }
            }
            TransferFrame::Finish {
                transfer_id,
                sha256,
            } => self.on_finish(transfer_id, sha256).await,
            TransferFrame::Complete { transfer_id } => self.on_complete(transfer_id).await,
            TransferFrame::Cancel {
                transfer_id,
                reason,
            } => self.on_remote_cancel(transfer_id, reason).await,
        }
    }

    async fn on_complete(&mut self, transfer_id: u32) {
        let Some(st) = self.outbound.remove(&transfer_id) else {
            return;
        };
        match st.phase {
            OutboundPhase::AwaitingComplete { sha256 } => {
                self.emit(FileTransferEvent::Completed {
                    transfer_id,
                    outbound: true,
                    name: st.name,
                    size_bytes: st.size_bytes,
                    sha256,
                    saved_path: None,
                    bytes: None,
                })
                .await;
            }
            OutboundPhase::AwaitingAccept { .. } | OutboundPhase::Streaming { .. } => {
                let reason = "peer sent premature Complete before Finish".to_owned();
                self.send_wire(TransferFrame::Cancel {
                    transfer_id,
                    reason: reason.clone(),
                })
                .await;
                self.emit(FileTransferEvent::Failed {
                    transfer_id,
                    outbound: true,
                    reason,
                })
                .await;
            }
        }
    }

    async fn on_remote_cancel(&mut self, transfer_id: u32, reason: String) {
        let was_outbound = self.outbound.remove(&transfer_id).is_some();
        let was_inbound = self.pending_inbound.remove(&transfer_id).is_some()
            || self.active_inbound.remove(&transfer_id).is_some();
        if was_outbound {
            self.emit(FileTransferEvent::Failed {
                transfer_id,
                outbound: true,
                reason: reason.clone(),
            })
            .await;
        }
        if was_inbound {
            self.emit(FileTransferEvent::Failed {
                transfer_id,
                outbound: false,
                reason,
            })
            .await;
        }
    }

    fn on_accept(&mut self, transfer_id: u32, chunk_bytes: u32, window_chunks: u16) {
        let Some(st) = self.outbound.remove(&transfer_id) else {
            return;
        };
        let max_chunk = self
            .limits
            .chunk_bytes
            .clamp(MIN_CHUNK_BYTES, MAX_CHUNK_BYTES);
        let max_credits = u32::from(self.limits.window_chunks.max(1)).saturating_mul(2);
        let updated = match st.phase {
            OutboundPhase::AwaitingAccept { reader, hasher } => OutboundState {
                name: st.name,
                size_bytes: st.size_bytes,
                phase: OutboundPhase::Streaming {
                    reader,
                    hasher,
                    sent_bytes: 0,
                    next_seq: 0,
                    chunk_bytes: (chunk_bytes as usize).clamp(MIN_CHUNK_BYTES, max_chunk),
                    credits: u32::from(window_chunks.max(1)).min(max_credits),
                },
            },
            other => OutboundState {
                name: st.name,
                size_bytes: st.size_bytes,
                phase: other,
            },
        };
        self.outbound.insert(transfer_id, updated);
    }

    fn remaining_in_flight_inbound_bytes(&self) -> u64 {
        let pending: u64 = self
            .pending_inbound
            .values()
            .fold(0u64, |acc, o| acc.saturating_add(o.size_bytes));
        let active: u64 = self.active_inbound.values().fold(0u64, |acc, a| {
            acc.saturating_add(a.size_bytes.saturating_sub(a.received_bytes))
        });
        pending.saturating_add(active)
    }

    async fn on_offer(&mut self, transfer_id: u32, size_bytes: u64, name: SanitizedFileName) {
        if !self.policy.can_receive(self.role) {
            self.send_wire(TransferFrame::Reject {
                transfer_id,
                reason: "inbound file transfer blocked by session policy".to_owned(),
            })
            .await;
            return;
        }
        if size_bytes > self.limits.max_file_bytes {
            self.send_wire(TransferFrame::Reject {
                transfer_id,
                reason: format!(
                    "file size ({size_bytes} bytes) exceeds limit ({} bytes)",
                    self.limits.max_file_bytes
                ),
            })
            .await;
            return;
        }
        let committed_plus_inflight = self
            .session_received_bytes
            .saturating_add(self.remaining_in_flight_inbound_bytes())
            .saturating_add(size_bytes);
        if committed_plus_inflight > self.limits.max_session_bytes {
            self.send_wire(TransferFrame::Reject {
                transfer_id,
                reason: "session file transfer byte quota exceeded".to_owned(),
            })
            .await;
            return;
        }
        let total_in = self.pending_inbound.len() + self.active_inbound.len();
        if total_in >= self.limits.max_concurrent
            || self.pending_inbound.contains_key(&transfer_id)
            || self.active_inbound.contains_key(&transfer_id)
        {
            self.send_wire(TransferFrame::Reject {
                transfer_id,
                reason: "too many concurrent inbound transfers".to_owned(),
            })
            .await;
            return;
        }
        self.pending_inbound.insert(
            transfer_id,
            PendingInboundOffer {
                name: name.clone(),
                size_bytes,
            },
        );
        self.emit(FileTransferEvent::IncomingOffer {
            transfer_id,
            name,
            size_bytes,
        })
        .await;
    }

    async fn abort_inbound(&mut self, transfer_id: u32, reason: String) {
        self.active_inbound.remove(&transfer_id);
        self.send_wire(TransferFrame::Cancel {
            transfer_id,
            reason: reason.clone(),
        })
        .await;
        self.emit(FileTransferEvent::Failed {
            transfer_id,
            outbound: false,
            reason,
        })
        .await;
    }

    async fn on_chunk(&mut self, transfer_id: u32, seq: u32, data: &[u8]) {
        let Some(active) = self.active_inbound.get_mut(&transfer_id) else {
            return;
        };
        if data.is_empty() || data.len() > active.chunk_bytes {
            let reason = format!(
                "invalid chunk size {} (negotiated max {})",
                data.len(),
                active.chunk_bytes
            );
            self.abort_inbound(transfer_id, reason).await;
            return;
        }
        if seq != active.next_seq {
            let reason = format!(
                "out-of-order chunk sequence (expected {}, got {seq})",
                active.next_seq
            );
            self.abort_inbound(transfer_id, reason).await;
            return;
        }
        let next_session_bytes = self
            .session_received_bytes
            .saturating_add(data.len() as u64);
        if next_session_bytes > self.limits.max_session_bytes {
            self.abort_inbound(
                transfer_id,
                "session file transfer byte quota exceeded".to_owned(),
            )
            .await;
            return;
        }
        match active.sink.write_chunk(data) {
            Ok(written) => {
                let Some(next_seq) = active.next_seq.checked_add(1) else {
                    self.abort_inbound(transfer_id, "chunk sequence counter overflow".to_owned())
                        .await;
                    return;
                };
                self.session_received_bytes = next_session_bytes;
                active.next_seq = next_seq;
                active.received_bytes = written;
                active.chunks_since_credit = active.chunks_since_credit.saturating_add(1);
                let total = active.size_bytes;
                let refill_threshold = (active.window_chunks / 2).max(1);
                let grant = if active.chunks_since_credit >= refill_threshold {
                    let g = active.chunks_since_credit;
                    active.chunks_since_credit = 0;
                    Some(g)
                } else {
                    None
                };
                if let Some(granted_chunks) = grant {
                    self.send_wire(TransferFrame::Credit {
                        transfer_id,
                        granted_chunks,
                    })
                    .await;
                }
                self.emit_progress(FileTransferEvent::Progress {
                    transfer_id,
                    outbound: false,
                    transferred_bytes: written,
                    total_bytes: total,
                });
            }
            Err(e) => {
                let reason = e.to_string();
                self.abort_inbound(transfer_id, reason).await;
            }
        }
    }

    async fn on_finish(&mut self, transfer_id: u32, sha256: [u8; SHA256_LEN]) {
        let Some(active) = self.active_inbound.remove(&transfer_id) else {
            return;
        };
        let sink = active.sink;
        let commit_res = match sink {
            InboundSink::Staged(_) => tokio::task::spawn_blocking(move || sink.commit(&sha256))
                .await
                .unwrap_or_else(|e| Err(Error::Protocol(format!("commit worker failed: {e}")))),
            InboundSink::Memory { .. } => sink.commit(&sha256),
        };
        match commit_res {
            Ok((saved_path, bytes)) => {
                self.send_wire(TransferFrame::Complete { transfer_id })
                    .await;
                self.emit(FileTransferEvent::Completed {
                    transfer_id,
                    outbound: false,
                    name: active.name,
                    size_bytes: active.size_bytes,
                    sha256,
                    saved_path,
                    bytes,
                })
                .await;
            }
            Err(e) => {
                let reason = e.to_string();
                self.send_wire(TransferFrame::Cancel {
                    transfer_id,
                    reason: reason.clone(),
                })
                .await;
                self.emit(FileTransferEvent::Failed {
                    transfer_id,
                    outbound: false,
                    reason,
                })
                .await;
            }
        }
    }

    fn next_outbound_step(&mut self, transfer_id: u32) -> Option<OutboundStep> {
        let st = self.outbound.remove(&transfer_id)?;
        let size_bytes = st.size_bytes;
        let name = st.name;
        let OutboundPhase::Streaming {
            mut reader,
            mut hasher,
            sent_bytes,
            next_seq,
            chunk_bytes,
            credits,
        } = st.phase
        else {
            self.outbound.insert(
                transfer_id,
                OutboundState {
                    name,
                    size_bytes,
                    phase: st.phase,
                },
            );
            return None;
        };

        if sent_bytes >= size_bytes {
            return Some(match hasher.finish() {
                Ok(sha256) => {
                    self.outbound.insert(
                        transfer_id,
                        OutboundState {
                            name,
                            size_bytes,
                            phase: OutboundPhase::AwaitingComplete { sha256 },
                        },
                    );
                    OutboundStep::Finish(sha256)
                }
                Err(e) => OutboundStep::Error(e.to_string()),
            });
        }

        if credits == 0 {
            self.outbound.insert(
                transfer_id,
                OutboundState {
                    name,
                    size_bytes,
                    phase: OutboundPhase::Streaming {
                        reader,
                        hasher,
                        sent_bytes,
                        next_seq,
                        chunk_bytes,
                        credits,
                    },
                },
            );
            return None;
        }

        let remaining = usize::try_from(size_bytes - sent_bytes)
            .unwrap_or(chunk_bytes)
            .min(chunk_bytes);
        let step = match reader.read_chunk(remaining) {
            Ok(chunk) if chunk.is_empty() => {
                OutboundStep::Error("source file truncated during transfer".to_owned())
            }
            Ok(chunk) => {
                if let Err(e) = hasher.update(&chunk) {
                    OutboundStep::Error(e.to_string())
                } else if let Some(new_seq) = next_seq.checked_add(1) {
                    let new_sent = sent_bytes.saturating_add(chunk.len() as u64);
                    self.outbound.insert(
                        transfer_id,
                        OutboundState {
                            name,
                            size_bytes,
                            phase: OutboundPhase::Streaming {
                                reader,
                                hasher,
                                sent_bytes: new_sent,
                                next_seq: new_seq,
                                chunk_bytes,
                                credits: credits - 1,
                            },
                        },
                    );
                    OutboundStep::Chunk {
                        seq: next_seq,
                        data: chunk,
                        sent: new_sent,
                        total: size_bytes,
                    }
                } else {
                    OutboundStep::Error("outbound chunk sequence overflow".to_owned())
                }
            }
            Err(e) => OutboundStep::Error(e.to_string()),
        };
        Some(step)
    }

    async fn send_one_outbound_step(
        &mut self,
        transfer_id: u32,
        permit: mpsc::OwnedPermit<TransferFrame>,
    ) {
        let Some(step) = self.next_outbound_step(transfer_id) else {
            return;
        };
        match step {
            OutboundStep::Chunk {
                seq,
                data,
                sent,
                total,
            } => {
                permit.send(TransferFrame::Chunk {
                    transfer_id,
                    seq,
                    data,
                });
                self.emit_progress(FileTransferEvent::Progress {
                    transfer_id,
                    outbound: true,
                    transferred_bytes: sent,
                    total_bytes: total,
                });
            }
            OutboundStep::Finish(sha256) => {
                permit.send(TransferFrame::Finish {
                    transfer_id,
                    sha256,
                });
            }
            OutboundStep::Error(reason) => {
                self.outbound.remove(&transfer_id);
                permit.send(TransferFrame::Cancel {
                    transfer_id,
                    reason: reason.clone(),
                });
                self.emit(FileTransferEvent::Failed {
                    transfer_id,
                    outbound: true,
                    reason,
                })
                .await;
            }
        }
    }
}

enum OutboundStep {
    Chunk {
        seq: u32,
        data: Vec<u8>,
        sent: u64,
        total: u64,
    },
    Finish([u8; SHA256_LEN]),
    Error(String),
}

// ── Scope B Stream Adapter ──────────────────────────────────────────────────

/// Drive a [`FileTransferSession`] over any bidirectional async stream (such as
/// a nested E2E `pqpn/v1` [`E2eChannel::into_duplex`](crate::E2eChannel::into_duplex)
/// for standalone `pqpn send` / `pqpn receive`).
///
/// # Errors
///
/// Returns an error if reading or writing length-prefixed stream frames fails.
pub async fn run_file_transfer_over_stream<IO>(
    io: IO,
    role: TransferRole,
    policy: ActiveFileTransferPolicy,
    limits: TransferLimits,
    cmd_rx: mpsc::Receiver<FileTransferCommand>,
    event_tx: mpsc::Sender<FileTransferEvent>,
) -> Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(io);
    let (wire_out_tx, mut wire_out_rx) = mpsc::channel::<TransferFrame>(32);
    let (wire_in_tx, wire_in_rx) = mpsc::channel::<TransferFrame>(32);

    let session = FileTransferSession::new(role, policy, limits, wire_out_tx, event_tx);
    let mut session_task = tokio::spawn(session.run(cmd_rx, wire_in_rx));

    let write_task = tokio::spawn(async move {
        while let Some(frame) = wire_out_rx.recv().await {
            write_stream_frame(&mut wr, &frame).await?;
        }
        let _ = wr.shutdown().await;
        Ok::<(), Error>(())
    });

    let mut session_done = false;
    let read_res: Result<()> = loop {
        tokio::select! {
            res = read_stream_frame(&mut rd) => {
                match res {
                    Ok(Some(frame)) => {
                        if wire_in_tx.send(frame).await.is_err() {
                            break Ok(());
                        }
                    }
                    Ok(None) => break Ok(()),
                    Err(e) => break Err(e),
                }
            }
            _ = &mut session_task => {
                session_done = true;
                break Ok(());
            }
        }
    };

    drop(wire_in_tx);
    if !session_done {
        let _ = session_task.await;
    }
    let write_res = write_task
        .await
        .map_err(|e| Error::Protocol(format!("file transfer writer panicked: {e}")))?;
    read_res?;
    write_res?;
    Ok(())
}

// ── Scope A IronRDP DVC Adapter (`PQPN_FILE_TRANSFER`) ──────────────────────

/// Raw encoded bytes implementing [`DvcEncode`].
#[derive(Debug, Clone)]
struct RawTransferDvcBytes(Vec<u8>);

impl Encode for RawTransferDvcBytes {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_size!(in: dst, size: self.0.len());
        dst.write_slice(&self.0);
        Ok(())
    }

    fn name(&self) -> &'static str {
        "PqpnFileTransferDvc"
    }

    fn size(&self) -> usize {
        self.0.len()
    }
}

impl DvcEncode for RawTransferDvcBytes {}

/// Maximum queued inbound `PQPN_FILE_TRANSFER` DVC frames before backpressure drops frames.
const MAX_DVC_INBOUND_QUEUE: usize = 64;

/// Shared runtime state between the non-blocking DVC processor and the async
/// [`FileTransferSession`] task inside an `IronRDP` session.
#[derive(Debug)]
pub struct FileTransferDvcState {
    channel_id: Mutex<Option<u32>>,
    open: AtomicBool,
    inbound_tx: mpsc::Sender<TransferFrame>,
}

impl FileTransferDvcState {
    /// Create shared DVC state paired with its bounded inbound decoded frame receiver.
    #[must_use]
    pub fn new() -> (Arc<Self>, mpsc::Receiver<TransferFrame>) {
        let (inbound_tx, inbound_rx) = mpsc::channel(MAX_DVC_INBOUND_QUEUE);
        let state = Arc::new(Self {
            channel_id: Mutex::new(None),
            open: AtomicBool::new(false),
            inbound_tx,
        });
        (state, inbound_rx)
    }

    /// Whether the `PQPN_FILE_TRANSFER` dynamic virtual channel is open.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }

    /// Assigned `drdynvc` channel ID once opened.
    #[must_use]
    pub fn channel_id(&self) -> Option<u32> {
        self.channel_id.lock().ok().and_then(|g| *g)
    }

    /// Wrap one [`TransferFrame`] as a [`DvcMessage`] ready for `encode_dvc_messages`.
    #[must_use]
    pub fn encode_dvc_message(frame: &TransferFrame) -> DvcMessage {
        Box::new(RawTransferDvcBytes(frame.encode()))
    }

    fn mark_open(&self, channel_id: u32) {
        if let Ok(mut guard) = self.channel_id.lock() {
            *guard = Some(channel_id);
        }
        self.open.store(true, Ordering::Release);
    }

    fn mark_closed(&self) {
        self.open.store(false, Ordering::Release);
        if let Ok(mut guard) = self.channel_id.lock() {
            *guard = None;
        }
    }

    fn on_raw_payload(&self, payload: &[u8]) {
        match TransferFrame::decode(payload) {
            Ok(frame) => {
                if let Err(err) = self.inbound_tx.try_send(frame) {
                    tracing::warn!(
                        error = %err,
                        "dropping PQPN_FILE_TRANSFER DVC frame (inbound queue full or closed)"
                    );
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "ignoring malformed PQPN_FILE_TRANSFER DVC frame");
            }
        }
    }
}

/// Server-side `PQPN_FILE_TRANSFER` DVC processor registered on `DrdynvcServer`.
pub struct FileTransferDvcServer {
    state: Arc<FileTransferDvcState>,
}

impl FileTransferDvcServer {
    /// Create a server-side `PQPN_FILE_TRANSFER` DVC processor.
    #[must_use]
    pub const fn new(state: Arc<FileTransferDvcState>) -> Self {
        Self { state }
    }
}

impl_as_any!(FileTransferDvcServer);

impl DvcProcessor for FileTransferDvcServer {
    fn channel_name(&self) -> &'static str {
        FILE_TRANSFER_DVC_NAME
    }

    fn start(&mut self, channel_id: u32) -> PduResult<Vec<DvcMessage>> {
        self.state.mark_open(channel_id);
        Ok(Vec::new())
    }

    fn process(&mut self, _channel_id: u32, payload: &[u8]) -> PduResult<Vec<DvcMessage>> {
        self.state.on_raw_payload(payload);
        Ok(Vec::new())
    }

    fn close(&mut self, _channel_id: u32) {
        self.state.mark_closed();
    }
}

impl DvcServerProcessor for FileTransferDvcServer {}

/// Client-side `PQPN_FILE_TRANSFER` DVC processor registered on `DrdynvcClient`.
pub struct FileTransferDvcClient {
    state: Arc<FileTransferDvcState>,
}

impl FileTransferDvcClient {
    /// Create a client-side `PQPN_FILE_TRANSFER` DVC processor.
    #[must_use]
    pub const fn new(state: Arc<FileTransferDvcState>) -> Self {
        Self { state }
    }
}

impl_as_any!(FileTransferDvcClient);

impl DvcProcessor for FileTransferDvcClient {
    fn channel_name(&self) -> &'static str {
        FILE_TRANSFER_DVC_NAME
    }

    fn start(&mut self, channel_id: u32) -> PduResult<Vec<DvcMessage>> {
        self.state.mark_open(channel_id);
        Ok(Vec::new())
    }

    fn process(&mut self, _channel_id: u32, payload: &[u8]) -> PduResult<Vec<DvcMessage>> {
        self.state.on_raw_payload(payload);
        Ok(Vec::new())
    }

    fn close(&mut self, _channel_id: u32) {
        self.state.mark_closed();
    }
}

impl DvcClientProcessor for FileTransferDvcClient {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitized_file_name_rejects_traversal_and_accepts_utf8() {
        assert!(SanitizedFileName::try_new("report-2026.pdf").is_ok());
        assert!(SanitizedFileName::try_new("дакумент.txt").is_ok());
        for bad in [
            "",
            ".",
            "..",
            "../secret",
            "dir/file.txt",
            "dir\\file.txt",
            "bad\0name",
            "bad\nname",
            "C:evil.exe",
            " leading",
            "trailing ",
            "trailing.",
            "evil\u{202e}txt.exe",
            "zero\u{200b}width.txt",
            "bad<name>.txt",
            "bad|name.txt",
            "CON",
            "con.txt",
            "NUL.pdf",
            "COM1",
            "lpt9.log",
            ".pqpn-xfer-123.part",
            ".PQPN-XFER-123.PART",
        ] {
            assert!(
                SanitizedFileName::try_new(bad).is_err(),
                "must reject `{bad:?}`"
            );
        }
        assert!(SanitizedFileName::try_new("a".repeat(256)).is_err());
    }

    #[test]
    fn decode_rejects_zero_transfer_id_and_empty_chunk() {
        assert!(TransferFrame::decode(&[1, TAG_COMPLETE, 0, 0, 0, 0]).is_err());
        // Empty chunk payload (transfer_id=1, seq=0, 0 data bytes).
        assert!(TransferFrame::decode(&[1, TAG_CHUNK, 0, 0, 0, 1, 0, 0, 0, 0]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn staged_file_writer_rejects_world_writable_dir_and_handles_255_byte_collision() {
        use std::os::unix::fs::PermissionsExt as _;

        let base = std::env::temp_dir().join(format!("pqpn-xfer-sec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("mkdir");
        fs::set_permissions(&base, fs::Permissions::from_mode(0o777)).expect("chmod 777");

        // World-writable directory must be rejected fail-closed.
        let err =
            StagedFileWriter::create(&base, SanitizedFileName::try_new("a.txt").expect("name"), 4);
        assert!(err.is_err(), "world-writable dir must be rejected");

        // Tightening to 0700 succeeds and 255-byte collision truncates cleanly <= 255 bytes.
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).expect("chmod 700");
        let long_name = format!("{}.txt", "x".repeat(251));
        assert_eq!(long_name.len(), 255);
        let payload = b"data";
        let digest = pqpn_crypto::kdf::sha256(&[payload]).expect("sha256");

        let mut w1 = StagedFileWriter::create(
            &base,
            SanitizedFileName::try_new(&long_name).expect("name"),
            payload.len() as u64,
        )
        .expect("w1");
        w1.write_chunk(payload).expect("write");
        let p1 = w1.commit(&digest).expect("commit 1");
        assert_eq!(p1.file_name().unwrap().len(), 255);

        let mut w2 = StagedFileWriter::create(
            &base,
            SanitizedFileName::try_new(&long_name).expect("name"),
            payload.len() as u64,
        )
        .expect("w2");
        w2.write_chunk(payload).expect("write");
        let p2 = w2.commit(&digest).expect("commit 2");
        let name2 = p2.file_name().unwrap().to_str().unwrap();
        assert!(name2.len() <= 255, "collision name exceeded 255B: {name2}");
        assert!(name2.ends_with(" (1).txt"), "unexpected name: {name2}");

        let _ = fs::remove_dir_all(&base);
    }

    /// A viewer session with a 1024-byte file limit and a 1500-byte session limit.
    struct ViewerSession {
        wire_in: mpsc::Sender<TransferFrame>,
        wire_out: mpsc::Receiver<TransferFrame>,
        cmd: mpsc::Sender<FileTransferCommand>,
        events: mpsc::Receiver<FileTransferEvent>,
        task: tokio::task::JoinHandle<()>,
    }

    impl ViewerSession {
        fn start() -> Self {
            let (wire_in, wire_in_rx) = mpsc::channel(16);
            let (wire_out_tx, wire_out) = mpsc::channel(16);
            let (cmd, cmd_rx) = mpsc::channel(16);
            let (ev_tx, events) = mpsc::channel(32);
            let session = FileTransferSession::new(
                TransferRole::Viewer,
                ActiveFileTransferPolicy::Bidirectional,
                TransferLimits {
                    max_file_bytes: 1024,
                    max_session_bytes: 1500,
                    max_concurrent: 4,
                    chunk_bytes: 4096,
                    window_chunks: 4,
                },
                wire_out_tx,
                ev_tx,
            );
            Self {
                wire_in,
                wire_out,
                cmd,
                events,
                task: tokio::spawn(session.run(cmd_rx, wire_in_rx)),
            }
        }

        async fn offer(&self, transfer_id: u32, size_bytes: u64, name: &str) {
            self.wire_in
                .send(TransferFrame::Offer {
                    transfer_id,
                    size_bytes,
                    name: SanitizedFileName::try_new(name).unwrap(),
                })
                .await
                .unwrap();
        }

        async fn close(self) {
            drop(self.cmd);
            drop(self.wire_in);
            self.task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn complete_before_finish_fails_the_outbound_transfer() {
        let mut viewer = ViewerSession::start();
        viewer
            .cmd
            .send(FileTransferCommand::SendFile {
                transfer_id: 1,
                name: SanitizedFileName::try_new("out.bin").unwrap(),
                source: FileTransferSource::Bytes(vec![1u8; 64]),
            })
            .await
            .unwrap();
        let _offer = viewer.wire_out.recv().await.unwrap();
        viewer
            .wire_in
            .send(TransferFrame::Complete { transfer_id: 1 })
            .await
            .unwrap();
        let ev = viewer.events.recv().await.unwrap();
        assert!(
            matches!(
                ev,
                FileTransferEvent::Failed {
                    transfer_id: 1,
                    outbound: true,
                    ..
                }
            ),
            "premature Complete must fail: {ev:?}"
        );
        let _cancel = viewer.wire_out.recv().await.unwrap();
        viewer.close().await;
    }

    #[tokio::test]
    async fn session_quota_counts_inflight_and_failed_transfers() {
        let mut viewer = ViewerSession::start();

        // 1. Concurrent inbound offers summing above max_session_bytes (1500) must reject the 2nd.
        viewer.offer(10, 1000, "a.bin").await;
        assert!(matches!(
            viewer.events.recv().await.unwrap(),
            FileTransferEvent::IncomingOffer {
                transfer_id: 10,
                ..
            }
        ));
        viewer.offer(11, 600, "b.bin").await;
        assert!(matches!(
            viewer.wire_out.recv().await.unwrap(),
            TransferFrame::Reject {
                transfer_id: 11,
                ..
            }
        ));

        // 2. Bytes received in a failed transfer still count toward max_session_bytes.
        viewer
            .cmd
            .send(FileTransferCommand::Accept {
                transfer_id: 10,
                destination: FileTransferDestination::InMemory,
            })
            .await
            .unwrap();
        let _accept = viewer.wire_out.recv().await.unwrap();
        viewer
            .wire_in
            .send(TransferFrame::Chunk {
                transfer_id: 10,
                seq: 0,
                data: vec![0xAA; 1000],
            })
            .await
            .unwrap();
        // Finish with wrong digest -> fails, yet 1000 bytes remain charged.
        viewer
            .wire_in
            .send(TransferFrame::Finish {
                transfer_id: 10,
                sha256: [0u8; SHA256_LEN],
            })
            .await
            .unwrap();
        loop {
            let ev = viewer.events.recv().await.expect("transfer 10 must fail");
            if matches!(
                ev,
                FileTransferEvent::Failed {
                    transfer_id: 10,
                    outbound: false,
                    ..
                }
            ) {
                break;
            }
        }
        // Drain Cancel sent by on_finish.
        let _ = viewer.wire_out.recv().await;

        // Now offering 600 bytes (1000 + 600 > 1500) must be rejected!
        viewer.offer(12, 600, "c.bin").await;
        assert!(matches!(
            viewer.wire_out.recv().await.unwrap(),
            TransferFrame::Reject {
                transfer_id: 12,
                ..
            }
        ));
        viewer.close().await;
    }

    #[test]
    fn transfer_frame_binary_roundtrips_all_variants() {
        let frames = [
            TransferFrame::Offer {
                transfer_id: 7,
                size_bytes: 123_456,
                name: SanitizedFileName::try_new("hello.bin").expect("name"),
            },
            TransferFrame::Accept {
                transfer_id: 7,
                chunk_bytes: 49_152,
                window_chunks: 8,
            },
            TransferFrame::Reject {
                transfer_id: 7,
                reason: "declined".to_owned(),
            },
            TransferFrame::Chunk {
                transfer_id: 7,
                seq: 3,
                data: vec![0xAA; 1024],
            },
            TransferFrame::Credit {
                transfer_id: 7,
                granted_chunks: 4,
            },
            TransferFrame::Finish {
                transfer_id: 7,
                sha256: [0x42; SHA256_LEN],
            },
            TransferFrame::Complete { transfer_id: 7 },
            TransferFrame::Cancel {
                transfer_id: 7,
                reason: "user cancelled".to_owned(),
            },
        ];
        for frame in &frames {
            let wire = frame.encode();
            let decoded = TransferFrame::decode(&wire).expect("decode");
            assert_eq!(&decoded, frame);
        }
        assert!(TransferFrame::decode(&[2, TAG_COMPLETE, 0, 0, 0, 1]).is_err());
        assert!(TransferFrame::decode(&[1, TAG_CREDIT, 0, 0, 0, 1, 0, 0]).is_err());
    }

    #[test]
    fn staged_file_writer_avoids_clobber_and_cleans_up_on_sha256_mismatch() {
        let dir = std::env::temp_dir().join(format!("pqpn-xfer-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let payload = b"first file payload";
        let digest = pqpn_crypto::kdf::sha256(&[payload]).expect("sha256");

        // 1. First commit writes `note.txt`.
        let mut w1 = StagedFileWriter::create(
            &dir,
            SanitizedFileName::try_new("note.txt").expect("name"),
            payload.len() as u64,
        )
        .expect("w1");
        w1.write_chunk(payload).expect("write");
        let p1 = w1.commit(&digest).expect("commit 1");
        assert_eq!(p1.file_name().and_then(|s| s.to_str()), Some("note.txt"));

        // 2. Second commit does not clobber `note.txt` -> writes `note (1).txt`.
        let mut w2 = StagedFileWriter::create(
            &dir,
            SanitizedFileName::try_new("note.txt").expect("name"),
            payload.len() as u64,
        )
        .expect("w2");
        w2.write_chunk(payload).expect("write");
        let p2 = w2.commit(&digest).expect("commit 2");
        assert_eq!(
            p2.file_name().and_then(|s| s.to_str()),
            Some("note (1).txt")
        );

        // 3. Mismatched digest fails and cleans up `.part` file.
        let mut w3 = StagedFileWriter::create(
            &dir,
            SanitizedFileName::try_new("corrupt.txt").expect("name"),
            payload.len() as u64,
        )
        .expect("w3");
        w3.write_chunk(payload).expect("write");
        assert!(w3.commit(&[0u8; SHA256_LEN]).is_err());

        let mut entries: Vec<_> = fs::read_dir(&dir)
            .expect("readdir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        entries.sort();
        assert_eq!(
            entries,
            ["note (1).txt", "note.txt"],
            "no .part files may remain"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    /// Waits for transfer 1 to complete; returns its digest and saved path.
    async fn wait_completed(
        events: &mut mpsc::Receiver<FileTransferEvent>,
        want_outbound: bool,
    ) -> ([u8; SHA256_LEN], Option<PathBuf>) {
        loop {
            if let FileTransferEvent::Completed {
                transfer_id: 1,
                outbound,
                sha256,
                saved_path,
                ..
            } = events.recv().await.expect("transfer must complete")
                && outbound == want_outbound
            {
                return (sha256, saved_path);
            }
        }
    }

    #[tokio::test]
    async fn stream_session_transfers_multi_chunk_file_and_enforces_directional_dlp() {
        let dir = std::env::temp_dir().join(format!("pqpn-xfer-stream-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        // 200 KiB payload -> spans multiple chunks and exercises credit refill.
        let payload: Vec<u8> = (0..251).cycle().take(200_000).collect();
        let expected_sha = pqpn_crypto::kdf::sha256(&[&payload]).expect("sha");

        let (viewer_io, host_io) = tokio::io::duplex(64 * 1024);
        let (v_cmd_tx, v_cmd_rx) = mpsc::channel(16);
        let (v_ev_tx, mut v_ev_rx) = mpsc::channel(64);
        let (h_cmd_tx, h_cmd_rx) = mpsc::channel(16);
        let (h_ev_tx, mut h_ev_rx) = mpsc::channel(64);

        let limits = TransferLimits {
            chunk_bytes: 16 * 1024,
            window_chunks: 4,
            ..TransferLimits::default()
        };

        let host_task = tokio::spawn(run_file_transfer_over_stream(
            host_io,
            TransferRole::Host,
            ActiveFileTransferPolicy::ToHost,
            limits,
            h_cmd_rx,
            h_ev_tx,
        ));
        let viewer_task = tokio::spawn(run_file_transfer_over_stream(
            viewer_io,
            TransferRole::Viewer,
            ActiveFileTransferPolicy::ToHost,
            limits,
            v_cmd_rx,
            v_ev_tx,
        ));

        // 1. Host attempting to send under ToHost must fail locally by DLP.
        h_cmd_tx
            .send(FileTransferCommand::SendFile {
                transfer_id: 99,
                name: SanitizedFileName::try_new("blocked.txt").expect("name"),
                source: FileTransferSource::Bytes(b"nope".to_vec()),
            })
            .await
            .expect("send");
        let blocked_ev = h_ev_rx.recv().await.expect("blocked event");
        assert!(matches!(
            blocked_ev,
            FileTransferEvent::Failed {
                transfer_id: 99,
                outbound: true,
                ..
            }
        ));

        // 2. Viewer uploads 200 KiB file to host.
        v_cmd_tx
            .send(FileTransferCommand::SendFile {
                transfer_id: 1,
                name: SanitizedFileName::try_new("archive.bin").expect("name"),
                source: FileTransferSource::Bytes(payload.clone()),
            })
            .await
            .expect("send");

        let offer_ev = h_ev_rx.recv().await.expect("offer");
        assert!(matches!(
            offer_ev,
            FileTransferEvent::IncomingOffer {
                transfer_id: 1,
                size_bytes: 200_000,
                ..
            }
        ));

        h_cmd_tx
            .send(FileTransferCommand::Accept {
                transfer_id: 1,
                destination: FileTransferDestination::Directory(dir.clone()),
            })
            .await
            .expect("accept");

        let (host_sha, saved) = wait_completed(&mut h_ev_rx, false).await;
        assert_eq!(host_sha, expected_sha);
        let saved = saved.expect("host saved file");
        assert_eq!(fs::read(&saved).expect("read saved"), payload);

        let (viewer_sha, _) = wait_completed(&mut v_ev_rx, true).await;
        assert_eq!(viewer_sha, expected_sha);

        drop(v_cmd_tx);
        drop(h_cmd_tx);
        let _ = host_task.await;
        let _ = viewer_task.await;
        let _ = fs::remove_dir_all(&dir);
    }
}
