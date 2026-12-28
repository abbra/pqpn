//! Validated domain newtypes and configuration/wire enums for `pqpn-screenshare`.

use std::fmt::{self, Write as _};
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::str::FromStr;

use pqpn_crypto::PeerId;
use pqpn_transport::{ClipboardPolicy, FileTransferPolicy};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{Error, Result};

/// Maximum supported framebuffer width in pixels (8K UHD).
pub const MAX_FRAME_WIDTH: u16 = 7680;

/// Maximum supported framebuffer height in pixels (8K UHD).
pub const MAX_FRAME_HEIGHT: u16 = 4320;

/// Validated screenshare session identifier (1..=64 ASCII `[A-Za-z0-9_-]`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ScreenshareSessionId(String);

impl ScreenshareSessionId {
    /// Borrow the validated session identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for ScreenshareSessionId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ScreenshareSessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ScreenshareSessionId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        if s.is_empty() || s.len() > 64 {
            return Err(Error::Protocol(format!(
                "invalid session_id `{s}`: expected 1..=64 characters"
            )));
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(Error::Protocol(format!(
                "invalid session_id `{s}`: only ASCII [A-Za-z0-9_-] allowed"
            )));
        }
        Ok(Self(s.to_owned()))
    }
}

impl TryFrom<String> for ScreenshareSessionId {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        value.parse()
    }
}

impl From<ScreenshareSessionId> for String {
    fn from(value: ScreenshareSessionId) -> Self {
        value.0
    }
}

/// Validated 32-byte SHA-256 certificate pin (`rdp_tls_sha256`).
///
/// Accepts either 64 hexadecimal digits or 32 colon-separated hex byte pairs
/// (case-insensitive) when parsed, and always formats canonically as 64
/// lowercase hexadecimal characters.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Sha256Pin([u8; 32]);

impl Sha256Pin {
    /// Construct a pin directly from 32 raw SHA-256 digest bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 32-byte SHA-256 digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Sha256Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Sha256Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256Pin(\"{self}\")")
    }
}

impl FromStr for Sha256Pin {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        let compact: String = if trimmed.contains(':') {
            let parts: Vec<&str> = trimmed.split(':').collect();
            if parts.len() != 32
                || !parts
                    .iter()
                    .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(Error::Protocol(format!(
                    "invalid SHA-256 pin `{s}` (expected 64 hex chars or 32 colon-separated hex pairs)"
                )));
            }
            parts.concat()
        } else {
            if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Error::Protocol(format!(
                    "invalid SHA-256 pin `{s}` (expected 64 hex chars or 32 colon-separated hex pairs)"
                )));
            }
            trimmed.to_owned()
        };
        let mut out = [0u8; 32];
        for (i, chunk) in compact.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let pair = std::str::from_utf8(chunk)
                .map_err(|_| Error::Protocol("invalid utf-8 in SHA-256 pin".to_owned()))?;
            out[i] = u8::from_str_radix(pair, 16)
                .map_err(|_| Error::Protocol(format!("invalid hex in SHA-256 pin `{s}`")))?;
        }
        Ok(Self(out))
    }
}

impl TryFrom<String> for Sha256Pin {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        value.parse()
    }
}

impl From<Sha256Pin> for String {
    fn from(value: Sha256Pin) -> Self {
        value.to_string()
    }
}

/// Validated 16-byte `kuipa` seal identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SealId([u8; 16]);

impl SealId {
    /// Construct from 16 raw bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 16-byte seal identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for SealId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for SealId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SealId(\"{self}\")")
    }
}

impl FromStr for SealId {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        let compact: String = text.trim().chars().filter(|c| *c != '-').collect();
        if compact.len() != 32 || !compact.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Protocol(format!(
                "invalid kuipa seal_id `{text}` (expected 32 hex chars)"
            )));
        }
        let mut out = [0u8; 16];
        for (i, chunk) in compact.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let pair = std::str::from_utf8(chunk)
                .map_err(|_| Error::Protocol("invalid utf-8 in seal_id".to_owned()))?;
            out[i] = u8::from_str_radix(pair, 16)
                .map_err(|_| Error::Protocol(format!("invalid hex in seal_id `{text}`")))?;
        }
        Ok(Self(out))
    }
}

impl TryFrom<String> for SealId {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        value.parse()
    }
}

impl From<SealId> for String {
    fn from(value: SealId) -> Self {
        let mut out = String::with_capacity(32);
        for b in value.0 {
            let _ = write!(out, "{b:02x}");
        }
        out
    }
}

/// Validated loopback-only TCP socket address (`127.0.0.0/8` or `::1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LoopbackSocketAddr(SocketAddr);

impl LoopbackSocketAddr {
    /// Validate that `addr` binds to a loopback interface.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] if `addr` is not a loopback IP address.
    pub fn try_new(addr: SocketAddr) -> Result<Self> {
        if !addr.ip().is_loopback() {
            return Err(Error::Protocol(format!(
                "refusing non-loopback address `{addr}` (must be 127.0.0.0/8 or ::1)"
            )));
        }
        Ok(Self(addr))
    }

    /// Return the underlying validated [`SocketAddr`].
    #[must_use]
    pub const fn as_socket_addr(self) -> SocketAddr {
        self.0
    }
}

impl fmt::Display for LoopbackSocketAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl FromStr for LoopbackSocketAddr {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let addr: SocketAddr = s
            .trim()
            .parse()
            .map_err(|e| Error::Protocol(format!("invalid socket address `{s}`: {e}")))?;
        Self::try_new(addr)
    }
}

impl TryFrom<String> for LoopbackSocketAddr {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        value.parse()
    }
}

impl From<LoopbackSocketAddr> for String {
    fn from(value: LoopbackSocketAddr) -> Self {
        value.0.to_string()
    }
}

/// Validated non-zero framebuffer dimensions bounded to 8K UHD (`7680x4320`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct FrameDimensions {
    width: NonZeroU16,
    height: NonZeroU16,
}

impl FrameDimensions {
    /// Default fallback resolution (`1280x720`).
    pub const DEFAULT_HD: Self = Self {
        width: NonZeroU16::new(1280).expect("1280 != 0"),
        height: NonZeroU16::new(720).expect("720 != 0"),
    };

    /// Validate `(width, height)` in `1..=7680` × `1..=4320`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] if either dimension is zero or exceeds 8K bounds.
    pub fn try_new(width: u16, height: u16) -> Result<Self> {
        let Some(w) = NonZeroU16::new(width).filter(|n| n.get() <= MAX_FRAME_WIDTH) else {
            return Err(Error::Protocol(format!(
                "invalid width {width} (expected 1..={MAX_FRAME_WIDTH})"
            )));
        };
        let Some(h) = NonZeroU16::new(height).filter(|n| n.get() <= MAX_FRAME_HEIGHT) else {
            return Err(Error::Protocol(format!(
                "invalid height {height} (expected 1..={MAX_FRAME_HEIGHT})"
            )));
        };
        Ok(Self {
            width: w,
            height: h,
        })
    }

    /// Width in pixels.
    #[must_use]
    pub const fn width(self) -> u16 {
        self.width.get()
    }

    /// Height in pixels.
    #[must_use]
    pub const fn height(self) -> u16 {
        self.height.get()
    }
}

impl fmt::Display for FrameDimensions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}x{}", self.width.get(), self.height.get())
    }
}

impl FromStr for FrameDimensions {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        let (w, h) = trimmed
            .split_once('x')
            .or_else(|| trimmed.split_once('X'))
            .ok_or_else(|| {
                Error::Protocol(format!("invalid geometry `{s}` (expected WIDTHxHEIGHT)"))
            })?;
        let width: u16 = w
            .parse()
            .map_err(|_| Error::Protocol(format!("invalid geometry width `{w}`")))?;
        let height: u16 = h
            .parse()
            .map_err(|_| Error::Protocol(format!("invalid geometry height `{h}`")))?;
        Self::try_new(width, height)
    }
}

impl TryFrom<String> for FrameDimensions {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        value.parse()
    }
}

impl From<FrameDimensions> for String {
    fn from(value: FrameDimensions) -> Self {
        value.to_string()
    }
}

/// Display protocol spoken over the nested E2E screenshare channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DisplayBackend {
    /// Standard RDP (`rdp`).
    #[default]
    Rdp,
    /// Native in-process `IronRDP` (`ironrdp`).
    IronRdp,
}

impl DisplayBackend {
    /// Canonical lowercase wire/config string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rdp => "rdp",
            Self::IronRdp => "ironrdp",
        }
    }
}

impl fmt::Display for DisplayBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DisplayBackend {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "rdp" => Ok(Self::Rdp),
            "ironrdp" => Ok(Self::IronRdp),
            _ => Err(Error::Protocol(format!(
                "unsupported screenshare backend `{s}` (expected `rdp` or `ironrdp`)"
            ))),
        }
    }
}

/// Host execution mode configured on a `[profiles.<name>]` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProfileMode {
    /// Rootless Podman sandbox container.
    #[default]
    Container,
    /// Forward to an existing local loopback or Unix socket endpoint.
    Local,
    /// Share the active logged-in desktop console.
    Console,
    /// Native in-process `IronRDP` server directly over E2E `pqpn/v1`.
    IronRdp,
}

impl ProfileMode {
    /// Canonical lowercase wire/config string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Container => "container",
            Self::Local => "local",
            Self::Console => "console",
            Self::IronRdp => "ironrdp",
        }
    }
}

impl fmt::Display for ProfileMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ProfileMode {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "container" => Ok(Self::Container),
            "local" => Ok(Self::Local),
            "console" => Ok(Self::Console),
            "ironrdp" => Ok(Self::IronRdp),
            _ => Err(Error::Protocol(format!(
                "unsupported profile mode `{s}` (expected container, local, console, or ironrdp)"
            ))),
        }
    }
}

/// Weston compositor shell mode inside container sandboxes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WestonShell {
    /// Full-screen single-application kiosk shell.
    #[default]
    Kiosk,
    /// Multi-window desktop shell.
    Desktop,
}

impl WestonShell {
    /// Canonical lowercase string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kiosk => "kiosk",
            Self::Desktop => "desktop",
        }
    }
}

impl fmt::Display for WestonShell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Podman machine connection selector (`auto` or an explicit named connection).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum PodmanConnection {
    /// Auto-detect native Linux Podman or the running default Podman Machine.
    #[default]
    Auto,
    /// Use an explicit named Podman connection (`podman --connection <name>`).
    Named(String),
}

impl PodmanConnection {
    /// Return the explicit connection name, or `None` for [`Self::Auto`].
    #[must_use]
    pub fn explicit_name(&self) -> Option<&str> {
        match self {
            Self::Auto => None,
            Self::Named(name) => Some(name),
        }
    }
}

impl fmt::Display for PodmanConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Named(name) => f.write_str(name),
        }
    }
}

impl FromStr for PodmanConnection {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
            return Ok(Self::Auto);
        }
        if trimmed.chars().any(char::is_control) {
            return Err(Error::Protocol(format!(
                "invalid podman_connection `{s}`: control characters are not allowed"
            )));
        }
        Ok(Self::Named(trimmed.to_owned()))
    }
}

impl TryFrom<String> for PodmanConnection {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        value.parse()
    }
}

impl From<PodmanConnection> for String {
    fn from(value: PodmanConnection) -> Self {
        value.to_string()
    }
}

/// Inner RDP framing carried inside the nested E2E `pqpn/v1` channel.
#[derive(Clone, PartialEq, Eq)]
pub enum RdpTransportMode {
    /// Plain RDP framed directly inside the already-authenticated E2E `pqpn/v1`
    /// channel (no inner TLS or NLA layer).
    PlainInE2e,
    /// RDP over TLS (`PROTOCOL_SSL`) inside E2E `pqpn/v1`, with optional
    /// ephemeral SHA-256 certificate pin and credentials.
    RdpTls {
        /// Ephemeral SHA-256 certificate pin of the backend's RDP TLS cert.
        cert_sha256: Option<Sha256Pin>,
        /// Optional RDP username.
        username: Option<String>,
        /// Optional ephemeral single-use RDP secret.
        secret: Option<String>,
    },
}

impl RdpTransportMode {
    /// Wire representation of the transport mode (`"plain-in-e2e"` or `"rdp-tls"`).
    #[must_use]
    pub const fn as_wire_str(&self) -> &'static str {
        match self {
            Self::PlainInE2e => "plain-in-e2e",
            Self::RdpTls { .. } => "rdp-tls",
        }
    }

    /// Whether this transport uses plain RDP directly inside E2E `pqpn/v1`.
    #[must_use]
    pub const fn is_plain_in_e2e(&self) -> bool {
        matches!(self, Self::PlainInE2e)
    }

    /// Borrow the pinned RDP TLS certificate SHA-256, if using `RdpTls` with a pin.
    #[must_use]
    pub const fn cert_sha256(&self) -> Option<Sha256Pin> {
        match self {
            Self::PlainInE2e => None,
            Self::RdpTls { cert_sha256, .. } => *cert_sha256,
        }
    }

    /// Borrow the RDP username, if present on an `RdpTls` transport.
    #[must_use]
    pub fn username(&self) -> Option<&str> {
        match self {
            Self::PlainInE2e => None,
            Self::RdpTls { username, .. } => username.as_deref(),
        }
    }

    /// Borrow the RDP secret, if present on an `RdpTls` transport.
    #[must_use]
    pub fn secret(&self) -> Option<&str> {
        match self {
            Self::PlainInE2e => None,
            Self::RdpTls { secret, .. } => secret.as_deref(),
        }
    }
}

impl fmt::Debug for RdpTransportMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PlainInE2e => f.write_str("PlainInE2e"),
            Self::RdpTls {
                cert_sha256,
                username,
                secret,
            } => f
                .debug_struct("RdpTls")
                .field("cert_sha256", cert_sha256)
                .field("username", username)
                .field("secret", &secret.as_ref().map(|_| "[REDACTED]"))
                .finish(),
        }
    }
}

/// Cryptographic session-binding tuple verified mutually inside the inner E2E
/// `pqpn/v1` channel so a compromised gateway cannot cross-wire sessions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "E2eSessionBindingWire", into = "E2eSessionBindingWire")]
pub struct E2eSessionBinding {
    /// Gateway-assigned screenshare session identifier.
    pub session_id: ScreenshareSessionId,
    /// Host profile name served by this session.
    pub profile: String,
    /// Authenticated gateway `PeerId` over which the splice was brokered.
    pub gateway_peer_id: PeerId,
}

impl E2eSessionBinding {
    /// Construct and validate a session-binding tuple.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] if `profile` is empty or whitespace-only.
    pub fn try_new(
        session_id: ScreenshareSessionId,
        profile: impl Into<String>,
        gateway_peer_id: PeerId,
    ) -> Result<Self> {
        let profile = profile.into();
        if profile.trim().is_empty() {
            return Err(Error::Protocol(
                "E2E session binding profile cannot be empty".to_owned(),
            ));
        }
        Ok(Self {
            session_id,
            profile,
            gateway_peer_id,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct E2eSessionBindingWire {
    session_id: String,
    profile: String,
    gateway_peer_id: String,
}

impl TryFrom<E2eSessionBindingWire> for E2eSessionBinding {
    type Error = Error;

    fn try_from(wire: E2eSessionBindingWire) -> Result<Self> {
        let session_id: ScreenshareSessionId = wire.session_id.parse()?;
        let gateway_peer_id: PeerId = wire.gateway_peer_id.parse().map_err(|_| {
            Error::Protocol(format!(
                "invalid gateway_peer_id `{}` in E2E session binding",
                wire.gateway_peer_id
            ))
        })?;
        Self::try_new(session_id, wire.profile, gateway_peer_id)
    }
}

impl From<E2eSessionBinding> for E2eSessionBindingWire {
    fn from(binding: E2eSessionBinding) -> Self {
        Self {
            session_id: binding.session_id.into(),
            profile: binding.profile,
            gateway_peer_id: binding.gateway_peer_id.to_string(),
        }
    }
}

/// Serde adapter for [`ClipboardPolicy`] (which lives in `pqpn-transport` without `serde`).
pub mod serde_clipboard_policy {
    use super::{ClipboardPolicy, Deserializer, Serialize, Serializer};
    use serde::Deserialize as _;

    /// Serialize [`ClipboardPolicy`] as its canonical lowercase string.
    ///
    /// # Errors
    ///
    /// Propagates serializer errors.
    pub fn serialize<S: Serializer>(
        policy: &ClipboardPolicy,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        policy.as_str().serialize(serializer)
    }

    /// Strictly deserialize [`ClipboardPolicy`], rejecting unknown values.
    ///
    /// # Errors
    ///
    /// Returns a serde deserialization error on invalid clipboard policy names.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<ClipboardPolicy, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse::<ClipboardPolicy>()
            .map_err(serde::de::Error::custom)
    }
}

/// Serde adapter for `Option<ClipboardPolicy>`.
pub mod serde_opt_clipboard_policy {
    use super::{ClipboardPolicy, Deserializer, Serialize, Serializer};
    use serde::Deserialize as _;

    /// Serialize `Option<ClipboardPolicy>` as an optional lowercase string.
    ///
    /// # Errors
    ///
    /// Propagates serializer errors.
    pub fn serialize<S: Serializer>(
        policy: &Option<ClipboardPolicy>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        policy.map(ClipboardPolicy::as_str).serialize(serializer)
    }

    /// Strictly deserialize `Option<ClipboardPolicy>`, rejecting unknown values.
    ///
    /// # Errors
    ///
    /// Returns a serde deserialization error on invalid clipboard policy names.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Option<ClipboardPolicy>, D::Error> {
        let raw = Option::<String>::deserialize(deserializer)?;
        raw.map(|s| {
            s.parse::<ClipboardPolicy>()
                .map_err(serde::de::Error::custom)
        })
        .transpose()
    }
}

/// Serde adapter for [`FileTransferPolicy`] (which lives in `pqpn-transport` without `serde`).
pub mod serde_file_transfer_policy {
    use super::{Deserializer, FileTransferPolicy, Serialize, Serializer};
    use serde::Deserialize as _;

    /// Serialize [`FileTransferPolicy`] as its canonical lowercase string.
    ///
    /// # Errors
    ///
    /// Propagates serializer errors.
    pub fn serialize<S: Serializer>(
        policy: &FileTransferPolicy,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        policy.as_str().serialize(serializer)
    }

    /// Strictly deserialize [`FileTransferPolicy`], rejecting unknown values.
    ///
    /// # Errors
    ///
    /// Returns a serde deserialization error on invalid file transfer policy names.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<FileTransferPolicy, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse::<FileTransferPolicy>()
            .map_err(serde::de::Error::custom)
    }
}

/// Serde adapter for `Option<FileTransferPolicy>`.
pub mod serde_opt_file_transfer_policy {
    use super::{Deserializer, FileTransferPolicy, Serialize, Serializer};
    use serde::Deserialize as _;

    /// Serialize `Option<FileTransferPolicy>` as an optional lowercase string.
    ///
    /// # Errors
    ///
    /// Propagates serializer errors.
    pub fn serialize<S: Serializer>(
        policy: &Option<FileTransferPolicy>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        policy.map(FileTransferPolicy::as_str).serialize(serializer)
    }

    /// Strictly deserialize `Option<FileTransferPolicy>`, rejecting unknown values.
    ///
    /// # Errors
    ///
    /// Returns a serde deserialization error on invalid file transfer policy names.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Option<FileTransferPolicy>, D::Error> {
        let raw = Option::<String>::deserialize(deserializer)?;
        raw.map(|s| {
            s.parse::<FileTransferPolicy>()
                .map_err(serde::de::Error::custom)
        })
        .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_pin_accepts_plain_and_colon_hex_and_rejects_malformed() {
        let hex64 = "deadbeef".repeat(8);
        let p1: Sha256Pin = hex64.parse().expect("64 hex");
        assert_eq!(p1.to_string(), hex64);

        let colons = vec!["DE"; 32].join(":");
        let p2: Sha256Pin = colons.parse().expect("colon hex");
        assert_eq!(p2.as_bytes(), &[0xde; 32]);
        assert_eq!(p2.to_string(), "de".repeat(32));

        assert!("deadbeef".parse::<Sha256Pin>().is_err());
        assert!("zz".repeat(32).parse::<Sha256Pin>().is_err());
        assert!(vec!["DE"; 31].join(":").parse::<Sha256Pin>().is_err());
    }

    #[test]
    fn frame_dimensions_enforce_bounds() {
        let d: FrameDimensions = "1920x1080".parse().expect("1080p");
        assert_eq!((d.width(), d.height()), (1920, 1080));
        assert_eq!(d.to_string(), "1920x1080");
        assert!("0x720".parse::<FrameDimensions>().is_err());
        assert!("8000x1080".parse::<FrameDimensions>().is_err());
        assert!("1920x5000".parse::<FrameDimensions>().is_err());
    }

    #[test]
    fn loopback_socket_addr_rejects_non_loopback() {
        assert!("127.0.0.1:3389".parse::<LoopbackSocketAddr>().is_ok());
        assert!("[::1]:3389".parse::<LoopbackSocketAddr>().is_ok());
        assert!("192.0.2.1:3389".parse::<LoopbackSocketAddr>().is_err());
        assert!("0.0.0.0:3389".parse::<LoopbackSocketAddr>().is_err());
    }

    #[test]
    fn display_backend_and_profile_mode_reject_unknown_values() {
        assert_eq!(
            "rdp".parse::<DisplayBackend>().unwrap(),
            DisplayBackend::Rdp
        );
        assert_eq!(
            "ironrdp".parse::<DisplayBackend>().unwrap(),
            DisplayBackend::IronRdp
        );
        assert!("vnc".parse::<DisplayBackend>().is_err());
        assert!("invalid".parse::<ProfileMode>().is_err());
    }
}
