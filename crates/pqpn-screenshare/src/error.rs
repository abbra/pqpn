//! Error type for [`crate`].

use std::fmt;

/// Result alias for `pqpn-screenshare` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Failure returned by screenshare E2E, trust, backend, host, or viewer logic.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Post-quantum cryptography error.
    Crypto(pqpn_crypto::Error),
    /// Inner or outer `pqpn/v1` protocol error.
    Proto(pqpn_proto::Error),
    /// Transport error on the outer gateway tunnel.
    Transport(pqpn_transport::Error),
    /// I/O error (sockets, files, subprocesses).
    Io(std::io::Error),
    /// JSON serialization/deserialization error.
    Json(serde_json::Error),
    /// TOML configuration parse error.
    Toml(toml::de::Error),
    /// Host identity trust verification failed (TOFU mismatch or invalid seal attestation).
    Trust(String),
    /// Policy, RPC, or backend lifecycle failure.
    Protocol(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(e) => write!(f, "crypto error: {e}"),
            Self::Proto(e) => write!(f, "protocol error: {e}"),
            Self::Transport(e) => write!(f, "transport error: {e}"),
            Self::Io(e) => write!(f, "i/o error: {e}"),
            Self::Json(e) => write!(f, "json error: {e}"),
            Self::Toml(e) => write!(f, "config parse error: {e}"),
            Self::Trust(msg) => write!(f, "host trust verification failed: {msg}"),
            Self::Protocol(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Crypto(e) => Some(e),
            Self::Proto(e) => Some(e),
            Self::Transport(e) => Some(e),
            Self::Io(e) => Some(e),
            Self::Json(e) => Some(e),
            Self::Toml(e) => Some(e),
            Self::Trust(_) | Self::Protocol(_) => None,
        }
    }
}

impl From<pqpn_crypto::Error> for Error {
    fn from(e: pqpn_crypto::Error) -> Self {
        Self::Crypto(e)
    }
}

impl From<pqpn_proto::Error> for Error {
    fn from(e: pqpn_proto::Error) -> Self {
        Self::Proto(e)
    }
}

impl From<pqpn_transport::Error> for Error {
    fn from(e: pqpn_transport::Error) -> Self {
        Self::Transport(e)
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self::Json(e)
    }
}

impl From<toml::de::Error> for Error {
    fn from(e: toml::de::Error) -> Self {
        Self::Toml(e)
    }
}
