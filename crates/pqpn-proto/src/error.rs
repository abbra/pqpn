//! Protocol error types for `pqpn-proto`.

use std::fmt;

use pqpn_crypto::PeerId;

/// Convenience result alias for protocol operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by the PQPN protocol state machine and wire codec.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Underlying cryptographic error.
    Crypto(pqpn_crypto::Error),
    /// Wire message or frame is malformed or truncated.
    Malformed(&'static str),
    /// Protocol version is not supported.
    UnsupportedVersion(u8),
    /// Client side: the gateway's identity is not the pinned [`PeerId`]; holds the one it sent.
    WrongGateway(PeerId),
    /// Gateway side: the client's [`PeerId`] is not allowlisted.
    UnauthorizedPeer(PeerId),
    /// Frame belongs to a different session.
    SessionMismatch,
    /// Frame epoch does not match the active or previous grace epoch.
    UnknownEpoch(u32),
    /// Frame payload exceeded the maximum allowed length.
    FrameTooLarge(usize),
    /// Negotiated cipher suite does not match the local identity or KEM key.
    SuiteMismatch,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(err) => write!(f, "crypto error: {err}"),
            Self::Malformed(what) => write!(f, "malformed {what}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported protocol version: {v}"),
            Self::WrongGateway(id) => write!(
                f,
                "gateway identity does not match the pinned peer ID: the gateway is {id}"
            ),
            Self::UnauthorizedPeer(id) => write!(f, "unauthorized peer: {id}"),
            Self::SessionMismatch => f.write_str("frame session id mismatch"),
            Self::UnknownEpoch(e) => write!(f, "unknown traffic epoch: {e}"),
            Self::FrameTooLarge(n) => write!(f, "frame payload too large: {n} bytes"),
            Self::SuiteMismatch => f.write_str("cipher suite does not match key algorithm"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Crypto(err) => Some(err),
            _ => None,
        }
    }
}

impl From<pqpn_crypto::Error> for Error {
    fn from(err: pqpn_crypto::Error) -> Self {
        Self::Crypto(err)
    }
}
