//! Cryptographic error types for `pqpn-crypto`.

use std::fmt;

use native_ossl::error::ErrorStack;

/// Convenience result alias for cryptographic operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors produced by `pqpn-crypto` operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// An underlying OpenSSL error.
    OpenSsl(ErrorStack),
    /// OpenSSL system crypto policy could not be queried.
    SystemPolicy(ErrorStack),
    /// An algorithm is disabled by the host's system crypto policy.
    DisabledBySystemPolicy(&'static str),
    /// Input bytes, key length, or encoding are malformed.
    Malformed(&'static str),
    /// Algorithm identifier is not supported.
    UnsupportedAlgorithm(u8),
    /// Key type is not supported by this crate.
    UnsupportedKey,
    /// ML-DSA signature verification failed.
    InvalidSignature,
    /// AEAD authentication or decryption failed.
    DecryptionFailed,
    /// Packet counter was replayed or fell behind the replay window.
    ReplayDetected,
    /// Packet counter overflowed `u64::MAX`.
    CounterExhausted,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenSsl(err) => write!(f, "openssl error: {err}"),
            Self::SystemPolicy(err) => write!(f, "system crypto policy error: {err}"),
            Self::DisabledBySystemPolicy(alg) => {
                write!(f, "algorithm disabled by system crypto policy: {alg}")
            }
            Self::Malformed(what) => write!(f, "malformed {what}"),
            Self::UnsupportedAlgorithm(id) => write!(f, "unsupported algorithm id: {id:#04x}"),
            Self::UnsupportedKey => f.write_str("unsupported key type"),
            Self::InvalidSignature => f.write_str("invalid post-quantum signature"),
            Self::DecryptionFailed => f.write_str("aead decryption failed"),
            Self::ReplayDetected => f.write_str("replayed or stale packet counter"),
            Self::CounterExhausted => f.write_str("packet counter exhausted; rekey required"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::OpenSsl(err) | Self::SystemPolicy(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ErrorStack> for Error {
    fn from(err: ErrorStack) -> Self {
        Self::OpenSsl(err)
    }
}
