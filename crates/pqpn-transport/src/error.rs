//! Transport-layer error types for `pqpn-transport`.

use std::fmt;

/// Convenience result alias for transport operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors produced by HTTPS/2 transport, TLS, gateway, or proxy operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Underlying I/O error.
    Io(std::io::Error),
    /// TLS configuration or handshake error.
    Tls(rustls::Error),
    /// HTTP/2 framing or stream error.
    H2(h2::Error),
    /// HTTP request/response construction error.
    Http(http::Error),
    /// Post-quantum protocol error.
    Proto(pqpn_proto::Error),
    /// Post-quantum cryptographic error.
    Crypto(pqpn_crypto::Error),
    /// Unexpected HTTP status or protocol message.
    Protocol(&'static str),
    /// Tunnel or stream was closed.
    Closed,
}

impl Error {
    /// Whether this error came from the TLS layer (a failed handshake or
    /// certificate verification) rather than from the network or HTTP/2.
    #[must_use]
    pub fn is_tls_failure(&self) -> bool {
        match self {
            Self::Tls(_) => true,
            Self::Io(err) => err
                .get_ref()
                .is_some_and(<dyn std::error::Error + Send + Sync>::is::<rustls::Error>),
            _ => false,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "io error: {err}"),
            Self::Tls(err) => write!(f, "tls error: {err}"),
            Self::H2(err) => write!(f, "http/2 error: {err}"),
            Self::Http(err) => write!(f, "http error: {err}"),
            Self::Proto(err) => write!(f, "protocol error: {err}"),
            Self::Crypto(err) => write!(f, "crypto error: {err}"),
            Self::Protocol(msg) => write!(f, "transport protocol error: {msg}"),
            Self::Closed => f.write_str("tunnel closed"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Tls(err) => Some(err),
            Self::H2(err) => Some(err),
            Self::Http(err) => Some(err),
            Self::Proto(err) => Some(err),
            Self::Crypto(err) => Some(err),
            Self::Protocol(_) | Self::Closed => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<rustls::Error> for Error {
    fn from(err: rustls::Error) -> Self {
        Self::Tls(err)
    }
}

impl From<h2::Error> for Error {
    fn from(err: h2::Error) -> Self {
        Self::H2(err)
    }
}

impl From<http::Error> for Error {
    fn from(err: http::Error) -> Self {
        Self::Http(err)
    }
}

impl From<pqpn_proto::Error> for Error {
    fn from(err: pqpn_proto::Error) -> Self {
        Self::Proto(err)
    }
}

impl From<pqpn_crypto::Error> for Error {
    fn from(err: pqpn_crypto::Error) -> Self {
        Self::Crypto(err)
    }
}
