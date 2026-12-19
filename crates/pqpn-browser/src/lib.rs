//! Protected-context browser integration for PQPN.
//!
//! This crate provides the browser-facing layer of a PQPN client: a
//! fail-closed TCP stream adapter that verifies the destination address space
//! before a stream carries data, and a lifecycle that only lets a stream move
//! to the data-carrying [`Open`] state once the gateway has confirmed the
//! destination.
//!
//! The design is Chromium-first: the adapter records the *actual* connected
//! IP and port (not just the requested `host:port`) so the browser engine can
//! run its local-network and address-space checks against the peer the gateway
//! really dialed.
//!
//! [`Open`]: stream::Open

pub mod stream;
pub mod verify;

pub use stream::{
    BrowserAdapter, BrowserStream, BrowserStreamState, Closed, ConfirmedDestination, Connecting,
    Idle, Open, OpenedStream, StreamBackend, TunnelMuxBackend,
};
pub use verify::{AddressSpaceVerifier, BlockReason, Verdict};

/// Convenience result alias for browser operations.
pub type Result<T, E = BrowserError> = std::result::Result<T, E>;

/// Errors produced by the protected-context browser stream adapter.
#[derive(Debug)]
#[non_exhaustive]
pub enum BrowserError {
    /// Address-space verification denied the destination.
    Blocked(crate::verify::BlockReason),
    /// The destination host could not be resolved.
    DnsFailure,
    /// The underlying PQPN tunnel or stream shut down.
    TunnelClosed,
    /// The underlying PQPN transport returned an error.
    Transport(pqpn_transport::Error),
}

impl core::fmt::Display for BrowserError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Blocked(reason) => write!(f, "destination blocked: {reason:?}"),
            Self::DnsFailure => f.write_str("destination host could not be resolved"),
            Self::TunnelClosed => f.write_str("PQPN tunnel or stream closed"),
            Self::Transport(err) => write!(f, "PQPN transport error: {err}"),
        }
    }
}

impl std::error::Error for BrowserError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(err) => Some(err),
            Self::Blocked(_) | Self::DnsFailure | Self::TunnelClosed => None,
        }
    }
}

impl From<pqpn_transport::Error> for BrowserError {
    fn from(err: pqpn_transport::Error) -> Self {
        Self::Transport(err)
    }
}
