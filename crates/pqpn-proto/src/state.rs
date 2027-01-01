//! Sealed typestate traits and state types for the PQPN session state machine.
//!
//! Each protocol phase is represented by a distinct type implementing
//! [`SessionState`]. Capability traits ([`AuthenticatedState`],
//! [`TrafficState`], [`RekeyableState`]) unlock methods only in the states
//! where they are cryptographically valid:
//!
//! - You cannot encrypt or decrypt data frames before the mutual post-quantum
//!   handshake completes (`TrafficState` is implemented only for [`Established`]
//!   and [`Rekeying`]).
//! - You cannot start a second overlapping rekey while one is already in flight
//!   (`RekeyableState` is implemented only for [`Established`]).
//! - Closing a session consumes `Session<R, S>` by value and returns
//!   `Session<R, Closed>`, wiping all key material.

use std::fmt;
use std::sync::Mutex;
use std::sync::atomic::AtomicU64;

use pqpn_crypto::{
    CipherSuite, IdentityPublicKey, KemKeyPair, PeerId, ReplayWindow, SecretBuf, TrafficKey,
};

use crate::frame::SessionId;

pub(crate) mod private {
    pub trait Sealed {}
}

// ── Role typestate trait ────────────────────────────────────────────────────

/// Sealed typestate trait distinguishing the initiator ([`Client`]) from the
/// responder ([`Server`]).
pub trait Role: private::Sealed + fmt::Debug {
    /// Human-readable role name.
    const NAME: &'static str;
    /// `true` for [`Client`], `false` for [`Server`].
    const IS_CLIENT: bool;
}

/// Client (initiator) role marker.
#[derive(Debug, Clone, Copy)]
pub struct Client;

/// Server (responder) role marker.
#[derive(Debug, Clone, Copy)]
pub struct Server;

impl private::Sealed for Client {}
impl private::Sealed for Server {}

impl Role for Client {
    const NAME: &'static str = "client";
    const IS_CLIENT: bool = true;
}

impl Role for Server {
    const NAME: &'static str = "server";
    const IS_CLIENT: bool = false;
}

// ── SessionState and capability typestate traits ────────────────────────────

/// Sealed typestate trait implemented by every state of a [`Session`](crate::Session).
pub trait SessionState: private::Sealed + fmt::Debug {
    /// Human-readable phase name for diagnostics and tracing.
    const NAME: &'static str;
}

/// Capability trait for states in which the remote peer has been
/// cryptographically authenticated via ML-DSA.
pub trait AuthenticatedState: SessionState {
    /// The negotiated 128-bit session identifier.
    fn session_id(&self) -> SessionId;
    /// The authenticated remote peer's [`PeerId`].
    fn peer_id(&self) -> PeerId;
    /// The negotiated post-quantum [`CipherSuite`].
    fn suite(&self) -> CipherSuite;
    /// Current key epoch (starts at `0` after handshake, increments on each rekey).
    fn epoch(&self) -> u32;
}

/// Capability trait for states that hold active directional AEAD traffic keys.
///
/// Implemented **only** for [`Established`] and [`Rekeying`].
pub trait TrafficState: AuthenticatedState {
    #[doc(hidden)]
    fn keys(&self) -> &ActiveKeys;
    #[doc(hidden)]
    fn keys_mut(&mut self) -> &mut ActiveKeys;
}

/// Capability trait for states permitted to initiate a new ML-KEM epoch rekey.
///
/// Implemented **only** for [`Established`], preventing concurrent overlapping
/// rekey exchanges at compile time.
pub trait RekeyableState: TrafficState {}

// ── Active key material (private to Established & Rekeying) ─────────────────

/// Directional AEAD keys, counters, replay window, and rekey chaining secret
/// for an authenticated session epoch.
#[doc(hidden)]
pub struct ActiveKeys {
    pub(crate) session_id: SessionId,
    pub(crate) peer_id: PeerId,
    pub(crate) peer_public_key: IdentityPublicKey,
    pub(crate) suite: CipherSuite,
    pub(crate) epoch: u32,
    pub(crate) handshake_hash: Vec<u8>,
    pub(crate) send_key: TrafficKey,
    pub(crate) recv_key: TrafficKey,
    pub(crate) send_counter: AtomicU64,
    pub(crate) recv_window: Mutex<ReplayWindow>,
    pub(crate) rekey_secret: SecretBuf,
    /// Previous epoch receive key kept briefly so in-flight frames during
    /// epoch rotation are decrypted cleanly without drops.
    pub(crate) prev_recv: Option<(u32, TrafficKey, Mutex<ReplayWindow>)>,
}

impl fmt::Debug for ActiveKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveKeys")
            .field("session_id", &self.session_id)
            .field("peer_id", &self.peer_id)
            .field("suite", &self.suite)
            .field("epoch", &self.epoch)
            .field("send_counter", &self.send_counter)
            .finish_non_exhaustive()
    }
}

// ── Concrete state types ────────────────────────────────────────────────────

/// Initial state before any handshake message has been sent or received.
#[derive(Debug, Default)]
pub struct Init;

/// Client state after sending [`ClientHello`](crate::ClientHello), awaiting
/// [`ServerHello`](crate::ServerHello).
pub struct HelloSent {
    pub(crate) suite: CipherSuite,
    pub(crate) pinned_server: PeerId,
    pub(crate) ephemeral_kem: KemKeyPair,
    pub(crate) client_hello_bytes: Vec<u8>,
}

impl fmt::Debug for HelloSent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HelloSent")
            .field("suite", &self.suite)
            .field("pinned_server", &self.pinned_server)
            .finish_non_exhaustive()
    }
}

/// Server state after sending [`ServerHello`](crate::ServerHello), awaiting
/// [`ClientFinish`](crate::ClientFinish).
pub struct AwaitingFinish {
    pub(crate) suite: CipherSuite,
    pub(crate) session_id: SessionId,
    pub(crate) client_identity: IdentityPublicKey,
    pub(crate) ss_1: SecretBuf,
    pub(crate) transcript_h1: Vec<u8>,
}

impl fmt::Debug for AwaitingFinish {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwaitingFinish")
            .field("suite", &self.suite)
            .field("session_id", &self.session_id)
            .field("client_peer_id", &self.client_identity.peer_id())
            .finish_non_exhaustive()
    }
}

/// Fully authenticated, active VPN session state ready for data-plane frames
/// and epoch rekeying.
#[derive(Debug)]
pub struct Established {
    pub(crate) keys: ActiveKeys,
}

/// Authenticated session with an in-flight ML-KEM rekey (`RekeyInit` sent,
/// awaiting peer's `RekeyAck`). Data frames continue flowing seamlessly.
pub struct Rekeying {
    pub(crate) keys: ActiveKeys,
    pub(crate) pending_kem: KemKeyPair,
}

impl fmt::Debug for Rekeying {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rekeying")
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}

/// Terminal state after graceful teardown. All cryptographic keys have been
/// dropped and zeroized.
#[derive(Debug, Clone, Copy)]
pub struct Closed {
    pub(crate) session_id: SessionId,
    pub(crate) peer_id: PeerId,
    pub(crate) final_epoch: u32,
}

impl Closed {
    /// The session identifier of the closed session.
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// The remote peer identifier of the closed session.
    #[must_use]
    pub const fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// The last key epoch reached before closing.
    #[must_use]
    pub const fn final_epoch(&self) -> u32 {
        self.final_epoch
    }
}

// ── Trait implementations ───────────────────────────────────────────────────

impl private::Sealed for Init {}
impl private::Sealed for HelloSent {}
impl private::Sealed for AwaitingFinish {}
impl private::Sealed for Established {}
impl private::Sealed for Rekeying {}
impl private::Sealed for Closed {}

impl SessionState for Init {
    const NAME: &'static str = "Init";
}

impl SessionState for HelloSent {
    const NAME: &'static str = "HelloSent";
}

impl SessionState for AwaitingFinish {
    const NAME: &'static str = "AwaitingFinish";
}

impl SessionState for Established {
    const NAME: &'static str = "Established";
}

impl SessionState for Rekeying {
    const NAME: &'static str = "Rekeying";
}

impl SessionState for Closed {
    const NAME: &'static str = "Closed";
}

impl AuthenticatedState for Established {
    fn session_id(&self) -> SessionId {
        self.keys.session_id
    }

    fn peer_id(&self) -> PeerId {
        self.keys.peer_id
    }

    fn suite(&self) -> CipherSuite {
        self.keys.suite
    }

    fn epoch(&self) -> u32 {
        self.keys.epoch
    }
}

impl AuthenticatedState for Rekeying {
    fn session_id(&self) -> SessionId {
        self.keys.session_id
    }

    fn peer_id(&self) -> PeerId {
        self.keys.peer_id
    }

    fn suite(&self) -> CipherSuite {
        self.keys.suite
    }

    fn epoch(&self) -> u32 {
        self.keys.epoch
    }
}

impl TrafficState for Established {
    fn keys(&self) -> &ActiveKeys {
        &self.keys
    }

    fn keys_mut(&mut self) -> &mut ActiveKeys {
        &mut self.keys
    }
}

impl TrafficState for Rekeying {
    fn keys(&self) -> &ActiveKeys {
        &self.keys
    }

    fn keys_mut(&mut self) -> &mut ActiveKeys {
        &mut self.keys
    }
}

impl RekeyableState for Established {}
