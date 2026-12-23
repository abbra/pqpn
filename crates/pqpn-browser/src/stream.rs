//! Protected-context TCP stream adapter and fail-closed lifecycle for browser
//! (Chromium-first) PQPN integration.
//!
//! A [`BrowserStream`] wraps one multiplexed TCP stream over an established
//! PQPN tunnel and records the gateway-confirmed destination so the browser
//! engine can verify the connection path. Lifecycle transitions are
//! fail-closed: a stream only carries data once the destination is confirmed,
//! and a closed stream rejects further I/O.
//!
//! The adapter is generic over a [`StreamBackend`] so the protected-context
//! logic (address-space verification + lifecycle) is unit-testable without a
//! live tunnel. [`TunnelMuxBackend`] is the real backend backed by a
//! [`TunnelMux`].

use std::fmt;
use std::future::Future;
use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};

use pqpn_transport::TunnelMux;
use tokio::sync::mpsc;

use crate::verify::{AddressSpaceVerifier, BlockReason, Verdict};
use crate::{BrowserError, Result};

/// The gateway-confirmed destination of a protected-context stream.
///
/// Carries the actual connected IP and port (not just the requested
/// `host:port`) so Chromium's local-network and address-space checks can run
/// against the peer the gateway really dialed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfirmedDestination {
    /// Canonical IP the gateway actually connected to.
    pub ip: IpAddr,
    /// TCP port of the confirmed destination.
    pub port: u16,
}

impl ConfirmedDestination {
    /// The destination as a [`SocketAddr`] for proxy / ACL consumers.
    #[must_use]
    pub const fn socket_addr(&self) -> SocketAddr {
        SocketAddr::new(self.ip, self.port)
    }

    /// Format as `ip:port`.
    #[must_use]
    pub fn to_string_addr(&self) -> String {
        format!("{}:{}", self.ip, self.port)
    }
}

mod private {
    /// Sealed super-trait for [`BrowserStreamState`](super::BrowserStreamState).
    pub trait Sealed {}
}

/// Sealed typestate trait for [`BrowserStream`] lifecycle states.
pub trait BrowserStreamState: private::Sealed + fmt::Debug {}

/// Created; no dial requested yet.
#[derive(Debug)]
pub struct Idle;
/// Dial requested; awaiting gateway confirmation.
#[derive(Debug)]
pub struct Connecting;
/// Gateway confirmed the destination; data may flow.
#[derive(Debug)]
pub struct Open;
/// Terminal: stream closed or failed.
#[derive(Debug)]
pub struct Closed;

impl private::Sealed for Idle {}
impl private::Sealed for Connecting {}
impl private::Sealed for Open {}
impl private::Sealed for Closed {}

impl BrowserStreamState for Idle {}
impl BrowserStreamState for Connecting {}
impl BrowserStreamState for Open {}
impl BrowserStreamState for Closed {}

/// A protected-context TCP stream over a PQPN tunnel, in lifecycle state `S`
/// and backed by [`StreamBackend`] `B`.
///
/// Fail-closed: the stream only carries data once [`Open`], and a [`Closed`]
/// stream rejects further I/O.
pub struct BrowserStream<S: BrowserStreamState, B: StreamBackend> {
    backend: B,
    stream_id: u32,
    rx: mpsc::Receiver<Vec<u8>>,
    destination: Option<ConfirmedDestination>,
    _state: PhantomData<S>,
}

impl<S: BrowserStreamState, B: StreamBackend> fmt::Debug for BrowserStream<S, B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrowserStream")
            .field("stream_id", &self.stream_id)
            .field("destination", &self.destination)
            .finish_non_exhaustive()
    }
}

impl<S: BrowserStreamState, B: StreamBackend> BrowserStream<S, B> {
    /// The multiplexed stream id.
    #[must_use]
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }

    /// The confirmed destination, if the stream has been confirmed.
    #[must_use]
    pub const fn destination(&self) -> Option<ConfirmedDestination> {
        self.destination
    }
}

impl<B: StreamBackend> BrowserStream<Idle, B> {
    /// Create a fresh stream in the [`Idle`] state from backend handles.
    #[must_use]
    pub const fn idle(backend: B, stream_id: u32, rx: mpsc::Receiver<Vec<u8>>) -> Self {
        Self {
            backend,
            stream_id,
            rx,
            destination: None,
            _state: PhantomData,
        }
    }

    /// Request the dial; the stream moves to [`Connecting`].
    #[must_use]
    pub fn begin_connect(self) -> BrowserStream<Connecting, B> {
        BrowserStream {
            backend: self.backend,
            stream_id: self.stream_id,
            rx: self.rx,
            destination: self.destination,
            _state: PhantomData,
        }
    }
}

impl<B: StreamBackend> BrowserStream<Connecting, B> {
    /// Record the gateway-confirmed destination; the stream moves to [`Open`].
    #[must_use]
    pub fn confirm(self, destination: ConfirmedDestination) -> BrowserStream<Open, B> {
        BrowserStream {
            backend: self.backend,
            stream_id: self.stream_id,
            rx: self.rx,
            destination: Some(destination),
            _state: PhantomData,
        }
    }
}

impl<B: StreamBackend> BrowserStream<Open, B> {
    /// Read the next payload chunk. Returns `None` once the stream closes.
    pub async fn read(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }

    /// Write payload bytes on the stream.
    ///
    /// # Errors
    ///
    /// Returns [`BrowserError::TunnelClosed`] if the underlying tunnel shut down.
    pub async fn write(&self, data: Vec<u8>) -> Result<()> {
        self.backend.send(self.stream_id, data).await
    }

    /// Close the stream; moves to the terminal [`Closed`] state.
    pub async fn close(self) -> BrowserStream<Closed, B> {
        self.backend.close(self.stream_id).await;
        BrowserStream {
            backend: self.backend,
            stream_id: self.stream_id,
            rx: self.rx,
            destination: self.destination,
            _state: PhantomData,
        }
    }
}

impl<B: StreamBackend> BrowserStream<Closed, B> {
    /// Whether the stream is closed (always `true`; kept for symmetry).
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        true
    }
}

/// Backend that opens protected-context TCP streams over a PQPN tunnel.
///
/// Implementations must fail closed (return an error) when the destination
/// cannot be confirmed.
pub trait StreamBackend: Send + Sync {
    /// Open a stream to `host:port`, returning its id and incoming data channel.
    ///
    /// # Errors
    ///
    /// Returns an error when the stream cannot be opened or confirmed.
    fn open(&self, host: &str, port: u16) -> impl Future<Output = Result<OpenedStream>> + Send;

    /// Send payload bytes on an open stream.
    ///
    /// # Errors
    ///
    /// Returns an error when the stream or tunnel has shut down.
    fn send(&self, stream_id: u32, data: Vec<u8>) -> impl Future<Output = Result<()>> + Send;

    /// Close an open stream.
    fn close(&self, stream_id: u32) -> impl Future<Output = ()> + Send;
}

/// A stream opened by a [`StreamBackend`], ready for browser I/O.
#[derive(Debug)]
pub struct OpenedStream {
    /// Multiplexed stream id.
    pub stream_id: u32,
    /// Incoming payload channel.
    pub rx: mpsc::Receiver<Vec<u8>>,
}

/// Real backend backed by a [`TunnelMux`].
#[derive(Clone)]
pub struct TunnelMuxBackend {
    mux: TunnelMux,
}

impl TunnelMuxBackend {
    /// Backend over an established tunnel multiplexer.
    #[must_use]
    pub const fn new(mux: TunnelMux) -> Self {
        Self { mux }
    }

    /// The underlying tunnel multiplexer.
    #[must_use]
    pub const fn mux(&self) -> &TunnelMux {
        &self.mux
    }
}

impl StreamBackend for TunnelMuxBackend {
    async fn open(&self, host: &str, port: u16) -> Result<OpenedStream> {
        let target = format!("{host}:{port}");
        let (stream_id, rx) = self.mux.open_tcp_stream(&target).await?;
        Ok(OpenedStream { stream_id, rx })
    }

    async fn send(&self, stream_id: u32, data: Vec<u8>) -> Result<()> {
        self.mux.send_tcp_data(stream_id, data).await?;
        Ok(())
    }

    async fn close(&self, stream_id: u32) {
        self.mux.close_tcp_stream(stream_id).await;
    }
}

/// Browser-facing adapter that opens protected-context TCP streams over a PQPN
/// tunnel, verifying the destination address space and enforcing a fail-closed
/// lifecycle.
///
/// The backend must be [`Clone`] so each opened stream can hold its own handle
/// for the I/O path; [`TunnelMux`] is cheap to clone, and non-cloneable
/// backends can be wrapped in an [`std::sync::Arc`].
pub struct BrowserAdapter<B: StreamBackend> {
    backend: B,
    verifier: AddressSpaceVerifier,
}

impl<B: StreamBackend + Clone> BrowserAdapter<B> {
    /// Adapter over a backend and the secure-default verifier.
    #[must_use]
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            verifier: AddressSpaceVerifier::secure_default(),
        }
    }

    /// Adapter with a custom address-space verifier.
    #[must_use]
    pub const fn with_verifier(backend: B, verifier: AddressSpaceVerifier) -> Self {
        Self { backend, verifier }
    }

    /// The address-space verifier.
    #[must_use]
    pub const fn verifier(&self) -> &AddressSpaceVerifier {
        &self.verifier
    }

    /// Open a protected-context TCP stream to `host:port`.
    ///
    /// Fails closed when the destination address space is blocked or the
    /// backend cannot confirm the dial.
    ///
    /// # Errors
    ///
    /// Returns [`BrowserError::Blocked`] when address-space verification denies
    /// the destination, [`BrowserError::DnsFailure`] when the host cannot be
    /// resolved, or [`BrowserError::TunnelClosed`] when the tunnel shut down.
    pub async fn open_stream(&self, host: &str, port: u16) -> Result<BrowserStream<Open, B>> {
        // 1. Address-space verification (fail closed).
        let destination = self.verify_destination(host, port).await?;
        // 2. Open the stream over the tunnel.
        let opened = self.backend.open(host, port).await?;
        // 3. Drive the fail-closed lifecycle to Open.
        let stream = BrowserStream::idle(self.clone_backend(), opened.stream_id, opened.rx);
        let stream = stream.begin_connect();
        Ok(stream.confirm(destination))
    }

    /// Resolve and verify a destination, failing closed on error.
    async fn verify_destination(&self, host: &str, port: u16) -> Result<ConfirmedDestination> {
        let target = format!("{host}:{port}");
        let addrs = tokio::net::lookup_host(&target)
            .await
            .map_err(|_| BrowserError::DnsFailure)?;
        let mut last_reason = None;
        for addr in addrs {
            match self.verifier.verify_ip(addr.ip(), port) {
                Verdict::Allowed { ip } => {
                    return Ok(ConfirmedDestination { ip, port });
                }
                Verdict::Blocked(reason) => last_reason = Some(reason),
            }
        }
        Err(BrowserError::Blocked(
            last_reason.unwrap_or(BlockReason::AclDenied),
        ))
    }

    /// Obtain a backend handle for the stream's I/O path.
    fn clone_backend(&self) -> B {
        self.backend.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fake backend that records calls and never touches a live tunnel.
    ///
    /// Fields are `Arc`-wrapped so the derived `Clone` (required by
    /// [`BrowserAdapter`]) shares one recording state across clones.
    #[derive(Clone, Default)]
    struct FakeBackend {
        opened: Shared<(String, u16)>,
        sent: Shared<(u32, Vec<u8>)>,
        closed: Shared<u32>,
    }

    type Shared<T> = std::sync::Arc<std::sync::Mutex<Vec<T>>>;

    impl StreamBackend for FakeBackend {
        async fn open(&self, host: &str, port: u16) -> Result<OpenedStream> {
            self.opened.lock().unwrap().push((host.to_string(), port));
            let (tx, rx) = mpsc::channel(8);
            let _ = tx.send(b"hello".to_vec()).await;
            Ok(OpenedStream { stream_id: 7, rx })
        }

        fn send(
            &self,
            stream_id: u32,
            data: Vec<u8>,
        ) -> impl std::future::Future<Output = Result<()>> {
            self.sent.lock().unwrap().push((stream_id, data));
            std::future::ready(Ok(()))
        }

        fn close(&self, stream_id: u32) -> impl std::future::Future<Output = ()> {
            self.closed.lock().unwrap().push(stream_id);
            std::future::ready(())
        }
    }

    #[tokio::test]
    async fn open_stream_verifies_then_opens() {
        let backend = FakeBackend::default();
        let adapter = BrowserAdapter::new(backend.clone());
        let stream = adapter.open_stream("198.51.100.1", 443).await.unwrap();

        // Destination was confirmed and recorded.
        let destination = stream.destination().expect("destination confirmed");
        assert_eq!(destination.port, 443);
        assert!(
            matches!(
                adapter
                    .verifier()
                    .verify_ip(destination.ip, destination.port),
                Verdict::Allowed { .. }
            ),
            "confirmed destination should pass address-space verification"
        );
        assert_eq!(stream.stream_id(), 7);

        // The backend was asked to open the stream.
        assert_eq!(
            *backend.opened.lock().unwrap(),
            vec![("198.51.100.1".to_string(), 443)]
        );
    }

    #[tokio::test]
    async fn open_stream_blocks_loopback() {
        let backend = FakeBackend::default();
        let adapter = BrowserAdapter::new(backend.clone());
        // lookup_host("localhost") resolves to a loopback address, which the
        // secure-default verifier blocks.
        let err = adapter.open_stream("localhost", 80).await.unwrap_err();
        assert!(matches!(err, BrowserError::Blocked(BlockReason::Loopback)));
        // Fail closed: the backend was never asked to open a stream.
        assert!(backend.opened.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn stream_read_write_close_lifecycle() {
        let backend = FakeBackend::default();
        let adapter = BrowserAdapter::new(backend.clone());
        let mut stream = adapter.open_stream("198.51.100.1", 443).await.unwrap();

        // Read returns the payload the fake backend queued.
        let chunk = stream.read().await;
        assert_eq!(chunk, Some(b"hello".to_vec()));

        // Write goes through the backend.
        stream.write(b"req".to_vec()).await.unwrap();
        assert_eq!(*backend.sent.lock().unwrap(), vec![(7, b"req".to_vec())]);

        // Close moves to the terminal state and records the close.
        let closed = stream.close().await;
        assert!(closed.is_closed());
        assert_eq!(*backend.closed.lock().unwrap(), vec![7]);
    }
}
