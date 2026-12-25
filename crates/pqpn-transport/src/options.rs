//! Client connection options: pre-connect socket hook and tunnel liveness.

use std::fmt;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpSocket, TcpStream, lookup_host};

type HookFn = dyn Fn(&TcpSocket) -> io::Result<()> + Send + Sync;

/// Runs on every outgoing TCP socket after it is created and before it
/// connects.
///
/// Android's `VpnService.protect(fd)` must be called here so the tunnel's own
/// connection bypasses the VPN instead of looping into it; the same hook can
/// bind a socket to a specific network or interface. If it fails the connect
/// is aborted, so traffic is never sent unprotected.
#[derive(Clone)]
pub struct SocketHook(Arc<HookFn>);

impl SocketHook {
    /// Wrap `hook`.
    pub fn new(hook: impl Fn(&TcpSocket) -> io::Result<()> + Send + Sync + 'static) -> Self {
        Self(Arc::new(hook))
    }
}

impl fmt::Debug for SocketHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SocketHook(..)")
    }
}

/// How long one address may take to accept. The system's own limit is over two
/// minutes, during which a fallback gateway or an error message would wait.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Connect to `addr`, running `hook` (if any) on each candidate socket first.
pub(crate) async fn connect_tcp(addr: &str, hook: Option<&SocketHook>) -> io::Result<TcpStream> {
    let mut last = None;
    for sa in lookup_host(addr).await? {
        let socket = if sa.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        if let Some(hook) = hook {
            (hook.0)(&socket)?;
        }
        match tokio::time::timeout(CONNECT_TIMEOUT, socket.connect(sa)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(err)) => last = Some(err),
            Err(_) => {
                last = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("connecting to {sa} timed out"),
                ));
            }
        }
    }
    Err(last.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "address resolved to nothing")
    }))
}

/// Client-side dead-peer detection for one gateway connection.
///
/// The client sends a sealed keepalive every `probe_interval` (the gateway
/// echoes it, which also keeps NAT mappings and the gateway's own deadline
/// alive). If nothing at all arrives for `dead_after`, the connection is
/// closed so the caller reconnects at once instead of waiting for TCP to time
/// out, which can take many minutes after a network change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Liveness {
    probe_interval: Duration,
    dead_after: Duration,
}

impl Liveness {
    /// Probe every 30 s, declare the peer dead after 90 s of silence.
    pub const DEFAULT: Self = Self {
        probe_interval: Duration::from_secs(30),
        dead_after: Duration::from_secs(90),
    };

    /// Choose the probe interval and silence limit. Longer intervals save
    /// battery on mobile; `dead_after` must allow at least two probes.
    ///
    /// # Errors
    ///
    /// Fails if `probe_interval` is zero or `dead_after < 2 * probe_interval`.
    pub fn new(probe_interval: Duration, dead_after: Duration) -> Result<Self, &'static str> {
        if probe_interval.is_zero() || dead_after < probe_interval * 2 {
            return Err("dead_after must be at least twice a non-zero probe_interval");
        }
        Ok(Self {
            probe_interval,
            dead_after,
        })
    }

    /// Time between keepalive probes.
    #[must_use]
    pub const fn probe_interval(self) -> Duration {
        self.probe_interval
    }

    /// Silence after which the connection is closed.
    #[must_use]
    pub const fn dead_after(self) -> Duration {
        self.dead_after
    }
}

impl Default for Liveness {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn hook_runs_before_connect_and_can_abort_it() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let ok = SocketHook::new(move |_| {
            seen.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        connect_tcp(&addr, Some(&ok)).await.expect("connect");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let deny = SocketHook::new(|_| Err(io::Error::other("protect failed")));
        let err = connect_tcp(&addr, Some(&deny)).await.expect_err("aborted");
        assert_eq!(err.to_string(), "protect failed");
        // Only the first connection ever reached the listener.
        listener.accept().await.expect("first");
        let second = tokio::time::timeout(Duration::from_millis(100), listener.accept()).await;
        assert!(
            second.is_err(),
            "aborted connect must not reach the network"
        );
    }

    #[test]
    fn liveness_rejects_windows_that_allow_fewer_than_two_probes() {
        let s = Duration::from_secs;
        assert!(Liveness::new(Duration::ZERO, s(10)).is_err());
        assert!(Liveness::new(s(10), s(19)).is_err());
        assert!(Liveness::new(s(10), s(20)).is_ok());
    }
}
