# Browser engine adapter (`pqpn-browser`)

`crates/pqpn-browser` is a protected-context TCP stream adapter for embedding
PQPN into a Chromium-based browser engine. It verifies the destination address
space and drives a fail-closed stream lifecycle before any data flows. It is a
library for engine developers; people who only want to browse through a gateway
use the [browser extension](../client/browser.md).

## Types

The crate is generic over a `StreamBackend`, so the protected-context logic
(address-space verification + lifecycle) is unit-testable without a live
tunnel. `TunnelMuxBackend` is the real backend backed by a `TunnelMux`.

| Type | Role |
| --- | --- |
| `BrowserAdapter<B>` | Opens protected-context streams; holds the backend and an `AddressSpaceVerifier`. |
| `BrowserStream<S, B>` | One multiplexed TCP stream, typed by lifecycle state `S`. |
| `AddressSpaceVerifier` | Fail-closed destination address-space verification. |
| `StreamBackend` | Trait a backend implements: `open`, `send`, `close`. |
| `ConfirmedDestination` | The gateway-confirmed destination (actual IP + port). |

### Fail-closed lifecycle

A stream only carries data once its destination is confirmed, and a closed
stream rejects further I/O.

| State | Entered by | What it allows |
| --- | --- | --- |
| `Idle` | `BrowserStream::idle` | Request the dial (`begin_connect`). |
| `Connecting` | `begin_connect` | Record the confirmed destination (`confirm`). |
| `Open` | `confirm` | `read`, `write`, `close`. |
| `Closed` | `close` | Terminal; `is_closed` only. |

### Address-space verification

`AddressSpaceVerifier` fails closed: anything not explicitly allowed is
blocked. Browser-egress rules are enforced on top of a `DestinationAcl`:

- **Loopback** (`127.0.0.0/8`, `::1`) → `BlockReason::Loopback`.
- **Link-local / cloud metadata** (`169.254.0.0/16`, `fe80::/10`) →
  `BlockReason::LinkLocal`. The IPv4 range covers the EC2 metadata endpoint.
- **Unspecified** (`0.0.0.0`, `::`) → `BlockReason::Unspecified`.
- Anything the underlying ACL denies → `BlockReason::AclDenied`.

IPv4-mapped IPv6 literals (`::ffff:a.b.c.d`) are canonicalized onto IPv4 so
IPv4 rules cannot be bypassed via mapped addresses.

Use `AddressSpaceVerifier::secure_default()` for the secure default ACL, or
`AddressSpaceVerifier::with_acl(acl)` to layer a caller-supplied
`DestinationAcl` (browser-egress rules still apply).

## Chromium integration path

A Chromium-based engine embeds PQPN by routing its socket-dial and stream
management through the adapter. The two integration points are
`ConnectJobFactory` and `HttpStreamPool`.

### `ConnectJobFactory`

`ConnectJobFactory` is Chromium's entry point for establishing socket
connections: it creates `ConnectJob` objects (with HTTP-proxy and SOCKS
sub-factories) that perform the actual dial. A PQPN integration customizes
this path so the dial goes through the PQPN tunnel instead of a direct socket.

The connect job calls `BrowserAdapter::open_stream(host, port)`, which:

1. **Verifies the destination address space** (fail closed) via the
   `AddressSpaceVerifier`, so loopback, link-local, and unspecified targets are
   rejected before the dial is attempted.
2. **Opens the stream over the tunnel**, returning a `BrowserStream<Open, B>`.
3. **Records the gateway-confirmed destination** — the *actual* connected
   IP and port, not just the requested `host:port`.

Because the adapter records the real peer, Chromium's local-network and
address-space checks run against the destination the gateway really dialed.
This is the "Chromium-first" property of the crate: the confirmed IP/port is
first-class so the engine's checks see the true peer.

### `HttpStreamPool`

`HttpStreamPool` manages in-flight HTTP stream requests and maintains idle
stream sockets, grouping streams by origin and capping the number of open
streams. Each pooled stream maps to a `BrowserStream<Open, B>`:

| Pool action | Adapter call |
| --- | --- |
| Create a stream to an origin | `BrowserAdapter::open_stream(host, port)` |
| Per-stream I/O | `BrowserStream::read` / `BrowserStream::write` |
| Stream teardown | `BrowserStream::close` |

The fail-closed lifecycle guarantees a pooled stream only carries data once
its destination is confirmed, and a closed stream rejects further I/O.

## Example

```rust
use pqpn_browser::{BrowserAdapter, TunnelMuxBackend};
use pqpn_transport::TunnelMux;

# async fn example(mux: TunnelMux) -> pqpn_browser::Result<()> {
let adapter = BrowserAdapter::new(TunnelMuxBackend::new(mux));

// Verify the destination address space, then open a protected-context stream.
let mut stream = adapter.open_stream("example.com", 443).await?;

// The stream is already in the Open state: destination confirmed.
let destination = stream.destination().expect("destination confirmed");
println!("connected to {}", destination.to_string_addr());

stream.write(b"GET / HTTP/1.1\r\n\r\n".to_vec()).await?;
while let Some(chunk) = stream.read().await {
    // handle payload chunk
}
# Ok(())
# }
```

`open_stream` returns a stream already driven to `Open`, so callers get the
verified destination and a ready I/O handle in one call. Use the lower-level
`BrowserStream::idle` → `begin_connect` → `confirm` sequence when you need to
drive the lifecycle yourself (for example, to confirm a destination resolved
elsewhere).
