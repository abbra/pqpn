# PQPN protocol and implementation (`pqpn/v1`)

This document defines the protocol implemented by this workspace, not a
separate standard or a proposed browser transport. The Rust implementation is
the authority where behavior is not specified here. Wire formats, state
transitions, deployment policy, and evidence are distinguished below. PQPN is
an authenticated client–gateway tunnel; it is not an anonymity network.

## 1. Scope and architecture

A client authenticates a gateway using a provisioned peer identifier. A gateway
authorizes and authenticates a client identity, allocates a session, and relays
traffic. The normal carrier is a bidirectional HTTP/2 stream over TLS. PQPN
performs its own post-quantum handshake and protects each inner frame in
addition to the outer TLS connection.

```mermaid
flowchart LR
    app["Application or packet device"] --> adapter["SOCKS5 / CONNECT or L3 adapter"]
    adapter --> session["Client PQPN session"]
    session -->|"TLS 1.3 + HTTP/2; PQPN frames"| gateway["PQPN gateway"]
    gateway --> policy["Admission, routing and destination policy"]
    policy --> destination["Peer, gateway egress or destination"]
```

| Component | Role | Source |
| --- | --- | --- |
| `pqpn-crypto` | OpenSSL-backed identities, KEM, hashes, HKDF, AEAD and replay window | `crates/pqpn-crypto/src/` |
| `pqpn-proto` | I/O-free handshake, framing, rekey and route configuration | `crates/pqpn-proto/src/` |
| `pqpn-transport` | TLS/HTTP/2 carrier, gateway, multiplexing and local proxy | `crates/pqpn-transport/src/` |
| `pqpn-client`, `pqpn-tun`, `pqpn-android`, `pqpn-browser` | Client lifecycle, platform packet-device integration, and browser stream adapter | `crates/` |

The local proxy is a separate process, not a browser extension's internal
network stack. IP routing, proxy routing and browser proxy configuration have
different coverage. A destination TLS connection is separate from the PQPN
session. The gateway sees traffic it forwards and can see destination metadata;
PQPN does not hide traffic timing or provide anonymity from the gateway.

## 2. Notation and algorithm suites

`||` denotes byte concatenation. Integers are unsigned and big-endian.
`B32(x)` means `u32be(len(x)) || x`; fixed-size fields do not have a length
prefix. `H` is the hash in the selected suite. Strings shown in quotes are
literal ASCII bytes, without a terminating NUL. The cryptographic operations and
system-policy checks are implemented in `crates/pqpn-crypto/src/`.

| Suite byte | KEM | Identity signature | Transcript/HKDF hash | Traffic AEAD |
| --- | --- | --- | --- | --- |
| `01` | ML-KEM-768 | ML-DSA-65 | SHA-256 | AES-256-GCM |
| `02` | ML-KEM-1024 | ML-DSA-87 | SHA-384 | AES-256-GCM |

The client proposes one suite; the server's configured identity and KEM keys
must match it. The client checks that the returned suite matches its proposal.
Suite `01` is the default. ML-KEM public-key/ciphertext sizes are 1184/1088
bytes for 768 and 1568/1568 for 1024. ML-DSA public-key/signature sizes are
1952/3309 bytes for 65 and 2592/4627 for 87.

A peer identifier is the 32-byte value
`SHA-256("pqpn-peer-id/v1" || signature_algorithm_id:u8 || identity_public_key)`.
The client pins the gateway's peer identifier. Server authorization is a
separate policy decision and can inspect the client hello and its optional
certificate chain. See `crates/pqpn-crypto/src/alg.rs`, `keys.rs`, and
`crates/pqpn-proto/src/session.rs`.

## 3. Carrier and framing

The normal client opens TCP and TLS 1.3, negotiates HTTP/2, and sends
`POST /pqpn/v1/tunnel` with `Content-Type: application/octet-stream`.
Browser clients can instead open an RFC 8441 Extended `CONNECT`
(`:protocol = websocket`) stream to `/pqpn/v1/ws` carrying the same handshake
and encrypted frames inside RFC 6455 binary messages. The
gateway returns HTTP 200 before the inner handshake completes: HTTP 200 is
**not** proof that a PQPN session is established. The client checks the
configured gateway peer ID during the inner handshake. Outer TLS trust behavior
and configuration are described by `crates/pqpn-transport/src/tls.rs`.

Each direction of the HTTP/2 stream carries a sequence of messages:

```text
message = length:u32be || payload:length bytes
```

The payload limit is 131072 bytes. HTTP/2 DATA boundaries need not match
message boundaries. A truncated message is an error. Initially the payloads are
`ClientHello`, `ServerHello`, and `ClientFinish`, in that order; subsequent
payloads are encrypted frames. See `crates/pqpn-transport/src/framing.rs`,
`tunnel.rs`, and `gateway.rs`.

## 4. Handshake messages

All handshake messages begin with version `01`. The fields below are in wire
order; public keys, ciphertexts and signatures are raw algorithm encodings.

```text
ClientHello  = version:u8 || suite:u8 || client_nonce:[32]
               || B32(client_identity_pk) || B32(client_ephemeral_kem_pk)
               || [cert_count:u8 || B32(cert_der) * cert_count]
ServerHello  = version:u8 || suite:u8 || session_id:[16] || server_nonce:[32]
               || B32(server_identity_pk) || B32(server_kem_pk)
               || B32(kem_ciphertext_1) || B32(server_signature)
ClientFinish = version:u8 || session_id:[16]
               || B32(kem_ciphertext_2) || B32(client_signature)
```

The optional certificate section is entirely absent for an empty chain. When
present, it contains 1–8 nonempty DER certificates, leaf first, each no larger
than 32768 bytes. Decoders reject unsupported versions, malformed lengths and
trailing bytes, and impose suite-specific bounds on cryptographic fields. The
full encoded client hello, including any certificate section, is included in
the server-signed transcript. See `crates/pqpn-proto/src/frame.rs` and
`wire.rs`.

## 5. Handshake and initial keys

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    Note over C: Generate ephemeral KEM key and client nonce
    C->>G: ClientHello
    Note over G: Authorize identity, encapsulate ss1 to client key<br/>Generate session ID and nonce, sign h1
    G->>C: ServerHello
    Note over C: Verify pinned gateway ID and signature<br/>Decapsulate ss1, encapsulate ss2, sign h2
    C->>G: ClientFinish
    Note over G: Verify client signature, decapsulate ss2
    Note over C,G: Derive epoch 0 directional keys
```

Let `CH` be the encoded client hello, `sid` the 16-byte session identifier,
`ns` the server nonce, `pk_s` the server identity key, `ek_s` its KEM public
key, and `ct1`, `ct2` the two KEM ciphertexts. The implementation computes:

```text
h1 = H("pqpn/v1" || "h1" || CH || sid || ns || pk_s || ek_s || ct1)
h2 = H("pqpn/v1" || "h2" || h1 || ct2)
```

The server signs `h1` with ML-DSA context `pqpn/v1/server-hello`; the client
signs `h2` with context `pqpn/v1/client-finish`. The client checks the suite,
pinned gateway identifier and signature before accepting the server hello. The
server checks authorization during the hello and verifies the client's finish
and session ID before establishing its side. The client constructs its
established state when it creates the finish; that local state does not by
itself prove the server has received or accepted it.

HKDF uses the suite hash, salt `"pqpn/v1"`, IKM `ss1 || ss2`, and info
`"pqpn/v1 initial-traffic" || suite:u8 || sid || h2`. It outputs 104 bytes:

```text
c2s_key:[32] || c2s_iv_prefix:[4] || s2c_key:[32]
|| s2c_iv_prefix:[4] || rekey_secret:[32]
```

Client and server select opposite send/receive directions. This is the actual
`Domain::PQPN_V1.hkdf` encoding, including the space before the purpose string;
see `crates/pqpn-crypto/src/kdf.rs` and `pqpn-proto/src/session.rs`.

## 6. Encrypted frames and replay handling

Each frame consists of a 40-byte header followed by AES-256-GCM ciphertext and
its 16-byte tag:

```text
"PQ":[2] || version:u8 || kind:u8 || epoch:u32be || stream_id:u32be
|| counter:u64be || session_id:[16] || ciphertext_length:u32be
|| ciphertext_and_tag:ciphertext_length
```

The entire header is associated data. The nonce is the directional 4-byte IV
prefix followed by `counter:u64be`. The plaintext payload limit is 65536 bytes;
the ciphertext length includes the tag. A sender starts its counter at zero in
each direction and epoch and fails on counter exhaustion. A receiver checks
the session, epoch and 128-counter replay window, authenticates the frame, and
only then records the counter as received. After a rekey it retains the
immediately preceding receive epoch and replay window as well as the current
one. See `crates/pqpn-proto/src/frame.rs`, `session.rs`, and
`crates/pqpn-crypto/src/aead.rs` and `replay.rs`.

| Kind | Byte | Payload / role |
| --- | --- | --- |
| `IpPacket` | `01` | One IPv4 or IPv6 packet |
| `TcpOpen` | `02` | UTF-8 `host:port` target |
| `TcpData` | `03` | Bytes for the identified stream |
| `TcpClose` | `04` | Stream closure. When the gateway refuses a `TcpOpen`, the payload is one reason byte: `01` name did not resolve, `02` egress policy denied, `03` connect failed, `04` connect timed out, `05` per-session stream limit. Empty otherwise |
| `UdpDatagram` | `05` | Defined frame kind; gateway dispatcher currently ignores it |
| `Keepalive` | `06` | Liveness |
| `RekeyInit` | `07` | Fresh ephemeral KEM public key |
| `RekeyAck` | `08` | KEM ciphertext for the rekey |
| `Close` | `09` | Session teardown |
| `RouteConfig` | `0a` | Assigned addresses, routes, DNS servers and MTU |
| `IpPacketBatch` | `0b` | Repeated `u16be(length) || packet`; packets must be nonempty |
| `ShardJoin` | `0c` | Primary session identifier, 16 bytes |
| `TcpOpenOk` | `0d` | Empty; the gateway reached the target of the `TcpOpen` on the same stream. Older peers drop it as an unknown frame |
| `Shares` | `0e` | JSON list of the services shared with this client, as `shares.list` returns it. The gateway sends it at the start of a session; after a change it follows the next frame sent to that client. Older peers drop it as an unknown frame |
| `IpGsoPacket` | `0f` | L3 TCP GSO super-packet prefixed with a 10-byte `virtio_net_hdr`; sent only when both peers advertised `VnetCaps` |
| `VnetCaps` | `10` | Empty capability advertisement for `IpGsoPacket` |
| `DirectControl` | `11` | In-band `pqpn-direct/v1` signaling (`DirectCaps`, `DirectOffer`, `DirectRenew`, `DirectRenewed`, `DirectRevoke`, `DirectClosed`) for opt-in direct peer paths; older peers drop it as an unknown frame |

`stream_id = 0` is used for control and L3 traffic; TCP frames use a logical
stream ID. The presence of a `UdpDatagram` tag does not imply support for
forwarding that frame: UDP can instead be carried within routed IP packets.

## 7. Rekey and session lifecycle

Either role's established session can initiate rekey. It generates an ephemeral
KEM key pair and sends its public key in a `RekeyInit` protected under the
current epoch. The responder encapsulates to that key and sends `RekeyAck`
under the **old** epoch before installing the next keys. The initiator
decapsulates the acknowledgement and then rotates. Traffic operations remain
available in the initiating `Rekeying` state; the local typestate API does not
permit initiating a second rekey from that state.

For `next_epoch = epoch + 1`, the new 104-byte material uses HKDF with the
suite hash, salt `"pqpn/v1"`, IKM `previous_rekey_secret || fresh_shared_secret`,
and info `"pqpn/v1 epoch-rekey" || suite:u8 || sid || next_epoch:u32be`.
The output split is the same as for initial keys. Rotation resets the send
counter, installs new directional keys and retains the preceding receive key
and replay window. Epoch overflow is an error. This describes the implemented
mechanism, not a formal forward-secrecy or post-compromise-security proof.

The transport exchanges keepalives and applies silence deadlines. Additional
connections may authenticate independently and join an existing session as
data shards for the same peer; L3 flows are assigned by flow hash. Closing a
session releases associated gateway routing and address state. See
`crates/pqpn-proto/src/state.rs`, `session.rs`, and
`crates/pqpn-transport/src/tunnel.rs`, `gateway.rs`, and `router.rs`.

## 8. Route configuration and forwarding

The gateway sends `RouteConfig` after establishment. Its plaintext is:

```text
mtu:u16be || ipv4_present:u8 || [ipv4:[4]]
|| ipv6_present:u8 || [ipv6:[16]]
|| route_count:u8 || route * route_count
|| dns_count:u8 || dns_address * dns_count
route       = family:u8 || prefix_length:u8 || address:[4 or 16]
dns_address = family:u8 || address:[4 or 16]
```

Address families are `4` and `6`; presence flags are `0` or `1`. The gateway
allocates an IPv4 address, optionally derives an IPv6 address, registers
routes and advertises the resulting configuration. For L3 traffic the gateway
checks packet source and destination policy and routes to an authorized peer
or configured egress device. See `crates/pqpn-proto/src/routing.rs` and
`crates/pqpn-transport/src/router.rs`.

For local proxy mode, SOCKS5 CONNECT and HTTP CONNECT accept TCP targets.
Literal IP targets can be subject to client split-tunnel policy, including
explicit direct routing. Hostnames passed to the proxy are tunneled for
gateway-side resolution. This does not prevent an application or browser from
resolving a name before supplying an IP address. The gateway applies its
destination policy to resolved addresses. Proxy negotiation reports success
before the gateway has completed its outbound dial. The local SOCKS5 mode uses
no authentication. See `crates/pqpn-transport/src/dataplane.rs` and
`gateway.rs`; operational policy is documented in
[Routing and ACLs](../gateway/routing.md).

## 9. Admission and optional endpoints

The gateway supports configured peer authorization and optional certificate or
kuipa-based admission policies. Some kuipa decisions require a qualifying
recovery or enrollment on the same HTTP/2 connection. Admission is not the
same as proof of possession: the server verifies the client's signature during
`ClientFinish`. Deployment settings determine which admission paths are enabled.
See [Certificate and dynamic admission](../kuipa/dynamic-admission.md) and
`crates/pqpn-transport/src/gateway.rs`.

An optional `POST /pqpn/v1/join` redeems a one-time invitation using a UTF-8
`token\npeer_id` body; success returns HTTP 204. Optional
`/pqpn/v1/kuipa/` endpoints relay a restricted set of kuipa operations. When
configured, the gateway also serves `GET /pqpn/v1/proxy/status` and
authenticated HTTP/2 `CONNECT <host>:<port>` for browser clients, and handles
in-band `pqpn-mgmt/v1` management RPCs on virtual `TcpOpen` streams targeting
`@pqpn-mgmt`. These are separate from the tunnel's handshake encoding and
must be configured on the gateway. See `crates/pqpn-transport/src/join.rs`,
`kuipa_relay.rs`, `browser_proxy.rs`, and `mgmt.rs`, and
[Gateway API and management](gateway-api.md) for the full HTTP endpoint and
`pqpn-mgmt/v1` management reference.

### `kuipa` messages

`pqpn` does not link `kuipa` crates at compile time. `pqpn-proto::kuipa`
implements read-only, bounds-checked inspectors for `IPUF`/`IPUS` sealed
files, `IPEQ` escrow recovery requests, `IPJQ` join requests, and
`ipa-ku1:`/`ipa-ku2:` enrollment strings, while delegating all cryptographic
`kuipa` operations to the installed `kuipa` CLI through a local loopback
`KUIPA_ENDPOINTS` shim.

## 10. Validation and limits

| Evidence | What it covers | Status |
| --- | --- | --- |
| Protocol unit tests | Handshake round trip, frame encryption, replay rejection, rekey, previous-epoch handling and unauthorized peer | `crates/pqpn-proto/src/lib.rs`; executable tests, not a proof |
| Frame and routing tests | Batch parsing, wire handling and routing behavior | `crates/pqpn-proto/src/frame.rs`, `routing.rs` |
| Transport integration tests | In-memory HTTP/2, route configuration, proxying, routing, admission and lifecycle cases | `crates/pqpn-transport/src/lib.rs` |
| FreeIPA integration scenarios | Documented live deployment scenarios | [Testing and FreeIPA CI](../development/ci.md); not evidence of a particular run |
| Formal verification | Symbolic handshake, rekey, replay, join, and direct-grant models (62 lemmas total) | `contrib/tamarin/README.md`; all 5 handshake, 16 rekey, 7 replay, 18 join, 8 join-lifecycle, and 8 direct-grant lemmas verified with Tamarin 1.12.0; cross-theory composition and implementation correspondence remain outside the models |

Tests exercise particular implementations and inputs; they do not prove the
security properties of the protocol or equivalence to a future implementation.
The symbolic models make ideal-primitive and provisioning assumptions and do
not prove that the implementation matches the models. The rekey, replay, and join
theories are not composed with the handshake proof.
The typestate API enforces some local state transitions, not remote behavior or
a whole-system proof. Neither the gateway, OS routing, browser, DNS behavior,
outer TLS deployment, nor third-party services become private merely because a
PQPN session exists. See the client and gateway guides for deployment scope.
