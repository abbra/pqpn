# Evaluation: direct peer paths and gateway federation

Two proposals, evaluated against what the gateway enforces today. Neither is
implemented. Both come with conditions that must hold before they are enabled.

## What the gateway enforces today

Every packet between two devices passes through the gateway, which is the single
place where these checks happen (`router.rs`, `gateway.rs`):

| Control | Where it is applied |
|---|---|
| Admission: allowlist, invite, CA, kuipa | at handshake, and again on reload |
| Suspension, `expires=` deadline | at handshake, and live tunnels are closed |
| Source anti-spoofing (`src` must be the assigned address or a registered subnet) | per packet |
| `allow_cidrs` / `deny_cidrs` / global ACL / named-resource rules (`dest_allowed`) | per packet |
| Administrative events, usage counters, `pqpn manage routes\|usage\|events` | from the gateway's own view |

Anything that moves traffic off the gateway loses all of the per-packet rows and
the last row, unless the replacement reproduces them.

## Direct peer paths with HTTPS gateway fallback

**Gain:** lower latency and no gateway bandwidth for device-to-device traffic
(such as large file transfers, remote desktop/screenshare, or intra-LAN/VPC
workloads).

**Problem:** a direct path is a second data plane the gateway does not see.

- ACLs are checked by the sender's gateway session. A direct path needs the
  receiving device to enforce the sender's policy without shipping the full
  global `[access]` table to every client (which would leak topology and create
  stale-cache risk).
- Suspension, expiry, and policy reload close tunnels or clear reply tables at
  the gateway. A direct path keeps working until the peers learn about it, so
  the revocation delay—and resilience against a blocked control channel—becomes
  a security property, not a convenience.
- Usage and event records, and `pqpn ping` reachability, would no longer reflect
  real traffic.
- NAT traversal needs a rendezvous service and UDP; the project's primary
  transport is HTTP/2 over TLS, chosen to pass proxies and firewalls.

### Threat model and core invariant

The gateway remains the **sole Policy Decision Point (PDP)**. Direct endpoints
act as **cryptographically constrained, gateway-tethered Policy Enforcement
Points (PEPs)**:

- **Untrusted underlay:** Active MITM, injection, spoofing, replay, and
  control-channel blocking (eclipse attacks).
- **One compromised or revoked peer:** The honest peer must enforce the
  gateway's authorization, source anti-spoofing, no-transit, and revocation
  boundaries against the misbehaving counterparty. When a peer is a site-to-site
  subnet router (`routes=`), enforcing the grant protects the LAN behind it.
- **Two colluding peers:** No software-only P2P data plane can stop two
  colluding endpoints with direct underlay reachability from communicating
  outside PQPN. The security invariant is therefore **symmetric mutual
  enforcement** (at least one honest peer enforces policy) plus **fail-closed
  liveness**.

### Protocol design (`pqpn-direct/v1`)

#### 1. Control channel (`FrameKind::DirectControl = 0x11`)

All direct-path signaling runs in-band over each peer's existing authenticated
client↔gateway tunnel using a single new frame kind (`0x11`, following
`VnetCaps = 0x10`; older peers drop unknown frames). The first payload byte is a
sub-message discriminator:

| Subtype | Direction | Payload |
| --- | --- | --- |
| `0x01` `DirectCaps` | Client → Gateway | Opt-in scope (`lan \| any`; a client with direct paths off sends nothing), supported transports (`tcp-direct`, future `udp-direct`), and candidate listen `SocketAddr`s |
| `0x02` `DirectOffer` | Gateway → Both peers | Signed `DirectPathGrant`, one-time `rendezvous_token: [16]`, and deterministic role (e.g. smaller `PeerId` initiates): `initiator`, with at least one filtered candidate endpoint of the counterparty, or `responder` |
| `0x03` `DirectRenew` | Client → Gateway | `grant_id: [16]` plus advisory counters (`tx_bytes`, `rx_bytes`, `tx_packets`, `rx_packets`, `policy_drops`) |
| `0x04` `DirectRevoke` | Gateway → Peer | Revocation target (`grant_id`, `peer_id`, or `min_policy_epoch: u64be`) and reason code |
| `0x05` `DirectClosed` | Client → Gateway | `grant_id: [16]`, reason code, and final advisory counters |
| `0x06` `DirectRenewed` | Gateway → Peer | Answer to `DirectRenew`: a signed `DirectPathGrant` with the same `grant_id`. It only extends an established path |

Signaling is **lazy / on-demand**: initial packets always traverse the gateway
(zero setup latency for short flows, full gateway inspection of initial
connections). Only after sustained peer-to-peer volume (or an explicit request)
does the gateway issue a `DirectOffer` if both peers opted in and policy allows
at least one direction of traffic.

#### 2. Gateway-signed `DirectPathGrant`

The gateway projects the effective policy for the specific pair `(A, B)` from
`DestinationAcl`, `PeerPolicy` (`allow_cidrs`, `deny_cidrs`, `expires_at`), and
`[access]` (`Limits` in `access.rs`), keeping only rules that overlap each
peer's assigned virtual IPs and approved `routes=`. Neither peer learns what
other networks or groups the counterparty can reach.

Canonical wire format (big-endian; `B32(x) = u32be(len(x)) || x`):

```text
DirectPathGrantBody =
    version:u8 (0x01)
 || grant_id:[16]
 || gateway_peer_id:[32]
 || policy_epoch:u64be
 || issued_at:u64be
 || ttl_secs:u32be                 # bounded: 1..=300, capped by peer expiries
 || peer_a:[32] || addr_list(peer_a_addrs)
 || peer_b:[32] || addr_list(peer_b_addrs)
 || directional_policy(a_to_b)
 || directional_policy(b_to_a)

DirectionalPolicy =
    acl_default:u8                 # 1 = allow, 0 = deny
 || acl_count:u16be   || AclRule * acl_count     # most specific first
 || deny_count:u16be  || IpNet * deny_count
 || allow_count:u16be || (IpNet || port_count:u16be || PortRange * port_count) * allow_count

AclRule   = IpNet || action:u8 || has_ports:u8 [|| first:u16be || last:u16be]
PortRange = is_udp:u8 || first:u16be || last:u16be

DirectPathGrant = DirectPathGrantBody || B32(gateway_signature)
```

The whole `DirectOffer` must fit one frame (64 KiB); a pair whose policy does not
fit stays on the gateway. `L3Router` ignores ports in the global ACL, so a
direct path requires that it allows the traffic both with and without the port.

- **Signature:** Gateway signs `DirectPathGrantBody` with its existing ML-DSA
  identity key using domain-separated context `pqpn-direct/v1/path-grant`. Both
  peers already pin `gateway_peer_id` and hold the gateway's public key from
  their primary handshake; no new trust anchors are needed.
- **Clock-skew immunity:** Because grants are delivered live over the gateway
  tunnel, each peer anchors expiration to a **monotonic local deadline**
  (`Instant::now() + Duration::from_secs(ttl_secs)`), preventing NTP or
  wall-clock skew bypasses. `issued_at` is retained for audit logs and coarse
  sanity checks.

#### 3. Direct transport and handshake

- **Tier 1 (`tcp-direct`, initial target):** Length-prefixed `pqpn/v1` frames
  (`u32be || payload`, reusing `pqpn_transport::framing`) over direct TCP. This
  covers same-LAN offices, cloud VPCs, Kubernetes clusters, and site-to-site
  routers with zero UDP/STUN/ICE complexity, no new dependencies, and full
  compatibility with `pqpn/v1`'s ordered control/rekey framing.
- **Pre-handshake DoS protection:** The initiator writes the 16-byte
  `rendezvous_token` from `DirectOffer` before `ClientHello`. The responder
  drops any connection whose token does not match an active `Negotiating` offer
  before touching ML-KEM or ML-DSA.
- **Mutual authentication:** Peers run a standard `pqpn_proto::Session`
  handshake (ML-KEM-768/1024 + ML-DSA-65/87 + AES-256-GCM + replay window +
  epoch rekey, matching `pqpn_screenshare::E2eChannel`), with `PeerAuthorizer`
  pinned strictly to the counterparty `PeerId` in the `VerifiedDirectGrant`.
- **Candidate endpoints:** The gateway passes on only endpoints that can belong
  to the peer: LAN addresses, and the address from which it sees the session
  connect; never loopback, VPN or multicast addresses or ports below 1024. The
  initiator dials all of them at once.
- **Fallback and flow pinning:** If no endpoint answers within ~500 ms or the
  handshake takes more than 5 s, traffic stays on the gateway and the peers
  report `DirectClosed`, so that the gateway can offer a path again. Existing
  5-tuple flows stay pinned to the path they started on (gateway or direct) so
  activating a direct path never causes mid-stream TCP reordering or `Replies`
  table desynchronization; only new flows are placed on the direct path. While a
  path is active, the client reads whole packets from the TUN instead of GSO
  super-packets, which only the gateway tunnel carries. A packet that the grant
  does not allow moves its flow to the gateway, which decides about it.
- **Tier 2 (`udp-direct`, deferred):** NAT-to-NAT internet traversal requires a
  UDP carrier, a gateway reflexive-address probe, hole punching, NAT keepalives,
  and loss-tolerant rekey/control framing. Deferred until Tier 1 is proven and
  NAT-to-NAT offload is a measured need.

#### 4. Per-packet enforcement and stateful replies

Reusing `crate::flow::Packet` and `crate::flow::Replies` (`flow.rs`), the
receiving peer enforces five checks on every direct L3 packet before injecting
it into TUN or forwarding to a local `routes=` subnet:

1. **Liveness & validity:** Primary gateway tunnel is healthy, monotonic grant
   deadline has not elapsed, and `grant.policy_epoch >= latest_policy_epoch`.
2. **Source anti-spoofing:** `pkt.src` is inside `remote_addrs` from the grant.
3. **Destination ownership (no transit):** `pkt.dst` is inside `local_addrs`
   from the grant. A peer never forwards direct packets to a third peer or back
   into the gateway tunnel.
4. **Policy & stateful replies:** `pkt` is allowed by `remote_to_local` (with
   `deny` winning over `allow`) **or** answers a flow in the direct session's
   `Replies` table (subject to `deny`).
5. **Asymmetric reply tracking:** Both peers maintain a direct `Replies` table.
   When Peer A sends a packet allowed by `a_to_b` (and `b_to_a` does not allow B
   to initiate), A records the outbound flow so it accepts B's reply; B records
   the inbound flow on receipt so B's stack can answer.

#### 5. Three-layer fail-closed revocation

1. **Immediate push (1 RTT):** On peer suspension, expiry, disconnect, or
   `systemctl reload pqpn-server` changing policy, the gateway increments
   `policy_epoch` (on reload) and pushes `DirectRevoke` over the primary tunnel.
   Peers immediately close the direct path, clear its `Replies` table (matching
   `SessionAccess::set_limits`), and fall back to the gateway. Each peer is told
   independently, so one that does not read delays nobody else. Revocations name
   the grant or the epoch, never the peer, which may be resumed soon.
2. **Gateway-tethered liveness (dead-man's switch):** A direct path is permitted
   only while the peer's primary gateway tunnel is alive and receiving
   keepalives. If an attacker or revoked peer blocks the victim's connection to
   the gateway to suppress `DirectRevoke` (eclipse attack), the gateway
   keepalive deadline (~15–30 s) trips and tears down all direct paths.
3. **Hard TTL cap:** Without active renewal via `DirectRenew`, a grant expires
   after `ttl_secs` (default 180 s, max 300 s).

#### 6. Typestate and domain newtypes

To keep invalid states unrepresentable at compile time:

- `VerifiedDirectGrant`: constructible only by verifying the gateway's ML-DSA
  signature against the pinned `gateway_peer_id`, validating `ttl_secs`, and
  matching local/remote `PeerId`s.
- `DirectPath<State>` (sealed trait, consuming transitions):
  `Negotiating<Initiator | Responder> -> Handshaking -> Active -> Closed`. Only
  the initiator can connect and only the responder can accept. Packet send/receive methods
  exist only on `DirectPath<Active>`, which owns both the established
  `pqpn_proto::Session` and the `VerifiedDirectGrant` + `Replies` table.

#### 7. Configuration, privacy, and auditability

- **Off by default, explicit scoping:** Revealing a peer's underlay IP to
  another peer is a privacy trade-off. Both `server.toml` (`[direct_paths]`) and
  `client.toml` default to `off`, with opt-in scopes `lan` (RFC 1918 / ULA /
  link-local candidates only) or `any`, plus per-group allow/deny controls so
  untrusted/contractor peers never receive direct offers.
- **Gateway-authoritative audit:** The gateway records `direct.grant`,
  `direct.renew`, `direct.revoke`, and `direct.close` in `EventLog` (`events.rs`)
  with peer IDs, `grant_id`, and policy scope, preserving the administrator's
  ability to answer *"who could reach what, until when"*.
- **Advisory counters & anomaly detection:** Both peers report byte/packet and
  `policy_drops` counters on renewal/close. Non-zero `policy_drops` reported by
  Peer B against Peer A flags misconfiguration or a compromised peer probing B.
- **Screenshare note:** L3 direct paths automatically offload L3-routed remote
  desktop and file transfers. Offloading gateway-spliced `TcpOpen` screenshare
  streams (`pqpn-screenshare`) is a separate, optional follow-up.

**Status:** Tier 1 (`tcp-direct`) is implemented for Linux `--tun` and `--netns`
clients (`crates/pqpn-proto/src/direct.rs`, `crates/pqpn-transport/src/direct.rs`)
and off by default. `contrib/tamarin/direct_grant.spthy` models the grant. Tier 2
is not implemented.

## Gateway federation

**Gain:** devices of one network reach named services in another, independently
administered one, without sharing identities.

**What already exists:** each gateway has its own identity key, CA, allowlist and
ACL. A gateway can already be a client of another (it is a peer with `routes=`,
the site-to-site mode), which makes the peering a normal, ACL-limited device.

**Design constraints:**

- *Explicit trust.* Pin the other gateway's peer ID (never a CA or DNS name) in
  configuration on both sides. Trust is one-way unless both sides add it.
- *Route approval.* Routes learned from the remote side are never installed
  automatically. They appear as pending (as invites already do) and an
  administrator approves each prefix. This is the feature the contractor-access
  item calls "approval for advertised subnets".
- *Withdrawal.* Each side can withdraw a prefix or the whole peering at any time;
  the other side removes the routes on the next control message or when the
  session ends. A peering has an expiry like `expires=`.
- *No transit.* Routes learned from one federation peer are not re-advertised to
  another, and not to ordinary devices unless the administrator maps them to a
  named resource. This prevents accidental transit and routing loops.
- *Identity and policy stay local.* Remote devices are not in the local directory.
  They are one peer (the remote gateway) whose access is limited by the local
  `allow_cidrs`; per-user policy across the boundary is the remote side's job.
- *Addressing.* Overlapping address plans are the common failure. A peering must
  refuse overlapping prefixes (the client-side conflict check already does this
  for clients) rather than translate addresses.

**Decision:** feasible as an extension of site-to-site mode, with the four checks
above. Build order: (1) pending/approved state for advertised prefixes on a peer,
with the approval RPC and an event; (2) expiry and withdrawal; (3) overlap
refusal; (4) a lab test of two gateways with independent allowlists, showing that
a withdrawn prefix stops carrying traffic and that nothing transits. Not started.
