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

**Gain:** lower latency and no gateway bandwidth for device-to-device traffic.

**Problem:** a direct path is a second data plane the gateway does not see.

- ACLs are checked by the sender's gateway session. A direct path would need the
  receiving device to enforce the sender's policy, so each device needs the policy
  of every peer that may reach it. A stale copy allows traffic the administrator
  has already revoked.
- Suspension, expiry and revocation close tunnels at the gateway. A direct path
  keeps working until the peers learn about it, so the revocation delay becomes
  a security property, not a convenience.
- Usage and event records, and `pqpn ping` reachability, would no longer reflect
  real traffic.
- NAT traversal needs a rendezvous service and UDP; the project's transport is
  HTTP/2 over TLS, chosen to pass proxies and firewalls.

**Conditions for enabling it** (all required):

1. The gateway issues short-lived, signed path grants (peer pair, allowed CIDRs and
   ports, expiry of minutes). A device accepts a direct packet only with a valid
   grant, so revocation is bounded by the grant lifetime.
2. The receiving device enforces the grant's destination rules. Anti-spoofing is
   the pair's authenticated session, not the address.
3. Suspension and expiry stop grant renewal, and the gateway can push a revocation
   over the existing management stream.
4. The path falls back to the gateway when the grant lapses, and the gateway
   records path setup and teardown as events. Byte counters are reported by the
   devices, so they are advisory.
5. Off by default and per-device opt-in; a gateway that does not issue grants
   behaves exactly as today.

**Decision:** not now. The per-packet gateway enforcement is the project's
strongest property and the main reason an administrator can answer "who could reach
what, until when". Revisit when there is a measured need (large device-to-device
transfers) and the grant format above has a prototype with a fail-closed test
(revoked device loses the path within the grant lifetime).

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
