# PQPN symbolic protocol models

`handshake.spthy` models the three messages in [the protocol definition](../../docs/src/reference/design.md#5-handshake-and-initial-keys). The network is attacker-controlled; client and gateway signing keys and the gateway KEM key can be revealed. Provisioning assumes that the client pins the gateway identity and the gateway authorizes that client. The signed transcript binds the hello, suite, session ID, nonces, identities, KEM keys and ciphertexts. The client accepts when it emits the finish, not when the server receives it.

The KEM is an ideal symbolic encapsulation: its ciphertext contains a fresh secret recoverable with the matching private key; it does not model ML-KEM bytes, failure behavior, or computational security. Signatures, hashes and the combined key derivation are ideal symbolic operations. Tagged tuples stand in for encoded byte strings and assume unambiguous encoding. One modeled gateway KEM key is provisioned with one client/server identity pair; the model does not cover arbitrary policy, certificate chains, multiple clients sharing a gateway identity, or key rotation. A server-key reveal releases both gateway signing and KEM private keys. Ephemeral compromise is not modeled.

## Claims and results

On 2026-12-19, Tamarin 1.12.0 and Maude 3.5.1 proved each claim separately with `--quit-on-warning`, a 3 GiB memory ceiling and a 45-second per-lemma limit:

| Lemma | Result | Meaning |
| --- | --- | --- |
| `honest_handshake` | verified | Both parties can accept the same key without key disclosure. This witnesses the antecedents of all four universal lemmas. |
| `client_authenticates_server` | verified | Client acceptance follows a matching server hello, unless the server key was revealed first. |
| `server_authenticates_client` | verified | Server acceptance follows matching client acceptance with the same key, unless the client key was revealed first. |
| `client_key_secrecy` | verified | An accepted client key remains unknown if the server key is never revealed. |
| `server_key_secrecy` | verified | An accepted server key remains unknown if neither identity is ever revealed. |

## Rekey model

`rekey.spthy` starts from an assumed shared established session; it does not
compose with `handshake.spthy`. AEAD framing is modeled as a one-way
authenticated envelope `aead(msg, key)` with KEM public keys and ciphertexts
also exposed in the clear; `RevealMaterial` releases installed directional keys
and rekey secrets via persistent `!Material(sid, m)` facts. Either endpoint
can initiate, and the responder sends an acknowledgement under the old
directional key before rotating. The initiator rotates after receiving the
acknowledgement. It models repeated and simultaneous initiation, ideal KEM and
KDF operations, and material reveal. It omits previous receive keys, replay
handling, traffic, overflow, and exact transport scheduling. It does not claim
forward or post-compromise secrecy.

With Tamarin 1.12.0 and Maude 3.5.1 and built-in tactics (`secrecy_tactic`,
`auth_tactic`, `epoch_tactic`, `agreement_tactic`, `witness_tactic`),
unbounded searches verify all 16 lemmas:

- `[reuse]` secrecy helpers: `secret_secrecy` (inductive), `c2s_secrecy`, `s2c_secrecy`
- `[reuse]` epoch/state uniqueness helpers: `client_epoch_strict` (inductive), `server_epoch_strict` (inductive), `started_unique_per_epoch`
- Witnesses: `responder_reachable`, `completion_reachable`, `honest_client_rekey`, `honest_server_rekey`, `repeated_rekey`, `simultaneous_initiation`, `reveal_control`
- Security lemmas: `responder_authentication` (`[reuse]`), `initiator_agreement`, `next_material_secrecy`

## Replay model

`replay.spthy` represents one traffic direction with two counters (`low=0`,
`high=1`) per epoch and at most two rotations. Linear per-slot lifecycle facts
(`CurSlotLow`/`CurSlotHigh` and `PrevSlotLow`/`PrevSlotHigh`, transitioning
`'open' -> 'used'`) model check plus recording without self-loops; `RotateSecond`
drops the displaced previous epoch's slots, retiring it. Authentication is
assumed through an ideal, unforgeable packet handle, and `RejectInvalid` models
failed authentication on a known `!Epoch` without modifying receive state.

The model does **not** represent the implementation's 128-bit bitmap, the
127/128 boundary, stale-packet arithmetic, counter overflow, arbitrary payloads,
or unbounded traffic. With Tamarin 1.12.0 and Maude 3.5.1, all 7 lemmas verify
in ~5 s total with default heuristics and no bounds:

- Witnesses: `acceptance_reachable`, `out_of_order_witness`, `previous_epoch_witness`, `failed_auth_witness`
- Security lemmas: `replay_exclusion`, `acceptance_authenticity`, `retired_epoch_exclusion`

## Join model

Two theories cover invite redemption with `join_approval`
(`crates/pqpn-transport/src/join.rs`, `crates/pqpn-cli/src/join.rs`). They are
separate because the allowlist lifecycle makes the full theory too large for the
prover; `join_lifecycle.spthy` therefore also uses `heuristic: C`.

`join.spthy` models a gateway in approval mode `on` or `off`. An administrator
mints one-time tokens (members mint plain ones), which can be revoked,
expire, or leak (`RevealInvite`). The client challenges the gateway's pinned
identity (`/pqpn/v1/join/scope`) with a fresh nonce, and sends the token only
after the signed scope verifies. The join POST rides a TLS connection modeled as
a linear secure channel to the gateway; anyone who knows a token can also
redeem it as any peer key. With approval on, redemption spends the token and
parks the device (`202`). An administrator then approves or denies it through a
one-shot management command; a compromised administrator (`AdminCompromise`)
can issue any decision. The gateway key can be revealed. 18 lemmas verify:

- Witnesses: `admitted_without_approval`, `approved_join`, `denied_join`
- Scope: `scope_authentication`, `token_after_scope`
- Token: `token_secrecy` (unless the invite leaks), `token_single_use`, `revoked_not_redeemable`, `expired_not_redeemable`
- Authorization: `authorization_needs_invite`, `only_invitee_authorized` (unless the invite leaks)
- Approval: `approval_required`, `approved_after_pending`, `approval_is_admin_decision` (unless the administrator is compromised), `decided_once`, `approve_once`, `denied_never_authorized`
- Client view: `client_admitted_is_authorized`, `client_pending_is_pending`

`join_lifecycle.spthy` gives the attacker every minted token and models what
happens to the allowlist: admin-only replacement invites (`replaces=`), retirement
of the old identity, manual removal, the case where the replaced device is already
gone, and approval on or off. A connection consumes an allowlist entry. 8 lemmas
verify:

- Witnesses: `replacement_join` (approved replacement), `replacement_without_approval`, `removed_then_replaced_alone`
- `retire_needs_admin_invite`: a device is retired only by an admin-minted invite naming it
- `approval_required`, `approval_is_admin_decision`, `token_single_use` under replacement
- `retired_cannot_connect`, `removed_cannot_connect`: a retired or removed identity cannot connect unless it is authorized again. They assume no identity is admitted twice (a leaked token can do that, leaving duplicate allowlist entries); the unconditional statement is false.

Modeling choices and gaps:

- A token redeems once and the device is authorized when approved, not when it joins. The client learns `admitted` (`204`) or `pending` (`202`); the model does not link a later approval to the client's retry or connection.
- The TLS channel is assumed to end at the gateway. The scope signature is not bound to the TLS session, so the model does not show that the TLS peer holds the pinned key; it shows that the scope came from the pinned key.
- Tokens, peer IDs and scope are symbolic; `peer_id` is `<'id', key>`. The model does not cover hashing of tokens at rest, expiry timing, label sanitization, history logging, the `access_secs` deadline, DNS or browser invites, concurrency caps, file locking, or crash recovery between steps (`consume` runs before `admit`, so a crash costs the invitee an invite).
- The management channel is not modeled; `Cmd` is a one-shot command from an administrator, or from an attacker only after `AdminCompromised`. Role gating of `enrollments.approve` and the `replaces` check are encoded in rule shape, not proved.
- The model omits a second redemption by the same peer overwriting its own pending entry (`waiting.retain` in `redeem`).

## Direct peer-path grant model

`direct_grant.spthy` models gateway-signed pairwise capability grants
(`pqpn-direct/v1`) with pinned gateway identity verification, peer
authentication binding, and bounded linear activation phases (`'p0' -> 'p1' -> 'p2'`,
matching `replay.spthy`'s non-looping discipline) consumed on revocation, TTL
expiry, or primary gateway tunnel loss (eclipse dead-man's switch).

With Tamarin 1.12.0 and Maude 3.5.1, all 8 lemmas verify:

- Witnesses: `honest_direct_accept`, `used_grant_is_revoked`
- Authenticity & binding: `grant_authenticity`, `direct_peer_authentication`
- Fail-closed teardown of one activation: `no_accept_after_revocation`, `no_accept_after_expiry`, `no_accept_after_gateway_loss`
- Revocation of a grant, over all activations and also if it arrives before the offer: `no_accept_on_revoked_grant`

Modeling choices and gaps:

- That a peer activates a grant at most once, and never after it recorded the revocation, are restrictions. They stand for the offer arriving once on the replay-protected gateway tunnel and for `GatewayLinkState::check_grant`; the model does not prove them.
- The teardown lemmas say that a path accepts nothing after the peer processed the event. They say nothing about how long the event takes to arrive.
- The policy is one symbol. Addresses, ports, reply tracking, renewal, and the `pqpn/v1` session between the peers (here one signature per packet) are not modeled. A packet may be accepted twice.

## Limits

These are symbolic properties of separate models, not proofs of the Rust
implementation, concrete cryptographic primitives, or the complete protocol.
There is no composition proof linking the handshake, rekey and replay theories.
The handshake key-secrecy lemmas make no forward-secrecy claim after a modeled
reveal. Acceptance authentication is non-injective; it is not a liveness or
delivery guarantee. TLS (beyond the join channel assumption above), admission, routing, compromise of ephemeral keys, and
implementation-to-model correspondence remain outside the models.

## Reproduce

Install `tamarin-prover` and `maude` on `PATH`, and run on a Linux system with a user systemd instance:

```sh
contrib/tamarin/prove.sh
```

The script discovers lemmas in each theory, runs one prover per lemma with a
3 GiB limit and 45-second per-lemma timeout, checks each requested verdict, and
fails if any result has a warning, timeout, resource exhaustion or an unverified
claim. All 62 lemmas across `handshake.spthy` (5), `rekey.spthy` (16),
`replay.spthy` (7), `join.spthy` (18), `join_lifecycle.spthy` (8), and
`direct_grant.spthy` (8) verify cleanly and the script exits 0. Re-run every lemma
after changing rules or statements.
