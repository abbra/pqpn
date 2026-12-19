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

## Limits

These are symbolic properties of separate models, not proofs of the Rust
implementation, concrete cryptographic primitives, or the complete protocol.
There is no composition proof linking the handshake, rekey and replay theories.
The handshake key-secrecy lemmas make no forward-secrecy claim after a modeled
reveal. Acceptance authentication is non-injective; it is not a liveness or
delivery guarantee. TLS, admission, routing, compromise of ephemeral keys, and
implementation-to-model correspondence remain outside the models.

## Reproduce

Install `tamarin-prover` and `maude` on `PATH`, and run on a Linux system with a user systemd instance:

```sh
contrib/tamarin/prove.sh
```

The script discovers lemmas in each theory, runs one prover per lemma with a
3 GiB limit and 45-second per-lemma timeout, checks each requested verdict, and
fails if any result has a warning, timeout, resource exhaustion or an unverified
claim. All 28 lemmas across `handshake.spthy` (5), `rekey.spthy` (16), and
`replay.spthy` (7) verify cleanly and the script exits 0. Re-run every lemma
after changing rules or statements.
