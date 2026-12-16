# Protocol and design (`pqpn/v1`)

## Workspace architecture

| Crate | Purpose | I/O |
|---|---|---|
| `pqpn-crypto` | OpenSSL 3.5+/4.0 ML-KEM, ML-DSA, X.509 ML-DSA cert verification, HKDF, AES-256-GCM, `PeerId`, `ReplayWindow` | None |
| `pqpn-proto` | Pure typestate protocol state machine (`Session<R, S>`), wire codec, framing, routing/ACL, `kuipa` wire inspectors | None |
| `pqpn-transport` | HTTPS/2 (`h2` + `tokio-rustls` + `rustls-native-ossl`), `Tunnel<S>`, SOCKS5/CONNECT proxy, `Gateway`, `KuipaRelay` | Async Tokio |
| `pqpn-tun` | Rootless Linux user+net namespace TUN helper (`--netns`) and `NetworkManager` TUN support | Linux syscalls |
| `pqpn-cli` | `pqpn` CLI binary, `kuipa` loopback shim, `NetworkManager` D-Bus VPN plugin | Async Tokio |

## Mutual post-quantum handshake

```mermaid
sequenceDiagram
    participant C as Client (id_c, pinned GW PeerId)
    participant S as Server (id_s, static kem_s)

    Note over C: (ek_ce, dk_ce) = ML-KEM.KeyGen()<br/>r_c = Rand(32)
    C->>S: ClientHello(suite, pk_c, ek_ce, r_c, [client_cert_chain])
    Note over S: Authorize peer (allowlist / client_ca / kuipa)<br/>(ct_se, ss_1) = ML-KEM.Encaps(ek_ce)<br/>r_s = Rand(32), sid = Rand(16)<br/>h_1 = H(domain || ClientHello || ct_se || r_s || sid || ek_s)<br/>sig_s = ML-DSA.Sign(id_s, ctx="pqpn/v1/server-hello", h_1)
    S->>C: ServerHello(pk_s, ek_s, ct_se, r_s, sid, sig_s)
    Note over C: Verify PeerId(pk_s) == pinned_server<br/>Verify ML-DSA(pk_s, h_1, sig_s)<br/>ss_1 = ML-KEM.Decaps(dk_ce, ct_se)<br/>(ct_cs, ss_2) = ML-KEM.Encaps(ek_s)<br/>h_2 = H(h_1 || ct_cs)<br/>sig_c = ML-DSA.Sign(id_c, ctx="pqpn/v1/client-finish", h_2)
    C->>S: ClientFinish(ct_cs, sig_c)
    Note over S: ss_2 = ML-KEM.Decaps(dk_s, ct_cs)<br/>Verify ML-DSA(pk_c, h_2, sig_c)
    Note over C,S: HKDF(ss_1 || ss_2, h_2, "pqpn/v1") -> c2s_key, s2c_key, rekey_secret
```

## Security properties

- **Harvest-now-decrypt-later resistance:** Combines two independent ML-KEM
  shared secrets (`ss_1` and `ss_2`) in domain-separated HKDF.
- **Reflection & cross-protocol resistance:** Distinct FIPS 204 context
  strings for `ServerHello` and `ClientFinish`; optional `client_cert_chain`
  is bound directly into `transcript_h1`.
- **Forward secrecy & post-compromise security:** In-band `RekeyInit` /
  `RekeyAck` ratchets traffic keys into `epoch + 1` with fresh ML-KEM entropy
  and zeroizes old keys via `SecretBuf`.
- **Anti-replay:** Monotonic 64-bit packet counters bound into the 96-bit
  AES-256-GCM nonce and AAD, validated against a 128-packet sliding window.
- **Compile-time safety:** Sealed typestate traits (`Session<R, S>` and
  `Tunnel<S>`) make sending data before authentication or overlapping rekeys
  compile errors.
- **System crypto policy:** Every ML-KEM and ML-DSA call enforces OpenSSL's
  `SystemPolicy::current()`.
