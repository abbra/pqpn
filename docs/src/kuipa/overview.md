# FreeIPA and `kuipa` integration

In FreeIPA deployments with [`kuipa`](https://github.com/abbra/kuipa)
(post-quantum enrollment, sealing, and ML-DSA CA), `pqpn` solves the entire
lifecycle of roaming and newly provisioned hosts without requiring direct
pre-VPN line of sight to internal IPA servers or manual per-client gateway
restarts:

```mermaid
flowchart LR
    subgraph Lifecycle["Host & User Lifecycle"]
        A["1. Unenrolled host<br/>(no IPA line of sight)"]
        B["2. Enrolled IPA host<br/>(ML-DSA-65 host cert)"]
        C["3. Roaming user<br/>(kuipa-sealed identity)"]
    end

    A -->|"kuipa enrollment string<br/>POST /ipa/ku/join/{kid}"| GW["pqpn-server<br/>(Edge / DMZ)"]
    B -->|"ClientHello X.509 cert chain<br/>verified against /etc/ipa/ca.crt"| GW
    C -->|"kuipa seal open<br/>POST /ipa/ku/rec/{kid}"| GW
    GW -->|"Allowlisted relay"| IPA["Internal FreeIPA / kuipad"]
```

## Three integration pillars

1. **[Sealed client identities](sealed-identities.md):** Roaming clients store
   only `identity.json.sealed` on disk and unlock their ML-DSA key in RAM via
   the gateway's pre-auth `kuipa` relay (`/pqpn/v1/kuipa/*`), with optional
   same-connection fresh-unlock binding.
2. **[Certificate and dynamic admission](dynamic-admission.md):** Authorize
   enrolled IPA hosts and users automatically using FreeIPA CA-signed
   ML-DSA-65/87 client certificates (`client_ca = "/etc/ipa/ca.crt"`) and/or
   dynamic `kuipa` seal/realm/device policies (`allow_seals`, `allow_realms`,
   `require_device`, `min_ipeq_version`).
3. **[Bootstrapping unenrolled hosts](bootstrap.md):** Bootstrap brand-new
   hosts before `ipa-client-install` using a FreeIPA `kuipa` enrollment string
   (`ipa-ku1:...` / `ipa-ku2:...`) or ML-DSA voucher relayed over the gateway,
   enrolling the host and admitting a bootstrap VPN session on the same
   HTTPS/2 connection.

## Zero-dependency wire inspection

`pqpn` does not link `kuipa` crates at compile time. `pqpn-proto::kuipa`
implements read-only, bounds-checked inspectors for `IPUF`/`IPUS` sealed
files, `IPEQ` escrow recovery requests, `IPJQ` join requests, and
`ipa-ku1:`/`ipa-ku2:` enrollment strings, while delegating all cryptographic
`kuipa` operations to the installed `kuipa` CLI through a local loopback
`KUIPA_ENDPOINTS` shim.
