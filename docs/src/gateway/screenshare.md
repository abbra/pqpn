# Remote graphics hosting

This guide covers enabling the `pqpn screenshare` broker on a gateway,
deploying `pqpn-screenshare-host` for rootless Podman sandboxes or workstation
hosts, and configuring shared `kuipa` fleet seals for zero-prompt host
verification.

For connecting as a viewer or sharing a personal desktop, see
[Interactive remote graphics](../client/screenshare.md). For protocol and code
internals, see [Remote graphics internals](../development/remote-graphics.md).

---

## 1. Enable the screenshare broker on the gateway

`pqpn-server` never spawns containers, compositors, or RDP parsers — it stays
strictly network-only inside `pqpn_t` and only enforces policy, tracks active
sessions, and splices end-to-end encrypted streams between viewers and
authorized host agents.

Enable `[screenshare]` and `[access.screenshare]` in `/etc/pqpn/server.toml`
(both host registration and viewer access are fail-closed):

```toml
[screenshare]
enabled = true
max_sessions_total = 64
max_sessions_per_host = 16
max_sessions_per_user = 4
default_idle_timeout_secs = 1800
allow_shadowing = false
# Peers authorized to register on @pqpn-screenshare-host:
host_groups = ["screenshare-hosts"]
# host_peers = ["<host-peer-id>"]
# host_seals = ["0123456789abcdef0123456789abcdef"]

[access.screenshare]
jump_browser = { hosts = ["gw-sandbox"], profiles = ["app:firefox"], clipboard = "disabled", audio = false, file_transfer = "disabled", view_only = false, max_session_secs = 3600 }
workstations = { hosts = ["group:workstations"], profiles = ["console", "gnome", "desktop"], clipboard = "bidirectional", audio = true, file_transfer = "to-host", max_session_secs = 28800 }

[access.allow]
staff = ["web", "screenshare:workstations", "screenshare:jump_browser"]
contractors = ["screenshare:jump_browser"]
```

### Standalone P2P file drop (`[file_transfer]`)

To allow standalone end-to-end encrypted peer-to-peer file drops (`pqpn send`
and `pqpn receive`) outside graphical sessions, enable `[file_transfer]` in
`server.toml`. By default devices may only transfer to devices with the same
owner (or admins); cross-owner drops require `allow_cross_owner = true` or an
explicit `[access.file_transfer.<name>]` grant:

```toml
[file_transfer]
enabled = true
max_file_mb = 1024
max_concurrent_transfers_per_peer = 4
# allow_any_receiver = true
# allow_cross_owner = false

[access.file_transfer]
team_drop = { hosts = ["group:workstations"], max_file_mb = 256 }

[access.allow]
staff = ["web", "screenshare:workstations", "file_transfer:team_drop"]
```

### Policy rules and live administration

- **Capability intersection:** Effective `view_only`, `clipboard`, `audio`,
  `file_transfer`, and `max_session_secs` are always the strictest intersection
  of gateway policy, host `host.toml` ceilings, and the viewer's request.
- **Live revocation:** `peers.suspend`, `peers.revoke`, `sessions.kick`,
  `screenshare.kick`, `expires=`, or `systemctl reload pqpn-server` removing a
  grant immediately aborts active splices and terminates the session on the
  host.
- **Preview and manage:**
  ```sh
  pqpn access check --principal alice@IPA.TEST --screenshare gw-sandbox --profile gnome --config /etc/pqpn/server.toml
  pqpn manage screenshare hosts
  pqpn manage screenshare sessions
  pqpn manage screenshare kick <session-id>
  ```
  All registrations, starts, attaches, stops, kicks, and denials are logged in
  `pqpn manage events`.

---

## 2. Deploy `pqpn-screenshare-host`

Gateway-hosted sandboxes and dedicated Linux hosts run the separate
`pqpn-screenshare-host` package, which isolates the host agent under a
dedicated unprivileged user (`pqpn-sandbox`), a resource-capped cgroup slice
(`pqpn-screenshare.slice`), and its own SELinux domain (`pqpn_screenshare_t`)
— keeping `pqpn-server` and `/etc/pqpn` untouched. See
[Packaging and SELinux](packaging.md#screenshare-host-confinement-pqpn_screenshare_t).

```sh
dnf install pqpn-screenshare-host
usermod --add-subuids 200000-265535 --add-subgids 200000-265535 pqpn-sandbox
```

### Supported host profiles (`host.toml`)

Copy `/etc/pqpn-screenshare/host.toml.example` (source in
`contrib/screenshare/host.toml.example`) to `/etc/pqpn-screenshare/host.toml`
and configure one or more `[profiles.<name>]` entries:

| Mode | Backend | Description |
|---|---|---|
| `container` | `ironrdp` (recommended) | Rootless Podman headless GNOME 51 sandbox (`/usr/share/pqpn-screenshare/Containerfile.gnome`, `PQPN_BACKEND=ironrdp`) running `pqpn screenshare serve-desktop` over a bind-mounted `0600` Unix socket under `--read-only --cap-drop=ALL --security-opt=no-new-privileges --network=none`. Zero `gnome-remote-desktop`, zero NLA, zero host TCP ports. |
| `container` | `rdp` | Rootless Podman Weston kiosk or minimal desktop (`/usr/share/pqpn-screenshare/Containerfile`, `weston --backend=rdp`) over a bind-mounted `0600` Unix socket. |
| `console` | `ironrdp` (recommended) or `rdp` | Attaches to a logged-in workstation desktop with fail-closed local user consent (`console_prompt = true`). With `backend = "ironrdp"`, captures directly from Mutter (`RemoteDesktop` + `ScreenCast`) with no `gnome-remote-desktop` required. |
| `ironrdp` | `ironrdp` | In-process `IronRDP` server (`capture = "mutter"`, `"virtual"`, or `"test-pattern"`). |
| `local` | `rdp` | Bridges to an existing local RDP daemon (`gnome-remote-desktop` or `krdp`) on loopback TCP or a Unix socket. |

Host-side defense in depth (`host.toml` top-level keys):

- Viewer allowlist fails closed unless `allow_peers`, `allow_principals`, or
  `allow_any_gateway_viewer = true` permits the viewer's cryptographically
  verified inner E2E `PeerId`.
- `max_shadow_viewers` (default `0`): set `> 0` alongside gateway
  `allow_shadowing = true` to permit concurrent read-only `--shadow` observers.
- Local capability ceilings: `view_only`, `clipboard`, `audio`,
  `file_transfer` (`"disabled"`, `"to-host"`, `"from-host"`, or
  `"bidirectional"`), `max_file_bytes`, `transfer_dir`, `max_session_secs`,
  plus per-container `memory`, `cpus`, `pids_limit`, `network`, and `gpu`.

### Build a sandbox image and start the service

Build the rootless GNOME 51 (or Weston) sandbox image as `pqpn-sandbox`, verify
readiness, and start the service:

```sh
sudo -u pqpn-sandbox podman build -t localhost/pqpn-sandbox-gnome:dev \
    -f /usr/share/pqpn-screenshare/Containerfile.gnome /usr/share/pqpn-screenshare
sudo -u pqpn-sandbox pqpn screenshare host --check \
    --host-config /etc/pqpn-screenshare/host.toml
systemctl enable --now pqpn-screenshare.service
```

---

## 3. Fleet-wide zero-prompt verification with a shared `kuipa` seal

Building on [Fleet admission with a shared host seal](../kuipa/host-seal.md),
enterprise deployments can let viewers verify every authorized screenshare host
automatically with zero TOFU prompts:

1. **Create a host-only shared `kuipa` seal in FreeIPA:**
   ```sh
   ipa hostgroup-add screenshare-hosts
   kuipa seal create pqpn-screenshare-hosts --require device,ticket --ticket-delegation refuse
   kuipa seal share pqpn-screenshare-hosts --group screenshare-hosts
   ```
2. **Generate and seal one fleet attestation ML-DSA keypair:**
   ```sh
   pqpn keygen --dir /var/tmp/fleet-attest
   kuipa seal file admin/pqpn-screenshare-hosts /var/tmp/fleet-attest/identity.json \
       --out /etc/pqpn-screenshare/fleet-attest.json.sealed
   shred -u /var/tmp/fleet-attest/identity.json
   ```
   Using an asymmetric attestation key sealed to a **host-only** `kuipa` seal
   ensures only hosts in `screenshare-hosts` (with a valid host keytab + TPM)
   can sign session proofs, while viewers only hold the public key and cannot
   impersonate hosts.
3. **Configure hosts, gateway, and viewers:**
   - **Hosts (`host.toml`):** set `fleet_attest_key` and `fleet_seal_id`.
   - **Gateway (`server.toml`):** optionally add the seal ID to
     `[screenshare] host_seals` so fleet hosts register automatically.
   - **Viewers:** distribute the public key (or `PeerId`) with
     `pqpn screenshare trust add-seal` and set
     `screenshare_host_trust = "kuipa-seal"`.

Removing a host from `screenshare-hosts` or running `kuipa seal unshare` blocks
it from unlocking the attestation key on next start or rotation.
