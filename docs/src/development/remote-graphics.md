# Remote graphics internals

How `pqpn screenshare` is architected and implemented across `pqpn-transport`,
`pqpn-screenshare`, `pqpn-cli`, `pqpn-android`, and `pqpn-editor`. To connect
as a user or share your desktop, see
[Interactive remote graphics](../client/screenshare.md). To deploy a host
service or configure gateway policy, see
[Remote graphics hosting](../gateway/screenshare.md).

---

## 1. Architecture and unified host-agent topology

`pqpn-server` never spawns containers, compositors, PAM sessions, or RDP
parsers. Gateway-hosted sandboxes and peer-hosted desktops run the exact same
external host agent (`pqpn screenshare host` / `pqpn-screenshare-host`):

```mermaid
flowchart LR
    subgraph ViewerMachine["Viewer Machine"]
        VApp["Integrated GTK4/PyQt6 + GStreamer Viewer<br/>(pqpn-editor --viewer-stdio)<br/>or Browser WebCodecs / Embedded Client"]
        VBridge["pqpn screenshare connect<br/>(IronRDP client + E2E pqpn/v1)"]
        VApp <-->|"stdio binary pipe<br/>(zero TCP port)"| VBridge
    end

    subgraph GatewayHost["PQPN Gateway Machine"]
        GW["pqpn-server (pqpn_t)<br/>Policy + ScreenshareRegistry +<br/>Stream Splice Broker"]
        LocalAgent["Optional pqpn-screenshare-host<br/>(pqpn-sandbox + rootless Podman<br/>in pqpn-screenshare.slice)"]
        GW <-->|"Loopback pqpn/v1"| LocalAgent
    end

    subgraph PeerHost["Registered PQPN Peer Host (behind NAT)"]
        HAgent["pqpn screenshare host<br/>(unprivileged or system service)"]
        Backend["IronRDP Server + MutterDesktopBridge<br/>(in-process or Podman 0600 Unix sock)"]
        HAgent <-->|"in-process or<br/>0600 Unix sock"| Backend
    end

    VBridge <-->|"TLS 1.3 + HTTP/2<br/>outer pqpn/v1"| GW
    GW <-->|"TLS 1.3 + HTTP/2<br/>outer pqpn/v1 (outbound)"| HAgent
```

Key invariants:

- **`pqpn-server` remains 100% network-only and `pqpn_t`-confined.** It owns
  `ScreenshareRegistry`, evaluates `[access.screenshare]`, logs audit events,
  and splices authenticated byte streams.
- **Zero exposed display ports on native `IronRDP`.** Neither the host nor the
  integrated viewer binds a TCP port: the host runs `IronRDP` in-process or on
  a `0600` Unix socket inside a `0700` per-session runtime directory, and the
  viewer talks to `pqpn-editor` over anonymous stdin/stdout pipes
  (`--viewer pipe`).
- **Mandatory nested E2E encryption.** Every spliced stream runs a fresh inner
  `pqpn/v1` (`ML-KEM + ML-DSA + AES-256-GCM`) session directly between viewer
  and host, opaque to the gateway. Inner `IronRDP` runs as `plain-in-e2e` with
  zero CredSSP/NTLMv2 and zero double-TLS.

---

## 2. Session establishment and lifecycle

### 2.1 Session establishment sequence

```mermaid
sequenceDiagram
    participant C as Viewer Client
    participant G as PQPN Gateway
    participant H as Host Agent
    participant D as IronRDP / Mutter / Podman

    Note over H,G: Host startup (persistent control stream)
    H->>G: Outer pqpn/v1 handshake (ML-DSA PeerId + optional kuipa host seal)
    H->>G: TcpOpen("@pqpn-screenshare-host")
    H->>G: host.register { os, arch, backends, profiles, max_sessions, host_kem_pk }
    G-->>H: ok (requires authorized screenshare host)

    Note over C,G: Discovery and gateway policy check
    C->>G: TcpOpen("@pqpn-mgmt")
    C->>G: screenshare.list {}
    G-->>C: Authorized hosts, profiles, caller's sessions
    C->>G: screenshare.start { host, profile, geometry, dpi, view_only, audio }
    Note over G: Enforce [access.screenshare], quotas,<br/>capability caps, mint session_id +<br/>host_token + viewer_token (30s TTL)

    Note over G,H: Host-side launch, local policy, and optional consent
    G->>H: session.create { session_id, viewer_peer_id, viewer_principals, profile, capabilities, geometry, host_token }
    Note over H: Check local host policy + interactive desktop consent (console mode)
    H->>D: Start MutterDesktopBridge / serve-desktop container / RDP backend
    D-->>H: Ready { plain-in-e2e or rdp_tls_sha256 }
    H-->>G: session.ready { session_id, host_peer_id, host_seal_id? }

    Note over C,H: Rendezvous splice and mandatory E2E pqpn/v1 tunnel
    H->>G: TcpOpen("@pqpn-screenshare-splice/<host_token>")
    G-->>C: screenshare.start ok { session_id, host_peer_id, target: "@pqpn-screenshare-connect/<viewer_token>" }
    C->>G: TcpOpen("@pqpn-screenshare-connect/<viewer_token>")
    Note over G: Verify tokens and PeerIds, match pair, splice streams
    G-->>C: TcpOpenOk
    G-->>H: TcpOpenOk
    C<<->>H: Inner pqpn/v1 handshake (ML-KEM + ML-DSA, transcript h2)
    Note over C,H: Host verifies Viewer PeerId against local policy<br/>Host signs kuipa fleet attestation over h2 (or Viewer verifies TOFU pin)
    H->>C: E2E encrypted E2eHandoff JSON { capabilities, rdp_transport: "plain-in-e2e" }
    C<<->>H: IronRDP PDUs (MS-RDPEGFX AVC420 + AUDIO_PLAYBACK_DVC Opus + Fast-Path input) inside inner E2E pqpn/v1
```

### 2.2 Session lifecycle state machine

```mermaid
stateDiagram-v2
    [*] --> Pending: screenshare.start
    Pending --> Starting: session.create sent to host
    Pending --> Failed: timeout (30s) or host offline
    Starting --> Splicing: host reports session.ready
    Starting --> Failed: backend launch error or host/consent denied
    Splicing --> Active: splice matched and inner E2E OK
    Splicing --> Detached: viewer fails to connect (if persistent)
    Splicing --> Stopped: viewer fails to connect (if ephemeral)
    Active --> Detached: primary viewer disconnects (idle timer starts)
    Active --> Splicing: owner screenshare.attach --takeover (drops old primary splice)
    Active --> Active: authorized screenshare.attach --shadow (read-only observer)
    Active --> Stopped: app exits / stop / admin kick / revocation / max_session_secs
    Detached --> Splicing: owner screenshare.attach (fresh splice tokens)
    Detached --> Stopped: idle_timeout_secs / stop / kick / host offline
    Stopped --> [*]
    Failed --> [*]
```

Each session allows at most one active interactive owner (`takeover = true`
replaces the caller's own primary splice) plus optional concurrent read-only
`shadow = true` observers (forced to `view_only = true`,
`clipboard = "disabled"`) when both gateway (`allow_shadowing = true`) and host
(`max_shadow_viewers > 0`) permit shadowing.

---

## 3. Pure-PQC `IronRDP` protocol stack

`crates/pqpn-screenshare` enforces `#![forbid(unsafe_code)]` and OpenSSL
3.5+/4.0 via `native-ossl` / `rustls-native-ossl` with zero `aws-lc-rs`,
`sspi`, `picky`, `ring`, or BoringSSL dependencies.

### 3.1 Fedora `ironrdp-*` protocol crates

Instead of pulling in `ironrdp-connector`/`ironrdp-server` (which depend on
`sspi` / `aws-lc-rs` for CredSSP/NTLM), `pqpn-screenshare` composes Fedora's
pure-protocol crates directly:

| Crate | Role in `pqpn-screenshare` |
|---|---|
| `ironrdp-core`, `ironrdp-pdu` | X.224, MCS, capability sets, Fast-Path output/input, static virtual channel framing |
| `ironrdp-svc` | Static virtual channel multiplexing (`drdynvc`, `cliprdr`, `rdpsnd`) |
| `ironrdp-dvc` | `DRDYNVC` dynamic virtual channel server/client (`DrdynvcServer`, `DrdynvcClient`) |
| `ironrdp-graphics` | ZGFX decompression (`zgfx::Decompressor`) and bitmap primitives |
| `ironrdp-input` | Fast-Path keyboard scancode, pointer, button, and wheel encoding |
| `ironrdp-cliprdr` | Directional clipboard PDU inspection and DLP enforcement |
| `ironrdp-rdpsnd` | Audio format negotiation (`Opus` 48 kHz + `PCM` 48/44.1 kHz) and `WaveConfirm` pacing |
| `ironrdp-displaycontrol` | `Microsoft::Windows::RDS::DisplayControl` monitor layout/resize negotiation |

### 3.2 Dynamic virtual channels (`ironrdp_dvc.rs`)

Over `DRDYNVC`, `ironrdp_host.rs` and `ironrdp_viewer.rs` negotiate three DVC
channels:

1. **`Microsoft::Windows::RDS::Graphics` (`MS-RDPEGFX` v10.7):**
   Negotiates `AVC420` (H.264 Annex-B access units) with uncompressed BGRA
   fallback and ZGFX decompression. `StartFrame` / `EndFrame` /
   `FrameAcknowledge` bounds frames in flight to prevent latency buildup on
   constrained links.
2. **`AUDIO_PLAYBACK_DVC`:**
   Negotiates `WAVE_FORMAT_OPUS` (48 kHz stereo, preferred) with 48 kHz and
   44.1 kHz 16-bit stereo PCM fallbacks, paced via `WaveConfirm`.
3. **`Microsoft::Windows::RDS::DisplayControl`:**
   Exchanges client resize requests (`EmbeddedRdpViewer::request_resize` →
   `ResizeChannelHandler` → debounced `MutterDesktopBridge` pipeline resize).

Over static virtual channels, `ironrdp_clip.rs` also implements `MS-RDPECLIP`
(`CLIPRDR`) UTF-8 text exchange enforcing directional DLP (`disabled`,
`to-host`, `from-host`, `bidirectional`) wired to `wl-copy`/`wl-paste` on the
host and GTK4/PyQt6 clipboards on the viewer.

### 3.3 Desktop capture & input (`desktop_bridge.rs`)

`MutterDesktopBridge` speaks directly to the GNOME session over D-Bus (`zbus`),
both on a physical desktop (`mode = "console"`, `backend = "ironrdp"`) and
inside rootless GNOME 51 containers (`pqpn screenshare serve-desktop --socket`):

- **`org.gnome.Mutter.RemoteDesktop` + `org.gnome.Mutter.ScreenCast`:**
  Creates paired remote-desktop and screen-cast sessions (`primary`, `virtual`,
  or explicit connector like `Meta-0`) and obtains a PipeWire node ID.
- **Video pipeline:** Probes VA-API hardware H.264 encoding (`vah264enc`) when
  `/dev/dri/renderD*` and `gst-inspect-1.0 vah264enc` are available, falling
  back automatically to `openh264enc`:
  `pipewiresrc ! videorate ! videoscale ! videoconvert ! <vah264enc|openh264enc> ! h264parse config-interval=1 ! fdsink`
  → pure-Rust `AnnexBAuSplitter` flushing each complete H.264 access unit into
  `EgfxServer`.
- **Audio pipeline:** `pulsesrc ! opusenc ! oggmux ! fdsink` → pure-Rust
  `OggOpusExtractor` emitting raw 48 kHz Opus packets into `AudioDvcServer`.
- **Input injection:** Maps Fast-Path keyboard scancodes, absolute pointer
  coordinates, buttons, and discrete scroll axes onto Mutter `RemoteDesktop`
  calls (`NotifyKeyboardKeycode`, `NotifyPointerMotionAbsolute`,
  `NotifyPointerButton`, `NotifyPointerAxisDiscrete`), dropping all input when
  `view_only = true`.

### 3.4 Capability & DLP enforcement

- **Native `IronRDP` (`backend = "ironrdp"`):** Enforced by construction in
  Rust — `view_only` drops input before `MutterDesktopBridge`, `audio = false`
  omits `AUDIO_PLAYBACK_DVC` and never spawns `pulsesrc`, `clipboard` enforces
  directional `CLIPRDR` rules, `RDPDR` is never registered, and file transfer
  runs exclusively over the dedicated `PQPN_FILE_TRANSFER` DVC (`drdynvc`)
  subject to directional `FileTransferPolicy` (`disabled | to-host | from-host
  | bidirectional`).
- **Legacy `backend = "rdp"` bridge:** `rdp_filter.rs` always strips `rdpdr`
  and parses static virtual channel announcements and input PDUs (`ironrdp-pdu`
  / `ironrdp-svc` / `ironrdp-cliprdr`) to enforce `view_only`, clipboard, and
  file transfer policy across external RDP daemons (`weston --backend=rdp`,
  `gnome-remote-desktop`, `krdp`).
- **Shared `pqpn-file-transfer/v1` engine (`file_transfer.rs` & `file_drop.rs`):**
  Credit-windowed streaming binary protocol (`OFFER`, `ACCEPT`, `REJECT`,
  `CHUNK`, `CREDIT`, `FINISH`, `COMPLETE`, `CANCEL`) with incremental OpenSSL
  SHA-256 verification (`pqpn-crypto::kdf::Sha256Hasher`), strict base-filename
  sanitization (`SanitizedFileName`), and symlink-resistant atomic non-clobbering
  staging (`StagedFileWriter`). Runs raw inside `PQPN_FILE_TRANSFER` DVC for
  in-session screenshare transfers and `[len: u32 BE]`-framed over nested E2E
  `pqpn/v1` (`@pqpn-file-host`, `@pqpn-file-splice/<tok>`,
  `@pqpn-file-connect/<tok>`, `filedrop.list` / `filedrop.start` /
  `filedrop.kick`) for standalone `pqpn send` / `pqpn receive`.

### 3.5 Integrated viewer stdio pipe protocol (`viewer_proto.py`, `viewer_media.py`, `gtk_viewer.py`, `qt_viewer.py`)

When `pqpn screenshare connect` runs with `--viewer pipe` (spawned directly by
`pqpn-editor` or via `--viewer integrated` → `pqpn-editor --viewer-stdio`),
Rust and the GTK4 or PyQt6 frontend exchange length-prefixed binary frames over
stdin/stdout with zero loopback TCP sockets:

- **Rust → UI (`ViewerEvent`):** `Ready`, `H264Frame`, `RgbaFrame`,
  `AudioFormat`, `AudioData`, `Resize`, `ClipboardText`, `FileEvent`, `Status`,
  `Closed`.
- **UI → Rust (`ViewerCommand`):** `Key`, `PointerMove`, `PointerButton`,
  `Wheel`, `Resize`, `ClipboardText`, `FileCmd`, `Close`.
- **Shared GStreamer media (`viewer_media.py`):** Probes VA-API hardware
  decoding (`vah264dec`) before falling back to `openh264dec`
  (`appsrc ! h264parse ! <vah264dec|openh264dec> ! videoconvert ! appsink` or
  `gtk4paintablesink` on GTK4) and decodes audio via
  `appsrc ! opusdec ! audioconvert ! audioresample ! autoaudiosink` (or raw
  PCM). Both `gtk_viewer.py` (`ScreenshareWindow`) and `qt_viewer.py`
  (`QtScreenshareWindow`) reuse the same media pipeline and support concurrent
  multi-window sessions (`Gio.ApplicationFlags.NON_UNIQUE` on GTK4).
- **Browser extension viewer (`browser/lib/pqpn-screenshare.js`, `browser/screenshare/`):**
  Opens a single outer `PqpnWsClient` session in `background.js` (so
  `screenshare.start` and `@pqpn-screenshare-connect/<token>` share the same
  outer `SessionId`), runs the nested E2E `pqpn/v1` handshake (`E2eInnerChannel`
  + `E2eHandoff`/`E2eViewerConfirm` + `kuipa` seal / TOFU) and a pure-JS
  `PlainRdpClient` in the tab, decoding `AVC420` H.264 via WebCodecs
  `VideoDecoder` onto `<canvas>` and 48 kHz Opus via WebCodecs `AudioDecoder` /
  WebAudio.

---

## 4. Wire and control protocols

### 4.1 Virtual `TcpOpen` targets

Control and splice channels reuse existing `pqpn/v1` `TcpOpen` / `TcpOpenOk` /
`TcpData` / `TcpClose` frames in `Gateway::handle_tcp_open`:

| Virtual target | Opener | Purpose |
|---|---|---|
| `@pqpn-mgmt` | Any authenticated peer | Management RPC (`pqpn-mgmt/v1`), including `screenshare.list`, `screenshare.start`, `screenshare.attach`, `screenshare.stop`, `screenshare.kick`. |
| `@pqpn-screenshare-host` | Authorized host peer | Persistent newline-delimited JSON-RPC control stream (`pqpn-screenshare-ctrl/v1`, 16 KiB line limit): `host.register`, `session.state`, `session.ended` (Host → GW) and `session.create`, `session.attach`, `session.terminate` (GW → Host). |
| `@pqpn-screenshare-splice/<host_token>` | Host peer | Single-use 32-byte random hex token bound to `(session_id, host_peer_id, host_outer_session_id)`, 30 s TTL. |
| `@pqpn-screenshare-connect/<viewer_token>` | Viewer peer | Distinct single-use 32-byte random hex token bound to `(session_id, viewer_peer_id, viewer_outer_session_id)`, 30 s TTL. |

Host display names are derived from the gateway's verified peer label rather
than self-asserted in `host.register`. Distinct tokens bound to both the
authenticated `PeerId` and the exact outer `pqpn/v1` `SessionId` prevent any
other peer — or even another concurrent tunnel using the same `PeerId` — from
redeeming a stolen token; any mismatch fails closed with `OpenFailure::Denied`
and immediately discards the pending splice slot.

### 4.2 Inner E2E handshake, `E2eHandoff`, and fleet attestation

Over the spliced stream (`@pqpn-screenshare-connect` ↔
`@pqpn-screenshare-splice`):

1. Viewer and Host run a standard `pqpn/v1` handshake (`ClientHello` →
   `ServerHello` → `ClientFinish`) using `u32be` message framing, yielding
   transcript hash `h2`.
   - Host verifies the viewer's `PeerId` (and optional client cert) against its
     local policy (`allow_peers` / `allow_principals` /
     `allow_any_gateway_viewer`).
   - Viewer checks `ServerHello` against `host_peer_id`.
2. When configured with a shared `kuipa` fleet seal attestation key, the host
   signs over `h2`:
   ```text
   attest_sig = ML-DSA-Sign(
       fleet_attest_sk,
       context = "pqpn-screenshare/v1/fleet-attest",
       message = seal_id:[16] || host_peer_id:[32] || h2
   )
   ```
3. Host sends one encrypted `E2eHandoff` JSON line on `TcpData` stream 0
   carrying `(session_id, profile, gateway_peer_id)`, optional
   `{ seal_id, fleet_attest_pk, attest_sig }`, effective negotiated
   `capabilities`, and either `rdp_transport: "plain-in-e2e"` or legacy
   `rdp_tls_sha256` + ephemeral credentials.
4. Viewer verifies that `(session_id, profile, gateway_peer_id)` in `E2eHandoff`
   match its requested session and authenticated outer tunnel, then verifies
   the fleet seal signature or TOFU pin (`~/.config/pqpn/screenshare_known_hosts`).
   On success, Viewer sends an encrypted
   `E2eViewerConfirm { session_id, profile, gateway_peer_id }` back to the
   host; both sides fail closed before any RDP bytes flow on any mismatch
   (preventing cross-session or cross-profile splicing even by a compromised
   gateway).
5. Subsequent encrypted `TcpData` frames carry the full-duplex RDP stream using
   64 KiB AES-256-GCM frames and automatic ML-KEM epoch rekeying.

---

## 5. Transport tuning and crate layout

### 5.1 Transport and latency

- Dedicated outer `pqpn/v1` HTTP/2 connection per screenshare host/viewer
  isolates interactive graphics from bulk VPN traffic.
- `TCP_NODELAY` enabled on outer TLS and loopback sockets.
- Full-duplex cancel-safe E2E framing pump (`e2e.rs`) avoids directional
  head-of-line stalls between video, Opus audio, and input.
- `pqpn-screenshare.slice` (`Delegate=yes`, `DelegateSubgroup=agent`) isolates
  container encoding resources from `pqpn-server`.

### 5.2 Code layout

| Location | Responsibility |
|---|---|
| `crates/pqpn-transport/src/screenshare.rs` | `ScreenshareRegistry`, `[screenshare]` / `[access.screenshare]` policy, splice rendezvous, management RPCs (zero extra dependencies) |
| `crates/pqpn-screenshare/src/` | Host agent (`host.rs`), backends & Podman launcher (`backend.rs`), E2E tunnel (`e2e.rs`), fleet attestation (`attest.rs`), TOFU store (`trust.rs`), `IronRDP` server/client/DVC (`ironrdp_host.rs`, `ironrdp_viewer.rs`, `ironrdp_dvc.rs`), Mutter bridge (`desktop_bridge.rs`), legacy PDU filter (`rdp_filter.rs`) |
| `crates/pqpn-cli/src/screenshare_cli.rs` | `pqpn screenshare` CLI (`host`, `list`, `connect`, `attach`, `stop`, `serve-desktop`, `trust`) and viewer launchers |
| `crates/pqpn-android/` | UniFFI screenshare bridge (`screenshare_list`, `screenshare_connect`, `screenshare_attach`, `screenshare_stop`) |
| `desktop/pqpn_gui/` | Overview **Remote Graphics** panel (`gtk_overview.py`, `qt_overview.py`), Admin **Screenshare** tab, integrated GTK4/GStreamer viewer (`gtk_viewer.py`, `viewer_proto.py`) |
| `browser/mgmt/` | **Screenshare** tab in the browser Gateway Management console |
| `contrib/screenshare/` | `Containerfile.gnome` + `entrypoint-gnome.sh`, Weston `Containerfile` + `entrypoint.sh`, `host.toml.example`, `e2e-podman-test.sh` |
| `contrib/selinux/pqpn_screenshare.{te,fc,if}` | Confined `pqpn_screenshare_t` SELinux policy module |

---

## 6. Validation with `ci-freeipa` QEMU VMs

End-to-end validation runs on live Fedora 45 QEMU VMs managed by `ci-freeipa`
under `~/tmp/pqpn-*` (`SELinux=Enforcing`, emulated vTPM 2.0, `virgl` GPU,
FreeIPA + `ipacta` + `kuipad`):

```sh
freeipa-env up contrib/ci/freeipa/pqpn-screenshare.yaml --workdir ~/tmp/pqpn-screenshare
contrib/ci/freeipa/build-rpms.sh ~/tmp/pqpn-rpms
contrib/ci/freeipa/upgrade-pqpn.sh ~/tmp/pqpn-screenshare ~/tmp/pqpn-rpms
freeipa-env run contrib/ci/freeipa/pqpn-screenshare.yaml --workdir ~/tmp/pqpn-screenshare
contrib/ci/freeipa/test-pqpn-screenshare.sh ~/tmp/pqpn-screenshare
```

Every run asserts `getenforce == Enforcing` and **0 SELinux AVC denials**
across `pqpn_t`, `pqpn_nm_t`, and `pqpn_screenshare_t`:

| # | Scenario | Verified behavior |
|---|---|---|
| **A** | Gateway-hosted rootless Podman sandbox | Viewer connects via gateway to `--read-only --network=none` GNOME 51 (`PQPN_BACKEND=ironrdp`) and Weston sandboxes; `pqpn-server` stays in `pqpn_t`; zero host TCP listeners; clean container teardown on stop. |
| **B** | Peer-to-peer pure-PQC `IronRDP` behind firewall | Unprivileged viewer (`pqpn-editor` integrated GTK4/GStreamer viewer, zero `freerdp`, zero loopback port) connects through gateway splice to unprivileged peer host (`mode = "console"`, `backend = "ironrdp"`, `MutterDesktopBridge`, zero `gnome-remote-desktop`); verifies consent dialog, live H.264 `AVC420` video, 48 kHz Opus audio, and pointer/keyboard input. |
| **C** | Shared `kuipa` fleet seal attestation | `master1` hosts `pqpn-screenshare-hosts` (`--require device,ticket` with vTPM); viewers connect in `kuipa-seal` mode with zero TOFU prompts; unattested/forged hosts fail closed before any RDP traffic. |
| **D** | TOFU pinning & key-change refusal | Viewer pins `host_peer_id` in `screenshare_known_hosts`; rotated host identity fails closed until `pqpn screenshare trust remove`. |
| **E** | Detach, reattach, `--takeover`, and `--shadow` | Persistent sessions survive disconnects; second interactive viewer is rejected; owner `--takeover` replaces primary splice; authorized `--shadow` attaches read-only with clipboard disabled. |
| **F** | `[access.screenshare]` policy, DLP, & live revocation | Unauthorized groups denied (`pqpn access check` matches gateway); `view_only` drops input; `screenshare.kick` and `peers.suspend` tear down active streams immediately; `events.list` audits every action; 0 SELinux AVCs. |
