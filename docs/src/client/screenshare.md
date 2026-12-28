# Interactive remote graphics (`pqpn screenshare`)

`pqpn screenshare` connects you to interactive graphical sessions running
either **on a gateway** (inside an isolated rootless Podman sandbox) or **on
another registered `pqpn` computer** behind NAT or firewalls.

Every session runs inside a **mandatory end-to-end encrypted `pqpn/v1` tunnel**
(`ML-KEM + ML-DSA + AES-256-GCM`) directly between your viewer and the remote
host, so screen contents, audio, keystrokes, pointer input, and clipboard data
stay opaque to the gateway. Native sessions use a pure post-quantum `IronRDP`
connection with `pqpn-editor`'s integrated GTK4 or PyQt6 + GStreamer viewer —
requiring **no `FreeRDP`, no `gnome-remote-desktop`, no passwords/NLA, and zero
loopback TCP ports**.

For deploying a screenshare host service, configuring gateway policy, or
setting up a shared `kuipa` fleet seal, see
[Remote graphics hosting](../gateway/screenshare.md). For protocol and code
internals, see [Remote graphics internals](../development/remote-graphics.md).

---

## 1. Connect from `pqpn-editor`

When a VPN profile is connected in [the PQPN editor](editor.md):

- **Overview → Remote Graphics:** Lists every screenshare host you are allowed
  to reach and your active or detached sessions.
  - Toggle **Forward Sound** to enable or mute 48 kHz Opus audio redirection.
  - Click **Connect** (or **Reattach** for a detached session). On both GTK4
    and PyQt6, connecting to a native `IronRDP` host opens the remote desktop
    directly in `pqpn-editor`'s integrated viewer window (H.264 video with
    automatic VA-API hardware probing and OpenH264 fallback, 48 kHz Opus audio,
    keyboard/mouse/scroll input, dynamic resize, and policy-enforced UTF-8
    clipboard sync) with zero loopback TCP ports.
- **Manage Gateway → Screenshare:** Gateway administrators can view all
  registered hosts and sessions across the gateway and **Connect**, **Attach**,
  or **Kick** sessions live.

---

## 2. Connect from the command line

### List available hosts and your sessions

```sh
pqpn screenshare list --profile work
```

### Start a session

```sh
# Native IronRDP host: opens pqpn-editor's integrated GTK4/GStreamer viewer
# automatically over stdio pipes (zero loopback TCP port):
pqpn screenshare connect client2-console --session-profile console --profile work

# Start a rootless GNOME sandbox with a custom window size and audio muted:
pqpn screenshare connect gw-sandbox --session-profile gnome --geometry 1280x720 --no-audio --profile work

# Explicitly choose a viewer or capture a headless PPM frame:
pqpn screenshare connect client2-console --session-profile console --viewer integrated --profile work
pqpn screenshare connect ironrdp-host --session-profile native --viewer embedded --snapshot frame.ppm --profile work
pqpn screenshare connect legacy-rdp-host --session-profile desktop --viewer freerdp --profile work

# Expose a local loopback port for any external RDP client (legacy backend = "rdp" hosts):
pqpn screenshare connect legacy-rdp-host --session-profile desktop --viewer none --listen 127.0.0.1:13389
```

Viewer modes (`--viewer`):

| Mode | Behavior |
|---|---|
| `auto` (default) | Opens `pqpn-editor`'s integrated GTK4/PyQt6 + GStreamer viewer on native `IronRDP` (`plain-in-e2e`) hosts (falling back to `embedded` without a GUI); auto-detects `wlfreerdp3`, `xfreerdp3`, or `gnome-connections` on legacy `backend = "rdp"` hosts. |
| `integrated` | Launches `pqpn-editor --viewer-stdio` over anonymous stdin/stdout pipes (`--viewer pipe` is the underlying binary stream mode). |
| `embedded` | Runs the in-memory Rust `IronRDP` client directly over E2E `pqpn/v1` (supports `--snapshot FILE.ppm`). |
| `freerdp`, `connections`, `none` | Binds a local `127.0.0.1:<port>` loopback bridge for external RDP clients. |

### Detach, reattach, shadow, and stop

Closing the viewer detaches persistent profiles until `idle_timeout_secs`:

```sh
pqpn screenshare attach <session-id> --profile work
pqpn screenshare attach <session-id> --takeover --profile work   # move your active session from another device
pqpn screenshare attach <session-id> --shadow --profile work     # concurrent read-only observer (if host & gateway allow)
pqpn screenshare stop <session-id> --profile work
```

---

## 3. Share your own desktop (unprivileged)

You can share your own logged-in GNOME desktop to your other devices without
root privileges and without configuring `gnome-remote-desktop`:

1. Create a small `~/.config/pqpn/host.toml` allowing only your own peers:
   ```toml
   allow_peers = ["<your-laptop-peer-id>"]
   audio = true

   [profiles.console]
   mode = "console"
   backend = "ironrdp"
   console_prompt = true
   ```
2. Start the host agent inside your desktop session:
   ```sh
   pqpn screenshare host --host-config ~/.config/pqpn/host.toml --profile work
   ```

With `console_prompt = true` (the default), every incoming connection displays
a local consent dialog (`zenity` / `kdialog`) showing the viewer's label,
principal, and `PeerId`, and fails closed unless you approve it.

---

## 4. File transfer (in-session and standalone P2P)

PQPN supports two end-to-end encrypted, SHA-256 verified file transfer flows
powered by the same streaming `pqpn-file-transfer/v1` engine:

### In-session screenshare file transfer (`PQPN_FILE_TRANSFER`)

When both the gateway `[access.screenshare]` rule and the host `host.toml`
enable `file_transfer` (`"to-host"`, `"from-host"`, or `"bidirectional"`):

- **Desktop viewer (`pqpn-editor` GTK4 / PyQt6):** Click **Send file** in the
  viewer toolbar to upload files to the remote host's `transfer_dir` (default
  `~/Downloads/pqpn-transfers`). Incoming host-to-viewer offers show a
  **Save / Decline** prompt and commit atomically without overwriting existing
  files.
- **Browser extension viewer:** Click **Send file** or drag-and-drop a file
  onto the remote desktop canvas; incoming downloads verify SHA-256 in-browser
  before saving.
- **Android app viewer:** Tap the upload icon in the viewer rail/dock to pick a
  file via Android's document picker; incoming offers prompt before saving to
  `Downloads/PQPN`.

Legacy MS-RDPDR drive redirection is never exposed.

### Standalone P2P file drop (`pqpn send` / `pqpn receive`)

When the gateway enables `[file_transfer]`, devices can send files directly to
one another over nested post-quantum E2E `pqpn/v1` without starting a graphical
session:

```sh
# On the receiving device (prompts interactively per file unless --auto-accept):
pqpn receive --dir ~/Downloads/pqpn-transfers --profile work

# On the sending device:
pqpn send --list --profile work
pqpn send alice-desktop ./report.pdf ./notes.txt --profile work
```

Receiver identity is verified with the same `kuipa` fleet seal / TOFU trust
store (`~/.config/pqpn/screenshare_known_hosts`) used by `pqpn screenshare`.

---

## 5. Verifying host identity (trust & TOFU)

Before any pixels or keystrokes cross the tunnel, your client verifies the
remote host's ML-DSA identity inside the end-to-end handshake so even a
compromised gateway cannot impersonate a host:

- **Shared `kuipa` fleet seal (zero-prompt enterprise verification):**
  Pin your organization's fleet attestation public key once on the viewer:
  ```sh
  pqpn screenshare trust add-seal \
      --name corp-hosts \
      --seal-id <32-hex-seal-id> \
      --pubkey <fleet-attest-peer-id-or-b64-pubkey>
  ```
  Set `screenshare_host_trust = "kuipa-seal"` in your client profile (or pass
  `--trust kuipa-seal`) to reject any unattested host automatically.
- **TOFU pinning (`~/.config/pqpn/screenshare_known_hosts`):**
  With the default `screenshare_host_trust = "kuipa-seal-or-tofu"`, unattested
  personal hosts display their short ML-DSA fingerprint on first connect and
  pin it locally. If a pinned host's key ever changes, the client refuses to
  connect until you explicitly clear the old pin:
  ```sh
  pqpn screenshare trust list
  pqpn screenshare trust remove <host>
  ```

---

## 5. Android and browser support

- **Android (`pqpn-android` & `android/`):** Exposes both viewer
  (`screenshare_list`, `screenshare_open_viewer`, `screenshare_attach_viewer`,
  `screenshare_stop`) and host (`screenshare_start_host`) bindings over UniFFI
  and wires them into the Compose app's **Remote graphics**, **Host trust**,
  **Share this screen**, and fullscreen built-in native `IronRDP` viewer
  screens. As a viewer, `PqpnVpnService` runs over nested post-quantum E2E
  `pqpn/v1` with zero loopback TCP ports, rendering RGBA and `MediaCodec` H.264
  `AVC420` video, PCM/Opus audio, touch pointer/drag, soft/hardware keyboard,
  portrait/landscape rotation, and clipboard sync with `kuipa` fleet seal or
  fail-closed TOFU host verification. As a host, `ScreenshareHostService`
  captures the Android screen with `MediaProjection` + `MediaCodec` H.264
  (plus optional API 29+ playback audio and opt-in `AccessibilityService`
  remote touch/navigation control) behind per-viewer consent prompts.
- **Browser extension (`browser/screenshare/` & `browser/mgmt/`):** Includes a
  built-in **Screenshare** tab that connects directly to native `IronRDP`
  (`plain-in-e2e`) hosts inside a browser tab over nested post-quantum E2E
  `pqpn/v1`, verifying host identity via `kuipa` fleet seals or local TOFU
  pinning and rendering H.264 video and 48 kHz Opus audio with browser-native
  WebCodecs and WebAudio. Administrators can also inspect registered hosts and
  sessions, click **Connect**, or **Kick** sessions live from
  **Gateway → Screenshare**.
