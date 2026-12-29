PQPN-SCREENSHARE-HOST(8) "pqpn" "System Administration"

# NAME

pqpn-screenshare-host - interactive remote graphics host agent for PQPN

# SYNOPSIS

*pqpn screenshare host* [_options_]

*/usr/libexec/pqpn-screenshare-host* [_options_]

*pqpn screenshare serve-desktop* *--socket* _PATH_ [_options_]

# DESCRIPTION

*pqpn-screenshare-host* registers a host with a PQPN gateway and serves
interactive remote graphical sessions over mandatory nested end-to-end
encrypted *pqpn/v1* tunnels.  The gateway brokers session discovery and splices
opaque ciphertext streams without ever seeing pixels, input events, audio,
clipboard data, or transferred files.

In packaged systemd deployments, *pqpn-screenshare.service* executes
*/usr/libexec/pqpn-screenshare-host* inside *pqpn-screenshare.slice* as the
dedicated unprivileged *pqpn-sandbox* service account under the separate
*pqpn_screenshare_t* SELinux domain, isolating desktop and rootless Podman
sandbox permissions from *pqpn-server*(8) (*pqpn_t*).

The recommended backend is *backend = "ironrdp"* (*plain-in-e2e*): pure
post-quantum IronRDP carried directly inside the nested *pqpn/v1* tunnel with
zero loopback TCP ports, zero CredSSP/NLA, and in-session file transfer over
the dedicated *PQPN_FILE_TRANSFER* dynamic virtual channel (legacy MS-RDPDR
and *CLIPRDR* file-transfer PDUs are unconditionally blocked).

# OPTIONS

## pqpn screenshare host

*--host-config* _FILE_
	Host agent TOML configuration file (for example
	*/etc/pqpn-screenshare/host.toml* or *~/.config/pqpn/host.toml*).

*--check*
	Validate local Podman, OpenSSL, and profile readiness and exit without
	connecting to the gateway.

*--image* _IMAGE_
	Ad-hoc rootless Podman image used when *--host-config* is omitted
	(default: *localhost/pqpn-sandbox-rdp:dev*).

*--local-target* _ADDR_
	Ad-hoc local RDP target (*127.0.0.1:3389* or *unix:/path*) instead of
	launching a Podman container.

*--allow-any-gateway-viewer*
	Allow any viewer admitted by the gateway's *[access.screenshare]*
	policy.  By default the host fails closed unless *allow_peers*,
	*allow_principals*, or this option permits the viewer.

*--allow-peer* _PEER_ID_
	Explicitly allow a viewer's 64-hex *PeerId* (repeatable).

*--fleet-attest-key* _FILE_, *--fleet-seal-id* _HEX32_
	Path to the ML-DSA fleet attestation key (*identity.json* or *.sealed*)
	and matching 32-hex *kuipa* *SealId* so viewers can verify host
	membership automatically without TOFU prompts.

*--podman-connection* _NAME_
	*podman --connection* / *podman machine* VM name (or *auto*) for
	container profiles.

*--file-transfer* *disabled*|*to-host*|*from-host*|*bidirectional*
	Override the local in-session *PQPN_FILE_TRANSFER* DVC policy ceiling
	(intersected with gateway policy and viewer request; *view_only* and
	*--shadow* always strip uploads to the host).

*--transfer-dir* _DIR_
	Directory where incoming verified transferred files are staged and
	committed on the host.

*-p*, *--profile* _PROFILE_, *-c*, *--config* _FILE_
	Client profile used by the host agent to connect to the gateway.

*--json*
	Print raw JSON output where applicable.

*-v*, *--verbose*, *-q*, *--quiet*
	Control logging verbosity (*$RUST_LOG* takes precedence).

## pqpn screenshare serve-desktop

*--socket* _PATH_
	Private *0600* Unix domain socket path to listen on (required).

*--geometry* _WxH_
	Desktop capture geometry (default: *1280x720*).

*--capture* *primary*|*virtual*|_CONNECTOR_
	Capture source: primary Mutter output, virtual monitor, or explicit
	connector name (default: *primary*).

*--no-audio*
	Disable desktop audio capture.

*--file-transfer* *disabled*|*to-host*|*from-host*|*bidirectional*
	In-session *PQPN_FILE_TRANSFER* DVC policy (default: *disabled*).

*--transfer-dir* _DIR_
	Directory where incoming verified files are stored.

# CONFIGURATION

*/etc/pqpn-screenshare/host.toml* defines host-wide policy ceilings and one or
more *[profiles.<name>]* sections:

- *max_sessions*, *default_idle_timeout_secs*, *runtime_dir*
- *allow_any_gateway_viewer*, *allow_peers*, *allow_principals*,
  *max_shadow_viewers*
- Local capability ceilings: *view_only*, *clipboard* (*disabled*, *to-host*,
  *from-host*, *bidirectional*), *audio*, *file_transfer*, *max_file_bytes*,
  *transfer_dir*, *max_session_secs*
- *fleet_attest_key* and *fleet_seal_id*
- Profile modes: *mode = "container"* (rootless Podman sandbox),
  *mode = "console"* (logged-in GNOME desktop via Mutter RemoteDesktop and
  ScreenCast with optional *console_prompt = true*), *mode = "ironrdp"*
  (in-process IronRDP with *capture = "mutter" | "virtual" | "test-pattern"*),
  or legacy *mode = "local"* (*backend = "rdp"*).

All effective session capabilities are the strictest intersection of gateway
policy, host ceilings, and client request.

# FILES

*/etc/pqpn-screenshare/host.toml*
	System host agent configuration.

*/etc/pqpn-screenshare/host.toml.example*
	Annotated example configuration installed by *pqpn-screenshare-host*.

*/etc/pqpn-screenshare/client.toml*
	Gateway client profile used by *pqpn-screenshare.service*.

*/usr/share/pqpn-screenshare/*
	Reference rootless Podman *Containerfile* and entrypoint scripts.

*/run/pqpn-screenshare/*
	Per-session private *0700* runtime IPC directories.

*/usr/lib/systemd/system/pqpn-screenshare.service*, */usr/lib/systemd/system/pqpn-screenshare.slice*
	Systemd service unit and resource-bounded slice.

# EXAMPLES

Validate host agent readiness as the *pqpn-sandbox* service account:

```
sudo -u pqpn-sandbox pqpn screenshare host --check \
    --host-config /etc/pqpn-screenshare/host.toml
```

Run an unprivileged user-session screenshare host with bidirectional file
transfer:

```
pqpn screenshare host --host-config ~/.config/pqpn/host.toml \
    --file-transfer bidirectional --transfer-dir ~/Downloads/pqpn
```

Enable the systemd screenshare host service:

```
systemctl enable --now pqpn-screenshare.service
```

# SEE ALSO

*pqpn*(1), *pqpn-server*(8), *pqpn-editor*(1), *podman*(1), *systemctl*(1)

# AUTHORS

The pqpn project contributors.
