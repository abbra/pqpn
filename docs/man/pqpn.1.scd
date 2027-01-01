PQPN(1) "pqpn" "User Commands"

# NAME

pqpn - unprivileged post-quantum VPN over HTTPS/2

# SYNOPSIS

*pqpn* [_global-options_] _command_ [_args_]

# DESCRIPTION

*pqpn* is a post-quantum virtual private network that tunnels L3 IP traffic and
TCP streams over HTTPS/2 using OpenSSL ML-KEM key exchange, ML-DSA mutual
authentication, and AES-256-GCM transport encryption.

The *pqpn* command-line tool operates as an unprivileged client (local
SOCKS5/HTTP CONNECT proxy or rootless Linux *--netns* L3 mode), a host-wide
Linux TUN client (*--tun*), a gateway administrator (*manage*, *authorize*,
*invite*, *gateway-config*, *access*), an interactive remote graphics client
and host (*screenshare*), a peer-to-peer end-to-end encrypted file transfer
tool (*send*, *receive*), and the VPN gateway daemon itself (*server*; see
*pqpn-server*(8)).

# GLOBAL OPTIONS

*-v*, *--verbose*
	Increase log verbosity (*-v* for debug, *-vv* for trace).
	*$RUST_LOG* takes precedence when set.

*-q*, *--quiet*
	Log warnings and errors only.

*-h*, *--help*
	Print usage information for *pqpn* or a subcommand and exit.

*-V*, *--version*
	Print the *pqpn* version and exit.

# CONNECTING AND PROFILES

## connect [_PROFILE_] [_options_] [-- _COMMAND_ [_ARG_...]]

Connect to a PQPN gateway using a named profile
(*$XDG_CONFIG_HOME/pqpn/<PROFILE>.toml*, default *client*), an explicit
configuration file (*-c*, *--config*), or CLI flags.  When _COMMAND_ is given
with *--netns* or *--tun*, *pqpn* runs it inside the tunnel and exits with its
status.

*-c*, *--config* _FILE_
	Client profile TOML file.

*--check*
	Validate the profile and exit without connecting.

*--server* _HOST:PORT_
	Gateway address.

*--fallback-server* _HOST:PORT_
	Fallback gateway address tried in order if *--server* fails (repeatable;
	shares the pinned *--server-peer-id*).

*--sni* _HOST_
	TLS SNI and HTTP/2 *:authority* override (default: host of *--server*).

*--server-peer-id* _PEER_ID_
	Pinned 64-hex-character SHA-256 ML-DSA *PeerId* of the gateway.

*--identity* _PATH_
	Client *identity.json*, PKCS#8 PEM ML-DSA key, or *kuipa* *.sealed*
	file.

*--client-cert* _PATH_
	PEM X.509 ML-DSA client certificate chain.

*--ca-cert* _PATH_
	Outer TLS CA bundle PEM (default: inner ML-DSA pin only).

*--suite* *768*|*1024*
	Post-quantum cipher suite (default: *768*).

*--proxy-listen* _ADDR_
	Local SOCKS5 and HTTP CONNECT proxy listen address (default:
	*127.0.0.1:1080*).

*--route* _CIDR_, *--exclude-route* _CIDR_
	Additional tunneled or direct-bypass CIDRs (repeatable).

*--netns*, *--tun*, *--proxy*
	Select rootless Linux user+network namespace L3 mode (*--netns*),
	host-wide L3 TUN mode (*--tun*, requires root or *CAP_NET_ADMIN*), or
	explicit proxy mode (*--proxy*).

*--on-demand*, *--address* _IPV4_
	With *--tun*: create the TUN interface and routes immediately, open the
	tunnel on the first IPv4 packet, and reconnect after drops.  Requires
	*--address* matching the gateway's pinned *ip=* and at least one
	*--route*.

*--exit-node*
	Route all IPv4 internet traffic (*0.0.0.0/0*) through the gateway.  In
	*--tun* mode, installs a */32* bypass route to the gateway's outer IP
	and removes it on exit.

*--fail-closed*
	With *--tun --exit-node* (Linux, root): install unreachable routes for
	*0.0.0.0/1* and *128.0.0.0/1* at metric 8000 so IPv4 internet traffic is
	blocked if the tunnel drops unexpectedly.  Lifted on clean shutdown or
	with *pqpn unblock*.

*--allow-conflicts*
	With *--tun*: start even if another active *pqpn connect --tun* session
	routes overlapping prefixes or is also an exit node.

*--ifname* _NAME_
	TUN interface name in *--netns* or *--tun* mode (default: *pqpn0*).

*--shards* _N_
	Number of parallel HTTPS/2 tunnel connections (*1*–*16*, default: *1*).

*--kuipa-bin* _PATH_, *--kuipa-passphrase-file* _PATH_, *--kuipa-passkey-pin-file* _PATH_, *--kuipa-request* _ID_, *--kuipa-host-keytab* _PATH_
	Options forwarded to *kuipa*(1) *seal open* when unlocking a *.sealed*
	identity.

*--kuipa-enrollment-file* _PATH_, *--kuipa-enroll-server* _NAME_, *--kuipa-enroll-hostname* _FQDN_, *--kuipa-voucher-file* _PATH_, *--kuipa-ephemeral-key* _PATH_
	Bootstrap an unenrolled host through the gateway's *kuipa* relay.

## run _PROFILE_ -- _COMMAND_ [_ARG_...]

Run _COMMAND_ inside a rootless Linux user and network namespace using
_PROFILE_.  Forces namespace mode and returns _COMMAND_'s exit status.

## shell _PROFILE_

Start *$SHELL* (falling back to */bin/sh*) inside a rootless Linux network
namespace using _PROFILE_.

## open _PROFILE_ [--force] -- _APP_ [_ARGS_...]

Start a desktop application inside _PROFILE_'s private network namespace.
Refuses to launch if another process of the same executable is already running
as the current user (preventing single-instance applications from opening a
window outside the tunnel), unless *--force* is given.

## launcher _PROFILE_ _APP_ [--install]

Generate an "Open with PQPN" *.desktop* entry from an installed application
(by desktop ID or file path) whose *Exec* runs *pqpn open* _PROFILE_.  With
*--install*, writes it to *~/.local/share/applications/*.

## list

List readable saved client profiles in the user configuration directory along
with their NetworkManager state (Linux) and any active *pqpn connect* session.

## up _PROFILE_ [--proxy], down _PROFILE_, switch _PROFILE_ [--proxy]

Connect, disconnect, or switch saved profiles through their *NetworkManager*
connection (*pqpn-<name>*).  *down* also stops a *pqpn connect* session started
from that profile.  With *--proxy*, *up* and *switch* run rootless background
*pqpn connect --proxy* sessions without *NetworkManager*.

## status [--json]

Show active local *pqpn connect* tunnels and report route or DNS conflicts
between concurrent device-wide tunnels.

## route get _HOST_OR_IP_ [--pid _PID_]

Explain predicted client routing policy for each resolved address of
_HOST_OR_IP_ using an active local session.

## unblock

Remove the *--fail-closed* unreachable routes left after an unexpected tunnel
drop (Linux; requires root).

# INTERACTIVE REMOTE GRAPHICS

## screenshare _subcommand_ [_options_]

Host or connect to interactive remote graphical sessions over mandatory nested
end-to-end encrypted *pqpn/v1* tunnels.  For dedicated host agent configuration
and systemd deployment, see *pqpn-screenshare-host*(8).

*screenshare list* [--json] [_PROFILE_OPTS_]
	List authorized screenshare hosts, offered profiles, and active or
	detached sessions.

*screenshare connect* _HOST_ [--session-profile _NAME_] [--geometry _WxH_] [--dpi _N_] [--view-only] [--no-audio] [--viewer *auto*|*integrated*|*pipe*|*embedded*|*freerdp*|*connections*|*none*] [--snapshot _FILE.ppm_] [--listen _ADDR_] [--trust _MODE_] [--accept-new] [_PROFILE_OPTS_]
	Start a remote graphical session with _HOST_.  By default (*--viewer
	auto*), pure-PQC *plain-in-e2e* hosts open in *pqpn-editor*(1)'s
	integrated GTK4/Qt6 IronRDP viewer with zero loopback TCP ports.

*screenshare attach* _SESSION_ID_ [--takeover] [--shadow] [--view-only] [--viewer _MODE_] [--snapshot _FILE.ppm_] [_PROFILE_OPTS_]
	Reattach to a detached session, take over your own active session, or
	observe read-only with *--shadow*.

*screenshare stop* _SESSION_ID_ [_PROFILE_OPTS_]
	Terminate a running or detached screenshare session.

*screenshare host* [--host-config _FILE_] [--file-transfer *disabled*|*to-host*|*from-host*|*bidirectional*] [--transfer-dir _DIR_] [--check] [_PROFILE_OPTS_]
	Run a screenshare host agent.  See *pqpn-screenshare-host*(8).

*screenshare serve-desktop* --socket _PATH_ [--geometry _WxH_] [--capture _SOURCE_] [--no-audio] [--file-transfer _POLICY_] [--transfer-dir _DIR_]
	Run a local *plain-in-e2e* IronRDP desktop server on a private *0600*
	Unix domain socket (used inside sandboxes).

*screenshare trust* *list* | *add-seal* --name _NAME_ --seal-id _HEX32_ --pubkey _KEY_ | *remove* _HOST_
	Manage pinned TOFU host fingerprints and trusted *kuipa* fleet seals.

# END-TO-END ENCRYPTED FILE TRANSFER

## send [--list] [_TARGET_ _FILE_...] [--trust _MODE_] [--accept-new] [_PROFILE_OPTS_]

Send one or more files directly to another VPN device running *pqpn receive*
over nested post-quantum end-to-end encrypted *pqpn/v1*
(*pqpn-file-transfer/v1*) with streaming SHA-256 verification.  The gateway
acts solely as a rendezvous broker and never sees plaintext filenames or file
contents.

*--list*
	List online file-drop receivers visible to this peer and exit.

*--trust* *kuipa-seal-or-tofu*|*kuipa-seal*|*tofu*
	Receiver identity trust policy.

*--accept-new*
	Accept and pin a previously unseen receiver under TOFU without
	prompting.

## receive [--dir _PATH_] [--auto-accept] [--allow-peer _PEER_ID_] [--max-file-mb _N_] [--fleet-attest-key _FILE_ --fleet-seal-id _HEX32_] [_PROFILE_OPTS_]

Listen for incoming end-to-end encrypted file transfers on the VPN.  Incoming
files are staged in a *0700* directory as *0600* temporary files, verified
against the sender's SHA-256 digest, and atomically committed without
overwriting existing files.

*--dir* _PATH_
	Destination directory for verified incoming files.

*--auto-accept*
	Accept incoming files from authorized senders without per-file
	confirmation.

*--allow-peer* _PEER_ID_
	Restrict accepted senders to the specified 64-hex peer ID (repeatable).

*--max-file-mb* _N_
	Maximum single-file size accepted locally in MiB (default: *256*).

*--fleet-attest-key* _FILE_, *--fleet-seal-id* _HEX32_
	Optional ML-DSA fleet attestation key (*identity.json* or *.sealed*)
	and matching 32-hex *kuipa* *SealId*.

# SHARING LOCAL SERVICES

## share _PORT_ --to _DEVICE|IP|CIDR_ [--name _LABEL_] [--bind _IPV4_] [--target _HOST_] [--listen-port _PORT_] [--expires _DUR_]

Publish a local TCP service to chosen VPN devices or CIDRs until expiry
(default *1h*, maximum *30d*) or interruption.  Device-named shares are
advertised on the gateway for *pqpn manage shares*.

# KEYS, ONBOARDING, AND SETUP

## setup [--dir _DIR_]

Interactive gateway setup wizard for home LAN, IPv4 internet exit, branch
office, selected services, or FreeIPA deployments.  Previews the proposed
*server.toml* and required routing/firewall steps before writing.

## init server [_options_] / init client --server _H:P_ --server-peer-id _ID_ [--name _N_] [--netns]

Bootstrap gateway keys, self-signed TLS certificate, *server.toml*, and
*authorized_peers* (*init server*), or generate a client ML-DSA identity and
profile (*init client*).

## keygen --dir _DIR_ [--suite *768*|*1024*]

Generate post-quantum ML-DSA *identity.json* and ML-KEM *kem.json* key files
(mode *0600*).

## peer-id --identity _PATH_ [--short]

Print the 64-hex-character SHA-256 *PeerId* of an identity file, or a 14-char
Crockford Base32 fingerprint with *--short* (*--fingerprint*).

## protect [_PROFILE_] [--with *tpm*|*security-key*|*passphrase*] [--seal _NAME_] [--secret-stdin] [--check]

Seal a client profile's ML-DSA identity key with *kuipa*(1) and delete the
plaintext key once the gateway has verified the sealed identity.

## authorize _PEER_ID_ [--name _LABEL_] [--principal _P_] [--expires _DUR_] [--no-expiry] [-c _server.toml_ | --file _F_]

Add or update a peer entry in *authorized_peers* (live-reloaded by a running
gateway).

## invite [-c _server.toml_ | --server _H:P_ --server-peer-id _ID_] [--ca-cert _PEM_] [--ca-pin] [--ttl _MIN_] [--access-for _DUR_] [--name _LABEL_]

Mint a one-time invite link (and QR code) for onboarding a client device or
browser extension.

## join [--name _N_] [--nm] [--scope] [--preview] [--expect-scope _ID_] [--accept-default-route]

Redeem a one-time invite link read from standard input or a terminal prompt
(refused as a command-line argument so other local users cannot observe the
token), verify the gateway's signed scope, write a client profile, and
optionally register a *NetworkManager* connection (*--nm*).

## browser-token

Generate a bearer token and *sha256:* digest for the PQPN browser extension.

# GATEWAY ADMINISTRATION AND DIAGNOSTICS

## server [_options_]

Run the post-quantum HTTPS/2 VPN gateway daemon.  See *pqpn-server*(8) for the
complete flag and *server.toml* reference.

## manage [_options_] _subcommand_

Query or administer a running gateway over the in-band *@pqpn-mgmt*
(*pqpn-mgmt/v1*) stream.  Read-only commands require *observer_peers* or
*admin_peers*; mutating commands require *admin_peers* (except *invites create*,
which *member_peers* may run up to 24 hours).

Common subcommands:
- *whoami*, *devices*, *ping* _NAME_, *dns* _NAME_, *shares* (any authorized peer)
- *info*, *stats*, *router*, *routes*, *usage*, *events*, *sessions list*,
  *direct*, *peers list*, *tokens list*, *invites list*, *invites history*,
  *enrollments list*, *screenshare hosts*, *screenshare sessions* (observer)
- *sessions kick*, *peers add|remove|suspend|resume|revoke*,
  *tokens create|revoke*, *invites create|revoke*,
  *enrollments approve|deny*, *fleet create|status*, *screenshare kick*,
  *raw* _METHOD_ (admin)

## whoami, ping _NAME_

Shortcuts for *pqpn manage whoami* and *pqpn manage ping*.

## access check (--peer _DEV_ | --principal _USER_ | --group _NAME_) (--dest _IP_ [--port _PORT_] | --screenshare _HOST_ [--profile _NAME_]) [-c _server.toml_]

Offline evaluation of gateway ACL and *[access]* group rules using the same
policy engine as the gateway.

## gateway-config preview | backup _ARCHIVE_ [--no-secrets] | restore _ARCHIVE_ [--dry-run] [--force] [-c _server.toml_]

Validate a gateway configuration offline, create a *0600* tar backup of the
config and all referenced keys/state files, or restore an archive.

## doctor [server|client] [--json] [--probe _HOST:PORT_] [--perf]

Run self-checks on OpenSSL PQC algorithms, configuration, and connectivity.
*doctor client* supports opt-in host TUN probes (*--tunnel-iface*,
*--dns-server*, *--dns-name*, *--destination*), gateway egress probes
(*--probe*), and latency/throughput measurements (*--perf*).

## support [--output _FILE_]

Print a redacted local diagnostic JSON snapshot.  With *--output*, prompts for
confirmation and writes the snapshot with mode *0600* without overwriting
existing files.

## snippet *ssh*|*git*|*podman*|*devcontainer*|*ci* [_PROFILE_] [--host _PATTERN_] [--user _USER_]

Print copy-pasteable client configuration snippets pointing at the profile's
SOCKS5 proxy (with remote name resolution).

## nm *install*|*add*|*keyfile*|*list*|*shares*|*remove*|*service*

Manage Linux *NetworkManager* VPN integration.

## completions *bash*|*zsh*|*fish*|*elvish*|*powershell*

Print shell completion definitions to standard output.

# FILES

*$XDG_CONFIG_HOME/pqpn/<name>.toml*
	User client profiles (falls back to *~/.config/pqpn/<name>.toml*;
	default profile is *client.toml*).  Supports optional *direct_paths*
	(*off*, *lan*, or *any*; default *off*) and *direct_listen_port*
	(*0* for an ephemeral TCP port, otherwise 1024 or higher) for opt-in
	direct peer-to-peer L3
	offload in *--tun* and *--netns* modes.

*$XDG_CONFIG_HOME/pqpn/screenshare-known-hosts.json*
	Pinned TOFU host fingerprints and trusted *kuipa* fleet seals for
	*pqpn screenshare* and *pqpn send*.

*/etc/pqpn/server.toml*
	System gateway configuration (see *pqpn-server*(8)).

*/etc/pqpn-screenshare/host.toml*
	System screenshare host agent configuration (see
	*pqpn-screenshare-host*(8)).

# ENVIRONMENT

*RUST_LOG*
	Structured *tracing* filter directives (overrides *-v* and *-q*).

*XDG_CONFIG_HOME*
	Base directory for user profiles and trust stores (default:
	*~/.config*).

*XDG_RUNTIME_DIR*
	Base directory for local status records, background proxy logs, and
	private screenshare IPC sockets.

# EXIT STATUS

*0*
	Success.

*1*
	Configuration, cryptographic, TLS, policy, or network error.

For *pqpn connect -- COMMAND*, *pqpn run*, *pqpn shell*, and *pqpn open*, the
exit status of the executed command is returned.

# EXAMPLES

Connect using the default profile in SOCKS5 proxy mode:

```
pqpn connect
```

Run a single command inside a rootless L3 network namespace:

```
pqpn run work -- ssh db.corp.internal
```

Join a gateway using a one-time invite piped on standard input:

```
pqpn join --name work --nm < invite.txt
```

Start an interactive remote desktop session in the integrated viewer:

```
pqpn screenshare connect workstation --session-profile gnome
```

Send a file end-to-end encrypted to another VPN device:

```
pqpn send --list
pqpn send laptop report.pdf
```

Listen for incoming end-to-end encrypted file transfers:

```
pqpn receive --dir ~/Downloads/pqpn
```

# SEE ALSO

*pqpn-server*(8), *pqpn-screenshare-host*(8), *pqpn-editor*(1), *kuipa*(1),
*nmcli*(1)

# AUTHORS

The pqpn project contributors.
