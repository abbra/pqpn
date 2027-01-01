//! `pqpn` — Unprivileged post-quantum VPN client and HTTPS/2 gateway.

mod access;
mod config;
mod doctor;
mod file_drop_cli;
mod fleet;
mod gwconfig;
mod init;
mod invite_input;
mod join;
mod kuipa_shim;
mod mgmt_cli;
#[cfg(target_os = "linux")]
mod nm;
#[cfg(target_os = "linux")]
mod nm_auth;
mod open;
mod profiles;
mod protect;
mod route;
mod screenshare_cli;
mod share;
mod snippets;
mod status;
mod support;

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{CommandFactory, Parser, Subcommand};
use config::{CliError, Report, SuiteArg};
use kuipa_shim::{KuipaClientOptions, KuipaEnrollmentOptions};
use pqpn_crypto::{CipherSuite, IdentityKeyPair, KemKeyPair, PeerId, pem_certs_to_der};
use pqpn_proto::{AclRule, DestinationAcl, IpNet, JoinAuthType, RouteAction, SplitTunnelPolicy};
use pqpn_transport::{
    ClientCertPolicy, Gateway, GatewayConfig, IpPool, KuipaRelayConfig, PeerAllowlist, PeerPolicy,
    ProxyServer,
};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "pqpn",
    version,
    about = "Unprivileged post-quantum VPN over HTTPS/2 (ML-KEM + ML-DSA + AES-256-GCM)",
    after_help = "Quick start:\n  pqpn init server --hostname vpn.example.com   # on the gateway\n  pqpn init client --server vpn.example.com:8444 --server-peer-id <ID>\n  pqpn authorize <CLIENT_ID> --name laptop       # on the gateway\n  pqpn connect                                   # on the client"
)]
struct Cli {
    /// More logging (-v debug, -vv trace). `RUST_LOG` takes precedence.
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,
    /// Only log warnings and errors.
    #[arg(short, long, global = true, conflicts_with = "verbose")]
    quiet: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create keys, certificate and a ready-to-edit config (`init server` / `init client`).
    #[command(subcommand)]
    Init(InitCommand),
    /// Interactively configure a gateway and preview its routing requirements.
    Setup(init::SetupArgs),
    /// Authorize a client peer ID on the gateway.
    Authorize(init::AuthorizeArgs),
    /// Preview a server config, and back up or restore it with its keys and state.
    GatewayConfig(gwconfig::GwConfigArgs),
    /// Print SSH, Git, Podman, devcontainer or CI settings that use a profile's proxy.
    Snippet(snippets::SnippetArgs),
    /// Preview which destinations a device or person may reach under the access rules.
    Access(access::AccessArgs),
    /// Mint a one-time invite link (and QR code) for a device or browser extension.
    Invite(join::InviteArgs),
    /// Join a gateway with an invite link and write a client profile.
    Join(init::JoinArgs),
    /// Generate post-quantum ML-DSA identity and ML-KEM key files.
    Keygen {
        /// Output directory for `identity.json` and `kem.json`.
        #[arg(long)]
        dir: PathBuf,
        /// Post-quantum cipher suite strength.
        #[arg(long, value_enum, default_value_t = SuiteArg::Cat3)]
        suite: SuiteArg,
    },
    /// Print the SHA-256 `PeerId` of an identity key file.
    PeerId {
        /// Path to `identity.json`.
        #[arg(long)]
        identity: PathBuf,
        /// Print the short human-verifiable fingerprint (`XXXX-XXXX-XXXX`).
        #[arg(long, visible_alias = "fingerprint")]
        short: bool,
    },
    /// Protect a profile's identity key with a `kuipa` seal, then delete the plain key.
    Protect(protect::ProtectArgs),
    /// Generate a bearer token and `sha256:` digest for the PQPN browser extension.
    BrowserToken,
    /// Run the scalable HTTPS/2 post-quantum VPN gateway.
    Server(Box<ServerArgs>),
    /// Connect to a gateway (local SOCKS5/CONNECT proxy, or `--netns` rootless L3 mode).
    Connect(Box<ConnectArgs>),
    /// Run a command in a rootless network namespace using a client profile.
    Run(RunArgs),
    /// Start a desktop application inside a profile's private network; refuses if it is already running outside it.
    Open(open::OpenArgs),
    /// Print (or install) an "Open with PQPN" menu entry for an installed application.
    Launcher(open::LauncherArgs),
    /// Start a shell in a rootless network namespace using a client profile.
    Shell {
        /// Profile name or path to a client config file.
        profile: String,
    },
    /// Query or administer a running gateway over `@pqpn-mgmt`.
    Manage(mgmt_cli::MgmtArgs),
    /// Show the device identity, owner and role the gateway sees for a profile.
    Whoami(mgmt_cli::DirectoryArgs),
    /// Check a named device in the gateway's device directory.
    Ping(mgmt_cli::PingArgs),
    /// Publish a local TCP service to chosen devices on the VPN until it expires.
    Share(share::ShareArgs),
    /// Host or connect to interactive remote graphical sessions over PQPN.
    Screenshare(screenshare_cli::ScreenshareArgs),
    /// Send one or more files end-to-end encrypted to another device on the VPN.
    Send(file_drop_cli::SendArgs),
    /// Listen for incoming end-to-end encrypted file transfers on the VPN.
    Receive(file_drop_cli::ReceiveArgs),
    /// Run diagnostic checks on PQPN crypto, config, and connectivity.
    Doctor(doctor::DoctorArgs),
    /// Create a redacted diagnostic support bundle.
    Support(support::SupportArgs),
    /// Show currently active local PQPN client connections.
    Status(status::StatusArgs),
    /// List saved client profiles and local sessions.
    List,
    /// Connect a saved profile through its `NetworkManager` connection, or with
    /// `--proxy` start a rootless background `pqpn connect --proxy` session.
    #[cfg(target_os = "linux")]
    Up(profiles::UpArg),
    /// Disconnect a saved profile: its `NetworkManager` connection and any `pqpn connect` session.
    #[cfg(target_os = "linux")]
    Down(profiles::ProfileArg),
    /// Disconnect other active PQPN `NetworkManager` connections, then connect this profile.
    /// With `--proxy`, stop other profiles' `pqpn connect` sessions and start this one in proxy mode.
    #[cfg(target_os = "linux")]
    Switch(profiles::UpArg),
    /// Lift the block left by `pqpn connect --fail-closed` after a dropped tunnel (Linux; root).
    #[cfg(target_os = "linux")]
    Unblock,
    /// Explain predicted routing for a host or IP address.
    #[command(subcommand)]
    Route(route::RouteCommand),
    /// Manage Linux desktop `NetworkManager` VPN integration (`nm install|add|keyfile|list|remove`).
    #[cfg(target_os = "linux")]
    #[command(subcommand)]
    Nm(nm::NmCommand),
    /// Print a shell completion script.
    Completions {
        /// Target shell.
        shell: clap_complete::Shell,
    },
}

#[derive(Debug, Subcommand)]
enum InitCommand {
    /// Set up a gateway: keys, self-signed certificate, `server.toml`, peer list.
    Server(init::InitServerArgs),
    /// Set up a client profile: keys and `<name>.toml`.
    Client(init::InitClientArgs),
}

/// Gateway options. Anything not given here is read from the config file
/// (`--config`, else `~/.config/pqpn/server.toml`, else `/etc/pqpn/server.toml`).
/// `--dns-stub` switch of `pqpn server`.
#[derive(Debug, clap::Args)]
struct DnsStubArg {
    /// Run the DNS stub: clients get the gateway's tunnel address as their only
    /// DNS server (see `dns_upstream` and `dns_zones` in the config).
    #[arg(long)]
    dns_stub: bool,
}

#[derive(Debug, clap::Args)]
struct ServerArgs {
    /// Config file (TOML). Flags override its values; list flags add to them.
    #[arg(short, long)]
    config: Option<PathBuf>,
    /// Validate the configuration, print the effective settings and exit.
    #[arg(long)]
    check: bool,
    /// Address to listen on [default: 127.0.0.1:8444], or `unix:/path` for
    /// plain HTTP/2 on a Unix socket behind a local TLS-terminating proxy.
    #[arg(long)]
    listen: Option<String>,
    /// Path to server ML-DSA `identity.json`.
    #[arg(long)]
    identity: Option<PathBuf>,
    /// Path to server ML-KEM `kem.json`.
    #[arg(long)]
    kem: Option<PathBuf>,
    /// Path to TLS certificate chain PEM.
    #[arg(long)]
    tls_cert: Option<PathBuf>,
    /// Path to TLS private key PEM.
    #[arg(long)]
    tls_key: Option<PathBuf>,
    /// Authorized client `PeerId`s (repeat for multiple peers).
    #[arg(long = "allow-peer")]
    allow_peers: Vec<PeerId>,
    /// File of authorized peer IDs, one per line (`#` comments).
    #[arg(long)]
    allow_peers_file: Option<PathBuf>,
    /// Allow any valid ML-DSA peer (development/testing only).
    #[arg(long)]
    allow_any: bool,
    /// Expect a PROXY protocol v1/v2 header on every connection (listener must
    /// be reachable only through the load balancer).
    #[arg(long)]
    proxy_protocol: bool,
    /// Expect the PROXY header only from this CIDR (repeatable; implies
    /// `--proxy-protocol`). Other sources are served as direct clients.
    #[arg(long = "proxy-protocol-from")]
    proxy_protocol_from: Vec<IpNet>,
    /// Trust `X-Forwarded-For` from this CIDR (repeatable) as the client
    /// address, for a TLS-terminating proxy. Unix sockets always trust it.
    #[arg(long = "forwarded-from")]
    forwarded_from: Vec<IpNet>,
    /// Drop a peer that sends nothing for this many seconds (3-86400) [default: 90].
    #[arg(long)]
    dead_peer_timeout_secs: Option<u64>,
    /// Directory shared with other gateways serving the same `--subnet`, so
    /// they never assign the same virtual IP.
    #[arg(long)]
    shared_pool_dir: Option<PathBuf>,
    /// File that keeps device last-seen times across restarts (device directory).
    #[arg(long)]
    directory_file: Option<PathBuf>,
    /// File that keeps suspended devices across restarts (default: `suspended` in `join_dir`).
    #[arg(long)]
    suspended_file: Option<PathBuf>,
    /// File that keeps revoked devices (default: `revoked` in `join_dir`).
    #[arg(long)]
    revoked_file: Option<PathBuf>,
    /// Private DNS suffix under which device names and service aliases resolve
    /// on the gateway (e.g. `pqpn.internal`).
    #[arg(long)]
    dns_suffix: Option<String>,
    /// Run the DNS stub: clients get the gateway's tunnel address as their only
    /// DNS server (see `dns_upstream` and `dns_zones` in the config).
    #[command(flatten)]
    stub: DnsStubArg,
    /// Resolver for names no other DNS rule claims (repeat; with the DNS stub).
    #[arg(long = "dns-upstream")]
    dns_upstream: Vec<IpAddr>,
    /// Virtual IPv4 CIDR pool assigned to connected peers [default: 10.100.0.0/16].
    #[arg(long)]
    subnet: Option<IpNet>,
    /// Optional IPv6 CIDR (prefix length <= 96): every peer also gets the address
    /// with its IPv4 address in the low 32 bits. Added to the pushed routes.
    #[arg(long)]
    ipv6_subnet: Option<IpNet>,
    /// CIDR routes pushed to clients (repeat; defaults to the subnet).
    #[arg(long = "push-route")]
    push_routes: Vec<IpNet>,
    /// DNS server IPs pushed to clients (repeat).
    #[arg(long = "dns")]
    dns_servers: Vec<IpAddr>,
    /// Tunnel MTU pushed to clients (576-65000) [default: 1380]. Large values such
    /// as 9000 are safe and much faster: the outer transport is a reliable stream.
    #[arg(long, value_parser = clap::value_parser!(u16).range(576..=65000))]
    mtu: Option<u16>,
    /// Additional CIDR destinations to deny on gateway egress.
    #[arg(long = "deny-cidr")]
    deny_cidrs: Vec<IpNet>,
    /// CIDR destinations to allow on gateway egress (overrides default denies).
    #[arg(long = "allow-cidr")]
    allow_cidrs: Vec<IpNet>,
    /// Optional Linux L3 egress TUN interface (e.g. `pqpn-gw0`) to forward
    /// client traffic for non-peer destinations through the gateway kernel.
    #[arg(long)]
    tun_ifname: Option<String>,
    /// Accepted browser-proxy token or `sha256:<hex>` digest (repeatable).
    #[arg(long = "browser-proxy-token")]
    browser_proxy_tokens: Vec<String>,
    /// File of accepted browser-proxy tokens or `sha256:<hex>` digests (one per line).
    #[arg(long)]
    browser_proxy_tokens_file: Option<PathBuf>,
    #[command(flatten)]
    mgmt: MgmtServerArgs,
    #[command(flatten)]
    kuipa: KuipaServerArgs,
    #[command(flatten)]
    client_cert: ClientCertArgs,
}

/// `@pqpn-mgmt` access-control CLI flags for `pqpn server`.
#[derive(Debug, clap::Args)]
struct MgmtServerArgs {
    /// Peer ID granted full read/write `@pqpn-mgmt` administration (repeatable).
    #[arg(long = "admin-peer")]
    admin_peers: Vec<String>,
    /// Peer ID granted read-only `@pqpn-mgmt` observability (repeatable).
    #[arg(long = "observer-peer")]
    observer_peers: Vec<String>,
    /// Peer ID that may only mint short-lived one-time device invites (repeatable).
    #[arg(long = "member-peer")]
    member_peers: Vec<String>,
    /// Allow any authenticated peer to use `@pqpn-mgmt` as admin (lab/demo only).
    #[arg(long)]
    allow_any_admin: bool,
    /// Allow any authenticated peer to use `@pqpn-mgmt` as read-only observer (lab/demo only).
    #[arg(long)]
    allow_any_observer: bool,
}

/// `kuipa` relay and dynamic admission CLI flags for `pqpn server`.
#[derive(Debug, clap::Args)]
struct KuipaServerArgs {
    /// Allowlisted `kuipa` server relay entry (`NAME=URL`, e.g.
    /// `ipa1.corp.example=https://ipa1.corp.example/ipa/ku/` or `unix:/run/kuipad/kuipad.sock`).
    #[arg(long = "kuipa-server", value_name = "NAME=URL")]
    servers: Vec<String>,
    /// Optional PEM CA bundle for verifying upstream `https://` `kuipad` servers.
    #[arg(long = "kuipa-ca-cert")]
    ca_cert: Option<PathBuf>,
    /// Require a fresh `200 OK` `kuipa` seal recovery on the same HTTPS/2
    /// connection before admitting a peer to `/pqpn/v1/tunnel`.
    #[arg(long = "kuipa-require-fresh-unlock")]
    require_fresh_unlock: bool,
    /// Per-client-IP request limit per minute for the `kuipa` relay [default: 30].
    #[arg(long = "kuipa-rate-limit")]
    rate_limit: Option<u32>,
    /// Validity window in seconds for a fresh `kuipa` unlock [default: 60].
    #[arg(long = "kuipa-fresh-ttl")]
    fresh_ttl: Option<u64>,
    /// Allow dynamic admission for fresh `kuipa` unlocks matching this 16-byte
    /// `SealId` (32 hex chars or UUID; repeatable).
    #[arg(long = "kuipa-allow-seal")]
    allow_seals: Vec<String>,
    /// Allow dynamic admission for fresh `kuipa` unlocks whose principal
    /// belongs to this Kerberos realm (e.g. `IPA.TEST`; repeatable).
    #[arg(long = "kuipa-allow-realm")]
    allow_realms: Vec<String>,
    /// Do not require a registered `device_id` in `IPEQ` for dynamic admission.
    #[arg(long = "kuipa-no-require-device")]
    no_require_device: bool,
    /// Minimum `IPEQ` version for dynamic admission (`1`, `2` = approval, `3` = passkey).
    #[arg(long = "kuipa-min-version")]
    min_version: Option<u8>,
    /// Allow dynamic bootstrap admission for unenrolled hosts completing
    /// `POST /ipa/ku/join/{kid}` in this realm (e.g. `IPA.TEST`; repeatable).
    #[arg(long = "kuipa-allow-enrollment-realm")]
    allow_enrollment_realms: Vec<String>,
    /// Allowed FQDN suffix for dynamic enrollment admission (e.g. `.ipa.test`; repeatable).
    #[arg(long = "kuipa-allow-enrollment-suffix")]
    allow_enrollment_suffixes: Vec<String>,
    /// Allowed `IPJQ` authenticator type for dynamic enrollment admission
    /// (`otp`, `voucher`, `kerberos`; repeatable).
    #[arg(long = "kuipa-allow-enrollment-auth")]
    allow_enrollment_auth_types: Vec<String>,
}

/// X.509 ML-DSA client certificate authorization flags for `pqpn server`.
#[derive(Debug, clap::Args)]
struct ClientCertArgs {
    /// PEM CA bundle (e.g. `/etc/ipa/ca.crt`) for automatic ML-DSA X.509 client
    /// certificate authorization.
    #[arg(long)]
    client_ca: Option<PathBuf>,
    /// CRL (PEM or DER) for `--client-ca` certificates; revoked, unlisted-issuer
    /// or expired-CRL certificates are refused. Re-read when the file changes.
    #[arg(long)]
    client_crl: Option<PathBuf>,
    /// Allowed DNS SAN / CN suffix for `--client-ca` certs (e.g. `.ipa.test`; repeatable).
    #[arg(long = "allow-san-suffix")]
    allowed_san_suffixes: Vec<String>,
    /// Require the `kuipa`-unlocked principal to match the verified client certificate.
    #[arg(long)]
    require_cert_kuipa_match: bool,
}

/// Failure and conflict policy for `pqpn connect --tun`.
#[derive(Debug, Default, clap::Args)]
struct TunPolicyArgs {
    /// With `--tun --exit-node`: if the tunnel drops unexpectedly, keep refusing
    /// internet traffic (`unreachable` routes) instead of letting it leave
    /// through the normal network. An intentional stop (Ctrl-C, SIGTERM, or the
    /// command exiting) lifts it; so does `pqpn unblock`.
    #[arg(long)]
    fail_closed: bool,
    /// With `--tun`: start even if another running `pqpn connect --tun` session
    /// routes the same prefixes or is also an exit node. By default such a start is
    /// refused, because which tunnel carries the traffic would be left to route order.
    #[arg(long)]
    allow_conflicts: bool,
}

/// Client options. Anything not given here is read from the profile
/// (`pqpn connect [PROFILE]`: `~/.config/pqpn/<PROFILE>.toml`, default `client`).
#[derive(Debug, Default, clap::Args)]
struct ConnectArgs {
    /// Profile name (`~/.config/pqpn/<name>.toml`) or path to a config file.
    profile: Option<String>,
    /// Config file (TOML); same as giving a path as PROFILE.
    #[arg(short, long, conflicts_with = "profile")]
    config: Option<PathBuf>,
    /// Validate the configuration, print the effective settings and exit.
    #[arg(long)]
    check: bool,
    /// Gateway `host:port` address.
    #[arg(long)]
    server: Option<String>,
    /// Further gateway `host:port` to try when --server fails (repeat). Each
    /// must present the pinned gateway `PeerId`.
    #[arg(long = "fallback-server")]
    fallback_servers: Vec<String>,
    /// TLS SNI / HTTP/2 authority [default: host part of --server].
    #[arg(long)]
    sni: Option<String>,
    /// Pinned gateway ML-DSA `PeerId`.
    #[arg(long)]
    server_peer_id: Option<PeerId>,
    /// Path to client ML-DSA `identity.json` (or PKCS#8 PEM key, or `.sealed`).
    #[arg(long)]
    identity: Option<PathBuf>,
    /// Optional PEM X.509 client certificate chain (e.g. `FreeIPA` ML-DSA-65 cert).
    #[arg(long)]
    client_cert: Option<PathBuf>,
    /// Path or name of the `kuipa` CLI binary when unlocking a `.sealed` identity [default: kuipa].
    #[arg(long)]
    kuipa_bin: Option<String>,
    /// Passphrase file forwarded to `kuipa seal open --passphrase-file`.
    #[arg(long)]
    kuipa_passphrase_file: Option<PathBuf>,
    /// FIDO2 passkey PIN file forwarded to `kuipa seal open --passkey-pin-file`.
    #[arg(long)]
    kuipa_passkey_pin_file: Option<PathBuf>,
    /// Approved release request ID forwarded to `kuipa seal open --request`.
    #[arg(long)]
    kuipa_request: Option<String>,
    /// Host keytab (for example `/etc/krb5.keytab`): authenticate `kuipa seal
    /// open` as this host, which is a member of a shared seal. Needs root.
    #[arg(long)]
    kuipa_host_keytab: Option<PathBuf>,
    /// Bootstrap an unenrolled IPA host using a `kuipa` enrollment string file
    /// (`ipa-ku1:...` or `ipa-ku2:...`) relayed over the gateway.
    #[arg(long)]
    kuipa_enrollment_file: Option<PathBuf>,
    /// Allowlisted IPA server name on the gateway for enrollment bootstrap
    /// (optional when the gateway configures a single `kuipad`).
    #[arg(long)]
    kuipa_enroll_server: Option<String>,
    /// Override host FQDN passed to `kuipa enroll --hostname`.
    #[arg(long)]
    kuipa_enroll_hostname: Option<String>,
    /// ML-DSA enrollment voucher file (`ipa-ku-voucher1:...`) for bootstrap enrollment.
    #[arg(long)]
    kuipa_voucher_file: Option<PathBuf>,
    /// Ephemeral key from `kuipa voucher-key` (binds the voucher to this host key).
    #[arg(long)]
    kuipa_ephemeral_key: Option<PathBuf>,
    /// PEM CA bundle for outer TLS verification (default: the system trust store,
    /// falling back to the inner ML-DSA pin alone with a warning).
    #[arg(long)]
    ca_cert: Option<PathBuf>,
    /// Local bind address of the SOCKS5 / HTTP CONNECT proxy [default: 127.0.0.1:1080].
    #[arg(long)]
    proxy_listen: Option<String>,
    /// Post-quantum cipher suite strength [default: 768].
    #[arg(long, value_enum)]
    suite: Option<SuiteArg>,
    /// Additional CIDRs to route through the tunnel (added to gateway-pushed routes).
    #[arg(long = "route")]
    routes: Vec<IpNet>,
    /// CIDRs that bypass the tunnel (proxy mode only).
    #[arg(long = "exclude-route")]
    exclude_routes: Vec<IpNet>,
    /// Parallel tunnel connections (1-16) for multi-flow throughput (`--netns` / `--tun` mode).
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..=16))]
    shards: Option<u8>,
    #[command(flatten)]
    mode: ConnectModeArgs,
    /// With `--tun`: create the interface and routes now, but open the tunnel only
    /// when the first packet is sent through it, and again after it drops. Needs
    /// `--address` and at least one `--route`.
    #[arg(long)]
    on_demand: bool,
    /// With `--on-demand`: this device's virtual IPv4 address, which the gateway
    /// must pin with `ip=` in `authorized_peers` (else the connect is refused).
    #[arg(long)]
    address: Option<std::net::Ipv4Addr>,
    /// Route all internet traffic (`0.0.0.0/0`) through the gateway. In `--tun`
    /// mode, pins a `/32` bypass route to the gateway's outer IP via the
    /// current default gateway and removes it on disconnect.
    #[arg(long)]
    exit_node: bool,
    #[command(flatten)]
    policy: TunPolicyArgs,
    /// TUN interface name (`--netns` / `--tun` mode) [default: pqpn0].
    #[arg(long)]
    ifname: Option<String>,
    /// Command to run (`--netns` default `$SHELL`; optional in `--tun` mode).
    #[arg(last = true)]
    command: Vec<OsString>,
    #[arg(skip)]
    origin: ConnectOrigin,
}

/// How a [`ConnectArgs`] came about.
#[derive(Debug, Default, PartialEq, Eq)]
enum ConnectOrigin {
    #[default]
    Command,
    /// `pqpn run` / `pqpn shell`, which never start on demand.
    RootlessShortcut,
}

#[derive(Debug, clap::Args)]
struct RunArgs {
    /// Profile name or path to a client config file.
    profile: String,
    /// Command and arguments to run inside the namespace.
    #[arg(last = true, required = true)]
    command: Vec<OsString>,
}

fn rootless_args(profile: String, command: Vec<OsString>) -> ConnectArgs {
    ConnectArgs {
        profile: Some(profile),
        command,
        mode: ConnectModeArgs {
            netns: true,
            ..Default::default()
        },
        origin: ConnectOrigin::RootlessShortcut,
        ..Default::default()
    }
}

fn shell_args(profile: String) -> ConnectArgs {
    let shell = std::env::var_os("SHELL").unwrap_or_else(|| "/bin/sh".into());
    rootless_args(profile, vec![shell])
}

/// Mutually-exclusive dataplane mode flags for `pqpn connect`.
#[derive(Debug, Default, clap::Args)]
struct ConnectModeArgs {
    /// Rootless full L3 mode: run COMMAND in a private user+network namespace whose
    /// routes go through the tunnel, so any program works unmodified. No root needed.
    #[arg(long, conflicts_with = "tun")]
    netns: bool,
    /// Host-wide L3 TUN mode: create `pqpn0` and install routes in the host network
    /// namespace (requires root / `CAP_NET_ADMIN`).
    #[arg(long, conflicts_with = "proxy")]
    tun: bool,
    /// Force proxy mode even if the profile sets `netns = true` or `tun = true`.
    #[arg(long, conflicts_with = "netns")]
    proxy: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DataplaneMode {
    Proxy,
    Netns,
    Tun,
}

struct BrowserProxySettings {
    enabled: bool,
    static_tokens: BrowserTokens,
    tokens: BrowserTokens,
    tokens_file: Option<PathBuf>,
}

/// Digests of browser tokens, and the access groups of those that are in one.
#[derive(Debug, Clone, Default)]
struct BrowserTokens {
    digests: Vec<[u8; 32]>,
    groups: HashMap<[u8; 32], Vec<String>>,
}

impl BrowserTokens {
    /// Add `TOKEN [groups=NAME,...]`.
    fn add(&mut self, entry: &str) -> Result<(), CliError> {
        let entry = entry.trim();
        let (token, groups) = match entry.rsplit_once(char::is_whitespace) {
            Some((token, last)) if last.starts_with("groups=") => (token, &last["groups=".len()..]),
            _ => (entry, ""),
        };
        let digest = pqpn_transport::parse_token_or_hash(token)?;
        self.digests.push(digest);
        let groups: Vec<String> = groups
            .split(',')
            .filter(|g| !g.is_empty())
            .map(str::to_owned)
            .collect();
        if !groups.is_empty() {
            self.groups.insert(digest, groups);
        }
        Ok(())
    }

    fn extend(&mut self, other: Self) {
        self.digests.extend(other.digests);
        self.groups.extend(other.groups);
    }

    fn proxy_config(self) -> pqpn_transport::BrowserProxyConfig {
        pqpn_transport::BrowserProxyConfig::from_hashes(self.digests).with_groups(self.groups)
    }
}

/// Fully resolved gateway settings.
struct ServerSettings {
    listen: String,
    identity: PathBuf,
    kem: PathBuf,
    tls_cert: PathBuf,
    tls_key: PathBuf,
    allow_peers: Vec<PeerId>,
    static_allow_peers: Vec<PeerId>,
    allow_peers_file: Option<PathBuf>,
    join_dir: Option<PathBuf>,
    join_approval: bool,
    allow_any: bool,
    proxy_protocol: bool,
    proxy_protocol_from: Vec<IpNet>,
    forwarded_from: Vec<IpNet>,
    dead_peer_timeout: std::time::Duration,
    shared_pool_dir: Option<PathBuf>,
    directory_file: Option<PathBuf>,
    suspended_file: Option<PathBuf>,
    revoked_file: Option<PathBuf>,
    events_file: Option<PathBuf>,
    events_keep: usize,
    metrics_listen: Option<std::net::SocketAddr>,
    names: pqpn_transport::NameConfig,
    dns: pqpn_transport::DnsConfig,
    peer_owners: HashMap<PeerId, String>,
    subnet: IpNet,
    ipv6_subnet: Option<IpNet>,
    push_routes: Vec<IpNet>,
    dns_servers: Vec<IpAddr>,
    mtu: u16,
    deny_cidrs: Vec<IpNet>,
    allow_cidrs: Vec<IpNet>,
    tun_ifname: Option<String>,
    peer_routes: HashMap<PeerId, Vec<IpNet>>,
    peer_labels: HashMap<PeerId, String>,
    peer_policies: HashMap<PeerId, PeerPolicy>,
    access: access::AccessFile,
    screenshare: pqpn_transport::ScreenshareConfig,
    file_drop: pqpn_transport::FileDropConfig,
    direct_paths: pqpn_transport::DirectBrokerConfig,
    kuipa_relay: Option<KuipaRelayConfig>,
    client_cert: Option<ClientCertPolicy>,
    browser_proxy: BrowserProxySettings,
    mgmt: pqpn_transport::MgmtConfig,
}

/// Fully resolved client settings.
#[derive(Clone)]
struct ConnectSettings {
    /// Canonical path of the profile file, if one was loaded.
    profile: Option<String>,
    server: String,
    sni: String,
    /// `(server, sni)` of the gateways tried after `server`.
    fallbacks: Vec<(String, String)>,
    server_peer_id: PeerId,
    identity: Option<PathBuf>,
    client_cert: Option<PathBuf>,
    ca_cert: Option<PathBuf>,
    proxy_listen: String,
    suite: SuiteArg,
    routes: Vec<IpNet>,
    exclude_routes: Vec<IpNet>,
    shards: u8,
    mode: DataplaneMode,
    ifname: String,
    /// `--on-demand`: the pinned virtual IPv4 address of this device.
    on_demand: Option<std::net::Ipv4Addr>,
    /// Route all IPv4 internet traffic through the gateway.
    exit_node: bool,
    /// Keep internet traffic blocked if the tunnel drops (`--tun --exit-node`).
    fail_closed: bool,
    /// Start despite route conflicts with another `--tun` session.
    allow_conflicts: bool,
    /// Recorded approval of a gateway-pushed default route (see `SessionParams`).
    allow_default_route: Option<bool>,
    command: Vec<OsString>,
    kuipa: KuipaClientOptions,
    kuipa_enroll: Option<KuipaEnrollmentOptions>,
    direct_scope: Option<pqpn_proto::DirectScope>,
    direct_listen_port: u16,
}

/// Pick `flag > config > default`, remembering the origin for `--check`.
pub(crate) fn pick<T>(
    flag: Option<T>,
    file: Option<T>,
    default: Option<T>,
) -> Option<(T, &'static str)> {
    flag.map(|v| (v, "flag"))
        .or_else(|| file.map(|v| (v, "config")))
        .or_else(|| default.map(|v| (v, "default")))
}

pub(crate) fn missing(setting: &str, flag: &str, hint: &str) -> CliError {
    format!(
        "missing required setting `{setting}`: set it in the config file or pass {flag}\n{hint}"
    )
    .into()
}

/// Why `path` is not a usable regular file: missing, unreadable (for
/// example a private home directory seen by a confined service), or not a
/// file. `None` when it is a regular file.
pub(crate) fn file_problem(path: &Path) -> Option<String> {
    match fs::metadata(path) {
        Ok(meta) if meta.is_file() => None,
        Ok(_) => Some("not a regular file".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some("not found".into()),
        Err(e) => Some(e.to_string()),
    }
}

pub(crate) fn require_file(label: &str, path: &Path) -> Result<(), CliError> {
    match file_problem(path) {
        None => Ok(()),
        Some(why) => Err(format!("{label}: cannot use {}: {why}", path.display()).into()),
    }
}

struct ResolvedPeers {
    allow_peers: Vec<PeerId>,
    static_allow_peers: Vec<PeerId>,
    allow_peers_file: Option<PathBuf>,
    join_dir: Option<PathBuf>,
    peer_principals: HashMap<PeerId, String>,
    peer_routes: HashMap<PeerId, Vec<IpNet>>,
    peer_labels: HashMap<PeerId, String>,
    peer_policies: HashMap<PeerId, PeerPolicy>,
    allow_any: bool,
}

fn resolve_server_peers(
    args: &ServerArgs,
    file: &config::ServerFile,
    has_dynamic_auth: bool,
    report: &mut Report,
) -> Result<ResolvedPeers, CliError> {
    let mut static_peers = Vec::new();
    let mut peer_principals: HashMap<PeerId, String> = HashMap::new();
    let mut peer_routes: HashMap<PeerId, Vec<IpNet>> = HashMap::new();
    let mut peer_labels: HashMap<PeerId, String> = HashMap::new();
    let mut entries = Vec::new();
    for text in &file.allow_peers {
        static_peers.push(config::parse_peer(text, "allow_peers")?);
    }
    let static_allow_peers = config::merge_lists(&static_peers, &args.allow_peers);
    let mut allow_peers = static_allow_peers.clone();
    let peers_file = args
        .allow_peers_file
        .clone()
        .or_else(|| file.allow_peers_file.clone());
    let join_peers = file
        .join_dir
        .as_deref()
        .map(join::peers_file)
        .filter(|p| p.exists());
    for path in peers_file.iter().chain(join_peers.iter()) {
        entries.extend(config::read_peers_file_entries(path)?);
    }
    let peer_policies = config::merge_policies(&entries);
    for entry in entries {
        allow_peers.push(entry.peer_id);
        if let Some(label) = entry.label {
            peer_labels.entry(entry.peer_id).or_insert(label);
        }
        if let Some(principal) = entry.principal {
            peer_principals.insert(entry.peer_id, principal);
        }
        if !entry.routes.is_empty() {
            peer_routes.insert(entry.peer_id, entry.routes);
        }
    }
    file.access.validate()?;
    let allow_peers = config::merge_lists(&allow_peers, &[]);
    let allow_any = args.allow_any || file.allow_any;
    report.line(
        "authorized peers",
        if allow_any {
            "ANY (development mode)".to_owned()
        } else {
            allow_peers.len().to_string()
        },
        if args.allow_any { "flag" } else { "config" },
    );
    if !allow_any && allow_peers.is_empty() && !has_dynamic_auth {
        eprintln!(
            "warning: no authorized peers configured; nobody can connect. Use \
             `pqpn authorize <PEER_ID>` (or client_ca / kuipa allow_seals / allow_realms)."
        );
    }
    Ok(ResolvedPeers {
        allow_peers,
        static_allow_peers,
        allow_peers_file: peers_file,
        join_dir: file.join_dir.clone(),
        peer_principals,
        peer_routes,
        peer_labels,
        peer_policies,
        allow_any,
    })
}

fn resolve_kuipa_relay(
    args: &KuipaServerArgs,
    kuipa_file: config::KuipaServerFile,
    peer_principals: HashMap<PeerId, String>,
    report: &mut Report,
) -> Result<Option<KuipaRelayConfig>, CliError> {
    let mut kuipa_servers = kuipa_file.servers;
    for raw in &args.servers {
        let (name, url) = raw
            .split_once('=')
            .ok_or_else(|| format!("--kuipa-server `{raw}` must have the form NAME=URL"))?;
        kuipa_servers.insert(name.trim().to_owned(), url.trim().to_owned());
    }
    let kuipa_ca = args.ca_cert.clone().or(kuipa_file.ca_cert);
    if let Some(ca) = &kuipa_ca {
        require_file("kuipa.ca_cert", ca)?;
    }
    let require_fresh = args.require_fresh_unlock || kuipa_file.require_fresh_unlock;
    let raw_seals = config::merge_lists(&kuipa_file.allow_seals, &args.allow_seals);
    let mut allow_seals = Vec::with_capacity(raw_seals.len());
    for s in &raw_seals {
        allow_seals.push(config::parse_seal_id(s)?);
    }
    let allow_realms = config::merge_lists(&kuipa_file.allow_realms, &args.allow_realms);
    let allow_enrollment_realms = config::merge_lists(
        &kuipa_file.allow_enrollment_realms,
        &args.allow_enrollment_realms,
    );
    let allow_enrollment_suffixes = config::merge_lists(
        &kuipa_file.allow_enrollment_suffixes,
        &args.allow_enrollment_suffixes,
    );
    let raw_auth_types = config::merge_lists(
        &kuipa_file.allow_enrollment_auth_types,
        &args.allow_enrollment_auth_types,
    );
    let mut allow_enrollment_auth_types = Vec::with_capacity(raw_auth_types.len());
    for a in &raw_auth_types {
        allow_enrollment_auth_types.push(JoinAuthType::from_name(a).map_err(|_| {
            format!("invalid kuipa enrollment auth type `{a}` (expected otp, voucher, or kerberos)")
        })?);
    }
    if kuipa_servers.is_empty()
        && !require_fresh
        && peer_principals.is_empty()
        && allow_seals.is_empty()
        && allow_realms.is_empty()
        && allow_enrollment_realms.is_empty()
    {
        return Ok(None);
    }
    let rate_limit = args
        .rate_limit
        .or(kuipa_file.rate_limit_per_min)
        .unwrap_or(30);
    let ttl_secs = args
        .fresh_ttl
        .or(kuipa_file.fresh_unlock_ttl_secs)
        .unwrap_or(60);
    let require_device = !args.no_require_device && kuipa_file.require_device.unwrap_or(true);
    let min_ipeq_version = args
        .min_version
        .or(kuipa_file.min_ipeq_version)
        .unwrap_or(1);
    let ca_cert_pem = kuipa_ca
        .as_deref()
        .map(|p| fs::read(p).map_err(|e| format!("cannot read {}: {e}", p.display())))
        .transpose()?;
    report.line(
        "kuipa_relay",
        format!(
            "{} server(s), fresh_unlock={require_fresh}, bound_peers={}, allow_seals={}, allow_realms={}, allow_enrollment_realms={}",
            kuipa_servers.len(),
            peer_principals.len(),
            allow_seals.len(),
            allow_realms.len(),
            allow_enrollment_realms.len()
        ),
        "config+flag",
    );
    Ok(Some(KuipaRelayConfig {
        servers: kuipa_servers,
        ca_cert_pem,
        max_requests_per_min: rate_limit,
        fresh_unlock_ttl: Duration::from_secs(ttl_secs),
        require_fresh_unlock: require_fresh,
        peer_principals,
        allow_seals,
        allow_realms,
        require_device,
        min_ipeq_version,
        allow_enrollment_realms,
        allow_enrollment_suffixes,
        allow_enrollment_auth_types,
        ..KuipaRelayConfig::default()
    }))
}

fn resolve_client_cert_policy(
    args: &ClientCertArgs,
    file: &config::ServerFile,
    report: &mut Report,
) -> Result<Option<ClientCertPolicy>, CliError> {
    let Some(ca_path) = args.client_ca.as_ref().or(file.client_ca.as_ref()) else {
        return Ok(None);
    };
    require_file("client_ca", ca_path)?;
    let ca_pem =
        fs::read(ca_path).map_err(|e| format!("cannot read {}: {e}", ca_path.display()))?;
    let crl_file = args.client_crl.clone().or_else(|| file.client_crl.clone());
    if let Some(p) = &crl_file {
        require_file("client_crl", p)?;
        report.line(
            "client_crl",
            p.display(),
            if args.client_crl.is_some() {
                "flag"
            } else {
                "config"
            },
        );
    }
    let allowed_san_suffixes =
        config::merge_lists(&file.allowed_san_suffixes, &args.allowed_san_suffixes);
    let require_kuipa_match = args.require_cert_kuipa_match || file.require_cert_kuipa_match;
    report.line(
        "client_ca",
        format!(
            "{} (san_suffixes={}, kuipa_match={require_kuipa_match})",
            ca_path.display(),
            if allowed_san_suffixes.is_empty() {
                "any".to_owned()
            } else {
                allowed_san_suffixes.join(",")
            }
        ),
        if args.client_ca.is_some() {
            "flag"
        } else {
            "config"
        },
    );
    Ok(Some(ClientCertPolicy {
        ca_pem,
        allowed_san_suffixes,
        require_kuipa_match,
        crl_file,
    }))
}

struct Addressing {
    listen: String,
    subnet: IpNet,
    ipv6_subnet: Option<IpNet>,
    mtu: u16,
}

fn resolve_addressing(
    args: &ServerArgs,
    file: &config::ServerFile,
    report: &mut Report,
) -> Result<Addressing, CliError> {
    let (listen, o) = pick(
        args.listen.clone(),
        file.listen.clone(),
        Some("127.0.0.1:8444".to_owned()),
    )
    .unwrap();
    report.line("listen", &listen, o);
    let (subnet, o) = pick(args.subnet, file.subnet, Some(IpPool::default_subnet())).unwrap();
    report.line("subnet", subnet, o);
    let ipv6_subnet = args.ipv6_subnet.or(file.ipv6_subnet);
    if let Some(net) = ipv6_subnet {
        if !matches!(net, IpNet::V6 { prefix_len, .. } if prefix_len <= 96) {
            return Err(
                format!("ipv6_subnet {net} must be an IPv6 CIDR with prefix length <= 96").into(),
            );
        }
        report.line(
            "ipv6_subnet",
            net,
            if args.ipv6_subnet.is_some() {
                "flag"
            } else {
                "config"
            },
        );
    }
    let (mtu, o) = pick(args.mtu, file.mtu, Some(pqpn_proto::DEFAULT_MTU)).unwrap();
    if !(576..=65000).contains(&mtu) {
        return Err(format!("mtu {mtu} out of range (576-65000)").into());
    }
    report.line("mtu", mtu, o);
    Ok(Addressing {
        listen,
        subnet,
        ipv6_subnet,
        mtu,
    })
}

struct Runtime {
    dead_secs: u64,
    shared_pool_dir: Option<PathBuf>,
    directory_file: Option<PathBuf>,
    suspended_file: Option<PathBuf>,
    revoked_file: Option<PathBuf>,
    events_file: Option<PathBuf>,
    events_keep: usize,
    metrics_listen: Option<std::net::SocketAddr>,
    names: pqpn_transport::NameConfig,
    proxy_protocol: bool,
    proxy_protocol_from: Vec<IpNet>,
    forwarded_from: Vec<IpNet>,
    tun_ifname: Option<String>,
}

fn resolve_runtime(
    args: &ServerArgs,
    file: &config::ServerFile,
    report: &mut Report,
) -> Result<Runtime, CliError> {
    let (dead_secs, o) = pick(
        args.dead_peer_timeout_secs,
        file.dead_peer_timeout_secs,
        Some(pqpn_transport::DEFAULT_DEAD_PEER_TIMEOUT.as_secs()),
    )
    .unwrap();
    if !(3..=86400).contains(&dead_secs) {
        return Err(format!("dead_peer_timeout_secs {dead_secs} out of range (3-86400)").into());
    }
    report.line("dead_peer_timeout_secs", dead_secs, o);
    let shared_pool_dir = args
        .shared_pool_dir
        .clone()
        .or_else(|| file.shared_pool_dir.clone());
    if let Some(d) = &shared_pool_dir {
        report.line(
            "shared_pool_dir",
            d.display(),
            if args.shared_pool_dir.is_some() {
                "flag"
            } else {
                "config"
            },
        );
    }
    let directory_file = args
        .directory_file
        .clone()
        .or_else(|| file.directory_file.clone());
    let blocked_file = |flag: &Option<PathBuf>, set: &Option<PathBuf>, name| {
        let default = || file.join_dir.as_ref().map(|d| d.join(name));
        flag.clone().or_else(|| set.clone()).or_else(default)
    };
    let names = pqpn_transport::NameConfig {
        suffix: args.dns_suffix.clone().or_else(|| file.dns_suffix.clone()),
        aliases: file
            .service_aliases
            .iter()
            .map(|(k, v)| (k.to_lowercase(), v.clone()))
            .collect(),
    };
    if let Some(sfx) = &names.suffix {
        report.line("dns_suffix", sfx, "config+flag");
    } else if !names.aliases.is_empty() {
        return Err("service_aliases need dns_suffix".into());
    }
    let proxy_protocol_from =
        config::merge_lists(&file.proxy_protocol_from, &args.proxy_protocol_from);
    let forwarded_from = config::merge_lists(&file.forwarded_from, &args.forwarded_from);
    if !forwarded_from.is_empty() {
        report.line(
            "forwarded_from",
            format!("{forwarded_from:?}"),
            if args.forwarded_from.is_empty() {
                "config"
            } else {
                "flag"
            },
        );
    }
    let proxy_protocol =
        args.proxy_protocol || file.proxy_protocol || !proxy_protocol_from.is_empty();
    if proxy_protocol {
        report.line(
            "proxy_protocol",
            if proxy_protocol_from.is_empty() {
                "on".to_string()
            } else {
                format!("from {proxy_protocol_from:?}")
            },
            if args.proxy_protocol || !args.proxy_protocol_from.is_empty() {
                "flag"
            } else {
                "config"
            },
        );
    }
    let (tun_ifname, tun_origin) = match (args.tun_ifname.as_ref(), file.tun_ifname.as_ref()) {
        (Some(n), _) => (Some(n.clone()), "flag"),
        (None, Some(n)) => (Some(n.clone()), "config"),
        (None, None) => (None, ""),
    };
    if let Some(ref ifname) = tun_ifname {
        report.line("tun_ifname", ifname, tun_origin);
    }
    Ok(Runtime {
        dead_secs,
        shared_pool_dir,
        directory_file,
        suspended_file: blocked_file(&args.suspended_file, &file.suspended_file, "suspended"),
        revoked_file: blocked_file(&args.revoked_file, &file.revoked_file, "revoked"),
        events_file: file.events_file.clone(),
        events_keep: file.events_keep.unwrap_or(0),
        metrics_listen: file.metrics_listen,
        names,
        proxy_protocol,
        proxy_protocol_from,
        forwarded_from,
        tun_ifname,
    })
}

type ServerKeys = (PathBuf, PathBuf, PathBuf, PathBuf);

fn resolve_server_keys(
    args: &ServerArgs,
    file: &config::ServerFile,
    hint: &str,
    report: &mut Report,
) -> Result<ServerKeys, CliError> {
    macro_rules! need {
        ($name:ident, $flag:literal) => {{
            let (v, o) = pick(args.$name.clone(), file.$name.clone(), None)
                .ok_or_else(|| missing(stringify!($name), $flag, hint))?;
            report.line(stringify!($name), format_args!("{}", v.display()), o);
            v
        }};
    }
    let identity = need!(identity, "--identity");
    let kem = need!(kem, "--kem");
    let tls_cert = need!(tls_cert, "--tls-cert");
    let tls_key = need!(tls_key, "--tls-key");
    for (label, p) in [
        ("identity", &identity),
        ("kem", &kem),
        ("tls_cert", &tls_cert),
        ("tls_key", &tls_key),
    ] {
        require_file(label, p)?;
    }
    Ok((identity, kem, tls_cert, tls_key))
}

fn resolve_dns(
    args: &ServerArgs,
    file: &config::ServerFile,
    dns_servers: &[IpAddr],
    report: &mut Report,
) -> Result<pqpn_transport::DnsConfig, CliError> {
    let dns = pqpn_transport::DnsConfig {
        stub: args.stub.dns_stub || file.dns_stub.unwrap_or(false),
        upstream: config::merge_lists(&file.dns_upstream, &args.dns_upstream),
        zones: file.dns_zones.clone(),
    };
    if dns.stub && !dns_servers.is_empty() {
        return Err("dns_stub pushes the gateway as the only DNS server; remove `dns`".into());
    }
    if !dns.stub && (!dns.upstream.is_empty() || !dns.zones.is_empty()) {
        return Err("dns_upstream and dns_zones need dns_stub".into());
    }
    if dns.stub {
        report.line(
            "dns_stub",
            format!("upstream {:?}, zones {:?}", dns.upstream, dns.zones.keys()),
            "config+flag",
        );
    }
    Ok(dns)
}

fn resolve_server(args: &ServerArgs) -> Result<(ServerSettings, Report), CliError> {
    let hint = "Run `pqpn init server` to create a configuration.";
    let cfg_path = match &args.config {
        Some(p) => Some(p.clone()),
        None => config::first_existing(&config::server_config_candidates()),
    };
    let (file, source): (config::ServerFile, String) = match &cfg_path {
        Some(p) => (config::load(p)?, p.display().to_string()),
        None => (config::ServerFile::default(), "no config file".into()),
    };
    let mut report = Report::new(&format!("Gateway configuration ({source})"));

    let (identity, kem, tls_cert, tls_key) = resolve_server_keys(args, &file, hint, &mut report)?;

    let Addressing {
        listen,
        subnet,
        ipv6_subnet,
        mtu,
    } = resolve_addressing(args, &file, &mut report)?;

    let client_cert = resolve_client_cert_policy(&args.client_cert, &file, &mut report)?;
    let has_dynamic_auth = client_cert.is_some()
        || !args.kuipa.allow_seals.is_empty()
        || !args.kuipa.allow_realms.is_empty()
        || !args.kuipa.allow_enrollment_realms.is_empty()
        || file.kuipa.as_ref().is_some_and(|k| {
            !k.allow_seals.is_empty()
                || !k.allow_realms.is_empty()
                || !k.allow_enrollment_realms.is_empty()
        });
    let peers = resolve_server_peers(args, &file, has_dynamic_auth, &mut report)?;
    let push_routes = config::merge_lists(&file.push_routes, &args.push_routes);
    let dns_servers = config::merge_lists(&file.dns, &args.dns_servers);
    let dns = resolve_dns(args, &file, &dns_servers, &mut report)?;
    let deny_cidrs = config::merge_lists(&file.deny_cidrs, &args.deny_cidrs);
    let allow_cidrs = config::merge_lists(&file.allow_cidrs, &args.allow_cidrs);
    report.line("push_routes", format!("{push_routes:?}"), "config+flag");
    report.line("dns", format!("{dns_servers:?}"), "config+flag");

    let rt = resolve_runtime(args, &file, &mut report)?;
    if dns.stub && dns.upstream.is_empty() && dns.zones.is_empty() && rt.names.suffix.is_none() {
        return Err("dns_stub needs dns_upstream, dns_zones or dns_suffix".into());
    }

    let browser_proxy = resolve_browser_proxy_tokens(args, &file, &mut report)?;
    let mgmt = resolve_mgmt_config(args, &file, &mut report)?;

    let kuipa_relay = resolve_kuipa_relay(
        &args.kuipa,
        file.kuipa.unwrap_or_default(),
        peers.peer_principals.clone(),
        &mut report,
    )?;

    Ok((
        ServerSettings {
            listen,
            identity,
            kem,
            tls_cert,
            tls_key,
            allow_peers: peers.allow_peers,
            static_allow_peers: peers.static_allow_peers,
            allow_peers_file: peers.allow_peers_file,
            join_dir: peers.join_dir,
            join_approval: file.join_approval.unwrap_or(false),
            allow_any: peers.allow_any,
            proxy_protocol: rt.proxy_protocol,
            proxy_protocol_from: rt.proxy_protocol_from,
            forwarded_from: rt.forwarded_from,
            dead_peer_timeout: std::time::Duration::from_secs(rt.dead_secs),
            shared_pool_dir: rt.shared_pool_dir,
            directory_file: rt.directory_file,
            suspended_file: rt.suspended_file,
            revoked_file: rt.revoked_file,
            events_file: rt.events_file,
            events_keep: rt.events_keep,
            metrics_listen: rt.metrics_listen,
            names: rt.names,
            dns,
            peer_owners: peers.peer_principals,
            subnet,
            ipv6_subnet,
            push_routes,
            dns_servers,
            mtu,
            deny_cidrs,
            allow_cidrs,
            tun_ifname: rt.tun_ifname,
            peer_routes: peers.peer_routes,
            peer_labels: peers.peer_labels,
            peer_policies: peers.peer_policies,
            access: file.access.clone(),
            screenshare: file.access.screenshare_config(&file.screenshare)?,
            file_drop: file.access.file_drop_config(&file.file_transfer)?,
            direct_paths: file.direct_paths.to_broker_config()?,
            kuipa_relay,
            client_cert,
            browser_proxy,
            mgmt,
        },
        report,
    ))
}

fn resolve_mgmt_config(
    args: &ServerArgs,
    file: &config::ServerFile,
    report: &mut Report,
) -> Result<pqpn_transport::MgmtConfig, CliError> {
    let mut admin_peers = HashSet::new();
    for raw in config::merge_lists(&file.admin_peers, &args.mgmt.admin_peers) {
        let peer: PeerId = raw
            .trim()
            .parse()
            .map_err(|e| format!("invalid admin_peer '{raw}': {e}"))?;
        admin_peers.insert(peer);
    }
    let mut observer_peers = HashSet::new();
    for raw in config::merge_lists(&file.observer_peers, &args.mgmt.observer_peers) {
        let peer: PeerId = raw
            .trim()
            .parse()
            .map_err(|e| format!("invalid observer_peer '{raw}': {e}"))?;
        observer_peers.insert(peer);
    }
    let mut member_peers = HashSet::new();
    for raw in config::merge_lists(&file.member_peers, &args.mgmt.member_peers) {
        let peer: PeerId = raw
            .trim()
            .parse()
            .map_err(|e| format!("invalid member_peer '{raw}': {e}"))?;
        member_peers.insert(peer);
    }
    if !member_peers.is_empty() {
        report.line("member_peers", member_peers.len(), "config");
    }
    if !admin_peers.is_empty() {
        report.line(
            "admin_peers",
            admin_peers.len(),
            if args.mgmt.admin_peers.is_empty() {
                "config"
            } else {
                "flag"
            },
        );
    }
    if !observer_peers.is_empty() {
        report.line(
            "observer_peers",
            observer_peers.len(),
            if args.mgmt.observer_peers.is_empty() {
                "config"
            } else {
                "flag"
            },
        );
    }
    if args.mgmt.allow_any_admin {
        tracing::warn!(
            "--allow-any-admin enabled: any authenticated peer has full gateway admin access"
        );
    }
    if args.mgmt.allow_any_observer {
        tracing::warn!(
            "--allow-any-observer enabled: any authenticated peer has read-only gateway observability"
        );
    }
    Ok(pqpn_transport::MgmtConfig {
        admin_peers,
        observer_peers,
        member_peers,
        allow_any_admin: args.mgmt.allow_any_admin,
        allow_any_observer: args.mgmt.allow_any_observer,
    })
}

fn read_browser_proxy_tokens_file(path: &Path) -> Result<BrowserTokens, CliError> {
    let text = fs::read_to_string(path).map_err(|e| {
        format!(
            "cannot read browser_proxy_tokens_file {}: {e}",
            path.display()
        )
    })?;
    let mut tokens = BrowserTokens::default();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        tokens.add(trimmed).map_err(|e| {
            format!(
                "{}:{}: invalid browser proxy token: {e}",
                path.display(),
                idx + 1
            )
        })?;
    }
    Ok(tokens)
}

fn resolve_browser_proxy_tokens(
    args: &ServerArgs,
    file: &config::ServerFile,
    report: &mut Report,
) -> Result<BrowserProxySettings, CliError> {
    let mut static_tokens = BrowserTokens::default();
    for entry in config::merge_lists(&file.browser_proxy_tokens, &args.browser_proxy_tokens) {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        static_tokens
            .add(trimmed)
            .map_err(|e| format!("invalid browser_proxy_token: {e}"))?;
    }
    let tokens_file = args
        .browser_proxy_tokens_file
        .clone()
        .or_else(|| file.browser_proxy_tokens_file.clone());
    let mut tokens = static_tokens.clone();
    if let Some(ref path) = tokens_file {
        require_file("browser_proxy_tokens_file", path)?;
        tokens.extend(read_browser_proxy_tokens_file(path)?);
        report.line(
            "browser_proxy_tokens_file",
            path.display(),
            if args.browser_proxy_tokens_file.is_some() {
                "flag"
            } else {
                "config"
            },
        );
    }
    let known = &file.access.groups;
    if let Some(unknown) = tokens
        .groups
        .values()
        .flatten()
        .find(|g| !known.contains_key(*g))
    {
        return Err(format!("browser proxy token: unknown access group `{unknown}`").into());
    }
    let enabled = !tokens.digests.is_empty() || tokens_file.is_some();
    if enabled {
        report.line(
            "browser_proxy",
            format!("{} token(s)", tokens.digests.len()),
            "config+flag",
        );
    }
    Ok(BrowserProxySettings {
        enabled,
        static_tokens,
        tokens,
        tokens_file,
    })
}

fn load_client_profile(
    args: &ConnectArgs,
) -> Result<(config::ClientFile, String, Option<String>), CliError> {
    // Explicit profile/--config must exist; the default profile is optional.
    let explicit = args
        .config
        .clone()
        .or_else(|| args.profile.as_deref().map(config::client_profile_path));
    let cfg_path = match explicit {
        Some(p) => match file_problem(&p) {
            None => Some(p),
            Some(why) => {
                return Err(format!(
                    "profile {}: {why}\nCreate it with `pqpn init client ...` or pass a valid path.",
                    p.display()
                )
                .into());
            }
        },
        None => Some(config::client_profile_path("client")).filter(|p| file_problem(p).is_none()),
    };
    Ok(match &cfg_path {
        Some(p) => (
            config::load(p)?,
            p.display().to_string(),
            // Lets `pqpn list` tie a running session to its saved profile.
            Some(
                p.canonicalize()
                    .unwrap_or_else(|_| p.clone())
                    .display()
                    .to_string(),
            ),
        ),
        None => (config::ClientFile::default(), "no config file".into(), None),
    })
}

fn resolve_client_kuipa(
    args: &ConnectArgs,
    file: &config::ClientFile,
    identity: Option<&Path>,
    report: &mut Report,
) -> Result<(KuipaClientOptions, Option<KuipaEnrollmentOptions>), CliError> {
    let passphrase_file = args
        .kuipa_passphrase_file
        .clone()
        .or_else(|| file.kuipa_passphrase_file.clone());
    if let Some(p) = &passphrase_file {
        require_file("kuipa_passphrase_file", p)?;
    }
    let passkey_pin_file = args
        .kuipa_passkey_pin_file
        .clone()
        .or_else(|| file.kuipa_passkey_pin_file.clone());
    if let Some(p) = &passkey_pin_file {
        require_file("kuipa_passkey_pin_file", p)?;
    }
    let (bin, _) = pick(
        args.kuipa_bin.clone(),
        file.kuipa_bin.clone(),
        Some("kuipa".to_owned()),
    )
    .unwrap();
    let request = args
        .kuipa_request
        .clone()
        .or_else(|| file.kuipa_request.clone());
    let host_keytab = args
        .kuipa_host_keytab
        .clone()
        .or_else(|| file.kuipa_host_keytab.clone());
    if let Some(p) = &host_keytab {
        require_file("kuipa_host_keytab", p)?;
    }
    if identity.is_some_and(kuipa_shim::is_sealed_identity) {
        report.line("kuipa_seal", "enabled (unlock via gateway relay)", "auto");
    }
    let enrollment_file = args
        .kuipa_enrollment_file
        .clone()
        .or_else(|| file.kuipa_enrollment_file.clone());
    let enroll = if let Some(ef) = enrollment_file {
        require_file("kuipa_enrollment_file", &ef)?;
        let voucher_file = args
            .kuipa_voucher_file
            .clone()
            .or_else(|| file.kuipa_voucher_file.clone());
        if let Some(vf) = &voucher_file {
            require_file("kuipa_voucher_file", vf)?;
        }
        let ephemeral_key = args
            .kuipa_ephemeral_key
            .clone()
            .or_else(|| file.kuipa_ephemeral_key.clone());
        if let Some(ek) = &ephemeral_key {
            require_file("kuipa_ephemeral_key", ek)?;
        }
        let server = args
            .kuipa_enroll_server
            .clone()
            .or_else(|| file.kuipa_enroll_server.clone());
        let hostname = args
            .kuipa_enroll_hostname
            .clone()
            .or_else(|| file.kuipa_enroll_hostname.clone());
        report.line(
            "kuipa_enrollment",
            ef.display(),
            if args.kuipa_enrollment_file.is_some() {
                "flag"
            } else {
                "config"
            },
        );
        Some(KuipaEnrollmentOptions {
            bin: bin.clone(),
            enrollment_file: ef,
            server,
            hostname,
            voucher_file,
            ephemeral_key,
            #[cfg(target_os = "linux")]
            prompter: None,
        })
    } else {
        None
    };
    Ok((
        KuipaClientOptions {
            bin,
            passphrase_file,
            passphrase_secret: None,
            passkey_pin_file,
            passkey_pin_secret: None,
            request,
            #[cfg(target_os = "linux")]
            prompter: None,
            #[cfg(target_os = "linux")]
            run_as: None,
            host_keytab,
        },
        enroll,
    ))
}

struct ClientMode {
    dataplane: DataplaneMode,
    proxy_listen: String,
    ifname: String,
    shards: u8,
}

fn resolve_client_mode(
    args: &ConnectArgs,
    file: &config::ClientFile,
    report: &mut Report,
) -> Result<ClientMode, CliError> {
    let (proxy_listen, o) = pick(
        args.proxy_listen.clone(),
        file.proxy_listen.clone(),
        Some("127.0.0.1:1080".to_owned()),
    )
    .unwrap();
    let dataplane = if args.mode.proxy {
        DataplaneMode::Proxy
    } else if args.mode.tun {
        DataplaneMode::Tun
    } else if args.mode.netns {
        DataplaneMode::Netns
    } else if file.tun {
        DataplaneMode::Tun
    } else if file.netns {
        DataplaneMode::Netns
    } else {
        DataplaneMode::Proxy
    };
    let mode_label = match dataplane {
        DataplaneMode::Proxy => "proxy (SOCKS5/CONNECT)",
        DataplaneMode::Netns => "netns (rootless L3)",
        DataplaneMode::Tun => "tun (host-wide L3)",
    };
    report.line(
        "mode",
        mode_label,
        if args.mode.netns || args.mode.tun || args.mode.proxy {
            "flag"
        } else {
            "config"
        },
    );
    let (ifname, ifname_origin) = pick(
        args.ifname.clone(),
        file.ifname.clone(),
        Some("pqpn0".to_owned()),
    )
    .unwrap();
    if dataplane == DataplaneMode::Proxy {
        report.line("proxy_listen", &proxy_listen, o);
    } else {
        report.line("ifname", &ifname, ifname_origin);
    }
    let (shards, o) = pick(args.shards, file.shards, Some(1)).unwrap();
    if !(1..=16).contains(&shards) {
        return Err(format!("shards {shards} out of range (1-16)").into());
    }
    if dataplane != DataplaneMode::Proxy {
        report.line("shards", shards, o);
    }
    Ok(ClientMode {
        dataplane,
        proxy_listen,
        ifname,
        shards,
    })
}

fn resolve_fallbacks(
    args: &ConnectArgs,
    file: &config::ClientFile,
    sni: &str,
    report: &mut Report,
) -> Vec<(String, String)> {
    let sni_fixed = args.sni.is_some() || file.sni.is_some();
    let fallbacks: Vec<(String, String)> =
        config::merge_lists(&file.fallback_servers, &args.fallback_servers)
            .into_iter()
            .map(|s| {
                let sni = if sni_fixed {
                    sni.to_owned()
                } else {
                    config::host_of(&s).to_owned()
                };
                (s, sni)
            })
            .collect();
    if !fallbacks.is_empty() {
        let names: Vec<_> = fallbacks.iter().map(|(s, _)| s.as_str()).collect();
        report.line("fallback_servers", names.join(", "), "config+flag");
    }
    fallbacks
}

struct Credentials {
    identity: Option<PathBuf>,
    client_cert: Option<PathBuf>,
    ca_cert: Option<PathBuf>,
}

fn resolve_credentials(
    args: &ConnectArgs,
    file: &config::ClientFile,
    hint: &str,
    report: &mut Report,
) -> Result<Credentials, CliError> {
    let has_enrollment =
        args.kuipa_enrollment_file.is_some() || file.kuipa_enrollment_file.is_some();
    let identity = match pick(args.identity.clone(), file.identity.clone(), None) {
        Some((p, o)) => {
            require_file("identity", &p)?;
            report.line("identity", p.display(), o);
            Some(p)
        }
        None if has_enrollment => {
            report.line("identity", "(ephemeral in-memory bootstrap key)", "auto");
            None
        }
        None => return Err(missing("identity", "--identity", hint)),
    };

    let client_cert = args
        .client_cert
        .clone()
        .or_else(|| file.client_cert.clone());
    if let Some(cert) = &client_cert {
        require_file("client_cert", cert)?;
        report.line(
            "client_cert",
            cert.display(),
            if args.client_cert.is_some() {
                "flag"
            } else {
                "config"
            },
        );
    }

    let ca_cert = args.ca_cert.clone().or_else(|| file.ca_cert.clone());
    if let Some(ca) = &ca_cert {
        require_file("ca_cert", ca)?;
        report.line("ca_cert", ca.display(), "config");
    } else {
        report.line(
            "ca_cert",
            "(none: verified against the system trust store when possible)",
            "default",
        );
    }
    Ok(Credentials {
        identity,
        client_cert,
        ca_cert,
    })
}

fn resolve_on_demand(
    (on_demand_flag, address_flag): (bool, Option<std::net::Ipv4Addr>),
    file: &config::ClientFile,
    mode: &ClientMode,
    command: &[OsString],
    routes: &[IpNet],
    report: &mut Report,
) -> Result<Option<std::net::Ipv4Addr>, CliError> {
    Ok(if on_demand_flag || file.on_demand {
        let origin = if on_demand_flag { "flag" } else { "config" };
        if mode.dataplane != DataplaneMode::Tun {
            return Err("--on-demand needs --tun mode".into());
        }
        if !command.is_empty() {
            return Err("--on-demand does not take a command".into());
        }
        if routes.is_empty() {
            return Err("--on-demand needs at least one --route (the tunnel is not open yet, so the gateway cannot push routes)".into());
        }
        let address = address_flag.or(file.address).ok_or_else(|| {
            missing(
                "address",
                "--address",
                "--on-demand needs the virtual IP the gateway pins for this device (`ip=` in authorized_peers).",
            )
        })?;
        report.line(
            "on_demand",
            format!("first packet, address {address}"),
            origin,
        );
        Some(address)
    } else {
        None
    })
}

/// `exit_node` and `fail_closed` (and the rule that the latter needs the former).
fn resolve_exit_policy(
    (exit_flag, fail_flag): (bool, bool),
    file: &config::ClientFile,
    plain_tun: bool,
    report: &mut Report,
) -> Result<(bool, bool), CliError> {
    let exit_node = exit_flag || file.exit_node.unwrap_or(false);
    if exit_node {
        report.line(
            "exit_node",
            "enabled (0.0.0.0/0)",
            if exit_flag { "flag" } else { "config" },
        );
    }

    let fail_closed = fail_flag || file.fail_closed.unwrap_or(false);
    if fail_closed {
        if !(exit_node && plain_tun) {
            return Err(
                "fail_closed needs --tun with --exit-node (and not --on-demand): \
                        it protects the traffic the exit node carries"
                    .into(),
            );
        }
        report.line(
            "fail_closed",
            "enabled",
            if fail_flag { "flag" } else { "config" },
        );
    }
    Ok((exit_node, fail_closed))
}

fn resolve_connect(args: ConnectArgs) -> Result<(ConnectSettings, Report), CliError> {
    let hint = "Run `pqpn init client --server HOST:PORT --server-peer-id ID` to create a profile.";
    let (mut file, source, profile_path) = load_client_profile(&args)?;
    if args.origin == ConnectOrigin::RootlessShortcut {
        file.on_demand = false;
    }
    let mut report = Report::new(&format!("Client configuration ({source})"));

    let (server, o) = pick(args.server.clone(), file.server.clone(), None)
        .ok_or_else(|| missing("server", "--server", hint))?;
    report.line("server", &server, o);
    let (sni, o) = pick(
        args.sni.clone(),
        file.sni.clone(),
        Some(config::host_of(&server).to_owned()),
    )
    .unwrap();
    report.line("sni", &sni, o);
    let fallbacks = resolve_fallbacks(&args, &file, &sni, &mut report);

    let (peer_text, o) = match (args.server_peer_id, file.server_peer_id.as_deref()) {
        (Some(id), _) => (id.to_string(), "flag"),
        (None, Some(t)) => (t.to_owned(), "config"),
        (None, None) => return Err(missing("server_peer_id", "--server-peer-id", hint)),
    };
    let server_peer_id = config::parse_peer(&peer_text, "server_peer_id")?;
    report.line("server_peer_id", server_peer_id, o);

    let Credentials {
        identity,
        client_cert,
        ca_cert,
    } = resolve_credentials(&args, &file, hint, &mut report)?;

    let suite = match (args.suite, file.suite.as_deref()) {
        (Some(s), _) => s,
        (None, Some("768") | None) => SuiteArg::Cat3,
        (None, Some("1024")) => SuiteArg::Cat5,
        (None, Some(other)) => {
            return Err(format!("suite `{other}` is not valid; use 768 or 1024").into());
        }
    };
    let mode = resolve_client_mode(&args, &file, &mut report)?;
    let (kuipa, kuipa_enroll) =
        resolve_client_kuipa(&args, &file, identity.as_deref(), &mut report)?;
    let command: Vec<OsString> = if args.command.is_empty() {
        file.command.iter().map(OsString::from).collect()
    } else {
        args.command
    };

    let routes = config::merge_lists(&file.routes, &args.routes);
    let on_demand = resolve_on_demand(
        (args.on_demand, args.address),
        &file,
        &mode,
        &command,
        &routes,
        &mut report,
    )?;

    let (exit_node, fail_closed) = resolve_exit_policy(
        (args.exit_node, args.policy.fail_closed),
        &file,
        mode.dataplane == DataplaneMode::Tun && on_demand.is_none(),
        &mut report,
    )?;

    let direct_scope = file.direct_scope()?;
    let direct_listen_port = file.direct_listen_port()?;
    if let Some(scope) = direct_scope {
        report.line("direct_paths", format!("{scope:?}"), "config");
    }
    Ok((
        ConnectSettings {
            profile: profile_path,
            server,
            sni,
            fallbacks,
            server_peer_id,
            identity,
            client_cert,
            ca_cert,
            proxy_listen: mode.proxy_listen,
            suite,
            routes,
            exclude_routes: config::merge_lists(&file.exclude_routes, &args.exclude_routes),
            shards: mode.shards,
            mode: mode.dataplane,
            ifname: mode.ifname,
            on_demand,
            exit_node,
            fail_closed,
            allow_conflicts: args.policy.allow_conflicts,
            allow_default_route: file.allow_default_route,
            command,
            kuipa,
            kuipa_enroll,
            direct_scope,
            direct_listen_port,
        },
        report,
    ))
}

/// Read a secret key file, warning if it is accessible to group or others.
pub(crate) fn read_secret_file(path: &Path) -> Result<Vec<u8>, CliError> {
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            eprintln!(
                "warning: {} has permissions {:04o}; secret key files should be 0600",
                path.display(),
                mode & 0o7777
            );
        }
    }
    fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()).into())
}

fn build_destination_acl(deny_cidrs: Vec<IpNet>, allow_cidrs: Vec<IpNet>) -> DestinationAcl {
    let mut acl = DestinationAcl::default_secure();
    for net in deny_cidrs {
        acl.add_rule(AclRule {
            net,
            port_range: None,
            action: RouteAction::Deny,
        });
    }
    for net in allow_cidrs {
        acl.add_rule(AclRule {
            net,
            port_range: None,
            action: RouteAction::Allow,
        });
    }
    acl
}

fn open_join(
    join_dir: Option<&Path>,
    live_peers: Option<&Arc<std::sync::RwLock<HashSet<PeerId>>>>,
    approval: bool,
) -> Result<Option<Arc<dyn pqpn_transport::JoinAuthority>>, CliError> {
    Ok(match join_dir {
        Some(dir) if live_peers.is_some() => Some(Arc::new(join::JoinStore::open(
            dir,
            live_peers.cloned(),
            approval,
        )?)),
        Some(_) => {
            eprintln!("warning: join_dir is ignored with --allow-any (everyone is admitted)");
            None
        }
        None => None,
    })
}

async fn start_metrics(
    gateway: &Arc<Gateway>,
    listen: Option<std::net::SocketAddr>,
) -> Result<(), CliError> {
    let Some(addr) = listen else {
        return Ok(());
    };
    if !addr.ip().is_loopback() {
        return Err(
            format!("metrics_listen {addr} is not loopback; metrics are plain HTTP").into(),
        );
    }
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tokio::spawn(Arc::clone(gateway).serve_metrics(listener));
    println!("Metrics: http://{addr}/metrics");
    Ok(())
}

fn build_gateway_config(
    args: &ServerSettings,
    join: Option<Arc<dyn pqpn_transport::JoinAuthority>>,
    acl: DestinationAcl,
    pushed_routes: Vec<IpNet>,
) -> GatewayConfig {
    GatewayConfig {
        subnet: args.subnet,
        ipv6_subnet: args.ipv6_subnet,
        pushed_routes,
        dns_servers: args.dns_servers.clone(),
        acl,
        mtu: args.mtu,
        kuipa_relay: args.kuipa_relay.clone(),
        join,
        client_cert: args.client_cert.clone(),
        peer_routes: args.peer_routes.clone(),
        peer_policies: args.peer_policies.clone(),
        access: args.access.rules(),
        proxy_protocol: args.proxy_protocol,
        proxy_protocol_from: args.proxy_protocol_from.clone(),
        forwarded_from: args.forwarded_from.clone(),
        dead_peer_timeout: args.dead_peer_timeout,
        shared_pool_dir: args.shared_pool_dir.clone(),
        directory_file: args.directory_file.clone(),
        suspended_file: args.suspended_file.clone(),
        revoked_file: args.revoked_file.clone(),
        events_file: args.events_file.clone(),
        events_keep: args.events_keep,
        names: args.names.clone(),
        dns: args.dns.clone(),
        screenshare: args.screenshare.clone(),
        file_drop: args.file_drop.clone(),
        direct_paths: args.direct_paths.clone(),
        browser_proxy: None,
        mgmt: args.mgmt.clone(),
    }
}

async fn run_server(args: ServerSettings) -> Result<(), CliError> {
    let id = IdentityKeyPair::from_key_bytes(&read_secret_file(&args.identity)?)?;
    let kem = KemKeyPair::from_seed_json(&read_secret_file(&args.kem)?)?;
    let cert_pem = fs::read(&args.tls_cert)
        .map_err(|e| format!("cannot read {}: {e}", args.tls_cert.display()))?;
    let key_pem = read_secret_file(&args.tls_key)?;

    if args.allow_any {
        eprintln!(
            "warning: --allow-any lets any ML-DSA identity connect and use gateway egress; \
             use only for development"
        );
    }
    let live_peers = (!args.allow_any).then(|| {
        let set: HashSet<PeerId> = args.allow_peers.iter().copied().collect();
        Arc::new(std::sync::RwLock::new(set))
    });
    let allowlist = live_peers.as_ref().map_or(PeerAllowlist::AllowAny, |set| {
        PeerAllowlist::Dynamic(Arc::clone(set))
    });
    let join = open_join(
        args.join_dir.as_deref(),
        live_peers.as_ref(),
        args.join_approval,
    )?;

    let acl = build_destination_acl(args.deny_cidrs.clone(), args.allow_cidrs.clone());
    let pushed_routes = if args.push_routes.is_empty() {
        std::iter::once(args.subnet)
            .chain(args.ipv6_subnet)
            .collect()
    } else {
        args.push_routes.clone()
    };
    let _ = IpPool::new_v4(args.subnet);
    let mut gw_cfg = build_gateway_config(&args, join, acl, pushed_routes);
    gw_cfg.browser_proxy = args
        .browser_proxy
        .enabled
        .then(|| args.browser_proxy.tokens.proxy_config());

    let gateway = Arc::new(Gateway::try_with_config(id, kem, allowlist, gw_cfg)?);
    if let Some(ref ifname) = args.tun_ifname {
        #[cfg(target_os = "linux")]
        attach_gateway_tun(&gateway, ifname, args.subnet, args.mtu, &args.peer_routes).await?;
        #[cfg(not(target_os = "linux"))]
        {
            let _ = ifname;
            return Err("--tun-ifname is only supported on Linux".into());
        }
    }
    start_metrics(&gateway, args.metrics_listen).await?;
    spawn_server_reloaders(
        &gateway,
        ServerReloadConfig {
            allow_any: args.allow_any,
            allow_peers_file: args.allow_peers_file,
            join_dir: args.join_dir.as_deref(),
            static_allow_peers: args.static_allow_peers,
            peer_labels: args.peer_labels,
            peer_owners: args.peer_owners,
            tun_ifname: args.tun_ifname,
            tls_cert: args.tls_cert.clone(),
            tls_key: args.tls_key.clone(),
            browser_tokens_file: args.browser_proxy.tokens_file,
            static_browser_tokens: args.browser_proxy.static_tokens,
        },
    );
    println!(
        "PQPN gateway PeerId: {} (subnet {})",
        gateway.peer_id(),
        args.subnet
    );
    if let Some(path) = args.listen.strip_prefix("unix:") {
        gateway.serve_unix(path).await?;
    } else {
        gateway
            .serve_https(&args.listen, &cert_pem, &key_pem)
            .await?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn tun_route(net: &IpNet) -> (IpAddr, u8) {
    (net.network(), net.prefix_len())
}

#[cfg(target_os = "linux")]
async fn attach_gateway_tun(
    gateway: &Gateway,
    ifname: &str,
    subnet: IpNet,
    mtu: u16,
    peer_routes: &HashMap<PeerId, Vec<IpNet>>,
) -> Result<(), CliError> {
    let IpNet::V4 { prefix_len, .. } = subnet else {
        return Err("--tun-ifname requires an IPv4 subnet".into());
    };
    let queues = std::thread::available_parallelism().map_or(1, |n| n.get().min(8));
    let (fds, actual_name) = pqpn_tun::open_tun_queues(ifname, queues)
        .map_err(|e| format!("cannot open gateway TUN `{ifname}`: {e}"))?;
    let gw_ip = gateway.router().gateway_ip();
    let mut addrs = vec![(IpAddr::V4(gw_ip), prefix_len)];
    let mut tun_routes: Vec<_> = peer_routes.values().flatten().map(tun_route).collect();
    if let Some(prefix) = gateway.router().ipv6_prefix()
        && let Some(gw6) = gateway.router().v6_of(gw_ip)
    {
        addrs.push((IpAddr::V6(gw6), prefix.prefix_len()));
    }
    tun_routes.sort_unstable();
    tun_routes.dedup();
    pqpn_tun::configure_tun(&actual_name, &addrs, mtu, &tun_routes)
        .map_err(|e| format!("cannot configure gateway TUN `{actual_name}`: {e}"))?;
    let mut devices = Vec::with_capacity(fds.len());
    for fd in fds {
        devices.push(pqpn_tun::TunDevice::new(fd)?);
    }
    let q_count = devices.len();
    gateway.attach_egress_devices(devices).await;
    println!(
        "Gateway L3 egress TUN ready: {actual_name} = {gw_ip}/{prefix_len} (MTU {mtu}, {q_count} queue(s))"
    );
    Ok(())
}

struct ServerReloadConfig<'a> {
    allow_any: bool,
    allow_peers_file: Option<PathBuf>,
    join_dir: Option<&'a Path>,
    static_allow_peers: Vec<PeerId>,
    peer_labels: HashMap<PeerId, String>,
    peer_owners: HashMap<PeerId, String>,
    tun_ifname: Option<String>,
    tls_cert: PathBuf,
    tls_key: PathBuf,
    browser_tokens_file: Option<PathBuf>,
    static_browser_tokens: BrowserTokens,
}

fn spawn_server_reloaders(gateway: &Arc<Gateway>, cfg: ServerReloadConfig<'_>) {
    gateway.reload_peer_labels(cfg.peer_labels);
    gateway.reload_peer_owners(cfg.peer_owners);
    let peers_files: Vec<PathBuf> = cfg
        .allow_peers_file
        .into_iter()
        .chain(cfg.join_dir.map(join::peers_file))
        .collect();
    if !cfg.allow_any && !peers_files.is_empty() {
        spawn_peers_reloader(
            Arc::clone(gateway),
            peers_files,
            cfg.static_allow_peers,
            cfg.tun_ifname.as_deref(),
        );
    }
    if let Some(tokens_file) = cfg.browser_tokens_file {
        spawn_browser_tokens_reloader(Arc::clone(gateway), tokens_file, cfg.static_browser_tokens);
    }
    spawn_tls_cert_reloader(Arc::clone(gateway), cfg.tls_cert, cfg.tls_key);
}

/// Reload `allow_peers_file` into the running gateway on `SIGHUP` (e.g.
/// `systemctl reload pqpn-server.service`) or whenever the file's mtime changes.
fn spawn_peers_reloader(
    gateway: Arc<Gateway>,
    peers_files: Vec<PathBuf>,
    static_peers: Vec<PeerId>,
    tun_ifname: Option<&str>,
) {
    #[cfg(target_os = "linux")]
    let tun_ifname = tun_ifname.map(ToOwned::to_owned);
    #[cfg(not(target_os = "linux"))]
    let _ = tun_ifname;
    tokio::spawn(async move {
        let newest = || {
            peers_files
                .iter()
                .filter_map(|f| fs::metadata(f).and_then(|m| m.modified()).ok())
                .max()
        };
        let mut last_mtime = newest();
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        interval.tick().await;
        #[cfg(unix)]
        let mut sighup =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();

        loop {
            let forced = {
                #[cfg(unix)]
                {
                    if let Some(sig) = sighup.as_mut() {
                        tokio::select! {
                            _ = sig.recv() => true,
                            _ = interval.tick() => false,
                        }
                    } else {
                        interval.tick().await;
                        false
                    }
                }
                #[cfg(not(unix))]
                {
                    interval.tick().await;
                    false
                }
            };
            let current_mtime = newest();
            if !forced && current_mtime == last_mtime {
                continue;
            }
            last_mtime = current_mtime;
            let entries = peers_files.iter().try_fold(Vec::new(), |mut all, f| {
                all.extend(config::read_peers_file_entries(f)?);
                Ok::<_, CliError>(all)
            });
            match entries {
                Ok(entries) => {
                    let mut peers: HashSet<PeerId> = static_peers.iter().copied().collect();
                    let mut principals = HashMap::new();
                    let mut routes = HashMap::new();
                    let mut labels = HashMap::new();
                    let policies = config::merge_policies(&entries);
                    for e in entries {
                        peers.insert(e.peer_id);
                        if let Some(label) = e.label {
                            labels.entry(e.peer_id).or_insert(label);
                        }
                        if let Some(p) = e.principal {
                            principals.insert(e.peer_id, p);
                        }
                        if !e.routes.is_empty() {
                            routes.insert(e.peer_id, e.routes);
                        }
                    }
                    let count = peers.len();
                    let bound = principals.len();
                    let subnet_peers = routes.len();
                    gateway.reload_peers(peers, principals);
                    gateway.reload_peer_labels(labels);
                    #[cfg(target_os = "linux")]
                    if let Some(ifname) = &tun_ifname {
                        let nets: Vec<_> = routes.values().flatten().map(tun_route).collect();
                        if let Err(err) = pqpn_tun::add_routes(ifname, &nets) {
                            tracing::warn!(%ifname, error = %err, "cannot install reloaded routes");
                        }
                    }
                    gateway.reload_peer_routes(routes);
                    gateway.reload_peer_policies(policies);
                    tracing::info!(
                        files = peers_files.len(),
                        peers = count,
                        bound_principals = bound,
                        routed_peers = subnet_peers,
                        "reloaded authorized peers"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "failed to reload authorized peers; keeping previous list"
                    );
                }
            }
        }
    });
}

/// Reload `browser_proxy_tokens_file` into the running gateway on `SIGHUP` or
/// whenever the file's mtime changes.
fn spawn_tls_cert_reloader(gateway: Arc<Gateway>, tls_cert: PathBuf, tls_key: PathBuf) {
    tokio::spawn(async move {
        let mtimes = |c: &Path, k: &Path| {
            (
                fs::metadata(c).and_then(|m| m.modified()).ok(),
                fs::metadata(k).and_then(|m| m.modified()).ok(),
            )
        };
        let mut last = mtimes(&tls_cert, &tls_key);
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        interval.tick().await;
        #[cfg(unix)]
        let mut sighup =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();

        loop {
            let forced = {
                #[cfg(unix)]
                {
                    if let Some(sig) = sighup.as_mut() {
                        tokio::select! {
                            _ = sig.recv() => true,
                            _ = interval.tick() => false,
                        }
                    } else {
                        interval.tick().await;
                        false
                    }
                }
                #[cfg(not(unix))]
                {
                    interval.tick().await;
                    false
                }
            };
            let cur = mtimes(&tls_cert, &tls_key);
            if !forced && cur == last {
                continue;
            }
            last = cur;
            match (fs::read(&tls_cert), fs::read(&tls_key)) {
                (Ok(cert_pem), Ok(key_pem)) => match gateway.reload_tls_cert(&cert_pem, &key_pem) {
                    Ok(()) => tracing::info!("reloaded gateway TLS certificate"),
                    Err(err) => tracing::warn!(error = %err, "cannot reload TLS certificate"),
                },
                (Err(err), _) | (_, Err(err)) => {
                    tracing::warn!(error = %err, "cannot read TLS certificate/key for reload");
                }
            }
        }
    });
}

fn spawn_browser_tokens_reloader(
    gateway: Arc<Gateway>,
    tokens_file: PathBuf,
    static_tokens: BrowserTokens,
) {
    tokio::spawn(async move {
        let mut last_mtime = fs::metadata(&tokens_file).and_then(|m| m.modified()).ok();
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        interval.tick().await;
        #[cfg(unix)]
        let mut sighup =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();

        loop {
            let forced = {
                #[cfg(unix)]
                {
                    if let Some(sig) = sighup.as_mut() {
                        tokio::select! {
                            _ = sig.recv() => true,
                            _ = interval.tick() => false,
                        }
                    } else {
                        interval.tick().await;
                        false
                    }
                }
                #[cfg(not(unix))]
                {
                    interval.tick().await;
                    false
                }
            };
            let current_mtime = fs::metadata(&tokens_file).and_then(|m| m.modified()).ok();
            if !forced && current_mtime == last_mtime {
                continue;
            }
            last_mtime = current_mtime;
            match read_browser_proxy_tokens_file(&tokens_file) {
                Ok(file_tokens) => {
                    let mut all = static_tokens.clone();
                    all.extend(file_tokens);
                    let count = all.digests.len();
                    gateway.reload_browser_proxy_tokens(all.digests, all.groups);
                    tracing::info!(
                        file = %tokens_file.display(),
                        tokens = count,
                        "reloaded browser proxy tokens"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "failed to reload browser proxy tokens; keeping previous list"
                    );
                }
            }
        }
    });
}

/// An authenticated tunnel plus the configuration pushed by the gateway.
struct Established {
    mux: pqpn_transport::TunnelMux,
    route: pqpn_proto::RouteConfig,
    /// What the client authenticated with, for direct paths.
    #[cfg(target_os = "linux")]
    identity: Arc<IdentityKeyPair>,
}

/// Resolves the client identity (kuipa enrollment/unlock, key file, or an
/// ephemeral key) on the primary gateway connection.
struct CliIdentity<'a> {
    args: &'a ConnectSettings,
    suite: CipherSuite,
}

impl pqpn_client::IdentitySource for CliIdentity<'_> {
    async fn identity(
        &self,
        h2: &pqpn_transport::H2Connection,
    ) -> Result<IdentityKeyPair, pqpn_client::BoxError> {
        if let Some(enroll) = &self.args.kuipa_enroll {
            kuipa_shim::enroll_via_gateway(h2, enroll).await?;
        }
        Ok(match &self.args.identity {
            Some(path) if kuipa_shim::is_sealed_identity(path) => {
                kuipa_shim::unlock_sealed_identity(h2, path, &self.args.kuipa).await?
            }
            Some(path) => IdentityKeyPair::from_key_bytes(&read_secret_file(path)?)?,
            None => IdentityKeyPair::generate(self.suite.sig())?,
        })
    }
}

/// Why [`open_session`] failed, for a caller that may try again.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectFailure {
    /// The gateway cannot be reached now.
    Unreachable,
    /// The gateway does not admit this client.
    Refused,
    /// Trying again cannot help, or needs the user.
    Final,
}

/// An error of [`open_session`], with hints for the user.
#[derive(Debug)]
struct ConnectError {
    message: String,
    #[cfg(target_os = "linux")]
    failure: ConnectFailure,
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ConnectError {}

const WRONG_GATEWAY: &str = "gateway identity does not match";

/// Whether the (lowercase) message of a failed connection says that the
/// gateway does not admit this client.
fn says_refused(lower: &str) -> bool {
    [
        "403",
        "forbidden",
        "unauthorized",
        "not authorized",
        "rejected",
        // How the gateway drops a client it does not admit: a bare HTTP/2 stream cancel.
        "stream no longer needed",
    ]
    .iter()
    .any(|s| lower.contains(s))
}

#[cfg(target_os = "linux")]
fn connect_failure(err: &pqpn_client::Error) -> ConnectFailure {
    let pqpn_client::Error::Transport(err) = err else {
        return ConnectFailure::Final;
    };
    let lower = err.to_string().to_ascii_lowercase();
    if lower.contains(WRONG_GATEWAY) {
        ConnectFailure::Final
    } else if says_refused(&lower) {
        ConnectFailure::Refused
    } else {
        ConnectFailure::Unreachable
    }
}

/// Connect, authenticate, receive the gateway's configuration and attach
/// `shards - 1` extra data connections. Shared by the CLI and the
/// `NetworkManager` service; the session logic lives in `pqpn-client`.
async fn open_session(
    args: &ConnectSettings,
    shards: u8,
    socket_hook: Option<pqpn_transport::SocketHook>,
) -> Result<Established, CliError> {
    let suite: CipherSuite = args.suite.into();
    let params = pqpn_client::SessionParams {
        gateways: std::iter::once((args.server.clone(), args.sni.clone()))
            .chain(args.fallbacks.iter().cloned())
            .collect(),
        server_peer_id: args.server_peer_id,
        suite,
        ca_pem: args.ca_cert.as_ref().map(fs::read).transpose()?,
        client_cert_chain: match &args.client_cert {
            Some(path) => {
                let pem =
                    fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
                pem_certs_to_der(&pem)?
            }
            None => Vec::new(),
        },
        shards,
        socket_hook,
        liveness: pqpn_transport::Liveness::DEFAULT,
        allow_default_route: args.allow_default_route,
    };
    let est = pqpn_client::open_session(&params, &CliIdentity { args, suite })
        .await
        .map_err(|e| ConnectError {
            message: annotate_connect_error(&e, args).to_string(),
            #[cfg(target_os = "linux")]
            failure: connect_failure(&e),
        })?
        .into_state();
    println!(
        "Connected to PQPN gateway {} (session {}, suite {suite})",
        est.peer_id, est.session_id
    );
    if args.allow_default_route.is_none() && pqpn_client::has_default_route(&est.route.routes) {
        eprintln!(
            "warning: this gateway routes all traffic through itself and the profile records no \
             approval; set `allow_default_route = true` (or `false` to refuse it) in the profile"
        );
    }
    if let Some(ip) = est.route.assigned_ipv4 {
        println!("Assigned virtual IP: {ip} (MTU {})", est.route.mtu);
    }
    if let Some(ip) = est.route.assigned_ipv6 {
        println!("Assigned virtual IPv6: {ip}");
    }
    if shards > 1 {
        println!(
            "Using {} parallel tunnel connections",
            est.mux.shard_count()
        );
    }
    Ok(Established {
        mux: est.mux,
        route: est.route,
        #[cfg(target_os = "linux")]
        identity: est.identity,
    })
}

fn annotate_connect_error(err: &dyn std::fmt::Display, args: &ConnectSettings) -> CliError {
    let client_peer_id = args
        .identity
        .as_deref()
        .and_then(|p| fs::read(p).ok())
        .and_then(|b| IdentityKeyPair::from_key_bytes(&b).ok())
        .map(|id| id.peer_id());
    annotate_connect_error_msg(&err.to_string(), client_peer_id, args.ca_cert.is_some()).into()
}

fn annotate_connect_error_msg(
    msg: &str,
    client_peer_id: Option<PeerId>,
    has_ca_cert: bool,
) -> String {
    let lower = msg.to_ascii_lowercase();
    if !has_ca_cert
        && (lower.contains("unknownissuer")
            || lower.contains("badcertificate")
            || lower.contains("self-signed")
            || lower.contains("certificate"))
    {
        return format!(
            "{msg}\nhint: gateway TLS certificate is not trusted by the system CA store; \
             pass `--ca-cert <gateway-cert.pem>` or join via a `pqpn://` invite"
        );
    }
    if lower.contains(WRONG_GATEWAY) {
        return format!(
            "{msg}\nhint: this may not be your gateway; do not continue until its administrator \
             confirms the new peer ID. Then join again with a new invite, or update \
             `server_peer_id` in the profile"
        );
    }
    if says_refused(&lower) {
        if let Some(pid) = client_peer_id {
            return format!(
                "{msg}\nhint: authorize this client on the gateway (fingerprint {}):\n  \
                 pqpn authorize {pid} --name <device-name>",
                pid.short_fingerprint()
            );
        }
        return format!(
            "{msg}\nhint: this client is not authorized on the gateway; run \
             `pqpn authorize <CLIENT_PEER_ID> --name <device-name>` on the gateway"
        );
    }
    msg.to_owned()
}

fn publish_status(
    args: &ConnectSettings,
    mux: &pqpn_transport::TunnelMux,
    route: &pqpn_proto::RouteConfig,
    routes: &[IpNet],
    ifname: &str,
    dns_servers: Option<Vec<String>>,
    last_reconnect: Option<status::ReconnectInfo>,
) -> Option<status::StatusFileGuard> {
    let suite: CipherSuite = args.suite.into();
    let mode_name = match args.mode {
        DataplaneMode::Proxy => "proxy",
        DataplaneMode::Netns => "netns",
        DataplaneMode::Tun => "tun",
    };
    let (tx_bytes, rx_bytes, latency_ms) = mux.telemetry();
    let snapshot = status::ClientStatus {
        pid: std::process::id(),
        server: args.server.clone(),
        gateway_peer_id: mux.peer_id().to_string(),
        gateway_fingerprint: mux.peer_id().short_fingerprint(),
        session_id: mux.session_id().to_string(),
        suite: suite.to_string(),
        mode: mode_name.to_owned(),
        ifname: ifname.to_owned(),
        assigned_ipv4: route.assigned_ipv4.map(|ip| ip.to_string()),
        assigned_ipv6: route.assigned_ipv6.map(|ip| ip.to_string()),
        mtu: route.mtu,
        shards: u8::try_from(mux.shard_count()).unwrap_or(u8::MAX),
        exit_node: args.exit_node,
        started_at_unix: status::now_unix(),
        routes: routes.iter().map(ToString::to_string).collect(),
        gateway_routes: Some(route.routes.iter().map(ToString::to_string).collect()),
        local_routes: Some(args.routes.iter().map(ToString::to_string).collect()),
        exclude_routes: Some(
            args.exclude_routes
                .iter()
                .map(ToString::to_string)
                .collect(),
        ),
        dns_servers,
        gateway_dns: Some(route.dns_servers.iter().map(ToString::to_string).collect()),
        dns_domains: Some(route.dns_domains.clone()),
        latency_ms,
        tx_bytes: Some(tx_bytes),
        rx_bytes: Some(rx_bytes),
        last_reconnect,
        shares: status::current_shares(&mux.shares()),
        profile: args.profile.clone(),
    };
    let mut guard = status::StatusFileGuard::write(&snapshot)?;
    guard.update_from(snapshot, mux.clone());
    Some(guard)
}

async fn run_connect(args: ConnectSettings) -> Result<(), CliError> {
    if let Ok(addr) = args.proxy_listen.parse::<std::net::SocketAddr>()
        && !addr.ip().is_loopback()
    {
        eprintln!(
            "warning: --proxy-listen {addr} is not loopback; the local proxy has no \
             authentication and exposes your tunnel to the network"
        );
    }

    #[cfg(target_os = "linux")]
    if let Some(address) = args.on_demand {
        return run_on_demand(&args, address).await;
    }
    #[cfg(not(target_os = "linux"))]
    if args.on_demand.is_some()
        || args.fail_closed
        || args.allow_conflicts
        || !args.command.is_empty()
    {
        return Err(
            "--on-demand, --fail-closed, --allow-conflicts, and namespace command execution are only supported on Linux"
                .into(),
        );
    }
    let shards = if args.mode == DataplaneMode::Proxy {
        1
    } else {
        args.shards
    };
    let est = open_session(&args, shards, None).await?;
    let mut pushed = est.route.routes.clone();
    pushed.extend(&args.routes);
    if args.exit_node && args.mode != DataplaneMode::Tun {
        pushed.push(IpNet::V4 {
            network: std::net::Ipv4Addr::UNSPECIFIED,
            prefix_len: 0,
        });
    }
    let status_guard = if args.mode == DataplaneMode::Netns {
        None
    } else {
        // `pqpn connect --tun` applies no DNS settings, so no resolver is "effective" for it.
        let dns = None;
        publish_status(
            &args,
            &est.mux,
            &est.route,
            &pushed,
            &args.ifname,
            dns,
            None,
        )
    };
    #[cfg(target_os = "linux")]
    let identity = est.identity;
    let (mux, route) = (est.mux, est.route);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (&route, args.direct_listen_port);
        if args.direct_scope.is_some() {
            eprintln!(
                "warning: direct_paths is only supported on Linux L3 TUN/netns sessions; ignoring"
            );
        }
        if args.mode != DataplaneMode::Proxy {
            return Err("--netns and --tun are only supported on Linux".into());
        }
    }
    #[cfg(target_os = "linux")]
    match args.mode {
        DataplaneMode::Netns => {
            let direct = start_direct_overlay(&mux, identity, &args).await?;
            let code = run_netns(mux, &route, &pushed, &args, direct).await?;
            drop(status_guard);
            std::process::exit(code);
        }
        DataplaneMode::Tun => {
            // Before any route changes: the addresses to advertise are those
            // used without the tunnel, and a failure leaves the host as it was.
            let direct = start_direct_overlay(&mux, identity, &args).await?;
            let code = run_host_tun(mux, &route, &pushed, &args, direct).await?;
            drop(status_guard);
            std::process::exit(code);
        }
        DataplaneMode::Proxy => {}
    }
    let policy = if pushed.is_empty() && args.exclude_routes.is_empty() {
        SplitTunnelPolicy::tunnel_all()
    } else {
        SplitTunnelPolicy::from_routes(&pushed, &args.exclude_routes)
    };

    let proxy = ProxyServer::bind_with_policy(&args.proxy_listen, mux, policy).await?;
    println!(
        "Unprivileged SOCKS5 / HTTP CONNECT proxy ready on {}",
        proxy.local_addr()?
    );
    proxy.serve().await?;
    drop(status_guard);
    Ok(())
}

/// A packet device with `queued` packets put back at the front, so packets
/// read before the tunnel was open (or lost with the previous one) are
/// delivered rather than dropped.
#[cfg(target_os = "linux")]
struct Replay<D> {
    inner: Arc<D>,
    queued: std::sync::Mutex<std::collections::VecDeque<Vec<u8>>>,
}

#[cfg(target_os = "linux")]
impl<D> Replay<D> {
    fn new(inner: Arc<D>, queued: Vec<Vec<u8>>) -> Self {
        Self {
            inner,
            queued: std::sync::Mutex::new(queued.into()),
        }
    }

    fn take_queued(&self, buf: &mut [u8]) -> Option<usize> {
        let p = self
            .queued
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front()?;
        buf[..p.len()].copy_from_slice(&p);
        Some(p.len())
    }
}

#[cfg(target_os = "linux")]
impl<D: pqpn_transport::PacketDevice> pqpn_transport::PacketDevice for Replay<D> {
    async fn read_packet(&self, buf: &mut [u8]) -> pqpn_transport::Result<usize> {
        match self.take_queued(buf) {
            Some(n) => Ok(n),
            None => self.inner.read_packet(buf).await,
        }
    }

    fn try_read_packet(&self, buf: &mut [u8]) -> Option<pqpn_transport::Result<usize>> {
        self.take_queued(buf)
            .map(Ok)
            .or_else(|| self.inner.try_read_packet(buf))
    }

    async fn write_packet(&self, packet: &[u8]) -> pqpn_transport::Result<()> {
        self.inner.write_packet(packet).await
    }
}

/// Check the gateway honored the pinned address, then configure the TUN with
/// its pushed routes. Returns the pushed routes plus the configured ones.
#[cfg(target_os = "linux")]
fn apply_route(
    args: &ConnectSettings,
    name: &str,
    address: std::net::Ipv4Addr,
    addrs: &mut Vec<(IpAddr, u8)>,
    route: &pqpn_proto::RouteConfig,
) -> Result<Vec<IpNet>, CliError> {
    if route.assigned_ipv4 != Some(address) {
        return Err(format!(
            "the gateway assigned {:?}, not {address}; pin it with `ip={address}` in authorized_peers",
            route.assigned_ipv4
        )
        .into());
    }
    addrs.truncate(1);
    addrs.extend(route.assigned_ipv6.map(|a| (IpAddr::V6(a), 128)));
    let mut pushed = route.routes.clone();
    pushed.extend(&args.routes);
    let routes = tunnel_routes(&pushed, route.assigned_ipv6.is_some());
    pqpn_tun::configure_tun(name, addrs, route.mtu, &routes)
        .map_err(|e| format!("cannot update TUN `{name}`: {e}"))?;
    Ok(pushed)
}

/// `--tun --on-demand`: bring the interface up with the configured address
/// and routes, wait for the first IPv4 packet, then open the tunnel and carry
/// that packet through it. When the tunnel drops, go back to waiting.
#[cfg(target_os = "linux")]
async fn run_on_demand(
    args: &ConnectSettings,
    address: std::net::Ipv4Addr,
) -> Result<(), CliError> {
    use pqpn_transport::PacketDevice;

    let (fd, name) = pqpn_tun::open_tun(&args.ifname)
        .map_err(|e| format!("cannot open TUN `{}`: {e}", args.ifname))?;
    let mut addrs = vec![(IpAddr::V4(address), 32)];
    let boot = tunnel_routes(&args.routes, false);
    pqpn_tun::configure_tun(&name, &addrs, pqpn_proto::DEFAULT_MTU, &boot)
        .map_err(|e| format!("cannot configure TUN `{name}`: {e}"))?;
    let device = Arc::new(pqpn_tun::TunDevice::new(fd)?);
    println!(
        "On-demand TUN ready: {name} = {address}/32, {} route(s); the tunnel opens on the first packet",
        boot.len()
    );
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut buf = vec![0u8; 65_536];
    // Packets that must go out first on the next tunnel.
    let mut backlog: Vec<Vec<u8>> = Vec::new();
    let mut reconnect = status::ReconnectTracker::default();
    let idle = status::IdleFile::new(args.profile.clone());
    loop {
        idle.publish(&args.server, &name, status::IdleState::Waiting, &reconnect);
        // Only IPv4 triggers: a fresh interface also emits IPv6 chatter.
        while backlog.is_empty() {
            tokio::select! {
                n = device.read_packet(&mut buf) => {
                    let n = n?;
                    if n > 0 && buf[0] >> 4 == 4 {
                        backlog.push(buf[..n].to_vec());
                    }
                }
                _ = tokio::signal::ctrl_c() => return Ok(()),
                _ = sigterm.recv() => return Ok(()),
            }
        }
        println!("First packet seen; opening the tunnel");
        idle.publish(
            &args.server,
            &name,
            status::IdleState::Connecting,
            &reconnect,
        );
        let established = tokio::select! {
            r = open_session(args, args.shards, None) => r,
            _ = tokio::signal::ctrl_c() => return Ok(()),
            _ = sigterm.recv() => return Ok(()),
        };
        let Established { mux, route, .. } = match established {
            Ok(e) => e,
            Err(err) => {
                let failed_at = status::now_unix();
                eprintln!(
                    "on-demand connect failed at Unix time {failed_at}: {err}; retrying on the next packet"
                );
                reconnect.attempt_failed(failed_at);
                backlog.clear();
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                continue;
            }
        };
        idle.clear();
        let connected_at = status::now_unix();
        let pushed = apply_route(args, &name, address, &mut addrs, &route)?;
        let mut bridge = mux
            .bridge_packet_device(Arc::new(Replay::new(
                Arc::clone(&device),
                std::mem::take(&mut backlog),
            )))
            .await?;
        let _status_guard = publish_status(
            args,
            &mux,
            &route,
            &pushed,
            &name,
            None,
            reconnect.connected(connected_at),
        );
        println!("Tunnel open (MTU {})", route.mtu);
        tokio::select! {
            unsent = &mut bridge => {
                backlog = unsent.unwrap_or_default();
                let (reason, time) = mux.termination()
                    .unwrap_or(("packet_bridge_ended", status::now_unix()));
                let reason = status::ReconnectReason::from_observation(reason);
                reconnect.disconnected(reason, time);
                eprintln!("packet bridge ended ({reason:?}) at Unix time {time}; waiting for the next packet");
            }
            _ = tokio::signal::ctrl_c() => return Ok(()),
            _ = sigterm.recv() => return Ok(()),
        }
    }
}

/// A running [`pqpn_transport::DirectOverlay`] and the packets it receives.
#[cfg(target_os = "linux")]
type DirectPaths = (
    Arc<pqpn_transport::DirectOverlay>,
    tokio::sync::mpsc::Receiver<Vec<u8>>,
);

/// Start a [`pqpn_transport::DirectOverlay`] for `--tun` / `--netns` when
/// `direct_paths` is opted in (`"lan"` or `"any"`). Returns `Ok(None)` when
/// `direct_paths = "off"` (the default).
#[cfg(target_os = "linux")]
async fn start_direct_overlay(
    mux: &pqpn_transport::TunnelMux,
    local_id: Arc<IdentityKeyPair>,
    args: &ConnectSettings,
) -> Result<Option<DirectPaths>, CliError> {
    let Some(scope) = args.direct_scope else {
        return Ok(None);
    };
    let suite: CipherSuite = args.suite.into();
    let local_kem = KemKeyPair::generate(suite.kem())?;
    let (in_tx, in_rx) = tokio::sync::mpsc::channel(256);
    let advertised_ips = discover_direct_ips(&args.server);
    let overlay = pqpn_transport::DirectOverlay::start(
        suite,
        local_id,
        local_kem,
        mux.gateway_public_key().clone(),
        mux.clone(),
        pqpn_transport::DirectOverlayConfig {
            scope,
            listen_addr: direct_listen_addr(args.direct_listen_port),
            advertised_ips,
            connect_timeout: std::time::Duration::from_millis(500),
        },
        in_tx,
    )
    .await?;
    println!(
        "Direct peer paths enabled (scope={scope:?}, listen={})",
        overlay.local_addr()
    );
    Ok(Some((Arc::new(overlay), in_rx)))
}

/// All addresses: `[::]` accepts IPv4 too, unless the host has no IPv6.
#[cfg(target_os = "linux")]
fn direct_listen_addr(port: u16) -> std::net::SocketAddr {
    let v6 = std::net::Ipv6Addr::UNSPECIFIED;
    if std::net::TcpListener::bind((v6, 0)).is_ok() {
        (v6, port).into()
    } else {
        (std::net::Ipv4Addr::UNSPECIFIED, port).into()
    }
}

/// Discover reachable local underlay interface IP addresses without sending any
/// network traffic (using UDP `connect` kernel route lookups).
#[cfg(target_os = "linux")]
fn discover_direct_ips(gateway_target: &str) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    let probes = [gateway_target, "192.0.2.1:80", "[2001:db8::1]:80"];
    for target in probes {
        let bind_addr = if target.starts_with('[') {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        if let Ok(sock) = std::net::UdpSocket::bind(bind_addr)
            && sock.connect(target).is_ok()
            && let Ok(local) = sock.local_addr()
        {
            let ip = local.ip();
            if !ip.is_unspecified() && !ip.is_loopback() && !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
    ips
}

#[cfg(target_os = "linux")]
/// Rootless L3 mode: spawn COMMAND in a private user+net namespace and bridge
/// its TUN device to the tunnel. Returns the command's exit status.
async fn run_netns(
    mux: pqpn_transport::TunnelMux,
    route: &pqpn_proto::RouteConfig,
    routes: &[IpNet],
    args: &ConnectSettings,
    direct: Option<DirectPaths>,
) -> Result<i32, CliError> {
    use std::os::unix::process::ExitStatusExt;

    let addr = route
        .assigned_ipv4
        .ok_or("gateway did not assign an IPv4 address; --netns needs one")?;
    if !args.exclude_routes.is_empty() {
        eprintln!(
            "warning: --exclude-route is ignored with --netns (the namespace has no direct \
             uplink; unmatched destinations are unreachable)"
        );
    }
    let mut addrs = vec![IpAddr::V4(addr)];
    addrs.extend(route.assigned_ipv6.map(IpAddr::V6));
    let tun_routes = tunnel_routes(routes, route.assigned_ipv6.is_some());
    let mut command = args.command.clone();
    if command.is_empty() {
        command.push(std::env::var_os("SHELL").unwrap_or_else(|| "/bin/sh".into()));
    }
    let spec = pqpn_tun::NetnsSpec {
        ifname: args.ifname.clone(),
        addrs,
        mtu: route.mtu,
        routes: tun_routes,
        dns: route.dns_servers.clone(),
        queues: usize::from(args.shards),
    };
    let netns = pqpn_tun::spawn_netns(&spec, &command).await?;
    let dns =
        read_resolver_nameservers(&format!("/proc/{}/root/etc/resolv.conf", netns.child.id()));
    let _status_guard = publish_status(args, &mux, route, routes, &spec.ifname, dns, None);
    println!(
        "Rootless namespace ready: {} = {addr}/32{}, {} route(s) via the tunnel",
        spec.ifname,
        route
            .assigned_ipv6
            .map_or_else(String::new, |a| format!(" + {a}/128")),
        if spec.routes.is_empty() {
            "default".to_owned()
        } else {
            spec.routes.len().to_string()
        }
    );
    let mut child = netns.child;
    let devices: Vec<Arc<pqpn_tun::TunDevice>> = netns
        .devices
        .into_iter()
        .enumerate()
        .map(|(idx, dev)| {
            if let Some(handle) = mux.worker_handle(idx) {
                let fd = dev.into_inner_fd();
                let _guard = handle.enter();
                pqpn_tun::TunDevice::new(fd).map(Arc::new)
            } else {
                Ok(Arc::new(dev))
            }
        })
        .collect::<std::io::Result<Vec<_>>>()?;
    let bridge = mux
        .bridge_packet_devices_with_direct(devices, direct)
        .await?;

    let wait = tokio::task::spawn_blocking(move || {
        let status = child.wait();
        (child, status)
    });
    tokio::pin!(wait);
    tokio::select! {
        res = &mut wait => {
            let (_child, status) = res?;
            let status = status?;
            Ok(status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
        }
        _ = bridge => {
            eprintln!("error: tunnel to the gateway closed; terminating command");
            Ok(1)
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn read_resolver_nameservers(path: &str) -> Option<Vec<String>> {
    fs::read_to_string(path)
        .ok()
        .map(|config| resolver_nameservers(&config))
        .filter(|servers| !servers.is_empty())
}

#[cfg(any(target_os = "linux", test))]
fn resolver_nameservers(config: &str) -> Vec<String> {
    config
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            if words.next()? != "nameserver" {
                return None;
            }
            words
                .next()?
                .parse::<IpAddr>()
                .ok()
                .map(|ip| ip.to_string())
        })
        .collect()
}

/// Routes to install on the client TUN. IPv6 routes are dropped (with a
/// warning) when the gateway assigned no IPv6 address.
#[cfg(target_os = "linux")]
fn tunnel_routes(routes: &[IpNet], have_v6: bool) -> Vec<(IpAddr, u8)> {
    routes
        .iter()
        .filter(|net| {
            let keep = have_v6 || matches!(net, IpNet::V4 { .. });
            if !keep {
                eprintln!(
                    "warning: skipping IPv6 route {net} (the gateway assigned no IPv6 address)"
                );
            }
            keep
        })
        .map(tun_route)
        .collect()
}

#[cfg(target_os = "linux")]
async fn install_exit_node_bypasses(
    args: &ConnectSettings,
) -> Result<Vec<pqpn_tun::BypassRouteGuard>, CliError> {
    if !args.exit_node {
        return Ok(Vec::new());
    }
    let mut guards = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (host_port, _) in std::iter::once((&args.server, &args.sni))
        .chain(args.fallbacks.iter().map(|(s, sni)| (s, sni)))
    {
        if let Ok(addrs) = tokio::net::lookup_host(host_port.as_str()).await {
            for addr in addrs {
                if let IpAddr::V4(v4) = addr.ip()
                    && seen.insert(v4)
                    && let Some(guard) = pqpn_tun::pin_gateway_bypass(v4)?
                {
                    guards.push(guard);
                }
            }
        }
    }
    Ok(guards)
}

#[cfg(target_os = "linux")]
/// Host-wide L3 TUN mode: create `pqpn0` and install gateway routes in the host
/// network namespace (requires root / `CAP_NET_ADMIN`). If `args.command` is
/// given, runs it and exits with its status; otherwise stays up until signaled.
async fn run_host_tun(
    mux: pqpn_transport::TunnelMux,
    route: &pqpn_proto::RouteConfig,
    routes: &[IpNet],
    args: &ConnectSettings,
    direct: Option<DirectPaths>,
) -> Result<i32, CliError> {
    use std::os::unix::process::ExitStatusExt;

    let addr = route
        .assigned_ipv4
        .ok_or("gateway did not assign an IPv4 address; --tun needs one")?;
    if !args.allow_conflicts {
        // This session's own status record is already published, so it is among the active ones.
        let clashes: Vec<String> =
            status::conflicts_involving(&status::active_clients(), Some(std::process::id()))
                .into_iter()
                .filter(|l| l.starts_with("CONFLICT"))
                .collect();
        if !clashes.is_empty() {
            return Err(format!(
                "{}\nRefusing to start a second tunnel that competes for the same traffic; \
                 fix the overlap or pass --allow-conflicts",
                clashes.join("\n")
            )
            .into());
        }
    }
    let mut addrs = vec![(IpAddr::V4(addr), 32)];
    addrs.extend(route.assigned_ipv6.map(|a| (IpAddr::V6(a), 128)));
    let mut v4 = tunnel_routes(routes, route.assigned_ipv6.is_some());
    let bypass_guards = install_exit_node_bypasses(args).await?;
    if args.fail_closed {
        // Installed before the tunnel's own routes (metric 0), which win while it is up.
        pqpn_tun::block_routes(&FAIL_CLOSED_ROUTES)
            .map_err(|e| format!("cannot install fail-closed routes: {e}"))?;
    }
    if args.exit_node {
        v4.push((IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 1));
        v4.push((IpAddr::V4(std::net::Ipv4Addr::new(128, 0, 0, 0)), 1));
    }
    let (fds, actual_name) = pqpn_tun::open_tun_queues(&args.ifname, usize::from(args.shards))
        .map_err(|e| format!("cannot open TUN `{}`: {e}", args.ifname))?;
    pqpn_tun::configure_tun(&actual_name, &addrs, route.mtu, &v4)
        .map_err(|e| format!("cannot configure TUN `{actual_name}`: {e}"))?;
    let devices = fds
        .into_iter()
        .enumerate()
        .map(|(idx, fd)| {
            let _guard = mux.worker_handle(idx).map(tokio::runtime::Handle::enter);
            pqpn_tun::TunDevice::new(fd).map(Arc::new)
        })
        .collect::<std::io::Result<Vec<_>>>()?;
    println!(
        "Host TUN ready: {actual_name} = {addr}/32, {} route(s) via the tunnel (MTU {})",
        v4.len(),
        route.mtu
    );
    let bridge = mux
        .bridge_packet_devices_with_direct(devices, direct)
        .await?;
    // An intentional stop lifts the block; a dropped tunnel keeps it (and the
    // gateway bypass, so the next `pqpn connect` can reach the gateway).
    let finish = |code: i32, intentional: bool| {
        if args.fail_closed && !intentional {
            std::mem::forget(bypass_guards);
            eprintln!(
                "fail-closed: internet traffic stays blocked; run `pqpn connect` again or `pqpn unblock`"
            );
        } else if args.fail_closed {
            let _ = pqpn_tun::unblock_routes(&FAIL_CLOSED_ROUTES);
        }
        code
    };

    if !args.command.is_empty() {
        let mut child = std::process::Command::new(&args.command[0])
            .args(&args.command[1..])
            .spawn()
            .map_err(|e| format!("failed to spawn {}: {e}", args.command[0].display()))?;
        let wait = tokio::task::spawn_blocking(move || child.wait());
        tokio::pin!(wait);
        return tokio::select! {
            res = &mut wait => {
                let status = res??;
                Ok(finish(status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0)), true))
            }
            _ = bridge => {
                eprintln!("error: tunnel to the gateway closed; terminating command");
                Ok(finish(1, false))
            }
        };
    }

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => Ok(finish(0, true)),
        _ = sigterm.recv() => Ok(finish(0, true)),
        _ = bridge => {
            eprintln!("error: tunnel to the gateway closed");
            Ok(finish(1, false))
        }
    }
}

/// IPv4 halves that together cover the internet, as `--exit-node` routes them.
/// Only IPv4 is blocked: the exit node itself does not carry IPv6.
#[cfg(target_os = "linux")]
const FAIL_CLOSED_ROUTES: [(IpAddr, u8); 2] = [
    (IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 1),
    (IpAddr::V4(std::net::Ipv4Addr::new(128, 0, 0, 0)), 1),
];

fn run_peer_id(identity: &Path, short: bool) -> Result<(), CliError> {
    let id = protect::peer_id_of(identity)?;
    if short {
        println!("{}", id.short_fingerprint());
    } else {
        println!("{id}");
    }
    Ok(())
}

fn run_browser_token() -> Result<(), CliError> {
    let secret = pqpn_crypto::kdf::random_secret(32)?;
    let token = hex::encode(secret.as_ref());
    let digest = pqpn_transport::hash_browser_proxy_token(&token)?;
    println!("Token (extension): {token}");
    println!("Digest (server):   sha256:{}", hex::encode(digest));
    Ok(())
}

async fn run(cli: Cli) -> Result<(), CliError> {
    match cli.command {
        Command::Init(InitCommand::Server(args)) => init::init_server(args)?,
        Command::Init(InitCommand::Client(args)) => init::init_client(args)?,
        Command::Setup(args) => init::setup(args)?,
        Command::Authorize(args) => init::authorize(&args)?,
        Command::Access(args) => access::run(&args)?,
        Command::Snippet(args) => snippets::run(&args)?,
        Command::GatewayConfig(args) => gwconfig::run(&args)?,
        Command::Invite(args) => join::invite(&args)?,
        Command::Join(args) => init::join(args).await?,
        Command::Keygen { dir, suite } => {
            init::keygen(&dir, suite.into())?;
        }
        Command::PeerId { identity, short } => run_peer_id(&identity, short)?,
        Command::Protect(args) => protect::run(args).await?,
        Command::BrowserToken => run_browser_token()?,
        Command::Server(args) => {
            let check = args.check;
            let (settings, report) = resolve_server(&args)?;
            if check {
                report.print();
                println!("Configuration OK");
                return Ok(());
            }
            run_server(settings).await?;
        }
        Command::Connect(args) => {
            let check = args.check;
            let (settings, report) = resolve_connect(*args)?;
            if check {
                report.print();
                println!("Configuration OK");
                return Ok(());
            }
            run_connect(settings).await?;
        }
        Command::Run(args) => {
            let (settings, _) = resolve_connect(rootless_args(args.profile, args.command))?;
            run_connect(settings).await?;
        }
        Command::Open(args) => {
            open::guard(&args)?;
            let (settings, _) = resolve_connect(rootless_args(args.profile, args.command))?;
            run_connect(settings).await?;
        }
        Command::Launcher(args) => open::launcher(&args)?,
        Command::Shell { profile } => {
            let (settings, _) = resolve_connect(shell_args(profile))?;
            run_connect(settings).await?;
        }
        Command::Manage(args) => mgmt_cli::run_mgmt(args).await?,
        Command::Whoami(args) => mgmt_cli::run_whoami(args).await?,
        Command::Ping(args) => mgmt_cli::run_ping(args).await?,
        Command::Share(args) => share::run_share(args).await?,
        Command::Screenshare(args) => screenshare_cli::run_screenshare(args).await?,
        Command::Send(args) => file_drop_cli::run_send(args).await?,
        Command::Receive(args) => file_drop_cli::run_receive(args).await?,
        Command::Doctor(args) => doctor::run_doctor(&args).await?,
        Command::Support(args) => support::run_support(&args)?,
        Command::Status(args) => status::run_status(&args)?,
        Command::List => profiles::run_list()?,
        #[cfg(target_os = "linux")]
        Command::Up(arg) if arg.proxy => profiles::start_proxy_session(&arg.profile.profile)?,
        #[cfg(target_os = "linux")]
        Command::Up(arg) => profiles::run_lifecycle(profiles::Op::Up, &arg.profile.profile)?,
        #[cfg(target_os = "linux")]
        Command::Down(arg) => profiles::run_lifecycle(profiles::Op::Down, &arg.profile)?,
        #[cfg(target_os = "linux")]
        Command::Unblock => {
            pqpn_tun::unblock_routes(&FAIL_CLOSED_ROUTES)
                .map_err(|e| format!("cannot remove the fail-closed routes: {e}"))?;
            println!("Fail-closed routes removed");
        }
        #[cfg(target_os = "linux")]
        Command::Switch(arg) if arg.proxy => profiles::switch_proxy_session(&arg.profile.profile)?,
        #[cfg(target_os = "linux")]
        Command::Switch(arg) => {
            profiles::run_lifecycle(profiles::Op::Switch, &arg.profile.profile)?;
        }
        Command::Route(command) => route::run(command).await?,
        #[cfg(target_os = "linux")]
        Command::Nm(cmd) => nm::nm_command(cmd).await?,
        Command::Completions { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "pqpn", &mut std::io::stdout());
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    // In-namespace helper: must run single-threaded, before any runtime exists.
    #[cfg(target_os = "linux")]
    let argv: Vec<OsString> = std::env::args_os().collect();
    #[cfg(target_os = "linux")]
    if argv.get(1).is_some_and(|a| a == pqpn_tun::HELPER_ARG) {
        return match u8::try_from(pqpn_tun::helper_main(&argv[2..])) {
            Ok(code) => ExitCode::from(code),
            Err(_) => ExitCode::FAILURE,
        };
    }
    // When invoked via `/usr/libexec/nm-pqpn-service`, act as the NetworkManager
    // VPN D-Bus service directly.
    #[cfg(target_os = "linux")]
    match argv
        .first()
        .and_then(|a| Path::new(a).file_name())
        .and_then(|n| n.to_str())
    {
        Some("nm-pqpn-service") => return nm::service_main(&argv[1..]),
        Some("nm-pqpn-auth-dialog") => return nm_auth::main(&argv[1..]),
        _ => {}
    }
    match tokio::runtime::Runtime::new() {
        Ok(rt) => rt.block_on(async_main()),
        Err(err) => {
            eprintln!("error: cannot start runtime: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn async_main() -> ExitCode {
    let cli = Cli::parse();
    let default_level = match (cli.quiet, cli.verbose) {
        (true, _) => "warn",
        (_, 0) => "info",
        (_, 1) => "debug",
        _ => "trace",
    };
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level)),
        )
        .init();

    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use pqpn_transport::PacketDevice;

    use super::{BrowserTokens, Replay, resolver_nameservers};

    #[test]
    fn browser_token_entries_may_name_groups() {
        let mut tokens = BrowserTokens::default();
        tokens.add("first-token groups=web,db").unwrap();
        tokens.add("second-token").unwrap();
        let [first, second] = tokens.digests[..] else {
            panic!("two tokens");
        };
        assert_eq!(
            first,
            pqpn_transport::parse_token_or_hash("first-token").unwrap()
        );
        assert_eq!(tokens.groups[&first], ["web", "db"]);
        assert!(!tokens.groups.contains_key(&second));
    }

    #[test]
    fn reads_nameservers_from_namespace_resolver_configuration() {
        let config = "# local resolver\nnameserver 10.1.0.1\nnameserver 2001:db8::1 # gateway\nnameserver invalid\nsearch example.test\n";
        assert_eq!(resolver_nameservers(config), ["10.1.0.1", "2001:db8::1"]);
    }

    struct Fake(Mutex<VecDeque<Vec<u8>>>);

    impl PacketDevice for Fake {
        fn read_packet(
            &self,
            buf: &mut [u8],
        ) -> impl std::future::Future<Output = pqpn_transport::Result<usize>> {
            std::future::ready(self.try_read_packet(buf).expect("queued"))
        }

        fn try_read_packet(&self, buf: &mut [u8]) -> Option<pqpn_transport::Result<usize>> {
            let p = self.0.lock().unwrap().pop_front()?;
            buf[..p.len()].copy_from_slice(&p);
            Some(Ok(p.len()))
        }

        fn write_packet(
            &self,
            _: &[u8],
        ) -> impl std::future::Future<Output = pqpn_transport::Result<()>> {
            std::future::ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn replay_yields_queued_packets_in_order_before_the_device() {
        let dev = Arc::new(Fake(Mutex::new(VecDeque::from([vec![4, 4]]))));
        let replay = Replay::new(dev, vec![vec![1], vec![2, 2]]);
        let mut buf = [0u8; 8];
        assert_eq!(replay.read_packet(&mut buf).await.unwrap(), 1);
        assert_eq!(buf[0], 1);
        let n = replay.try_read_packet(&mut buf).unwrap().unwrap();
        assert_eq!(&buf[..n], &[2, 2]);
        let n = replay.read_packet(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &[4, 4]);
        assert!(replay.try_read_packet(&mut buf).is_none());
    }

    #[test]
    fn annotate_connect_error_adds_tls_and_auth_hints() {
        let tls = crate::annotate_connect_error_msg(
            "invalid peer certificate: UnknownIssuer",
            None,
            false,
        );
        assert!(tls.contains("--ca-cert"), "{tls}");

        let tls_with_ca = crate::annotate_connect_error_msg(
            "invalid peer certificate: UnknownIssuer",
            None,
            true,
        );
        assert!(!tls_with_ca.contains("--ca-cert"), "{tls_with_ca}");

        let pid = pqpn_crypto::PeerId::from_bytes([0x11; 32]);
        let auth = crate::annotate_connect_error_msg(
            "HTTP 403 Forbidden: peer not authorized",
            Some(pid),
            true,
        );
        assert!(auth.contains(&format!("pqpn authorize {pid}")), "{auth}");
        assert!(auth.contains(&pid.short_fingerprint()), "{auth}");

        let wrong_gateway = pqpn_proto::Error::WrongGateway(pid).to_string();
        let wrong = crate::annotate_connect_error_msg(&wrong_gateway, Some(pid), true);
        assert!(wrong.contains("may not be your gateway"), "{wrong}");
        assert!(!wrong.contains("pqpn authorize"), "{wrong}");

        let dropped = crate::annotate_connect_error_msg(
            "http/2 error: stream error received: stream no longer needed",
            Some(pid),
            true,
        );
        assert!(
            dropped.contains(&format!("pqpn authorize {pid}")),
            "{dropped}"
        );
    }

    #[test]
    fn startup_applies_policy_attributes_from_the_join_dir_peers() {
        use clap::Parser;

        let dir = std::env::temp_dir().join(format!("pqpn-startup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (a, b) = ("ab".repeat(32), "cd".repeat(32));
        std::fs::write(
            dir.join("authorized_peers"),
            format!("{a} routes=10.9.0.0/16  # admin\n"),
        )
        .unwrap();
        std::fs::write(
            crate::join::peers_file(&dir),
            format!("{b} principal=bob expires=4102444800  # joined contractor\n"),
        )
        .unwrap();
        let file: crate::config::ServerFile = toml::from_str(&format!(
            "allow_peers_file = \"{}\"\njoin_dir = \"{}\"",
            dir.join("authorized_peers").display(),
            dir.display()
        ))
        .unwrap();
        let cli = crate::Cli::try_parse_from(["pqpn", "server"]).unwrap();
        let crate::Command::Server(args) = cli.command else {
            panic!("expected server");
        };
        let mut report = crate::config::Report::new("test");
        let r = crate::resolve_server_peers(&args, &file, false, &mut report).unwrap();
        let (a, b): (crate::PeerId, crate::PeerId) = (a.parse().unwrap(), b.parse().unwrap());
        assert_eq!(r.allow_peers.len(), 2);
        assert_eq!(r.peer_routes[&a].len(), 1);
        assert_eq!(r.peer_principals[&b], "bob");
        assert_eq!(r.peer_policies[&b].expires_at, Some(4_102_444_800));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rootless_shortcuts_parse_commands_and_force_namespace_mode() {
        use clap::Parser;

        let cli = crate::Cli::try_parse_from(["pqpn", "run", "work", "--", "curl", "--help", "-v"])
            .unwrap();
        let crate::Command::Run(args) = cli.command else {
            panic!("expected run");
        };
        let args = crate::rootless_args(args.profile, args.command);
        assert_eq!(args.profile.as_deref(), Some("work"));
        assert_eq!(args.command, ["curl", "--help", "-v"]);
        let file: crate::config::ClientFile =
            toml::from_str("tun = true\non_demand = true").unwrap();
        let mut report = crate::config::Report::new("test");
        let mode = crate::resolve_client_mode(&args, &file, &mut report).unwrap();
        assert_eq!(mode.dataplane, crate::DataplaneMode::Netns);

        assert!(crate::Cli::try_parse_from(["pqpn", "run", "work"]).is_err());
        assert!(crate::Cli::try_parse_from(["pqpn", "run", "work", "curl"]).is_err());
        assert!(crate::Cli::try_parse_from(["pqpn", "run", "--", "curl"]).is_err());
        let cli = crate::Cli::try_parse_from(["pqpn", "shell", "work"]).unwrap();
        assert!(matches!(cli.command, crate::Command::Shell { profile } if profile == "work"));
        assert!(crate::Cli::try_parse_from(["pqpn", "shell"]).is_err());
    }

    #[test]
    fn rootless_shortcuts_override_profile_command_and_on_demand() {
        let path =
            std::env::temp_dir().join(format!("pqpn-rootless-profile-{}.toml", std::process::id()));
        std::fs::write(
            &path,
            format!(
                "server = \"localhost:8444\"\nserver_peer_id = \"{}\"\nidentity = {:?}\ntun = true\non_demand = true\ncommand = [\"wrong\"]\n",
                "00".repeat(32),
                path.to_str().unwrap()
            ),
        )
        .unwrap();
        let profile = path.to_str().unwrap().to_owned();
        let command = vec!["printf".into(), "--help".into()];
        let (run, _) =
            crate::resolve_connect(crate::rootless_args(profile.clone(), command.clone())).unwrap();
        let (shell, _) = crate::resolve_connect(crate::shell_args(profile)).unwrap();
        std::fs::remove_file(path).unwrap();

        assert_eq!(run.mode, crate::DataplaneMode::Netns);
        assert!(run.on_demand.is_none());
        assert_eq!(run.command, command);
        assert_eq!(shell.mode, crate::DataplaneMode::Netns);
        assert!(shell.on_demand.is_none());
        assert_eq!(
            shell.command,
            vec![std::env::var_os("SHELL").unwrap_or_else(|| "/bin/sh".into())]
        );
    }

    #[test]
    fn cli_parses_connect_exit_node() {
        use clap::Parser;
        let cli = crate::Cli::try_parse_from(["pqpn", "connect", "--tun", "--exit-node"]).unwrap();
        let crate::Command::Connect(c) = cli.command else {
            panic!("expected connect");
        };
        assert!(c.exit_node);
        assert!(c.mode.tun);
    }

    #[test]
    fn proxy_protocol_from_merges_flag_and_file_and_implies_proxy_protocol() {
        use clap::Parser;
        let cli = crate::Cli::try_parse_from([
            "pqpn",
            "server",
            "--proxy-protocol-from",
            "10.0.0.0/24",
            "--proxy-protocol-from",
            "192.0.2.1/32",
        ])
        .unwrap();
        let crate::Command::Server(a) = cli.command else {
            panic!("expected server");
        };
        let file: crate::config::ServerFile =
            toml::from_str("proxy_protocol_from = [\"10.0.0.0/24\", \"198.51.100.0/24\"]").unwrap();
        assert!(!file.proxy_protocol);
        let mut r = crate::config::Report::new("t");
        let rt = crate::resolve_runtime(&a, &file, &mut r).unwrap();
        assert!(rt.proxy_protocol);
        assert_eq!(rt.proxy_protocol_from.len(), 3);
    }

    #[test]
    fn cli_parses_doctor_and_status() {
        use clap::Parser;
        assert!(crate::Cli::try_parse_from(["pqpn", "doctor", "--json"]).is_ok());
        assert!(crate::Cli::try_parse_from(["pqpn", "doctor", "server", "--json"]).is_ok());
        assert!(crate::Cli::try_parse_from(["pqpn", "status", "--json"]).is_ok());
    }

    #[test]
    fn cli_parses_manage_subcommands() {
        use clap::Parser;

        let peer = "0".repeat(64);
        let digest = format!("sha256:{}", "a".repeat(64));

        assert!(super::Cli::try_parse_from(["pqpn", "manage", "info"]).is_ok());
        assert!(
            super::Cli::try_parse_from(["pqpn", "manage", "--json", "sessions", "list"]).is_ok()
        );
        assert!(
            super::Cli::try_parse_from(["pqpn", "manage", "sessions", "kick", "--peer-id", &peer])
                .is_ok()
        );
        assert!(super::Cli::try_parse_from(["pqpn", "manage", "peers", "add", &peer]).is_ok());
        assert!(
            super::Cli::try_parse_from(["pqpn", "manage", "tokens", "revoke", &digest]).is_ok()
        );
        assert!(super::Cli::try_parse_from(["pqpn", "manage", "raw", "gateway.info"]).is_ok());
    }
}
