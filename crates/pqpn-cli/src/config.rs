//! TOML configuration files for `pqpn server` and `pqpn connect`.
//!
//! Every setting can come from the command line, a config file, or a built-in
//! default, with precedence **command line > config file > default**. List
//! settings (peers, routes, DNS, ...) are *concatenated*: config file first,
//! then command-line additions. Relative paths inside a config file are
//! resolved against that file's directory and `~/` expands to `$HOME`.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use pqpn_crypto::PeerId;
use pqpn_proto::IpNet;
use pqpn_transport::PeerPolicy;
use serde::{Deserialize, Deserializer};

/// Boxed error with a human-readable message.
pub type CliError = Box<dyn std::error::Error + Send + Sync>;

/// Post-quantum suite choice shared by CLI commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum SuiteArg {
    /// ML-KEM-768 + ML-DSA-65 + AES-256-GCM (NIST category 3, default).
    #[value(name = "768")]
    Cat3,
    /// ML-KEM-1024 + ML-DSA-87 + AES-256-GCM (NIST category 5, CNSA 2.0).
    #[value(name = "1024")]
    Cat5,
}

impl From<SuiteArg> for pqpn_crypto::CipherSuite {
    fn from(arg: SuiteArg) -> Self {
        match arg {
            SuiteArg::Cat3 => Self::MlKem768MlDsa65Aes256Gcm,
            SuiteArg::Cat5 => Self::MlKem1024MlDsa87Aes256Gcm,
        }
    }
}

/// Directory holding per-user configuration (`$XDG_CONFIG_HOME/pqpn`).
pub fn config_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME").filter(|d| !d.is_empty()) {
        return PathBuf::from(dir).join("pqpn");
    }
    home_dir().join(".config").join("pqpn")
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME").map_or_else(|| PathBuf::from("."), PathBuf::from)
}

/// Expand a leading `~/` and make relative paths relative to `base`.
pub fn resolve_path(path: &Path, base: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if text == "~" {
        return home_dir();
    }
    if let Some(rest) = text.strip_prefix("~/") {
        return home_dir().join(rest);
    }
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

/// Accept `suite = "768"` as well as `suite = 768`.
fn string_or_int<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum V {
        S(String),
        I(i64),
    }
    Ok(Option::<V>::deserialize(d)?.map(|v| match v {
        V::S(s) => s,
        V::I(i) => i.to_string(),
    }))
}

/// `[kuipa]` section inside `server.toml`: pre-authentication `kuipa` recovery
/// relay and optional fresh-unlock authorization binding.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct KuipaServerFile {
    /// Allowlisted IPA server name → upstream `kuipad` endpoint
    /// (`https://ipa1.corp.example`, `http://...`, or `unix:/path/to.sock`).
    pub servers: HashMap<String, String>,
    /// Optional PEM CA bundle verifying upstream `https://` `kuipad` endpoints.
    pub ca_cert: Option<PathBuf>,
    /// Require a fresh `200 OK` `kuipa` unlock on the same HTTPS/2 connection
    /// before admitting a peer to `/pqpn/v1/tunnel`.
    pub require_fresh_unlock: bool,
    /// Per-client-IP requests allowed per 60-second window (default `30`).
    pub rate_limit_per_min: Option<u32>,
    /// Validity window in seconds for a fresh unlock on a connection (default `60`).
    pub fresh_unlock_ttl_secs: Option<u64>,
    /// Allow dynamic admission without `authorized_peers` for fresh `200 OK`
    /// unlocks belonging to these 16-byte `kuipa` `SealId`s (32 hex chars or UUID).
    pub allow_seals: Vec<String>,
    /// Allow dynamic admission for fresh `200 OK` unlocks whose principal
    /// belongs to one of these Kerberos realms (e.g. `["IPA.TEST"]`).
    pub allow_realms: Vec<String>,
    /// Require a registered `kuipa` `device_id` in `IPEQ` for dynamic admission
    /// (default `true`).
    pub require_device: Option<bool>,
    /// Minimum `IPEQ` version for dynamic admission (`1` = device/ticket,
    /// `2` = approval release, `3` = passkey; default `1`).
    pub min_ipeq_version: Option<u8>,
    /// Allow dynamic bootstrap admission for unenrolled hosts that complete a
    /// `200 OK` `POST /ipa/ku/join/{kid}` through this connection for one of
    /// these Kerberos realms (e.g. `["IPA.TEST"]`). Empty by default.
    pub allow_enrollment_realms: Vec<String>,
    /// Optional DNS suffix filter for dynamic enrollment admission (e.g.
    /// `[".ipa.test"]`).
    pub allow_enrollment_suffixes: Vec<String>,
    /// Allowed `IPJQ` authenticator types for dynamic enrollment admission
    /// (`["otp", "voucher"]` by default).
    pub allow_enrollment_auth_types: Vec<String>,
}

/// `[screenshare]` section inside `server.toml`.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ScreenshareServerFile {
    /// Enable the gateway screenshare broker (`@pqpn-screenshare-host`).
    pub enabled: bool,
    /// Global limit on concurrent active + detached sessions (default `64`).
    pub max_sessions_total: Option<usize>,
    /// Per-host limit on concurrent sessions (default `16`).
    pub max_sessions_per_host: Option<usize>,
    /// Per-user limit on concurrent sessions (default `4`).
    pub max_sessions_per_user: Option<usize>,
    /// Default idle timeout for detached persistent sessions (default `1800` s).
    pub default_idle_timeout_secs: Option<u64>,
    /// Explicit peer IDs authorized to register as screenshare hosts.
    pub host_peers: Vec<String>,
    /// `[access.groups]` names authorized to register as screenshare hosts.
    pub host_groups: Vec<String>,
    /// 32-hex `kuipa` `SealId`s whose fresh unlock authorizes host registration.
    pub host_seals: Vec<String>,
    /// Allow any authenticated peer to register as a screenshare host (lab/dev only).
    pub allow_any_host: bool,
    /// Allow authorized secondary viewers to attach in read-only shadow mode
    /// (`--shadow`, enforcing `view_only = true` and `clipboard = disabled`).
    pub allow_shadowing: bool,
    /// Default directional file transfer ceiling for admin/same-owner sessions
    /// when no `[access.screenshare]` rules are configured (`disabled`,
    /// `to-host`, `from-host`, or `bidirectional`; default `disabled`).
    pub file_transfer: Option<String>,
}

/// `[file_transfer]` section inside `server.toml` (standalone P2P file drop).
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FileTransferServerFile {
    /// Enable the gateway standalone file-drop broker (`@pqpn-file-host`).
    pub enabled: bool,
    /// Allow any authenticated peer to register as a file-drop receiver (default `true` when enabled).
    pub allow_any_receiver: Option<bool>,
    /// Allow cross-owner file drops without explicit `[access.file_transfer]` grants (default `false`).
    pub allow_cross_owner: bool,
    /// Explicit peer IDs authorized to register as receivers when `allow_any_receiver = false`.
    pub receiver_peers: Vec<String>,
    /// `[access.groups]` names authorized to register as receivers when `allow_any_receiver = false`.
    pub receiver_groups: Vec<String>,
    /// Maximum single-file size in MiB (default `1024`).
    pub max_file_mb: Option<u64>,
    /// Maximum concurrent standalone file-drop splices per receiver (default `4`).
    pub max_concurrent_transfers_per_peer: Option<usize>,
    /// Hard duration ceiling in seconds for one file-drop splice (default `3600`).
    pub max_session_secs: Option<u64>,
}

/// Parse the scope of direct paths; `None` is `"off"`.
fn parse_direct_scope(key: &str, value: &str) -> Result<Option<pqpn_proto::DirectScope>, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "off" => Ok(None),
        "lan" => Ok(Some(pqpn_proto::DirectScope::Lan)),
        "any" => Ok(Some(pqpn_proto::DirectScope::Any)),
        other => Err(format!(
            "invalid {key} `{other}` (expected \"off\", \"lan\", or \"any\")"
        )),
    }
}

/// `[direct_paths]` section of `server.toml`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectPathsServerFile {
    /// Master switch; defaults to `false`.
    #[serde(default)]
    pub enabled: bool,
    /// Maximum underlay scope: `"off"`, `"lan"` (default), or `"any"`.
    pub scope: Option<String>,
    /// Lifetime of each issued direct path grant in seconds (`1..=300`, default 180).
    pub grant_ttl_secs: Option<u32>,
    /// Peer-to-peer bytes forwarded through the gateway before lazily offering a
    /// direct path (default 1 MiB; `0` disables automatic triggers).
    pub trigger_bytes: Option<u64>,
    /// If non-empty, both peers must belong to at least one of these `[access]` groups.
    #[serde(default)]
    pub allow_groups: Vec<String>,
    /// Peers in any of these `[access]` groups are never offered direct paths.
    #[serde(default)]
    pub deny_groups: Vec<String>,
}

impl DirectPathsServerFile {
    /// Validate and convert into [`pqpn_transport::DirectBrokerConfig`].
    ///
    /// # Errors
    ///
    /// Returns a human-readable error if `scope` or `grant_ttl_secs` is invalid.
    pub fn to_broker_config(&self) -> Result<pqpn_transport::DirectBrokerConfig, String> {
        let scope = self.scope.as_deref().unwrap_or("lan");
        let scope = parse_direct_scope("direct_paths.scope", scope)?;
        let mut cfg = pqpn_transport::DirectBrokerConfig {
            scope: scope.filter(|_| self.enabled),
            ..pqpn_transport::DirectBrokerConfig::default()
        };
        if let Some(secs) = self.grant_ttl_secs {
            cfg.grant_ttl = pqpn_proto::GrantTtl::try_new(secs).map_err(|_| {
                format!(
                    "direct_paths.grant_ttl_secs must be between 1 and {}",
                    pqpn_proto::MAX_GRANT_TTL_SECS
                )
            })?;
        }
        if let Some(bytes) = self.trigger_bytes {
            cfg.trigger_bytes = std::num::NonZeroU64::new(bytes);
        }
        cfg.allow_groups.clone_from(&self.allow_groups);
        cfg.deny_groups.clone_from(&self.deny_groups);
        Ok(cfg)
    }
}

/// Contents of `server.toml`. Unknown keys are rejected to catch typos.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ServerFile {
    /// Listen address (`host:port`).
    pub listen: Option<String>,
    /// Server ML-DSA identity key file.
    pub identity: Option<PathBuf>,
    /// Server ML-KEM key file.
    pub kem: Option<PathBuf>,
    /// TLS certificate chain (PEM).
    pub tls_cert: Option<PathBuf>,
    /// TLS private key (PEM).
    pub tls_key: Option<PathBuf>,
    /// Authorized client peer IDs.
    pub allow_peers: Vec<String>,
    /// File with one authorized peer ID per line (`#` comments allowed).
    pub allow_peers_file: Option<PathBuf>,
    /// Directory for one-time invites (`pqpn invite`): pending tokens and the
    /// devices that joined. Must be writable by the gateway. Unset disables invites.
    pub join_dir: Option<PathBuf>,
    /// Hold redeemed invites until an administrator approves the device
    /// (`pqpn manage enrollments approve`). Needs `join_dir`.
    pub join_approval: Option<bool>,
    /// Accept any valid ML-DSA identity (development only).
    pub allow_any: bool,
    /// Expect a PROXY protocol v1/v2 header from a layer-4 load balancer.
    #[serde(default)]
    pub proxy_protocol: bool,
    /// Accept the PROXY header only from these sources (implies
    /// `proxy_protocol`); other sources are served as direct clients.
    #[serde(default)]
    pub proxy_protocol_from: Vec<IpNet>,
    /// Take the client address from `X-Forwarded-For` on connections from
    /// these sources (Unix-socket listeners always do).
    #[serde(default)]
    pub forwarded_from: Vec<IpNet>,
    /// Seconds of silence after which a peer is dropped (default 90).
    pub dead_peer_timeout_secs: Option<u64>,
    /// Directory shared with other gateways on the same `subnet` for virtual-IP leases.
    pub shared_pool_dir: Option<PathBuf>,
    /// File keeping device last-seen times across restarts (device directory).
    pub directory_file: Option<PathBuf>,
    /// File keeping suspended devices across restarts (`peers suspend`).
    pub suspended_file: Option<PathBuf>,
    /// File keeping revoked devices (`peers revoke`); default `revoked` in `join_dir`.
    pub revoked_file: Option<PathBuf>,
    /// File keeping the administrative event log (`pqpn manage events`).
    pub events_file: Option<PathBuf>,
    /// Administrative events to keep, newest win (default 1000).
    pub events_keep: Option<usize>,
    /// Serve Prometheus metrics as plain HTTP `GET /metrics` here (loopback only).
    pub metrics_listen: Option<std::net::SocketAddr>,
    /// Private DNS suffix: `<device>.<suffix>` in a `TcpOpen` target resolves to
    /// the device's current virtual address (proxy and isolated modes).
    pub dns_suffix: Option<String>,
    /// Service aliases under `dns_suffix`: `db = "10.0.0.5"` makes `db.<suffix>` resolve there.
    #[serde(default)]
    pub service_aliases: std::collections::HashMap<String, String>,
    /// Answer DNS queries sent to the gateway's tunnel address and push it as
    /// the clients' only DNS server. Resolves `dns_suffix` names itself, sends
    /// `dns_zones` to their resolvers and everything else to `dns_upstream`.
    #[serde(default)]
    pub dns_stub: Option<bool>,
    /// Resolvers (port 53) for names no other DNS rule claims.
    #[serde(default)]
    pub dns_upstream: Vec<std::net::IpAddr>,
    /// Zone -> resolvers (port 53), e.g. `"ipa.test" = ["10.0.0.2"]`.
    #[serde(default)]
    pub dns_zones: std::collections::HashMap<String, Vec<std::net::IpAddr>>,
    /// Named resources and group rules compiled into per-device limits.
    pub access: crate::access::AccessFile,
    /// Interactive remote graphics (`pqpn screenshare`) gateway configuration.
    pub screenshare: ScreenshareServerFile,
    /// Standalone peer-to-peer file drop (`pqpn send` / `pqpn receive`) gateway configuration.
    pub file_transfer: FileTransferServerFile,
    /// Direct peer-to-peer path broker (`pqpn-direct/v1`) gateway configuration (off by default).
    pub direct_paths: DirectPathsServerFile,
    /// CRL for `client_ca` certificates (PEM or DER); fail closed.
    pub client_crl: Option<PathBuf>,
    /// Virtual IPv4 pool.
    pub subnet: Option<IpNet>,
    /// Optional IPv6 prefix (length <= 96); peers get derived addresses in it.
    pub ipv6_subnet: Option<IpNet>,
    /// Routes pushed to clients.
    pub push_routes: Vec<IpNet>,
    /// DNS servers pushed to clients.
    pub dns: Vec<IpAddr>,
    /// Tunnel MTU pushed to clients.
    pub mtu: Option<u16>,
    /// Extra egress destinations to deny.
    pub deny_cidrs: Vec<IpNet>,
    /// Egress destinations to allow despite the anti-SSRF defaults.
    pub allow_cidrs: Vec<IpNet>,
    /// Optional egress TUN interface name on Linux (e.g. `"pqpn-gw0"`) so L3
    /// packets destined outside the virtual peer table are forwarded through
    /// the gateway kernel (requires `CAP_NET_ADMIN`).
    pub tun_ifname: Option<String>,
    /// Optional pre-auth `kuipa` recovery relay configuration.
    pub kuipa: Option<KuipaServerFile>,
    /// Optional PEM CA bundle (e.g. `/etc/ipa/ca.crt`) for zero-restart
    /// ML-DSA X.509 client certificate authorization.
    pub client_ca: Option<PathBuf>,
    /// Optional DNS SAN / CN suffix allowlist for `client_ca` certificates
    /// (e.g. `[".ipa.test"]`).
    pub allowed_san_suffixes: Vec<String>,
    /// When `kuipa` fresh unlock is enabled alongside `client_ca`, require the
    /// unlocked Kerberos principal to match the certificate's SAN/CN.
    pub require_cert_kuipa_match: bool,
    /// Inline tokens or `sha256:<hex>` digests accepted by the HTTPS/2 `CONNECT`
    /// browser-extension proxy.
    pub browser_proxy_tokens: Vec<String>,
    /// File of accepted browser-proxy tokens or `sha256:<hex>` digests (one per line).
    pub browser_proxy_tokens_file: Option<PathBuf>,
    /// Peer IDs granted full read/write `@pqpn-mgmt` administration
    /// (automatically includes read-only observability).
    pub admin_peers: Vec<String>,
    /// Peer IDs granted read-only `@pqpn-mgmt` observability.
    pub observer_peers: Vec<String>,
    /// Peer IDs that may only mint short-lived one-time invites for their own
    /// other devices (`pqpn mgmt invites create`).
    pub member_peers: Vec<String>,
}

/// Contents of a client profile (`client.toml`, `<name>.toml`).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ClientFile {
    /// Gateway `host:port`.
    pub server: Option<String>,
    /// Further gateways (`host:port`) tried in order when `server` cannot be
    /// reached or refuses the handshake. They must share the pinned `server_peer_id`.
    pub fallback_servers: Vec<String>,
    /// TLS SNI / HTTP/2 authority (defaults to the host part of `server`).
    pub sni: Option<String>,
    /// Pinned gateway peer ID.
    pub server_peer_id: Option<String>,
    /// Client ML-DSA identity key file (JSON seed or PKCS#8 PEM).
    pub identity: Option<PathBuf>,
    /// Optional PEM X.509 client certificate chain (e.g. `FreeIPA` ML-DSA-65 cert).
    pub client_cert: Option<PathBuf>,
    /// CA bundle verifying the gateway's TLS certificate.
    pub ca_cert: Option<PathBuf>,
    /// `"768"` or `"1024"`.
    #[serde(deserialize_with = "string_or_int")]
    pub suite: Option<String>,
    /// Local SOCKS5 / HTTP CONNECT proxy bind address.
    pub proxy_listen: Option<String>,
    /// Extra CIDRs to route through the tunnel.
    pub routes: Vec<IpNet>,
    /// CIDRs that bypass the tunnel (proxy mode only).
    pub exclude_routes: Vec<IpNet>,
    /// Use the rootless L3 namespace mode instead of the proxy.
    pub netns: bool,
    /// Use a host-wide TUN interface (requires root / `CAP_NET_ADMIN`).
    pub tun: bool,
    /// Parallel tunnel connections (`netns` mode).
    pub shards: Option<u8>,
    /// TUN interface name (`netns` mode).
    pub ifname: Option<String>,
    /// `tun` mode: create the interface now, connect on the first packet.
    pub on_demand: bool,
    /// `on_demand`: the virtual IPv4 address the gateway pins for this device.
    pub address: Option<std::net::Ipv4Addr>,
    /// Route all internet traffic (`0.0.0.0/0`) through the gateway, keeping
    /// a `/32` bypass route to the gateway's outer IP in `--tun` mode.
    pub exit_node: Option<bool>,
    /// With `exit_node` in `--tun` mode: keep refusing internet traffic when
    /// the tunnel drops (see `pqpn connect --fail-closed`).
    pub fail_closed: Option<bool>,
    /// The user's recorded decision on a gateway-pushed default route (all
    /// traffic), written by `pqpn join`. `false` refuses one; absent allows
    /// it with a warning.
    pub allow_default_route: Option<bool>,
    /// Command to run in the namespace (`netns` mode; default `$SHELL`).
    pub command: Vec<String>,
    /// Path or name of the `kuipa` CLI binary when `identity` is `.sealed`.
    pub kuipa_bin: Option<String>,
    /// Optional passphrase file forwarded to `kuipa seal open`.
    pub kuipa_passphrase_file: Option<PathBuf>,
    /// Optional FIDO2 passkey PIN file forwarded to `kuipa seal open`.
    pub kuipa_passkey_pin_file: Option<PathBuf>,
    /// Optional approval request ID forwarded to `kuipa seal open --request`.
    pub kuipa_request: Option<String>,
    /// Host keytab to authenticate `kuipa seal open` with (the host is a member
    /// of a shared seal), instead of the user's ticket.
    pub kuipa_host_keytab: Option<PathBuf>,
    /// Optional `kuipa` enrollment string file for bootstrapping an unenrolled host.
    pub kuipa_enrollment_file: Option<PathBuf>,
    /// Optional allowlisted IPA server name on the gateway for enrollment bootstrap.
    pub kuipa_enroll_server: Option<String>,
    /// Optional host FQDN override for `kuipa enroll --hostname`.
    pub kuipa_enroll_hostname: Option<String>,
    /// Optional `kuipa` enrollment voucher file (`ipa-ku-voucher1:...`).
    pub kuipa_voucher_file: Option<PathBuf>,
    /// Ephemeral key written by `kuipa voucher-key`, for vouchers issued with `--binding`.
    pub kuipa_ephemeral_key: Option<PathBuf>,
    /// Viewer host trust mode for `pqpn screenshare` (`kuipa-seal-or-tofu`, `kuipa-seal`, or `tofu`).
    pub screenshare_host_trust: Option<String>,
    /// Trusted shared `kuipa` fleet seal keys for verifying screenshare hosts.
    pub screenshare_trusted_seals: Vec<pqpn_screenshare::TrustedFleetSeal>,
    /// Opt-in direct peer-to-peer path scope: `"off"` (default), `"lan"`, or `"any"`.
    pub direct_paths: Option<String>,
    /// Optional fixed TCP listen port for direct peer paths (`0` = ephemeral,
    /// otherwise at least 1024: gateways do not pass on lower ones).
    pub direct_listen_port: Option<u16>,
}

impl ClientFile {
    /// Validate `direct_listen_port`.
    ///
    /// # Errors
    ///
    /// Returns a human-readable error for a port that peers are never given.
    pub fn direct_listen_port(&self) -> Result<u16, String> {
        match self.direct_listen_port.unwrap_or(0) {
            port @ 1..=1023 => Err(format!(
                "direct_listen_port {port} must be 0 (ephemeral) or at least 1024"
            )),
            port => Ok(port),
        }
    }

    /// Parse and validate `direct_paths` (`"off"`, `"lan"`, or `"any"`).
    ///
    /// # Errors
    ///
    /// Returns a human-readable error if `direct_paths` is not a recognized scope.
    pub fn direct_scope(&self) -> Result<Option<pqpn_proto::DirectScope>, String> {
        parse_direct_scope(
            "direct_paths",
            self.direct_paths.as_deref().unwrap_or("off"),
        )
    }
}

/// Rebase file-relative paths of a config against the file's directory.
pub trait Rebase {
    /// Make every contained path absolute relative to `base`.
    fn rebase(&mut self, base: &Path);
}

fn rebase_opt(p: &mut Option<PathBuf>, base: &Path) {
    if let Some(path) = p {
        *path = resolve_path(path, base);
    }
}

impl Rebase for ServerFile {
    fn rebase(&mut self, base: &Path) {
        for p in [
            &mut self.identity,
            &mut self.kem,
            &mut self.tls_cert,
            &mut self.tls_key,
            &mut self.allow_peers_file,
            &mut self.join_dir,
            &mut self.client_ca,
            &mut self.client_crl,
            &mut self.shared_pool_dir,
            &mut self.directory_file,
            &mut self.suspended_file,
            &mut self.revoked_file,
            &mut self.events_file,
            &mut self.browser_proxy_tokens_file,
        ] {
            rebase_opt(p, base);
        }
        if let Some(kuipa) = &mut self.kuipa {
            rebase_opt(&mut kuipa.ca_cert, base);
        }
    }
}

impl Rebase for ClientFile {
    fn rebase(&mut self, base: &Path) {
        rebase_opt(&mut self.identity, base);
        rebase_opt(&mut self.client_cert, base);
        rebase_opt(&mut self.kuipa_enrollment_file, base);
        rebase_opt(&mut self.kuipa_voucher_file, base);
        rebase_opt(&mut self.kuipa_ephemeral_key, base);
        rebase_opt(&mut self.ca_cert, base);
        rebase_opt(&mut self.kuipa_passphrase_file, base);
        rebase_opt(&mut self.kuipa_passkey_pin_file, base);
        rebase_opt(&mut self.kuipa_host_keytab, base);
    }
}

/// Parse a 16-byte `kuipa` `SealId` encoded as 32 hex digits (dashes ignored).
pub fn parse_seal_id(raw: &str) -> Result<[u8; 16], CliError> {
    let hex: String = raw.trim().chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return Err(format!("invalid kuipa seal_id `{raw}`: expected 32 hex characters").into());
    }
    let mut out = [0u8; 16];
    for (i, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).map_err(|_| format!("invalid kuipa seal_id `{raw}`"))?;
        out[i] = u8::from_str_radix(s, 16).map_err(|_| format!("invalid kuipa seal_id `{raw}`"))?;
    }
    Ok(out)
}

/// Parse and rebase a config file.
pub fn load<T>(path: &Path) -> Result<T, CliError>
where
    T: for<'de> Deserialize<'de> + Rebase,
{
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read config {}: {e}", path.display()))?;
    let mut cfg: T =
        toml::from_str(&text).map_err(|e| format!("invalid config {}:\n{e}", path.display()))?;
    let base = path
        .canonicalize()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    cfg.rebase(&base);
    Ok(cfg)
}

/// First existing file among `candidates`.
pub fn first_existing(candidates: &[PathBuf]) -> Option<PathBuf> {
    candidates.iter().find(|p| p.is_file()).cloned()
}

/// Locations searched for the server config when `--config` is not given.
pub fn server_config_candidates() -> Vec<PathBuf> {
    vec![
        config_dir().join("server.toml"),
        PathBuf::from("/etc/pqpn/server.toml"),
    ]
}

/// Resolve a client profile argument: a path (contains `/` or ends in
/// `.toml`) or a bare profile name looked up in [`config_dir`].
pub fn client_profile_path(profile: &str) -> PathBuf {
    let is_toml = Path::new(profile)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"));
    if profile.contains('/') || is_toml {
        PathBuf::from(profile)
    } else {
        config_dir().join(format!("{profile}.toml"))
    }
}

/// Parse a peer-ID, naming where it came from on failure.
pub fn parse_peer(text: &str, origin: &str) -> Result<PeerId, CliError> {
    text.trim()
        .parse::<PeerId>()
        .map_err(|e| format!("{origin}: invalid peer ID `{}`: {e}", text.trim()).into())
}

/// One entry from an `authorized_peers` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedPeerEntry {
    /// Authorized ML-DSA peer ID.
    pub peer_id: PeerId,
    /// Optional human-readable label from trailing `# <label>` comment.
    pub label: Option<String>,
    /// Optional IPA principal binding (`principal=alice@CORP.EXAMPLE`) enforced
    /// when `kuipa` fresh-unlock binding is enabled on the gateway.
    pub principal: Option<String>,
    /// Optional client-side routed subnets (`routes=192.168.50.0/24,...`) for
    /// bidirectional site-to-site / legacy host protection without NAT.
    pub routes: Vec<IpNet>,
    /// Per-peer destination limits (`allow_cidrs=`, `deny_cidrs=`) and pinned
    /// virtual IP (`ip=`).
    pub policy: PeerPolicy,
}

fn parse_cidrs(list: &str, origin: &str) -> Result<Vec<IpNet>, CliError> {
    list.split(',')
        .filter(|s| !s.is_empty())
        .map(|raw| {
            raw.parse()
                .map_err(|e| format!("{origin}: invalid CIDR `{raw}`: {e}").into())
        })
        .collect()
}

/// Read an authorized-peers file: one peer ID per line, optional
/// `principal=<IPA_PRINCIPAL>`, `routes=<CIDR,...>`, `allow_cidrs=<CIDR,...>`,
/// `deny_cidrs=<CIDR,...>`, `ip=<IPV4>` and `expires=<UNIX_SECONDS>` tokens, and `#` comments.
pub fn read_peers_file_entries(path: &Path) -> Result<Vec<AuthorizedPeerEntry>, CliError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read allow_peers_file {}: {e}", path.display()))?;
    let mut out = Vec::new();
    for (n, raw_line) in text.lines().enumerate() {
        let (before_comment, comment) = match raw_line.split_once('#') {
            Some((l, c)) => (
                l,
                Some(c.trim()).filter(|s| !s.is_empty()).map(str::to_owned),
            ),
            None => (raw_line, None),
        };
        let line = before_comment.trim();
        let mut tokens = line.split_whitespace();
        let Some(first) = tokens.next() else {
            continue;
        };
        let origin = format!("{}:{}", path.display(), n + 1);
        let peer_id = parse_peer(first, &origin)?;
        let mut principal = None;
        let mut routes = Vec::new();
        let mut policy = PeerPolicy::default();
        for tok in tokens {
            if let Some(p) = tok.strip_prefix("principal=") {
                if !pqpn_proto::is_plausible_principal(p) {
                    return Err(format!("{origin}: invalid principal `{p}`").into());
                }
                principal = Some(p.to_owned());
            } else if let Some(rlist) = tok.strip_prefix("routes=") {
                for raw in rlist.split(',').filter(|s| !s.is_empty()) {
                    let net: IpNet = raw
                        .parse()
                        .map_err(|e| format!("{origin}: invalid route CIDR `{raw}`: {e}"))?;
                    routes.push(net);
                }
            } else if let Some(list) = tok.strip_prefix("allow_cidrs=") {
                policy.allow_cidrs = parse_cidrs(list, &origin)?;
            } else if let Some(list) = tok.strip_prefix("deny_cidrs=") {
                policy.deny_cidrs = parse_cidrs(list, &origin)?;
            } else if let Some(t) = tok.strip_prefix("expires=") {
                policy.expires_at =
                    Some(t.parse().map_err(|e| {
                        format!("{origin}: invalid expires `{t}` (Unix seconds): {e}")
                    })?);
            } else if let Some(ip) = tok.strip_prefix("ip=") {
                policy.ip = Some(
                    ip.parse()
                        .map_err(|e| format!("{origin}: invalid ip `{ip}`: {e}"))?,
                );
            } else {
                return Err(format!("{origin}: unknown peer attribute `{tok}`").into());
            }
        }
        out.push(AuthorizedPeerEntry {
            peer_id,
            label: comment,
            principal,
            routes,
            policy,
        });
    }
    Ok(out)
}

/// Combine the lines of all peers files. If a device has several, its last limits
/// and its last principal apply, even if they are on different lines.
pub fn merge_policies<'a>(
    entries: impl IntoIterator<Item = &'a AuthorizedPeerEntry>,
) -> HashMap<PeerId, PeerPolicy> {
    let mut policies: HashMap<PeerId, PeerPolicy> = HashMap::new();
    for entry in entries {
        let limited = entry.policy != PeerPolicy::default();
        if !limited && entry.principal.is_none() {
            continue;
        }
        let policy = policies.entry(entry.peer_id).or_default();
        let principal = entry.principal.clone().or_else(|| policy.principal.take());
        if limited {
            policy.clone_from(&entry.policy);
        }
        policy.principal = principal;
    }
    policies
}

/// Read an authorized-peers file returning just the peer IDs.
pub fn read_peers_file(path: &Path) -> Result<Vec<PeerId>, CliError> {
    Ok(read_peers_file_entries(path)?
        .into_iter()
        .map(|e| e.peer_id)
        .collect())
}

/// Concatenate config-file and command-line list values, dropping duplicates
/// while keeping order.
pub fn merge_lists<T: Clone + Eq + std::hash::Hash>(file: &[T], cli: &[T]) -> Vec<T> {
    let mut seen = HashSet::new();
    file.iter()
        .chain(cli)
        .filter(|v| seen.insert((*v).clone()))
        .cloned()
        .collect()
}

/// Host part of `host:port` (handles `[v6]:port`).
pub fn host_of(addr: &str) -> &str {
    if let Some(rest) = addr.strip_prefix('[')
        && let Some((host, _)) = rest.split_once(']')
    {
        return host;
    }
    addr.rsplit_once(':').map_or(addr, |(h, _)| h)
}

/// Render `key = value` lines for `--check` output.
pub struct Report(String);

impl Report {
    /// Start a report with a heading.
    pub fn new(title: &str) -> Self {
        Self(format!("{title}\n"))
    }

    /// Add a setting and where it came from.
    pub fn line(&mut self, key: &str, value: impl std::fmt::Display, origin: &str) {
        let _ = writeln!(self.0, "  {key:<18} {value}  [{origin}]");
    }

    /// Print the report.
    pub fn print(&self) {
        print!("{}", self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorized_peers_line_carries_policy_tokens() {
        let id = "ab".repeat(32);
        let dir = std::env::temp_dir().join(format!("pqpn-peers-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("authorized_peers");
        std::fs::write(
            &file,
            format!(
                "{id} allow_cidrs=10.0.0.0/24,10.1.0.0/16 deny_cidrs=10.0.0.9/32 ip=10.100.0.7 # laptop\n"
            ),
        )
        .unwrap();
        let e = &read_peers_file_entries(&file).unwrap()[0];
        assert_eq!(e.policy.allow_cidrs.len(), 2);
        assert_eq!(e.policy.deny_cidrs, ["10.0.0.9/32".parse().unwrap()]);
        assert_eq!(e.policy.ip, Some("10.100.0.7".parse().unwrap()));
        std::fs::write(&file, format!("{id} ip=nope\n")).unwrap();
        assert!(read_peers_file_entries(&file).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn server_file_parses_and_rejects_unknown_keys() {
        let ok: ServerFile = toml::from_str(
            r#"
            listen = "0.0.0.0:8443"
            mtu = 9000
            push_routes = ["10.100.0.0/16"]
            dns = ["10.100.0.1"]
            "#,
        )
        .unwrap();
        assert_eq!(ok.mtu, Some(9000));
        assert_eq!(ok.push_routes.len(), 1);
        let err = toml::from_str::<ServerFile>("lisen = \"x\"").unwrap_err();
        assert!(err.to_string().contains("lisen"), "{err}");
    }

    #[test]
    fn suite_accepts_string_or_integer() {
        let a: ClientFile = toml::from_str("suite = 1024").unwrap();
        let b: ClientFile = toml::from_str("suite = \"1024\"").unwrap();
        assert_eq!(a.suite.as_deref(), Some("1024"));
        assert_eq!(b.suite, a.suite);
    }

    #[test]
    fn paths_resolve_against_config_dir() {
        let base = Path::new("/etc/pqpn");
        assert_eq!(
            resolve_path(Path::new("key.pem"), base),
            Path::new("/etc/pqpn/key.pem")
        );
        assert_eq!(
            resolve_path(Path::new("/abs/key.pem"), base),
            Path::new("/abs/key.pem")
        );
    }

    #[test]
    fn client_profile_accepts_host_keytab_and_rebases_it() {
        let mut file: ClientFile = toml::from_str(
            "server = \"vpn.example:8444\"\nexit_node = true\nkuipa_host_keytab = \"krb5.keytab\"\n",
        )
        .expect("kuipa_host_keytab is a known client key");
        assert_eq!(file.exit_node, Some(true));
        file.rebase(Path::new("/etc/pqpn"));
        assert_eq!(
            file.kuipa_host_keytab.as_deref(),
            Some(Path::new("/etc/pqpn/krb5.keytab"))
        );
    }

    #[test]
    fn list_merge_dedups_and_keeps_order() {
        assert_eq!(merge_lists(&[1, 2], &[2, 3]), vec![1, 2, 3]);
    }

    #[test]
    fn host_extraction() {
        assert_eq!(host_of("vpn.example.com:8443"), "vpn.example.com");
        assert_eq!(host_of("[::1]:8443"), "::1");
        assert_eq!(host_of("vpn.example.com"), "vpn.example.com");
    }

    #[test]
    fn read_peers_file_entries_preserves_trailing_label() {
        let dir = std::env::temp_dir().join(format!("pqpn-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("authorized_peers");
        let peer_hex = "ab".repeat(32);
        std::fs::write(
            &file,
            format!("{peer_hex} routes=192.168.50.0/24 # site-a-router\n"),
        )
        .unwrap();
        let entries = read_peers_file_entries(&file).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].label.as_deref(), Some("site-a-router"));
        assert_eq!(entries[0].routes.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn peers_file_reads_expiry_and_rejects_garbage() {
        let dir = std::env::temp_dir().join(format!("pqpn-exp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("peers");
        let id = "ab".repeat(32);
        std::fs::write(&file, format!("{id} expires=1700000000 # temp\n")).unwrap();
        let e = read_peers_file_entries(&file).unwrap();
        assert_eq!(e[0].policy.expires_at, Some(1_700_000_000));
        std::fs::write(&file, format!("{id} expires=tomorrow\n")).unwrap();
        assert!(read_peers_file_entries(&file).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn profile_name_vs_path() {
        assert!(client_profile_path("work").ends_with("pqpn/work.toml"));
        assert_eq!(client_profile_path("./x.toml"), PathBuf::from("./x.toml"));
    }

    #[test]
    fn direct_paths_server_config_defaults_off_and_validates() {
        let default_file: ServerFile = toml::from_str("").expect("empty toml");
        let default_cfg = default_file
            .direct_paths
            .to_broker_config()
            .expect("default valid");
        assert_eq!(default_cfg.scope, None);
        let scope_of = |toml: &str| {
            let file: ServerFile = toml::from_str(toml).expect("toml");
            file.direct_paths.to_broker_config().expect("valid").scope
        };
        let lan = Some(pqpn_proto::DirectScope::Lan);
        assert_eq!(scope_of("[direct_paths]\nenabled = true"), lan);
        assert_eq!(scope_of("[direct_paths]\nscope = 'any'"), None);
        let off = "[direct_paths]\nenabled = true\nscope = 'off'";
        assert_eq!(scope_of(off), None);

        let enabled_file: ServerFile = toml::from_str(
            r#"
            [direct_paths]
            enabled = true
            scope = "any"
            grant_ttl_secs = 120
            trigger_bytes = 262144
            "#,
        )
        .expect("enabled toml");
        let enabled_cfg = enabled_file
            .direct_paths
            .to_broker_config()
            .expect("enabled valid");
        assert_eq!(enabled_cfg.scope, Some(pqpn_proto::DirectScope::Any));
        assert_eq!(enabled_cfg.grant_ttl.as_secs(), 120);
        assert_eq!(
            enabled_cfg.trigger_bytes,
            std::num::NonZeroU64::new(262_144)
        );

        let bad_scope: ServerFile = toml::from_str(
            r#"
            [direct_paths]
            enabled = true
            scope = "internet"
            "#,
        )
        .expect("bad scope toml");
        assert!(bad_scope.direct_paths.to_broker_config().is_err());

        let bad_ttl: ServerFile = toml::from_str(
            r"
            [direct_paths]
            enabled = true
            grant_ttl_secs = 9999
            ",
        )
        .expect("bad ttl toml");
        assert!(bad_ttl.direct_paths.to_broker_config().is_err());

        let default_client: ClientFile = toml::from_str("").expect("empty client toml");
        assert_eq!(default_client.direct_scope().expect("default scope"), None);
        let lan_client: ClientFile =
            toml::from_str("direct_paths = \"lan\"\ndirect_listen_port = 41234\n")
                .expect("lan client");
        assert_eq!(
            lan_client.direct_scope().expect("lan scope"),
            Some(pqpn_proto::DirectScope::Lan)
        );
        assert_eq!(lan_client.direct_listen_port(), Ok(41234));
        assert_eq!(default_client.direct_listen_port(), Ok(0));
        let low_port: ClientFile = toml::from_str("direct_listen_port = 443\n").expect("low port");
        assert!(low_port.direct_listen_port().is_err());
        let bad_client: ClientFile =
            toml::from_str("direct_paths = \"wan\"\n").expect("bad client");
        assert!(bad_client.direct_scope().is_err());
    }
}
