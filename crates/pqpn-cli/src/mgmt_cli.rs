//! Gateway management and observability CLI (`pqpn manage`).
//!
//! Opens an authenticated `pqpn/v1` tunnel to the gateway, opens a virtual
//! `TcpOpen` stream targeting [`pqpn_transport::MGMT_TARGET`] (`@pqpn-mgmt`),
//! and exchanges `pqpn-mgmt/v1` newline-delimited JSON-RPC messages.

use std::fmt::Write as _;
use std::fs;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use clap::{Args, Subcommand};
use pqpn_crypto::{IdentityKeyPair, PeerId, pem_certs_to_der};
use pqpn_transport::{Liveness, MGMT_TARGET, TunnelMux};
use serde_json::{Map, Value};

use crate::config::{self, CliError, ClientFile, SuiteArg};
use crate::fleet;
use crate::kuipa_shim::{self, KuipaClientOptions};
use crate::{file_problem, missing, pick, read_secret_file, require_file};

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Query or administer a running gateway over `@pqpn-mgmt`.
#[derive(Debug, Args)]
pub(crate) struct MgmtArgs {
    /// Profile name (`~/.config/pqpn/<name>.toml`) or path to a config file
    /// [default: `client` if present].
    #[arg(short, long)]
    profile: Option<String>,
    /// Config file (TOML); same as giving a path as `--profile`.
    #[arg(short, long, conflicts_with = "profile")]
    config: Option<PathBuf>,
    /// Gateway `host:port` address.
    #[arg(long)]
    server: Option<String>,
    /// TLS SNI / HTTP/2 authority [default: host part of --server].
    #[arg(long)]
    sni: Option<String>,
    /// Pinned gateway ML-DSA `PeerId`.
    #[arg(long)]
    server_peer_id: Option<PeerId>,
    /// Path to client ML-DSA `identity.json` (or PKCS#8 PEM key, or `.sealed`).
    #[arg(long)]
    identity: Option<PathBuf>,
    /// Optional PEM X.509 client certificate chain.
    #[arg(long)]
    client_cert: Option<PathBuf>,
    /// PEM CA bundle for outer TLS verification.
    #[arg(long)]
    ca_cert: Option<PathBuf>,
    /// Post-quantum cipher suite strength [default: 768].
    #[arg(long, value_enum)]
    suite: Option<SuiteArg>,
    /// Management RPC timeout in seconds (1-300) [default: 10].
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=300))]
    timeout: u64,
    /// Output raw pretty-printed JSON from the gateway.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: MgmtCommand,
}

#[derive(Debug, Subcommand)]
enum MgmtCommand {
    /// Show gateway overview, role, uptime, and configuration.
    Info,
    /// Show live gateway traffic, handshake, and pool statistics.
    Stats,
    /// Show which device and role the gateway sees for this profile.
    Whoami,
    /// List devices you may see: owner, name, online state and last seen.
    Devices,
    /// Check whether a named device is online (`pqpn manage ping NAME`).
    Ping {
        /// Device name (case-insensitive) or a unique peer-ID prefix.
        name: String,
    },
    /// Show which resolver handles NAME on the gateway's DNS stub.
    Dns {
        /// Name to look up, e.g. `laptop.pqpn.internal` or `host.ipa.test`.
        name: String,
    },
    /// Inspect or disconnect active client sessions.
    Sessions {
        #[command(subcommand)]
        command: SessionsCommand,
    },
    /// List active direct peer-to-peer path grants (`pqpn-direct/v1`).
    Direct,
    /// Inspect or modify the gateway peer allowlist.
    Peers {
        #[command(subcommand)]
        command: PeersCommand,
    },
    /// Show L3 router pool and lease status.
    Router,
    /// Show who owns each routed prefix: the gateway or a device behind which it sits.
    Routes,
    /// Show traffic per device since the gateway started.
    Usage,
    /// List services other devices published to you with `pqpn share`.
    Shares,
    /// Inspect or kick interactive remote graphics (`pqpn screenshare`) hosts and sessions.
    Screenshare {
        #[command(subcommand)]
        command: ScreenshareMgmtCommand,
    },
    /// Show recent administrative actions (kicks, suspensions, invites, tokens, ...).
    Events {
        /// How many events to show (1-500).
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// Inspect, mint, or revoke browser-proxy bearer tokens.
    #[command(alias = "browser-tokens")]
    Tokens {
        #[command(subcommand)]
        command: TokensCommand,
    },
    /// Inspect, mint, or revoke one-time device invites.
    Invites {
        #[command(subcommand)]
        command: InvitesCommand,
    },
    /// Enroll many devices: one one-time invite each, so no device key is ever shared.
    Fleet {
        #[command(subcommand)]
        command: FleetCommand,
    },
    /// List, approve or deny devices waiting for enrollment approval.
    Enrollments {
        #[command(subcommand)]
        command: EnrollmentsCommand,
    },
    /// Send a raw `pqpn-mgmt/v1` RPC method with optional `KEY=VALUE` params.
    Raw {
        /// RPC method name (e.g. `gateway.info`).
        method: String,
        /// Optional `KEY=VALUE` string parameters.
        params: Vec<String>,
    },
    /// Bridge newline-delimited JSON-RPC requests over stdin/stdout on one persistent stream.
    Stdio {
        /// Ask for the passphrase or PIN of a sealed key with `{"prompt": TEXT}` on stdout
        /// and read `{"answer": SECRET}` from stdin, before the first response.
        #[arg(long)]
        prompt: bool,
    },
}

#[derive(Debug, Subcommand)]
enum SessionsCommand {
    /// List active authenticated sessions.
    List,
    /// Disconnect active session(s) by session ID or peer ID.
    Kick(KickArgs),
}

#[derive(Debug, Args)]
#[command(group(
    clap::ArgGroup::new("kick_target")
        .required(true)
        .multiple(false)
        .args(["session_id", "peer_id"])
))]
struct KickArgs {
    /// 32-character hex session ID to disconnect.
    #[arg(long)]
    session_id: Option<String>,
    /// Peer ID whose active session(s) should be disconnected.
    #[arg(long)]
    peer_id: Option<PeerId>,
}

#[derive(Debug, Subcommand)]
enum PeersCommand {
    /// List peer allowlist mode, authorized peers, and per-peer routes.
    List,
    /// Add a peer ID to the gateway's dynamic allowlist.
    Add {
        /// Peer ID to authorize.
        peer_id: PeerId,
    },
    /// Remove a peer ID from the running gateway's allowlist. Live only: a reload
    /// of `authorized_peers` or the join store brings it back, and certificate or
    /// kuipa admission is unaffected. Use `revoke` to keep a device out for good.
    Remove {
        /// Peer ID to remove.
        peer_id: PeerId,
    },
    /// Suspend a device: close its sessions and refuse it at every admission
    /// source until `resume`. Persists across restarts with `suspended_file`.
    Suspend {
        /// Peer ID to suspend.
        peer_id: PeerId,
    },
    /// Revoke a device for good: close its sessions, refuse it at every admission
    /// source, drop its join entry and cancel the invites it created. It needs a
    /// new identity and invite to join again.
    Revoke {
        /// Peer ID to revoke.
        peer_id: PeerId,
    },
    /// Lift a suspension; the device reconnects under its normal admission.
    Resume {
        /// Peer ID to resume.
        peer_id: PeerId,
    },
}

#[derive(Debug, Subcommand)]
enum TokensCommand {
    /// List registered browser-proxy token SHA-256 digests.
    List,
    /// Mint a new browser-proxy bearer token on the running gateway.
    Create {
        /// Label shown in `tokens list` (up to 64 bytes).
        #[arg(long)]
        label: Option<String>,
        /// Refuse the token after this many minutes.
        #[arg(long, value_name = "MINUTES", value_parser = clap::value_parser!(u64).range(1..=525_600))]
        ttl: Option<u64>,
        /// Access group of `server.toml` that decides what the token may reach. Repeat for several.
        #[arg(long, value_name = "NAME")]
        group: Vec<String>,
    },
    /// Revoke a browser-proxy token by its SHA-256 digest.
    Revoke {
        /// 64-hex SHA-256 digest (optional `sha256:` prefix).
        digest: String,
    },
}

#[derive(Debug, Subcommand)]
enum InvitesCommand {
    /// List pending one-time device invites.
    List,
    /// Mint a new one-time device invite on the running gateway.
    Create {
        /// Label recorded next to the device when it joins.
        #[arg(long, default_value = "device")]
        name: String,
        /// Minutes the invite stays valid (1-43200) [default: 60].
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=43200))]
        ttl: u64,
        /// Peer ID of a device this invite replaces: the new device takes over its
        /// entry (label, principal) and the old identity is retired and disconnected.
        /// Admin only; works for devices that joined with an invite.
        #[arg(long, value_name = "PEER_ID")]
        replaces: Option<String>,
        /// End the device's access this long after it joins (e.g. `7d`): for contractors.
        #[arg(long, value_name = "DURATION")]
        access_for: Option<String>,
    },
    /// Show the newest invite events: minted, redeemed, approved, revoked, replaced.
    History {
        /// Most events to show (1-500).
        #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u32).range(1..=500))]
        limit: u32,
    },
    /// Revoke a pending invite by its SHA-256 hash.
    Revoke {
        /// 64-hex SHA-256 hash (optional `sha256:` prefix).
        hash: String,
    },
}

#[derive(Debug, Subcommand)]
enum FleetCommand {
    /// Mint one invite per device and write `NAME.invite` files plus `fleet.json`.
    Create {
        /// Device names (also the label each device is recorded under).
        names: Vec<String>,
        /// File with one device name per line (`#` starts a comment).
        #[arg(long, value_name = "FILE")]
        names_file: Option<PathBuf>,
        /// Directory to create for the invite files (mode 0700; must not exist).
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
        /// Minutes each invite stays valid (1-43200) [default: 1440].
        #[arg(long, default_value_t = 1440, value_parser = clap::value_parser!(u64).range(1..=43200))]
        ttl: u64,
    },
    /// Show which devices of a fleet have enrolled.
    Status {
        /// The `fleet.json` written by `fleet create`.
        manifest: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum EnrollmentsCommand {
    /// List devices that redeemed an invite and wait for approval.
    List,
    /// Let a waiting device connect (retiring the device it replaces, if any).
    Approve {
        /// Peer ID of the waiting device.
        peer_id: String,
    },
    /// Turn a waiting device away.
    Deny {
        /// Peer ID of the waiting device.
        peer_id: String,
    },
}

pub(crate) struct MgmtSettings {
    server: String,
    sni: String,
    server_peer_id: PeerId,
    pub(crate) identity: PathBuf,
    client_cert: Option<PathBuf>,
    ca_cert: Option<PathBuf>,
    suite: SuiteArg,
    pub(crate) kuipa: KuipaClientOptions,
}

struct MgmtIdentity<'a> {
    identity: &'a Path,
    kuipa: &'a KuipaClientOptions,
}

impl pqpn_client::IdentitySource for MgmtIdentity<'_> {
    async fn identity(
        &self,
        h2: &pqpn_transport::H2Connection,
    ) -> Result<IdentityKeyPair, pqpn_client::BoxError> {
        if kuipa_shim::is_sealed_identity(self.identity) {
            kuipa_shim::unlock_sealed_identity(h2, self.identity, self.kuipa).await
        } else {
            Ok(IdentityKeyPair::from_key_bytes(&read_secret_file(
                self.identity,
            )?)?)
        }
    }
}

/// Open a fresh session from a client profile and ask the gateway to connect to
/// `target` (`host:port`, resolved by the gateway). Sends no payload to the target.
pub(crate) async fn probe_through_gateway(
    profile: Option<String>,
    config: Option<PathBuf>,
    target: &str,
    wait: Duration,
) -> Result<pqpn_transport::TcpProbe, CliError> {
    let args = MgmtArgs {
        profile,
        config,
        server: None,
        sni: None,
        server_peer_id: None,
        identity: None,
        client_cert: None,
        ca_cert: None,
        suite: None,
        timeout: 10,
        json: false,
        command: MgmtCommand::Info,
    };
    let mux = open_mgmt_mux(&resolve_mgmt_settings(&args)?).await?;
    Ok(mux.probe_tcp(target, wait).await?)
}

/// Measurements from [`measure_through_gateway`].
pub(crate) struct PerfReport {
    /// Round trips of a trivial RPC: client to gateway and back, nothing else.
    pub rpc_rtts: Vec<Duration>,
    /// Download rate of gateway replies, in bits per second.
    pub download_bps: Option<f64>,
    /// Time for the gateway to connect to the destination (acknowledgement
    /// arrival), when one was given; `None` entries mean refused or no answer.
    pub dest_connects: Vec<Option<Duration>>,
    /// Kernel-discovered path MTU of a plain TCP connection to the gateway.
    pub outer_path_mtu: Option<u32>,
}

/// Opt-in performance probes over one fresh session. Latency and throughput
/// are between this client and the gateway only; `dest` adds the gateway's
/// connect time to that destination so the two can be told apart.
pub(crate) async fn measure_through_gateway(
    profile: Option<String>,
    config: Option<PathBuf>,
    dest: Option<&str>,
) -> Result<PerfReport, CliError> {
    let args = MgmtArgs {
        profile,
        config,
        server: None,
        sni: None,
        server_peer_id: None,
        identity: None,
        client_cert: None,
        ca_cert: None,
        suite: None,
        timeout: 10,
        json: false,
        command: MgmtCommand::Info,
    };
    let settings = resolve_mgmt_settings(&args)?;
    #[cfg(target_os = "linux")]
    let outer_path_mtu = path_mtu_to(&settings.server).await;
    #[cfg(not(target_os = "linux"))]
    let outer_path_mtu = None;
    let mux = open_mgmt_mux(&settings).await?;
    let wait = Duration::from_secs(10);
    let none = Map::new();
    let mut rpc_rtts = Vec::new();
    for _ in 0..10 {
        let t = Instant::now();
        mgmt_rpc_call(&mux, "whoami", &none, wait).await?;
        rpc_rtts.push(t.elapsed());
    }
    let mut p = Map::new();
    p.insert("bytes".into(), Value::String("524288".into()));
    let (mut bytes, t) = (0u64, Instant::now());
    let mut download_bps = None;
    for _ in 0..4 {
        match mgmt_rpc_call(&mux, "perf.payload", &p, wait).await {
            Ok(v) => bytes += v.get("bytes").and_then(Value::as_u64).unwrap_or(0),
            // An older gateway has no perf.payload: report latency only.
            Err(_) if bytes == 0 => break,
            Err(e) => return Err(e),
        }
    }
    if bytes > 0 {
        download_bps = Some(
            f64::from(u32::try_from(bytes).unwrap_or(u32::MAX)) * 8.0 / t.elapsed().as_secs_f64(),
        );
    }
    let mut dest_connects = Vec::new();
    if let Some(dest) = dest {
        for _ in 0..5 {
            let t = Instant::now();
            dest_connects.push(match mux.probe_tcp(dest, wait).await? {
                pqpn_transport::TcpProbe::Connected => Some(t.elapsed()),
                _ => None,
            });
        }
    }
    Ok(PerfReport {
        rpc_rtts,
        download_bps,
        dest_connects,
        outer_path_mtu,
    })
}

/// Path MTU the kernel has learned for a TCP connection to `server` (Linux).
#[cfg(target_os = "linux")]
async fn path_mtu_to(server: &str) -> Option<u32> {
    let stream = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(server),
    )
    .await
    .ok()?
    .ok()?;
    let v6 = stream.peer_addr().ok()?.is_ipv6();
    let (level, opt) = if v6 {
        (libc::IPPROTO_IPV6, libc::IPV6_MTU)
    } else {
        (libc::IPPROTO_IP, libc::IP_MTU)
    };
    let mut mtu: libc::c_int = 0;
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).ok()?;
    // SAFETY: `mtu` and `len` are valid for the call; the fd is a live socket.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            level,
            opt,
            std::ptr::addr_of_mut!(mtu).cast(),
            &raw mut len,
        )
    };
    (rc == 0 && mtu > 0).then_some(mtu.unsigned_abs())
}

/// Profile selection shared by `pqpn whoami` and `pqpn ping`.
#[derive(Debug, Clone, Args)]
pub(crate) struct DirectoryArgs {
    /// Profile name (`~/.config/pqpn/<name>.toml`) or path to a config file
    /// [default: `client` if present].
    #[arg(short, long)]
    profile: Option<String>,
    /// Config file (TOML); same as giving a path as `--profile`.
    #[arg(short, long, conflicts_with = "profile")]
    config: Option<PathBuf>,
    /// Output raw pretty-printed JSON from the gateway.
    #[arg(long)]
    pub(crate) json: bool,
}

/// `pqpn ping NAME`: look a device up in the gateway's directory.
#[derive(Debug, Args)]
pub(crate) struct PingArgs {
    /// Device name (case-insensitive) or a unique peer-ID prefix.
    name: String,
    #[command(flatten)]
    dir: DirectoryArgs,
}

pub(crate) async fn run_whoami(args: DirectoryArgs) -> Result<(), CliError> {
    run_directory(args, MgmtCommand::Whoami).await
}

pub(crate) async fn run_ping(args: PingArgs) -> Result<(), CliError> {
    run_directory(args.dir, MgmtCommand::Ping { name: args.name }).await
}

#[derive(Debug, Subcommand)]
enum ScreenshareMgmtCommand {
    /// List registered online screenshare hosts.
    Hosts,
    /// List active and detached screenshare sessions.
    Sessions,
    /// Immediately terminate a screenshare session (admin only).
    Kick {
        /// Session ID to terminate.
        session_id: String,
    },
}

/// Authenticated tunnel + unlocked identity returned to `pqpn screenshare`.
pub(crate) struct ScreenshareLink {
    pub(crate) mux: TunnelMux,
    pub(crate) identity: IdentityKeyPair,
    pub(crate) extra_key: Option<IdentityKeyPair>,
    pub(crate) suite: pqpn_crypto::CipherSuite,
    pub(crate) client_trust_mode: Option<String>,
    pub(crate) client_trusted_seals: Vec<pqpn_screenshare::TrustedFleetSeal>,
}

struct CapturingIdentity<'a> {
    identity: &'a Path,
    extra_key: Option<&'a Path>,
    kuipa: &'a KuipaClientOptions,
    captured_bytes: std::sync::Mutex<Option<pqpn_crypto::SecretBuf>>,
    captured_extra: std::sync::Mutex<Option<IdentityKeyPair>>,
}

impl pqpn_client::IdentitySource for CapturingIdentity<'_> {
    async fn identity(
        &self,
        h2: &pqpn_transport::H2Connection,
    ) -> Result<IdentityKeyPair, pqpn_client::BoxError> {
        let (id, raw) = if kuipa_shim::is_sealed_identity(self.identity) {
            let id = kuipa_shim::unlock_sealed_identity(h2, self.identity, self.kuipa).await?;
            let raw = id.to_seed_json()?;
            (id, raw)
        } else {
            let bytes = read_secret_file(self.identity)?;
            let id = IdentityKeyPair::from_key_bytes(&bytes)?;
            (id, pqpn_crypto::SecretBuf::from_slice(&bytes))
        };
        *self
            .captured_bytes
            .lock()
            .expect("captured_bytes lock poisoned") = Some(raw);
        if let Some(extra) = self.extra_key {
            let extra_id = if kuipa_shim::is_sealed_identity(extra) {
                kuipa_shim::unlock_sealed_identity(h2, extra, self.kuipa).await?
            } else {
                IdentityKeyPair::from_key_bytes(&read_secret_file(extra)?)?
            };
            *self
                .captured_extra
                .lock()
                .expect("captured_extra lock poisoned") = Some(extra_id);
        }
        Ok(id)
    }
}

/// Open an authenticated gateway tunnel for `pqpn screenshare`, returning the
/// unlocked client identity (for mandatory nested E2E `pqpn/v1` handshakes)
/// and optionally unlocking a second `.sealed` key (such as the shared `kuipa`
/// fleet attestation key) on the same HTTPS/2 connection.
pub(crate) async fn open_screenshare_link(
    args: &DirectoryArgs,
    extra_key_path: Option<&Path>,
) -> Result<ScreenshareLink, CliError> {
    let mgmt_args = MgmtArgs {
        profile: args.profile.clone(),
        config: args.config.clone(),
        server: None,
        sni: None,
        server_peer_id: None,
        identity: None,
        client_cert: None,
        ca_cert: None,
        suite: None,
        timeout: 15,
        json: args.json,
        command: MgmtCommand::Whoami,
    };
    let file = load_mgmt_profile(&mgmt_args)?;
    let settings = resolve_mgmt_settings(&mgmt_args)?;

    let source = CapturingIdentity {
        identity: &settings.identity,
        extra_key: extra_key_path,
        kuipa: &settings.kuipa,
        captured_bytes: std::sync::Mutex::new(None),
        captured_extra: std::sync::Mutex::new(None),
    };
    let mux = open_mgmt_mux_as(&settings, &source).await?;
    let raw = source
        .captured_bytes
        .lock()
        .expect("captured_bytes lock poisoned")
        .take()
        .ok_or("failed to capture unlocked client identity")?;
    let identity = IdentityKeyPair::from_key_bytes(raw.as_ref())?;
    let extra_key = source
        .captured_extra
        .lock()
        .expect("captured_extra lock poisoned")
        .take();
    Ok(ScreenshareLink {
        mux,
        identity,
        extra_key,
        suite: settings.suite.into(),
        client_trust_mode: file.screenshare_host_trust,
        client_trusted_seals: file.screenshare_trusted_seals,
    })
}

fn screenshare_request(command: &ScreenshareMgmtCommand) -> Request {
    match command {
        ScreenshareMgmtCommand::Hosts => ("screenshare.list", Map::new(), format_screenshare_hosts),
        ScreenshareMgmtCommand::Sessions => {
            ("screenshare.list", Map::new(), format_screenshare_sessions)
        }
        ScreenshareMgmtCommand::Kick { session_id } => (
            "screenshare.kick",
            one_param("session_id", session_id.clone()),
            format_screenshare_kick,
        ),
    }
}

fn format_screenshare_hosts(val: &Value) -> String {
    let hosts = val
        .get("hosts")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    if hosts.is_empty() {
        return "No online screenshare hosts.".to_owned();
    }
    let mut out = String::new();
    for h in hosts {
        let name = h.get("name").and_then(Value::as_str).unwrap_or("(unnamed)");
        let peer = h.get("peer_id").and_then(Value::as_str).unwrap_or("");
        let active = h
            .get("active_sessions")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let max = h.get("max_sessions").and_then(Value::as_u64).unwrap_or(0);
        let short = peer.get(..12).unwrap_or(peer);
        let _ = writeln!(out, "{name:<18} {short}  sessions={active}/{max}");
    }
    out.trim_end().to_owned()
}

fn format_screenshare_sessions(val: &Value) -> String {
    let sessions = val
        .get("sessions")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    if sessions.is_empty() {
        return "No active or detached screenshare sessions.".to_owned();
    }
    let mut out = String::new();
    for s in sessions {
        let sid = s.get("session_id").and_then(Value::as_str).unwrap_or("");
        let host = s
            .get("host_name")
            .and_then(Value::as_str)
            .or_else(|| s.get("host_peer_id").and_then(Value::as_str))
            .unwrap_or("");
        let viewer = s
            .get("viewer_name")
            .and_then(Value::as_str)
            .or_else(|| s.get("viewer_peer_id").and_then(Value::as_str))
            .unwrap_or("");
        let prof = s.get("profile").and_then(Value::as_str).unwrap_or("");
        let state = s.get("state").and_then(Value::as_str).unwrap_or("");
        let _ = writeln!(
            out,
            "{sid}  host={host}  viewer={viewer}  profile={prof}  state={state}"
        );
    }
    out.trim_end().to_owned()
}

fn format_screenshare_kick(val: &Value) -> String {
    let kicked = val.get("kicked").and_then(Value::as_bool).unwrap_or(false);
    let sid = val.get("session_id").and_then(Value::as_str).unwrap_or("");
    if kicked {
        format!("Kicked screenshare session {sid}.")
    } else {
        format!("No screenshare session `{sid}`.")
    }
}

/// A management session kept for several requests, so a sealed key is opened
/// only once, and reopened if it ended.
pub(crate) struct MgmtLink {
    settings: MgmtSettings,
    mux: Option<TunnelMux>,
}

impl MgmtLink {
    /// Read the profile. Connects with the first [`call`](Self::call).
    pub(crate) fn new(args: &DirectoryArgs) -> Result<Self, CliError> {
        let settings = resolve_mgmt_settings(&MgmtArgs {
            profile: args.profile.clone(),
            config: args.config.clone(),
            server: None,
            sni: None,
            server_peer_id: None,
            identity: None,
            client_cert: None,
            ca_cert: None,
            suite: None,
            timeout: 10,
            json: true,
            command: MgmtCommand::Whoami,
        })?;
        Ok(Self {
            settings,
            mux: None,
        })
    }

    /// The raw reply to one request.
    pub(crate) async fn call(
        &mut self,
        method: &str,
        params: &Map<String, Value>,
    ) -> Result<Value, CliError> {
        let mux = match self.mux.take().filter(|mux| !mux.is_closed()) {
            Some(mux) => mux,
            None => open_mgmt_mux(&self.settings).await?,
        };
        let mux = self.mux.insert(mux);
        mgmt_rpc_call(mux, method, params, Duration::from_secs(10)).await
    }
}

async fn run_directory(args: DirectoryArgs, command: MgmtCommand) -> Result<(), CliError> {
    run_mgmt(MgmtArgs {
        profile: args.profile,
        config: args.config,
        server: None,
        sni: None,
        server_peer_id: None,
        identity: None,
        client_cert: None,
        ca_cert: None,
        suite: None,
        timeout: 10,
        json: args.json,
        command,
    })
    .await
}

pub(crate) async fn run_mgmt(args: MgmtArgs) -> Result<(), CliError> {
    #[cfg(target_os = "linux")]
    let mut settings = resolve_mgmt_settings(&args)?;
    #[cfg(not(target_os = "linux"))]
    let settings = resolve_mgmt_settings(&args)?;
    let timeout = Duration::from_secs(args.timeout);
    if let MgmtCommand::Stdio { prompt } = args.command {
        let lines = std::sync::Arc::new(StdinLines::spawn()?);
        #[cfg(target_os = "linux")]
        if prompt {
            settings.kuipa.prompter = Some(std::sync::Arc::new(StdioPrompter(
                std::sync::Arc::clone(&lines),
            )));
        }
        #[cfg(not(target_os = "linux"))]
        let _ = prompt;
        let mux = open_mgmt_mux(&settings).await?;
        return run_stdio_bridge(&mux, &lines, timeout).await;
    }
    let mux = open_mgmt_mux(&settings).await?;
    let res = dispatch_command(&mux, &args.command, Some(&settings), args.json, timeout).await;
    drop(mux);
    let output = res?;
    println!("{output}");
    Ok(())
}

fn load_mgmt_profile(args: &MgmtArgs) -> Result<ClientFile, CliError> {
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
        Some(p) => config::load(p)?,
        None => ClientFile::default(),
    })
}

fn resolve_mgmt_settings(args: &MgmtArgs) -> Result<MgmtSettings, CliError> {
    let hint = "Pass --server, --server-peer-id, and --identity, or use `--profile <NAME>`.";
    let file = load_mgmt_profile(args)?;
    let (server, _) = pick(args.server.clone(), file.server, None)
        .ok_or_else(|| missing("server", "--server", hint))?;
    let (sni, _) = pick(
        args.sni.clone(),
        file.sni,
        Some(config::host_of(&server).to_owned()),
    )
    .unwrap();
    let server_peer_id = match (args.server_peer_id, file.server_peer_id.as_deref()) {
        (Some(id), _) => id,
        (None, Some(t)) => config::parse_peer(t, "server_peer_id")?,
        (None, None) => return Err(missing("server_peer_id", "--server-peer-id", hint)),
    };
    let (identity, _) = pick(args.identity.clone(), file.identity, None)
        .ok_or_else(|| missing("identity", "--identity", hint))?;
    require_file("identity", &identity)?;

    let client_cert = args.client_cert.clone().or(file.client_cert);
    if let Some(p) = &client_cert {
        require_file("client_cert", p)?;
    }
    let ca_cert = args.ca_cert.clone().or(file.ca_cert);
    if let Some(p) = &ca_cert {
        require_file("ca_cert", p)?;
    }
    if let Some(p) = &file.kuipa_passphrase_file {
        require_file("kuipa_passphrase_file", p)?;
    }
    if let Some(p) = &file.kuipa_passkey_pin_file {
        require_file("kuipa_passkey_pin_file", p)?;
    }
    if let Some(p) = &file.kuipa_host_keytab {
        require_file("kuipa_host_keytab", p)?;
    }
    let suite = match (args.suite, file.suite.as_deref()) {
        (Some(s), _) => s,
        (None, Some("768") | None) => SuiteArg::Cat3,
        (None, Some("1024")) => SuiteArg::Cat5,
        (None, Some(other)) => {
            return Err(format!("suite `{other}` is not valid; use 768 or 1024").into());
        }
    };

    Ok(MgmtSettings {
        server,
        sni,
        server_peer_id,
        identity,
        client_cert,
        ca_cert,
        suite,
        kuipa: KuipaClientOptions {
            bin: file.kuipa_bin.unwrap_or_else(|| "kuipa".to_owned()),
            passphrase_file: file.kuipa_passphrase_file,
            passphrase_secret: None,
            passkey_pin_file: file.kuipa_passkey_pin_file,
            passkey_pin_secret: None,
            request: file.kuipa_request,
            #[cfg(target_os = "linux")]
            prompter: None,
            #[cfg(target_os = "linux")]
            run_as: None,
            host_keytab: file.kuipa_host_keytab,
        },
    })
}

/// The settings in the profile at `path`.
pub(crate) fn settings_of_profile(path: &Path) -> Result<MgmtSettings, CliError> {
    resolve_mgmt_settings(&MgmtArgs {
        profile: None,
        config: Some(path.to_owned()),
        server: None,
        sni: None,
        server_peer_id: None,
        identity: None,
        client_cert: None,
        ca_cert: None,
        suite: None,
        timeout: 10,
        json: false,
        command: MgmtCommand::Info,
    })
}

async fn open_mgmt_mux(settings: &MgmtSettings) -> Result<TunnelMux, CliError> {
    open_mgmt_mux_as(
        settings,
        &MgmtIdentity {
            identity: &settings.identity,
            kuipa: &settings.kuipa,
        },
    )
    .await
}

fn session_params(settings: &MgmtSettings) -> Result<pqpn_client::SessionParams, CliError> {
    Ok(pqpn_client::SessionParams {
        gateways: vec![(settings.server.clone(), settings.sni.clone())],
        server_peer_id: settings.server_peer_id,
        suite: settings.suite.into(),
        ca_pem: settings.ca_cert.as_ref().map(fs::read).transpose()?,
        client_cert_chain: match &settings.client_cert {
            Some(path) => {
                let pem =
                    fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
                pem_certs_to_der(&pem)?
            }
            None => Vec::new(),
        },
        shards: 1,
        socket_hook: None,
        liveness: Liveness::DEFAULT,
        allow_default_route: None,
    })
}

/// Connect to the gateway without showing it an identity.
pub(crate) async fn connect_only(
    settings: &MgmtSettings,
) -> Result<pqpn_client::Session<pqpn_client::Connected>, CliError> {
    Ok(pqpn_client::Session::new(session_params(settings)?)
        .connect(&settings.server, &settings.sni)
        .await?)
}

/// Open a session with the identity from `source` instead of the one in `settings`.
pub(crate) async fn open_mgmt_mux_as(
    settings: &MgmtSettings,
    source: &impl pqpn_client::IdentitySource,
) -> Result<TunnelMux, CliError> {
    let est = pqpn_client::open_session(&session_params(settings)?, source)
        .await?
        .into_state();
    tracing::debug!(
        gateway = %est.peer_id,
        session = %est.session_id,
        "opened management tunnel"
    );
    Ok(est.mux)
}

type Formatter = fn(&Value) -> String;
type Request = (&'static str, Map<String, Value>, Formatter);

fn one_param(key: &str, value: impl Into<String>) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert(key.into(), Value::String(value.into()));
    p
}

fn sessions_request(command: &SessionsCommand) -> Request {
    match command {
        SessionsCommand::List => ("sessions.list", Map::new(), format_sessions),
        SessionsCommand::Kick(kick) => {
            let mut p = Map::new();
            if let Some(sid) = &kick.session_id {
                p.insert("session_id".into(), Value::String(sid.clone()));
            } else if let Some(pid) = kick.peer_id {
                p.insert("peer_id".into(), Value::String(pid.to_string()));
            }
            ("sessions.kick", p, format_kick)
        }
    }
}

fn peers_request(command: &PeersCommand) -> Request {
    match command {
        PeersCommand::List => ("peers.list", Map::new(), format_peers),
        PeersCommand::Suspend { peer_id } => (
            "peers.suspend",
            one_param("peer_id", peer_id.to_string()),
            format_peer_suspend,
        ),
        PeersCommand::Revoke { peer_id } => (
            "peers.revoke",
            one_param("peer_id", peer_id.to_string()),
            format_peer_revoke,
        ),
        PeersCommand::Resume { peer_id } => (
            "peers.resume",
            one_param("peer_id", peer_id.to_string()),
            format_peer_suspend,
        ),
        PeersCommand::Add { peer_id } => (
            "peers.add",
            one_param("peer_id", peer_id.to_string()),
            format_peer_add,
        ),
        PeersCommand::Remove { peer_id } => (
            "peers.remove",
            one_param("peer_id", peer_id.to_string()),
            format_peer_remove,
        ),
    }
}

fn enrollments_request(command: &EnrollmentsCommand) -> Request {
    match command {
        EnrollmentsCommand::List => ("enrollments.list", Map::new(), format_enrollments_list),
        EnrollmentsCommand::Approve { peer_id } => (
            "enrollments.approve",
            one_param("peer_id", peer_id.clone()),
            format_enrollment_decision,
        ),
        EnrollmentsCommand::Deny { peer_id } => (
            "enrollments.deny",
            one_param("peer_id", peer_id.clone()),
            format_enrollment_decision,
        ),
    }
}

fn tokens_request(command: &TokensCommand) -> Result<Request, CliError> {
    Ok(match command {
        TokensCommand::List => ("browser_tokens.list", Map::new(), format_tokens_list),
        TokensCommand::Create { label, ttl, group } => {
            let mut p = Map::new();
            if let Some(label) = label {
                p.insert("label".into(), Value::String(label.clone()));
            }
            if let Some(ttl) = ttl {
                p.insert("ttl_secs".into(), Value::String((ttl * 60).to_string()));
            }
            if !group.is_empty() {
                p.insert("groups".into(), Value::String(group.join(",")));
            }
            ("browser_tokens.create", p, format_token_create)
        }
        TokensCommand::Revoke { digest } => (
            "browser_tokens.revoke",
            one_param("digest", normalize_digest(digest)?),
            format_token_revoke,
        ),
    })
}

async fn fleet_command(
    mux: &TunnelMux,
    settings: Option<&MgmtSettings>,
    command: &FleetCommand,
    timeout: Duration,
) -> Result<String, CliError> {
    match command {
        FleetCommand::Create {
            names,
            names_file,
            out,
            ttl,
        } => {
            fleet_create(
                mux,
                settings,
                names,
                names_file.as_deref(),
                out,
                *ttl,
                timeout,
            )
            .await
        }
        FleetCommand::Status { manifest } => {
            let text = fs::read_to_string(manifest)
                .map_err(|e| format!("cannot read {}: {e}", manifest.display()))?;
            let manifest: fleet::Manifest = serde_json::from_str(&text)
                .map_err(|e| format!("{} is not a fleet manifest: {e}", manifest.display()))?;
            let list = mgmt_rpc_call(mux, "invites.list", &Map::new(), timeout).await?;
            let mut p = Map::new();
            p.insert("limit".into(), Value::String("500".into()));
            let history = mgmt_rpc_call(mux, "invites.history", &p, timeout).await?;
            Ok(fleet::format_status(
                &manifest,
                &list,
                &history,
                crate::status::now_unix(),
            ))
        }
    }
}

async fn dispatch_command(
    mux: &TunnelMux,
    command: &MgmtCommand,
    settings: Option<&MgmtSettings>,
    json_output: bool,
    timeout: Duration,
) -> Result<String, CliError> {
    let (method, params, formatter): Request = match command {
        MgmtCommand::Info => ("gateway.info", Map::new(), format_info),
        MgmtCommand::Whoami => ("whoami", Map::new(), format_whoami),
        MgmtCommand::Devices => ("directory.list", Map::new(), format_devices),
        MgmtCommand::Ping { name } => {
            let val = mgmt_rpc_call(mux, "directory.list", &Map::new(), timeout).await?;
            let (text, up) = ping_report(&val, name);
            if !up {
                return Err(text.into());
            }
            return Ok(text);
        }
        MgmtCommand::Dns { name } => {
            let mut p = Map::new();
            p.insert("name".into(), Value::String(name.clone()));
            ("dns.resolve", p, format_dns)
        }
        MgmtCommand::Stats => ("gateway.stats", Map::new(), format_stats),
        MgmtCommand::Sessions { command } => sessions_request(command),
        MgmtCommand::Direct => ("direct.list", Map::new(), format_direct_paths),
        MgmtCommand::Peers { command } => peers_request(command),
        MgmtCommand::Router => ("router.status", Map::new(), format_router),
        MgmtCommand::Routes => ("routes.list", Map::new(), format_routes),
        MgmtCommand::Usage => ("usage.list", Map::new(), format_usage),
        MgmtCommand::Shares => ("shares.list", Map::new(), format_shares),
        MgmtCommand::Screenshare { command } => screenshare_request(command),
        MgmtCommand::Events { limit } => {
            let mut p = Map::new();
            p.insert("limit".into(), Value::String(limit.to_string()));
            ("events.list", p, format_events)
        }
        MgmtCommand::Tokens { command } => tokens_request(command)?,
        MgmtCommand::Invites { command } => match command {
            InvitesCommand::List => ("invites.list", Map::new(), format_invites_list),
            InvitesCommand::Create {
                name,
                ttl,
                replaces,
                access_for,
            } => {
                let mut p = Map::new();
                if let Some(a) = access_for {
                    let secs = crate::share::parse_duration(a)?.as_secs();
                    p.insert("access_secs".into(), Value::String(secs.to_string()));
                }
                p.insert("label".into(), Value::String(name.clone()));
                if let Some(old) = replaces {
                    p.insert("replaces".into(), Value::String(old.clone()));
                }
                p.insert("ttl_secs".into(), Value::String((ttl * 60).to_string()));
                let val = mgmt_rpc_call(mux, "invites.create", &p, timeout).await?;
                if json_output {
                    return Ok(serde_json::to_string_pretty(&val)
                        .map_err(|e| format!("JSON formatting error: {e}"))?);
                }
                return Ok(format_invite_create(&val, settings));
            }
            InvitesCommand::History { limit } => {
                let mut p = Map::new();
                p.insert("limit".into(), Value::String(limit.to_string()));
                ("invites.history", p, format_invites_history)
            }
            InvitesCommand::Revoke { hash } => {
                let norm = normalize_digest(hash)?;
                let mut p = Map::new();
                p.insert("hash".into(), Value::String(norm));
                ("invites.revoke", p, format_invite_revoke)
            }
        },
        MgmtCommand::Fleet { command } => {
            return fleet_command(mux, settings, command, timeout).await;
        }
        MgmtCommand::Enrollments { command } => enrollments_request(command),
        MgmtCommand::Raw { method, params } => {
            let p = parse_kv_params(params)?;
            let val = mgmt_rpc_call(mux, method, &p, timeout).await?;
            return Ok(serde_json::to_string_pretty(&val)
                .map_err(|e| format!("JSON formatting error: {e}"))?);
        }
        MgmtCommand::Stdio { .. } => {
            return Err("stdio bridge must be started via `pqpn manage stdio`".into());
        }
    };

    let val = mgmt_rpc_call(mux, method, &params, timeout).await?;
    if json_output {
        Ok(
            serde_json::to_string_pretty(&val)
                .map_err(|e| format!("JSON formatting error: {e}"))?,
        )
    } else {
        Ok(formatter(&val))
    }
}

/// Mint one invite per name; on any failure the invites already minted are revoked.
async fn fleet_create(
    mux: &TunnelMux,
    settings: Option<&MgmtSettings>,
    names: &[String],
    names_file: Option<&Path>,
    out: &Path,
    ttl: u64,
    timeout: Duration,
) -> Result<String, CliError> {
    use std::os::unix::fs::DirBuilderExt as _;
    let names = fleet::collect_names(names, names_file)?;
    let settings = settings.ok_or("fleet create needs a client profile to build invite URIs")?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(out)
        .map_err(|e| format!("cannot create {}: {e}", out.display()))?;
    let mut members = Vec::new();
    let mut result = Ok(());
    for name in &names {
        let mut p = Map::new();
        p.insert("label".into(), Value::String(name.clone()));
        p.insert("ttl_secs".into(), Value::String((ttl * 60).to_string()));
        let step = async {
            let val = mgmt_rpc_call(mux, "invites.create", &p, timeout).await?;
            let text = format_invite_create(&val, Some(settings));
            let uri = text
                .lines()
                .find_map(|l| l.strip_prefix("Invite URI (one-time): "))
                .ok_or("could not build an invite URI")?;
            fleet::write_private(&out.join(format!("{name}.invite")), &format!("{uri}\n"))?;
            members.push(fleet::Member {
                name: name.clone(),
                hash: str_field(&val, "hash").to_owned(),
                expiry_unix: val.get("expiry_unix").and_then(Value::as_u64).unwrap_or(0),
            });
            Ok::<(), CliError>(())
        };
        if let Err(e) = step.await {
            result = Err(e);
            break;
        }
    }
    if let Err(e) = result {
        for m in &members {
            let mut p = Map::new();
            p.insert("hash".into(), Value::String(m.hash.clone()));
            let _ = mgmt_rpc_call(mux, "invites.revoke", &p, timeout).await;
            let _ = fs::remove_file(out.join(format!("{}.invite", m.name)));
        }
        let _ = fs::remove_dir(out);
        return Err(format!("fleet create failed, minted invites were revoked: {e}").into());
    }
    let manifest = serde_json::to_string_pretty(&fleet::Manifest { devices: members })
        .map_err(|e| format!("JSON formatting error: {e}"))?;
    fleet::write_private(&out.join("fleet.json"), &manifest)?;
    Ok(format!(
        "Wrote {} one-time invite(s) to {} (valid {ttl} min). Give each device only its own file;\n\
         each generates its own key when it redeems it (`pqpn join`). Check progress with\n\
         `pqpn manage fleet status {}`.",
        names.len(),
        out.display(),
        out.join("fleet.json").display()
    ))
}

pub(crate) async fn mgmt_rpc_call(
    mux: &TunnelMux,
    method: &str,
    params: &Map<String, Value>,
    timeout: Duration,
) -> Result<Value, CliError> {
    let (sid, mut rx) = mux.open_tcp_stream(MGMT_TARGET).await?;
    let mut payload = serde_json::json!({
        "id": 1,
        "method": method,
        "params": params,
    })
    .to_string();
    payload.push('\n');

    let send_res = mux.send_tcp_data(sid, payload.into_bytes()).await;
    if let Err(err) = send_res {
        mux.close_tcp_stream(sid).await;
        return Err(err.into());
    }

    let read_res = tokio::time::timeout(timeout, async {
        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = rx.recv().await {
            buf.extend_from_slice(&chunk);
            if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
                return Ok(buf[..nl].to_vec());
            }
            if buf.len() > MAX_RESPONSE_BYTES {
                return Err(CliError::from(
                    "management RPC response exceeded 1 MiB limit",
                ));
            }
        }
        Err(CliError::from(
            "gateway refused or closed @pqpn-mgmt stream (check observer_peers / admin_peers on the gateway)",
        ))
    })
    .await;

    mux.close_tcp_stream(sid).await;

    let line_bytes = match read_res {
        Ok(res) => res?,
        Err(_) => {
            return Err(format!(
                "management RPC '{method}' timed out after {}s",
                timeout.as_secs()
            )
            .into());
        }
    };
    let line = std::str::from_utf8(&line_bytes)
        .map_err(|e| format!("invalid UTF-8 in management response: {e}"))?
        .trim();
    let resp: Value = serde_json::from_str(line)
        .map_err(|e| format!("invalid JSON in management response: {e}"))?;
    if resp.get("ok").and_then(Value::as_bool) != Some(true) {
        let msg = resp
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("unknown management error");
        return Err(format!("gateway management error: {msg}").into());
    }
    Ok(resp.get("result").cloned().unwrap_or(Value::Null))
}

/// Lines of stdin. Requests that come before the answer to a prompt wait.
struct StdinLines(tokio::sync::Mutex<StdinQueue>);

struct StdinQueue {
    rx: tokio::sync::mpsc::UnboundedReceiver<Result<String, String>>,
    waiting: std::collections::VecDeque<String>,
}

impl StdinLines {
    fn new(rx: tokio::sync::mpsc::UnboundedReceiver<Result<String, String>>) -> Self {
        Self(tokio::sync::Mutex::new(StdinQueue {
            rx,
            waiting: std::collections::VecDeque::new(),
        }))
    }

    fn spawn() -> Result<Self, CliError> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        spawn_stdin_reader(tx)?;
        Ok(Self::new(rx))
    }

    /// The next request, or `None` at the end of stdin.
    async fn next(&self) -> Option<Result<String, String>> {
        let mut queue = self.0.lock().await;
        match queue.waiting.pop_front() {
            Some(line) => Some(Ok(line)),
            None => queue.rx.recv().await,
        }
    }

    /// The next `{"answer": SECRET}`.
    #[cfg(any(target_os = "linux", test))]
    async fn answer(&self) -> Result<String, CliError> {
        let mut queue = self.0.lock().await;
        loop {
            let line = queue
                .rx
                .recv()
                .await
                .ok_or("cancelled: the key was not opened")?
                .map_err(|e| format!("stdin read failed: {e}"))?;
            match serde_json::from_str::<StdinAnswer>(&line) {
                Ok(StdinAnswer { answer }) => {
                    line.into_bytes().fill(0);
                    return Ok(answer);
                }
                Err(_) => queue.waiting.push_back(line),
            }
        }
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(serde::Deserialize)]
struct StdinAnswer {
    answer: String,
}

/// Has whoever drives `pqpn manage stdio` ask the user.
#[cfg(target_os = "linux")]
struct StdioPrompter(std::sync::Arc<StdinLines>);

#[cfg(target_os = "linux")]
impl kuipa_shim::KuipaPrompter for StdioPrompter {
    fn prompt_secret<'a>(
        &'a self,
        message: &'a str,
        _secret_key: &'a str,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<String, CliError>> + Send + 'a>> {
        Box::pin(async move {
            println!("{}", serde_json::json!({ "prompt": message }));
            self.0.answer().await
        })
    }
}

fn spawn_stdin_reader(
    line_tx: tokio::sync::mpsc::UnboundedSender<Result<String, String>>,
) -> Result<(), CliError> {
    use std::io::BufRead as _;

    std::thread::Builder::new()
        .name("pqpn-mgmt-stdin".to_owned())
        .spawn(move || {
            let stdin = std::io::stdin();
            let mut reader = stdin.lock();
            let mut buf = String::new();
            loop {
                buf.clear();
                match reader.read_line(&mut buf) {
                    Ok(0) => break,
                    Ok(_) => {
                        if line_tx.send(Ok(std::mem::take(&mut buf))).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = line_tx.send(Err(e.to_string()));
                        break;
                    }
                }
            }
        })
        .map_err(|e| format!("failed to spawn stdin reader thread: {e}"))?;
    Ok(())
}

async fn run_stdio_bridge(
    mux: &TunnelMux,
    lines: &StdinLines,
    timeout: Duration,
) -> Result<(), CliError> {
    use std::io::Write as _;

    let (sid, mut rx) = mux.open_tcp_stream(MGMT_TARGET).await?;
    let mut recv_buf: Vec<u8> = Vec::new();
    let write_stdout = |bytes: &[u8]| -> Result<(), CliError> {
        let mut out = std::io::stdout().lock();
        out.write_all(bytes)
            .map_err(|e| format!("stdout write failed: {e}"))?;
        out.flush()
            .map_err(|e| format!("stdout flush failed: {e}"))?;
        Ok(())
    };

    loop {
        let Some(raw_res) = lines.next().await else {
            mux.close_tcp_stream(sid).await;
            return Ok(());
        };
        let raw_line = raw_res.map_err(|e| format!("stdin read failed: {e}"))?;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if serde_json::from_str::<Value>(trimmed).is_err() {
            write_stdout(b"{\"id\":0,\"ok\":false,\"error\":\"invalid JSON request\"}\n")?;
            continue;
        }
        let mut payload = trimmed.as_bytes().to_vec();
        payload.push(b'\n');
        if let Err(err) = mux.send_tcp_data(sid, payload).await {
            mux.close_tcp_stream(sid).await;
            return Err(err.into());
        }

        let resp_line = tokio::time::timeout(timeout, async {
            loop {
                if let Some(nl) = recv_buf.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = recv_buf.drain(..=nl).collect();
                    return Ok(line);
                }
                let Some(chunk) = rx.recv().await else {
                    return Err(CliError::from(
                        "gateway refused or closed @pqpn-mgmt stream (check observer_peers / admin_peers on the gateway)",
                    ));
                };
                recv_buf.extend_from_slice(&chunk);
                if recv_buf.len() > MAX_RESPONSE_BYTES {
                    return Err(CliError::from(
                        "management RPC response exceeded 1 MiB limit",
                    ));
                }
            }
        })
        .await;

        let line = match resp_line {
            Ok(Ok(line)) => line,
            Ok(Err(err)) => {
                mux.close_tcp_stream(sid).await;
                return Err(err);
            }
            Err(_) => {
                mux.close_tcp_stream(sid).await;
                return Err(
                    format!("management RPC timed out after {}s", timeout.as_secs()).into(),
                );
            }
        };
        write_stdout(&line)?;
    }
}

fn parse_kv_params(pairs: &[String]) -> Result<Map<String, Value>, CliError> {
    let mut map = Map::new();
    for pair in pairs {
        let Some((k, v)) = pair.split_once('=') else {
            return Err(format!("invalid param `{pair}`: expected KEY=VALUE").into());
        };
        if k.is_empty() {
            return Err(format!("invalid param `{pair}`: empty key").into());
        }
        map.insert(k.to_owned(), Value::String(v.to_owned()));
    }
    Ok(map)
}

fn normalize_digest(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid token digest `{raw}`: expected 64 hex characters (optional `sha256:` prefix)"
        )
        .into());
    }
    Ok(hex_part.to_ascii_lowercase())
}

fn format_uptime(secs: u64) -> String {
    let d = secs / 86_400;
    let h = (secs % 86_400) / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if d > 0 {
        format!("{d}d {h}h {m}m")
    } else if h > 0 {
        format!("{h}h {m}m {s}s")
    } else if m > 0 {
        format!("{m}m {s}s")
    } else {
        format!("{s}s")
    }
}

fn str_field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("-")
}

fn str_array(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn format_info(v: &Value) -> String {
    let uptime = v
        .get("uptime_secs")
        .and_then(Value::as_u64)
        .map_or_else(|| "-".to_owned(), format_uptime);
    let active_sessions = v
        .get("active_sessions")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mtu = v.get("mtu").and_then(Value::as_u64).unwrap_or(0);
    let timeout = v
        .get("dead_peer_timeout_secs")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let routes = str_array(v, "pushed_routes");
    let dns = str_array(v, "dns_servers");
    let mut features = Vec::new();
    if v.get("proxy_protocol").and_then(Value::as_bool) == Some(true) {
        features.push("proxy-protocol");
    }
    if v.get("browser_proxy_enabled").and_then(Value::as_bool) == Some(true) {
        features.push("browser-proxy");
    }
    if v.get("kuipa_relay_enabled").and_then(Value::as_bool) == Some(true) {
        features.push("kuipa-relay");
    }
    if v.get("join_enabled").and_then(Value::as_bool) == Some(true) {
        features.push("join");
    }

    let mut out = String::new();
    let _ = writeln!(out, "Gateway PeerId:    {}", str_field(v, "peer_id"));
    let _ = writeln!(out, "Role:              {}", str_field(v, "role"));
    let _ = writeln!(out, "Version:           {}", str_field(v, "version"));
    let _ = writeln!(out, "Uptime:            {uptime}");
    let _ = writeln!(out, "Active sessions:   {active_sessions}");
    let _ = writeln!(out, "MTU:               {mtu}");
    let _ = writeln!(out, "Subnet:            {}", str_field(v, "subnet"));
    let _ = writeln!(out, "IPv6 subnet:       {}", str_field(v, "ipv6_subnet"));
    let _ = writeln!(
        out,
        "Pushed routes:     {}",
        if routes.is_empty() {
            "-".to_owned()
        } else {
            routes.join(", ")
        }
    );
    let _ = writeln!(
        out,
        "DNS servers:       {}",
        if dns.is_empty() {
            "-".to_owned()
        } else {
            dns.join(", ")
        }
    );
    let _ = writeln!(out, "Dead-peer timeout: {timeout}s");
    if let Some(at) = v.get("tls_not_after").and_then(Value::as_u64) {
        let _ = writeln!(
            out,
            "TLS certificate:   {}",
            if at <= now_secs() {
                "EXPIRED".to_owned()
            } else {
                format!("expires in {}", format_uptime(at - now_secs()))
            }
        );
    }
    let _ = write!(
        out,
        "Features:          {}",
        if features.is_empty() {
            "none".to_owned()
        } else {
            features.join(", ")
        }
    );
    out
}

fn format_direct_paths(value: &Value) -> String {
    let Some(list) = value.as_array() else {
        return value.to_string();
    };
    if list.is_empty() {
        return "no active direct peer paths".to_owned();
    }
    let mut out = format!(
        "{:<16}  {:<16}  {:<16}  {:<5}  {:<12}  {}\n",
        "GRANT", "PEER A", "PEER B", "EPOCH", "DROPS(A/B)", "BYTES(A/B)"
    );
    for item in list {
        let gid = item["grant_id"].as_str().unwrap_or("-");
        let gid_short = &gid[..gid.len().min(16)];
        let first_peer = item["peer_a"].as_str().unwrap_or("-");
        let first_short = &first_peer[..first_peer.len().min(16)];
        let second_peer = item["peer_b"].as_str().unwrap_or("-");
        let second_short = &second_peer[..second_peer.len().min(16)];
        let epoch = item["policy_epoch"].as_u64().unwrap_or(0);
        let drops_a = item["policy_drops_a"].as_u64().unwrap_or(0);
        let drops_b = item["policy_drops_b"].as_u64().unwrap_or(0);
        let bytes_a =
            item["tx_bytes_a"].as_u64().unwrap_or(0) + item["rx_bytes_a"].as_u64().unwrap_or(0);
        let bytes_b =
            item["tx_bytes_b"].as_u64().unwrap_or(0) + item["rx_bytes_b"].as_u64().unwrap_or(0);
        let _ = writeln!(
            out,
            "{gid_short:<16}  {first_short:<16}  {second_short:<16}  {epoch:<5}  {drops_a}/{drops_b:<10}  {bytes_a}/{bytes_b}"
        );
    }
    out.trim_end().to_owned()
}

fn format_sessions(v: &Value) -> String {
    let Some(arr) = v.as_array() else {
        return "(invalid sessions payload)".to_owned();
    };
    if arr.is_empty() {
        return "(no active sessions)".to_owned();
    }
    let mut out = format!(
        "{:<32}  {:<18}  {:<64}  {:<15}  {:<39}  {:<5}  {}",
        "SESSION", "NAME", "PEER", "IPV4", "IPV6", "EPOCH", "UPTIME"
    );
    for item in arr {
        let sid = str_field(item, "session_id");
        let label = str_field(item, "label");
        let peer = str_field(item, "peer_id");
        let v4 = str_field(item, "assigned_ipv4");
        let v6 = str_field(item, "assigned_ipv6");
        let epoch = item.get("epoch").and_then(Value::as_u64).unwrap_or(0);
        let up = item
            .get("connected_secs")
            .and_then(Value::as_u64)
            .map_or_else(|| "-".to_owned(), format_uptime);
        let _ = write!(
            out,
            "\n{sid:<32}  {label:<18}  {peer:<64}  {v4:<15}  {v6:<39}  {epoch:<5}  {up}"
        );
    }
    out
}

fn format_kick(v: &Value) -> String {
    let kicked = v.get("kicked").and_then(Value::as_u64).unwrap_or(0);
    format!("Kicked {kicked} session(s).{}", admission_text(v))
}

/// One line saying whether the device may reconnect and which source decides.
fn admission_text(v: &Value) -> String {
    let Some(a) = v.get("admission") else {
        return String::new();
    };
    let other = a.get("other_sources").and_then(Value::as_bool) == Some(true);
    let tail = if other {
        " A certificate or kuipa policy may also admit it."
    } else {
        ""
    };
    match str_field(a, "state") {
        "revoked" if other => "\nReconnect: refused (revoked). Its user may still enroll \
            another device through kuipa or a new certificate; revoke that access there."
            .to_owned(),
        "revoked" => "\nReconnect: refused (revoked).".to_owned(),
        "suspended" => "\nReconnect: refused (suspended; `peers resume` lifts it).".to_owned(),
        "allowlist" => format!("\nReconnect: allowed (on the allowlist).{tail}"),
        _ if other => "\nReconnect: only through certificate or kuipa admission.".to_owned(),
        _ => "\nReconnect: refused (not on the allowlist).".to_owned(),
    }
}

fn format_peer_suspend(v: &Value) -> String {
    let peer = str_field(v, "peer_id");
    let closed = v
        .get("sessions_closed")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let head = if v.get("suspended").is_some() {
        let changed = v.get("suspended").and_then(Value::as_bool) == Some(true);
        let persistent = v.get("persistent").and_then(Value::as_bool) == Some(true);
        format!(
            "{} {peer}; closed {closed} session(s).{}",
            if changed {
                "Suspended"
            } else {
                "Already suspended:"
            },
            if persistent {
                ""
            } else {
                " Lasts until the gateway restarts (set `suspended_file` to keep it)."
            }
        )
    } else if v.get("resumed").and_then(Value::as_bool) == Some(true) {
        format!("Resumed {peer}.")
    } else {
        format!("{peer} was not suspended.")
    };
    format!("{head}{}", admission_text(v))
}

fn format_peer_revoke(v: &Value) -> String {
    let count = |key| v.get(key).and_then(Value::as_u64).unwrap_or(0);
    let mut out = format!(
        "{} {}; closed {} session(s).",
        if v.get("revoked").and_then(Value::as_bool) == Some(true) {
            "Revoked"
        } else {
            "Already revoked:"
        },
        str_field(v, "peer_id"),
        count("sessions_closed"),
    );
    if count("invites_revoked") > 0 {
        let _ = write!(
            out,
            " Cancelled {} pending invite(s) that it created or that were to replace it.",
            count("invites_revoked")
        );
    }
    out + &admission_text(v)
}

fn device_name(d: &Value) -> String {
    d.get("name")
        .and_then(Value::as_str)
        .map_or_else(|| str_field(d, "peer_id").to_owned(), str::to_owned)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn age_text(unix_secs: u64) -> String {
    format!(
        "{} ago",
        format_uptime(now_secs().saturating_sub(unix_secs))
    )
}

fn device_state(d: &Value) -> String {
    if d.get("online").and_then(Value::as_bool) == Some(true) {
        let ip = d
            .get("assigned_ipv4")
            .and_then(Value::as_str)
            .unwrap_or("-");
        let up = d
            .get("connected_secs")
            .and_then(Value::as_u64)
            .map_or_else(String::new, |s| format!(", connected {}", format_uptime(s)));
        format!("online ({ip}{up})")
    } else if let Some(t) = d.get("last_seen").and_then(Value::as_u64) {
        format!("offline (last seen {})", age_text(t))
    } else {
        "offline (never seen)".to_owned()
    }
}

/// `, access ends in 6d` / `, access expired` for time-limited devices.
fn access_note(d: &Value) -> String {
    let Some(t) = d.get("access_expires").and_then(Value::as_u64) else {
        return String::new();
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if t <= now {
        ", access expired".to_owned()
    } else {
        format!(", access ends in {}", format_uptime(t - now))
    }
}

fn format_devices(v: &Value) -> String {
    let devices = v.as_array().map_or(&[][..], Vec::as_slice);
    let mut out = format!("{} device(s)", devices.len());
    for d in devices {
        let owner = d.get("owner").and_then(Value::as_str).unwrap_or("-");
        let _ = write!(
            out,
            "\n  {}  owner {owner}  {}{}\n    {}",
            device_name(d),
            device_state(d),
            access_note(d),
            str_field(d, "peer_id"),
        );
    }
    out
}

fn format_dns(v: &Value) -> String {
    let mut out = format!(
        "{}: handled by {}",
        str_field(v, "name"),
        str_field(v, "handler")
    );
    let detail = str_field(v, "detail");
    if !detail.is_empty() {
        let _ = write!(out, " ({detail})");
    }
    let addrs = str_array(v, "addresses");
    if !addrs.is_empty() {
        let _ = write!(out, "\nAddresses: {}", addrs.join(", "));
    }
    out
}

fn format_whoami(v: &Value) -> String {
    let mut out = format!(
        "Role: {}\nGateway: {}",
        str_field(v, "role"),
        str_field(v, "gateway_peer_id")
    );
    if let Some(d) = v.get("device").filter(|d| !d.is_null()) {
        let owner = d.get("owner").and_then(Value::as_str).unwrap_or("-");
        let _ = write!(
            out,
            "\nDevice: {}\nPeer ID: {}\nOwner: {owner}\nState: {}",
            device_name(d),
            str_field(d, "peer_id"),
            device_state(d),
        );
    }
    out
}

/// Resolve `name` against a `directory.list` result and describe the device.
/// The flag is true when the device is online.
///
/// A device the caller may not see looks the same as one that does not exist,
/// so the directory does not confirm devices outside the caller's policy.
fn ping_report(list: &Value, name: &str) -> (String, bool) {
    let needle = name.to_lowercase();
    let devices = list.as_array().map_or(&[][..], Vec::as_slice);
    let mut hits: Vec<&Value> = devices
        .iter()
        .filter(|d| {
            d.get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| n.to_lowercase() == needle)
        })
        .collect();
    if hits.is_empty() {
        hits = devices
            .iter()
            .filter(|d| str_field(d, "peer_id").to_lowercase().starts_with(&needle))
            .collect();
    }
    match hits.as_slice() {
        [] => (
            format!("no device `{name}` (it does not exist, or you may not see it)"),
            false,
        ),
        [d] => {
            let online = d.get("online").and_then(Value::as_bool) == Some(true);
            if online && d.get("reachable").and_then(Value::as_bool) == Some(false) {
                return (
                    format!(
                        "{}: {}, but your access policy does not allow traffic to its address",
                        device_name(d),
                        device_state(d)
                    ),
                    false,
                );
            }
            (format!("{}: {}", device_name(d), device_state(d)), online)
        }
        many => (
            format!(
                "`{name}` is ambiguous: {}",
                many.iter()
                    .map(|d| str_field(d, "peer_id"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            false,
        ),
    }
}

fn format_peers(v: &Value) -> String {
    let mode = str_field(v, "mode");
    let peers = str_array(v, "peers");
    let unverifiable = str_array(v, "unverifiable_peers");
    let suspended = str_array(v, "suspended_peers");
    let revoked: Vec<&Value> = v
        .get("revoked_peers")
        .and_then(Value::as_array)
        .map_or_else(Vec::new, |a| a.iter().collect());
    let is_revoked = |peer: &str| revoked.iter().any(|r| str_field(r, "peer_id") == peer);
    let mut out = format!("Allowlist mode: {mode} ({} peer(s))", peers.len());
    for peer in &peers {
        let mark = if is_revoked(peer) {
            "  [revoked]"
        } else if suspended.contains(peer) {
            "  [suspended]"
        } else {
            ""
        };
        let _ = write!(out, "\n  {peer}{mark}");
    }
    let unlisted: Vec<_> = suspended.iter().filter(|p| !peers.contains(p)).collect();
    if !unlisted.is_empty() {
        let _ = write!(
            out,
            "\nSuspended, not on the allowlist ({}):",
            unlisted.len()
        );
        for peer in unlisted {
            let _ = write!(out, "\n  {peer}");
        }
    }
    if !revoked.is_empty() {
        let _ = write!(out, "\nRevoked ({}):", revoked.len());
        for r in &revoked {
            let line = format!("  {}  {}", str_field(r, "peer_id"), str_field(r, "label"));
            let _ = write!(out, "\n{}", line.trim_end());
        }
    }
    if !unverifiable.is_empty() {
        let _ = write!(out, "\nUnverifiable peers ({}):", unverifiable.len());
        for peer in &unverifiable {
            let _ = write!(out, "\n  {peer}");
        }
    }
    if let Some(map) = v.get("peer_routes").and_then(Value::as_object)
        && !map.is_empty()
    {
        out.push_str("\nPer-peer routes:");
        for (peer, nets) in map {
            let list: Vec<&str> = nets
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let _ = write!(out, "\n  {peer}: {}", list.join(", "));
        }
    }
    out
}

fn format_peer_add(v: &Value) -> String {
    let added = v.get("added").and_then(Value::as_bool) == Some(true);
    let peer = str_field(v, "peer_id");
    if added {
        format!("Added peer {peer}.")
    } else {
        format!("Peer {peer} was already authorized.")
    }
}

fn format_peer_remove(v: &Value) -> String {
    let removed = v.get("removed").and_then(Value::as_bool) == Some(true);
    let peer = str_field(v, "peer_id");
    let sessions = v.get("sessions").and_then(Value::as_u64).unwrap_or(0);
    let head = if removed {
        format!(
            "Removed peer {peer} from the live allowlist ({sessions} session(s) end when the gateway notices). \
             A reload of authorized_peers or the join store re-adds it; delete the file entry to revoke permanently."
        )
    } else {
        format!("Peer {peer} was not in the dynamic allowlist.")
    };
    format!("{head}{}", admission_text(v))
}

fn format_routes(v: &Value) -> String {
    let rows = v.as_array().map_or(&[][..], Vec::as_slice);
    let mut out = format!("{} prefix(es)", rows.len());
    for r in rows {
        let owner = match r.get("label").and_then(Value::as_str) {
            Some(l) => format!("{l} ({})", short_id(str_field(r, "owner"))),
            None if str_field(r, "owner") == "gateway" => "gateway".to_owned(),
            None => short_id(str_field(r, "owner")).to_owned(),
        };
        let state = match r.get("online").and_then(Value::as_bool) {
            Some(true) => "  online",
            Some(false) => "  offline",
            None => "",
        };
        let _ = write!(out, "\n  {:<20} {owner}{state}", str_field(r, "prefix"));
    }
    out
}

fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    // Tenths of the current unit, in integers (no lossy float casts).
    let mut tenths = u128::from(n) * 10;
    let mut u = 0;
    while tenths >= 10 * 1024 && u < UNITS.len() - 1 {
        tenths /= 1024;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{}.{} {}", tenths / 10, tenths % 10, UNITS[u])
    }
}

fn format_shares(v: &Value) -> String {
    let rows = v.as_array().map_or(&[][..], Vec::as_slice);
    if rows.is_empty() {
        return "No shared services are published to you.".to_owned();
    }
    let mut out = format!("{} shared service(s)", rows.len());
    for r in rows {
        let owner = r
            .get("owner")
            .and_then(Value::as_str)
            .unwrap_or_else(|| short_id(str_field(r, "owner_peer_id")));
        let left = r
            .get("expires_in_secs")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let _ = write!(
            out,
            "\n  {:<20} {}:{}  from {owner}  ({}m left)",
            str_field(r, "name"),
            str_field(r, "address"),
            r.get("port").and_then(Value::as_u64).unwrap_or(0),
            left.div_ceil(60)
        );
    }
    out
}

fn format_usage(v: &Value) -> String {
    let rows = v.as_array().map_or(&[][..], Vec::as_slice);
    let mut out = format!(
        "{} device(s), traffic since the gateway started",
        rows.len()
    );
    for r in rows {
        let u = |k| r.get(k).and_then(Value::as_u64).unwrap_or(0);
        let name = r
            .get("label")
            .and_then(Value::as_str)
            .unwrap_or_else(|| short_id(str_field(r, "peer_id")));
        let state = if r.get("online").and_then(Value::as_bool) == Some(true) {
            "online".to_owned()
        } else {
            r.get("last_seen")
                .and_then(Value::as_u64)
                .map_or_else(|| "offline".to_owned(), |t| format!("seen {}", age_text(t)))
        };
        let _ = write!(
            out,
            "\n  {name:<20} rx {:>10}  tx {:>10}  {state}",
            human_bytes(u("rx_bytes")),
            human_bytes(u("tx_bytes"))
        );
    }
    out
}

fn format_events(v: &Value) -> String {
    let rows = v.as_array().map_or(&[][..], Vec::as_slice);
    if rows.is_empty() {
        return "No administrative events recorded.".to_owned();
    }
    let mut out = format!("{} event(s), newest first", rows.len());
    for e in rows {
        let ts = e.get("ts").and_then(Value::as_u64).unwrap_or(0);
        let ok = e.get("ok").and_then(Value::as_bool) == Some(true);
        let target = str_field(e, "target");
        let detail = str_field(e, "detail");
        let _ = write!(
            out,
            "\n  {:<12} {:<22} {}{}{}{}",
            age_text(ts),
            str_field(e, "action"),
            if ok { "ok" } else { "FAILED" },
            if target == "-" || target.is_empty() {
                String::new()
            } else {
                format!("  {}", short_id(target))
            },
            format_args!("  by {}", short_id(str_field(e, "actor"))),
            if detail == "-" || detail.is_empty() {
                String::new()
            } else {
                format!("  ({detail})")
            },
        );
    }
    out
}

fn format_router(v: &Value) -> String {
    let leases = v.get("active_leases").and_then(Value::as_u64).unwrap_or(0);
    let capacity = v.get("pool_capacity").and_then(Value::as_u64).unwrap_or(0);
    let routes = str_array(v, "pushed_routes");
    let mut out = String::new();
    let _ = writeln!(out, "Subnet:        {}", str_field(v, "subnet"));
    let _ = writeln!(out, "IPv6 subnet:   {}", str_field(v, "ipv6_subnet"));
    if capacity > 0 {
        let _ = writeln!(out, "Active leases: {leases} / {capacity}");
    } else {
        let _ = writeln!(out, "Active leases: {leases}");
    }
    let _ = write!(
        out,
        "Pushed routes: {}",
        if routes.is_empty() {
            "-".to_owned()
        } else {
            routes.join(", ")
        }
    );
    out
}

fn format_stats(v: &Value) -> String {
    let u64_f = |k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0);
    let uptime = format_uptime(u64_f("uptime_secs"));
    let sessions = u64_f("active_sessions");
    let streams = u64_f("active_tcp_streams");
    let leases = u64_f("active_leases");
    let cap = u64_f("pool_capacity");
    let rx_b = u64_f("rx_bytes");
    let tx_b = u64_f("tx_bytes");
    let rx_p = u64_f("rx_packets");
    let tx_p = u64_f("tx_packets");
    let drops = u64_f("dropped_packets");
    let hs_ok = u64_f("handshakes_ok");
    let hs_err = u64_f("handshakes_failed");
    let rekeys = u64_f("rekeys");

    let mut out = String::new();
    let _ = writeln!(out, "Uptime:             {uptime}");
    let _ = writeln!(out, "Active sessions:    {sessions}");
    let _ = writeln!(out, "Active TCP streams: {streams}");
    let _ = writeln!(out, "IP pool leases:     {leases} / {cap}");
    let _ = writeln!(out, "RX traffic:         {rx_b} bytes ({rx_p} packets)");
    let _ = writeln!(out, "TX traffic:         {tx_b} bytes ({tx_p} packets)");
    let _ = writeln!(out, "Dropped packets:    {drops}");
    let _ = writeln!(out, "Handshakes:         {hs_ok} ok, {hs_err} failed");
    let _ = write!(out, "Rekeys:             {rekeys}");
    out
}

fn format_tokens_list(v: &Value) -> String {
    let enabled = v.get("enabled").and_then(Value::as_bool) == Some(true);
    let count = v.get("count").and_then(Value::as_u64).unwrap_or(0);
    let mut out = format!(
        "Browser proxy: {} ({count} token(s))",
        if enabled { "enabled" } else { "disabled" }
    );
    for t in v
        .get("tokens")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let label = t.get("label").and_then(Value::as_str).unwrap_or("-");
        let expiry = match (
            t.get("expired").and_then(Value::as_bool),
            t.get("expires_at").and_then(Value::as_u64),
        ) {
            (Some(true), _) => "expired".to_owned(),
            (_, Some(at)) => format!(
                "expires in {}",
                format_uptime(at.saturating_sub(now_secs()))
            ),
            _ => "no expiry".to_owned(),
        };
        let used = t.get("last_used").and_then(Value::as_u64).map_or_else(
            || "never used".to_owned(),
            |at| format!("used {}", age_text(at)),
        );
        let groups: Vec<&str> = t
            .get("groups")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let groups = if groups.is_empty() {
            String::new()
        } else {
            format!(", groups: {}", groups.join(", "))
        };
        let _ = write!(
            out,
            "\n  {label}  {expiry}, {used}{groups}\n    sha256:{}",
            str_field(t, "digest")
        );
    }
    out
}

fn format_token_create(v: &Value) -> String {
    let mut out = format!(
        "Token (one-time): {}\nDigest:           sha256:{}",
        str_field(v, "token"),
        str_field(v, "digest")
    );
    if let Some(label) = v.get("label").and_then(Value::as_str) {
        let _ = write!(out, "\nLabel:            {label}");
    }
    if let Some(at) = v.get("expires_at").and_then(Value::as_u64) {
        let _ = write!(
            out,
            "\nExpires:          in {}",
            format_uptime(at.saturating_sub(now_secs()))
        );
    }
    out
}

fn format_token_revoke(v: &Value) -> String {
    let revoked = v.get("revoked").and_then(Value::as_bool) == Some(true);
    let digest = str_field(v, "digest");
    if revoked {
        format!("Revoked token sha256:{digest}.")
    } else {
        format!("Token sha256:{digest} not found.")
    }
}

fn format_invites_list(v: &Value) -> String {
    let enabled = v.get("enabled").and_then(Value::as_bool) == Some(true);
    let count = v.get("count").and_then(Value::as_u64).unwrap_or(0);
    let mut out = format!(
        "Invites: {} ({count} pending)",
        if enabled { "enabled" } else { "disabled" }
    );
    if let Some(arr) = v.get("invites").and_then(Value::as_array) {
        for item in arr {
            let label = str_field(item, "label");
            let hash = str_field(item, "hash");
            let exp_in = item
                .get("expires_in_secs")
                .and_then(Value::as_u64)
                .map_or_else(|| "-".to_owned(), format_uptime);
            let replaces = item
                .get("replaces")
                .and_then(Value::as_str)
                .map_or_else(String::new, |p| format!(" replaces {}", short_id(p)));
            let by = item
                .get("created_by")
                .and_then(Value::as_str)
                .map_or_else(String::new, |p| format!(" by {}", &p[..p.len().min(12)]));
            let access = item
                .get("access_secs")
                .and_then(Value::as_u64)
                .map_or_else(String::new, |s| {
                    format!(" access {} after joining", format_uptime(s))
                });
            let _ = write!(
                out,
                "\n  {label:<18} expires in {exp_in:<10} sha256:{hash}{by}{replaces}{access}"
            );
        }
    }
    out
}

fn format_invite_create(v: &Value, settings: Option<&MgmtSettings>) -> String {
    let token = str_field(v, "token");
    let hash = str_field(v, "hash");
    let label = str_field(v, "label");
    let uri = settings.and_then(|s| {
        let ca_pem = s.ca_cert.as_ref().and_then(|p| fs::read(p).ok());
        let sni = (s.sni != config::host_of(&s.server)).then_some(s.sni.as_str());
        pqpn_client::Invite::new(&s.server, s.server_peer_id, token, sni, ca_pem)
            .ok()
            .map(|inv| inv.to_string())
    });
    let mut out = String::new();
    if let Some(u) = uri {
        let _ = writeln!(out, "Invite URI (one-time): {u}");
    }
    let _ = writeln!(out, "Token (one-time):      {token}");
    let _ = writeln!(out, "Hash:                  sha256:{hash}");
    let _ = write!(out, "Label:                 {label}");
    out
}

fn short_id(id: &str) -> &str {
    &id[..id.len().min(12)]
}

fn format_invites_history(v: &Value) -> String {
    let events = v.get("events").and_then(Value::as_array);
    let Some(events) = events.filter(|e| !e.is_empty()) else {
        return "No invite events recorded.".to_owned();
    };
    let mut out = String::new();
    for e in events {
        let unix = e.get("unix").and_then(Value::as_u64).unwrap_or(0);
        let mut line = format!(
            "{:<12} {:<9} {}",
            age_text(unix),
            str_field(e, "event"),
            str_field(e, "label")
        );
        if let Some(p) = e.get("peer_id").and_then(Value::as_str) {
            let _ = write!(line, " device {}", short_id(p));
        }
        if let Some(r) = e.get("replaces").and_then(Value::as_str) {
            let _ = write!(line, " replaces {}", short_id(r));
        }
        if let Some(i) = e.get("invite").and_then(Value::as_str) {
            let _ = write!(line, " invite sha256:{i}");
        }
        if let Some(a) = e.get("actor").and_then(Value::as_str) {
            let _ = write!(line, " by {}", short_id(a));
        }
        let _ = writeln!(out, "{line}");
    }
    out.truncate(out.trim_end().len());
    out
}

fn format_enrollments_list(v: &Value) -> String {
    let Some(items) = v
        .get("enrollments")
        .and_then(Value::as_array)
        .filter(|e| !e.is_empty())
    else {
        return "No devices are waiting for approval.".to_owned();
    };
    let mut out = format!("{} device(s) waiting for approval:", items.len());
    for e in items {
        let unix = e.get("requested_unix").and_then(Value::as_u64).unwrap_or(0);
        let replaces = e
            .get("replaces")
            .and_then(Value::as_str)
            .map_or_else(String::new, |r| format!(" replaces {r}"));
        let _ = write!(
            out,
            "\n  {} {:<18} requested {}{replaces}",
            str_field(e, "peer_id"),
            str_field(e, "label"),
            age_text(unix)
        );
    }
    out
}

fn format_enrollment_decision(v: &Value) -> String {
    let peer = str_field(v, "peer_id");
    if v.get("approved").and_then(Value::as_bool) == Some(true) {
        match v.get("retired").and_then(Value::as_str) {
            Some(old) => format!("Approved {peer}; retired {old} and disconnected it."),
            None => format!("Approved {peer}."),
        }
    } else {
        format!("Denied {peer}.")
    }
}

fn format_invite_revoke(v: &Value) -> String {
    let revoked = v.get("revoked").and_then(Value::as_bool) == Some(true);
    let hash = str_field(v, "hash");
    if revoked {
        format!("Revoked invite sha256:{hash}.")
    } else {
        format!("Invite sha256:{hash} not found.")
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::{Arc, RwLock};

    use pqpn_crypto::{IdentityKeyPair, KemKeyPair};
    use pqpn_transport::{
        BrowserProxyConfig, Gateway, GatewayConfig, MgmtConfig, PeerAllowlist, Tunnel,
    };

    use super::*;

    #[test]
    fn devices_show_when_time_limited_access_ends() {
        let later =
            serde_json::json!([{"peer_id": "ab", "online": false, "access_expires": u64::MAX / 2}]);
        let past = serde_json::json!([{"peer_id": "cd", "online": false, "access_expires": 1}]);
        let none = serde_json::json!([{"peer_id": "ef", "online": false}]);
        assert!(format_devices(&later).contains(", access ends in "));
        assert!(format_devices(&past).contains(", access expired"));
        assert!(!format_devices(&none).contains("access"));
    }

    #[test]
    fn normalize_digest_accepts_prefixed_and_raw_hex() {
        let hex = "A".repeat(64);
        assert_eq!(normalize_digest(&hex).unwrap(), "a".repeat(64));
        assert_eq!(
            normalize_digest(&format!("sha256:{hex}")).unwrap(),
            "a".repeat(64)
        );
        assert_eq!(
            normalize_digest(&format!("SHA256:{hex}")).unwrap(),
            "a".repeat(64)
        );
        assert!(normalize_digest("sha256:abcd").is_err());
        assert!(normalize_digest(&"z".repeat(64)).is_err());
    }

    #[test]
    fn parse_kv_params_validates_pairs() {
        let map = parse_kv_params(&["foo=bar".to_owned(), "a=b=c".to_owned()]).unwrap();
        assert_eq!(map.get("foo").and_then(Value::as_str), Some("bar"));
        assert_eq!(map.get("a").and_then(Value::as_str), Some("b=c"));
        assert!(parse_kv_params(&["missing_eq".to_owned()]).is_err());
        assert!(parse_kv_params(&["=val".to_owned()]).is_err());
    }

    #[test]
    fn ping_reports_offline_ambiguous_and_hidden_devices() {
        let list = serde_json::json!([
            {"peer_id": "aaaa11", "name": "Laptop", "online": true, "assigned_ipv4": "10.8.0.2"},
            {"peer_id": "aaaa22", "name": "phone", "online": false, "last_seen": 1},
            {"peer_id": "bbbb33", "online": false},
            {"peer_id": "cccc44", "name": "db", "online": true, "assigned_ipv4": "10.8.0.9", "reachable": false},
        ]);
        let (text, up) = ping_report(&list, "db");
        assert!(
            !up && text.contains("online (10.8.0.9") && text.contains("does not allow"),
            "{text}"
        );
        let (text, up) = ping_report(&list, "laptop");
        assert!(up && text.contains("online (10.8.0.2"), "{text}");
        let (text, up) = ping_report(&list, "PHONE");
        assert!(!up && text.contains("offline (last seen"), "{text}");
        let (text, up) = ping_report(&list, "aaaa");
        assert!(!up && text.contains("ambiguous"), "{text}");
        let (text, up) = ping_report(&list, "tablet");
        assert!(!up && text.contains("may not see"), "{text}");
        let (text, up) = ping_report(&list, "bbbb");
        assert!(!up && text.contains("never seen"), "{text}");
    }

    #[test]
    fn format_uptime_renders_expected_units() {
        assert_eq!(format_uptime(0), "0s");
        assert_eq!(format_uptime(59), "59s");
        assert_eq!(format_uptime(65), "1m 5s");
        assert_eq!(format_uptime(3661), "1h 1m 1s");
        assert_eq!(format_uptime(90_061), "1d 1h 1m");
    }

    #[test]
    fn format_stats_renders_all_counters() {
        let val = serde_json::json!({
            "uptime_secs": 3661,
            "active_sessions": 3,
            "active_tcp_streams": 7,
            "active_leases": 3,
            "pool_capacity": 253,
            "rx_bytes": 1024,
            "tx_bytes": 2048,
            "rx_packets": 10,
            "tx_packets": 20,
            "dropped_packets": 1,
            "handshakes_ok": 5,
            "handshakes_failed": 2,
            "rekeys": 4,
        });
        let text = format_stats(&val);
        assert!(text.contains("Uptime:             1h 1m 1s"), "{text}");
        assert!(text.contains("Active sessions:    3"), "{text}");
        assert!(text.contains("Active TCP streams: 7"), "{text}");
        assert!(text.contains("IP pool leases:     3 / 253"), "{text}");
        assert!(
            text.contains("RX traffic:         1024 bytes (10 packets)"),
            "{text}"
        );
        assert!(
            text.contains("TX traffic:         2048 bytes (20 packets)"),
            "{text}"
        );
        assert!(text.contains("Dropped packets:    1"), "{text}");
        assert!(
            text.contains("Handshakes:         5 ok, 2 failed"),
            "{text}"
        );
        assert!(text.contains("Rekeys:             4"), "{text}");
    }

    #[test]
    fn format_invites_helpers_render_expected_text() {
        let list_val = serde_json::json!({
            "enabled": true,
            "count": 1,
            "invites": [{
                "hash": "aa".repeat(32),
                "expiry_unix": 2000,
                "expires_in_secs": 300,
                "label": "laptop",
            }],
        });
        let listed = format_invites_list(&list_val);
        assert!(listed.contains("Invites: enabled (1 pending)"), "{listed}");
        assert!(listed.contains("laptop"), "{listed}");
        assert!(listed.contains("5m 0s"), "{listed}");

        let rev_val = serde_json::json!({ "revoked": true, "hash": "bb".repeat(32) });
        assert!(format_invite_revoke(&rev_val).contains("Revoked invite sha256:"));
    }

    const SUITE: pqpn_crypto::CipherSuite = pqpn_crypto::CipherSuite::MlKem768MlDsa65Aes256Gcm;

    async fn run(mux: &TunnelMux, command: MgmtCommand, json: bool) -> Result<String, CliError> {
        dispatch_command(mux, &command, None, json, Duration::from_secs(5)).await
    }

    /// A gateway with an admin, an observer and an ordinary device connected.
    struct Lab {
        plain_peer: PeerId,
        extra_peer: PeerId,
        plain: TunnelMux,
        obs: TunnelMux,
        admin: TunnelMux,
        servers: Vec<tokio::task::JoinHandle<pqpn_transport::Result<()>>>,
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            for s in &self.servers {
                s.abort();
            }
        }
    }

    async fn lab() -> Lab {
        let admin_id = IdentityKeyPair::generate(SUITE.sig()).expect("admin id");
        let observer_id = IdentityKeyPair::generate(SUITE.sig()).expect("observer id");
        let plain_id = IdentityKeyPair::generate(SUITE.sig()).expect("plain id");
        let (admin_peer, observer_peer) = (admin_id.peer_id(), observer_id.peer_id());
        let (plain_peer, extra_peer) = (plain_id.peer_id(), PeerId::from_bytes([7; 32]));
        let gw_id = IdentityKeyPair::generate(SUITE.sig()).expect("gw id");
        let gw_kem = KemKeyPair::generate(SUITE.kem()).expect("gw kem");
        let gw_peer = gw_id.peer_id();
        let allow = Arc::new(RwLock::new(
            [admin_peer, observer_peer, plain_peer]
                .into_iter()
                .collect::<HashSet<_>>(),
        ));
        let gateway = Arc::new(
            Gateway::try_with_config(
                gw_id,
                gw_kem,
                PeerAllowlist::Dynamic(allow),
                GatewayConfig {
                    browser_proxy: Some(BrowserProxyConfig::from_hashes(Vec::new())),
                    mgmt: MgmtConfig {
                        admin_peers: [admin_peer].into(),
                        observer_peers: [observer_peer].into(),
                        ..MgmtConfig::default()
                    },
                    access: pqpn_transport::AccessRules {
                        groups: [("web".to_owned(), pqpn_transport::AccessGroup::default())].into(),
                        default_allow: false,
                    },
                    ..GatewayConfig::default()
                },
            )
            .expect("gateway"),
        );
        let connect_mux = |client_id: IdentityKeyPair| {
            let gw = Arc::clone(&gateway);
            async move {
                let (c_stream, s_stream) = tokio::io::duplex(65_536);
                let srv = tokio::spawn(gw.serve_h2_io(s_stream));
                let mux = Tunnel::new()
                    .connect_over_io(c_stream, "gw.test")
                    .await
                    .expect("h2")
                    .handshake(SUITE, &client_id, gw_peer)
                    .await
                    .expect("hs")
                    .into_multiplexed();
                (mux, srv)
            }
        };

        let (plain_mux, plain_srv) = connect_mux(plain_id).await;
        let (obs_mux, obs_srv) = connect_mux(observer_id).await;
        let (admin_mux, admin_srv) = connect_mux(admin_id).await;
        Lab {
            plain_peer,
            extra_peer,
            plain: plain_mux,
            obs: obs_mux,
            admin: admin_mux,
            servers: vec![plain_srv, obs_srv, admin_srv],
        }
    }

    #[tokio::test]
    async fn requests_sent_before_the_answer_to_a_prompt_are_kept() {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let lines = StdinLines::new(rx);
        for line in [
            "{\"id\":1,\"method\":\"gateway.info\"}\n",
            "{\"answer\":\"s3cret\"}\n",
        ] {
            tx.send(Ok(line.to_owned())).unwrap();
        }
        assert_eq!(lines.answer().await.unwrap(), "s3cret");
        assert!(
            lines
                .next()
                .await
                .unwrap()
                .unwrap()
                .contains("gateway.info")
        );
        drop(tx);
        assert!(lines.answer().await.is_err(), "closing stdin cancels");
        assert!(lines.next().await.is_none());
    }

    #[tokio::test]
    async fn mgmt_cli_refuses_plain_peers_and_observer_mutations() {
        let lab = lab().await;
        let (plain_mux, obs_mux, plain_peer) = (&lab.plain, &lab.obs, lab.plain_peer);
        let timeout = Duration::from_secs(5);

        // Unauthorized peer is refused.
        let unauth = mgmt_rpc_call(plain_mux, "gateway.info", &Map::new(), timeout).await;
        assert!(unauth.is_err(), "unauthorized peer must fail");

        // Observer can read observability endpoints, but is forbidden from mutations.
        let obs_info = run(obs_mux, MgmtCommand::Info, false)
            .await
            .expect("obs info");
        assert!(
            obs_info.contains("Role:              observer"),
            "{obs_info}"
        );

        let obs_kick = run(
            obs_mux,
            MgmtCommand::Sessions {
                command: SessionsCommand::Kick(KickArgs {
                    session_id: None,
                    peer_id: Some(plain_peer),
                }),
            },
            false,
        )
        .await;
        assert!(obs_kick.is_err());
    }

    #[tokio::test]
    async fn mgmt_cli_admin_manages_tokens_peers_and_sessions() {
        let lab = lab().await;
        let (admin_mux, plain_peer, extra_peer) = (&lab.admin, lab.plain_peer, lab.extra_peer);
        // Admin can mint/list/revoke browser tokens, add/remove peers, and kick sessions.
        let created = run(
            admin_mux,
            MgmtCommand::Tokens {
                command: TokensCommand::Create {
                    label: Some("ci".into()),
                    ttl: Some(5),
                    group: vec!["web".into()],
                },
            },
            true,
        )
        .await
        .expect("token create");
        let created_val: Value = serde_json::from_str(&created).expect("json");
        let digest = created_val["digest"].as_str().expect("digest").to_owned();

        let listed = run(
            admin_mux,
            MgmtCommand::Tokens {
                command: TokensCommand::List,
            },
            false,
        )
        .await
        .expect("tokens list");
        assert!(listed.contains(&format!("sha256:{digest}")), "{listed}");
        assert!(listed.contains("groups: web"), "{listed}");

        let revoked = run(
            admin_mux,
            MgmtCommand::Tokens {
                command: TokensCommand::Revoke {
                    digest: format!("sha256:{digest}"),
                },
            },
            false,
        )
        .await
        .expect("token revoke");
        assert!(revoked.contains("Revoked token"), "{revoked}");

        let added = run(
            admin_mux,
            MgmtCommand::Peers {
                command: PeersCommand::Add {
                    peer_id: extra_peer,
                },
            },
            false,
        )
        .await
        .expect("peers add");
        assert!(added.contains("Added peer"), "{added}");

        let removed = run(
            admin_mux,
            MgmtCommand::Peers {
                command: PeersCommand::Remove {
                    peer_id: extra_peer,
                },
            },
            false,
        )
        .await
        .expect("peers remove");
        assert!(removed.contains("Removed peer"), "{removed}");

        let kicked = run(
            admin_mux,
            MgmtCommand::Sessions {
                command: SessionsCommand::Kick(KickArgs {
                    session_id: None,
                    peer_id: Some(plain_peer),
                }),
            },
            false,
        )
        .await
        .expect("kick");
        assert_eq!(
            kicked,
            "Kicked 1 session(s).\nReconnect: allowed (on the allowlist)."
        );
    }

    #[test]
    fn admission_lines_say_who_decides_reconnection() {
        let kick = |state: &str, other: bool| {
            format_kick(
                &serde_json::json!({"kicked": 1, "admission": {"state": state, "other_sources": other}}),
            )
        };
        assert!(kick("suspended", true).contains("refused (suspended"));
        assert!(kick("allowlist", false).contains("allowed (on the allowlist)."));
        assert!(kick("unlisted", true).contains("only through certificate or kuipa"));
        assert!(kick("unlisted", false).contains("refused (not on the allowlist)"));
        let s = format_peer_suspend(
            &serde_json::json!({"suspended": true, "peer_id": "aa", "sessions_closed": 2, "persistent": false}),
        );
        assert!(
            s.starts_with("Suspended aa; closed 2") && s.contains("suspended_file"),
            "{s}"
        );
    }
}
