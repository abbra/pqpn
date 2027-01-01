//! `pqpn screenshare`: interactive remote graphics host agent, viewer client,
//! and host-identity trust store (`kuipa` fleet seal + TOFU).

use std::collections::BTreeMap;
use std::io::{self, Write as _};
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;

use clap::{Args, Subcommand, ValueEnum};
use pqpn_crypto::{KemKeyPair, PeerId};
use pqpn_screenshare::{
    AudioCapture, AudioCodec, ConnectParams, DesktopBridgeConfig, DesktopCaptureTarget,
    DisplayBackend, EmbeddedRdpViewer, FleetAttestSigner, FrameDimensions, HostAgent, HostConfig,
    HostTrustMode, HostTrustPolicy, KnownHostStore, LoopbackSocketAddr, MouseButton,
    PodmanConnection, PressState, ProfileConfig, ProfileMode, RdpScancode, RdpTransportMode,
    ScreenshareSessionId, ScrollAxis, SealId, SessionStartReply, TofuBackend, TofuDecision,
    TrustOutcome, TrustedFleetSeal, ViewerCommand, ViewerEvent, WestonShell, check_host_readiness,
    connect_and_verify, freerdp_args, mgmt_call, serve_ironrdp_live_session,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixListener;
use tokio::process::Command;

use crate::config::{self, CliError};
use crate::mgmt_cli::{self, DirectoryArgs};

/// Arguments of `pqpn screenshare`.
#[derive(Debug, Args)]
pub(crate) struct ScreenshareArgs {
    #[command(subcommand)]
    command: ScreenshareCommand,
}

#[derive(Debug, Subcommand)]
enum ScreenshareCommand {
    /// Run a screenshare host agent (rootless Podman sandboxes or local RDP bridge).
    Host(HostArgs),
    /// List authorized screenshare hosts, profiles, and your active/detached sessions.
    List(DirectoryArgs),
    /// Start a remote graphical session and open a local RDP bridge/viewer.
    Connect(ConnectArgs),
    /// Reattach to a detached session (or take over your own active session).
    Attach(AttachArgs),
    /// Stop a running or detached screenshare session.
    Stop(StopArgs),
    /// Run a local `plain-in-e2e` `IronRDP` desktop server on a private Unix socket (used inside sandboxes).
    ServeDesktop(ServeDesktopArgs),
    /// Internal stdio <-> Unix socket bridge used by `podman machine` VM exec transport.
    #[command(hide = true)]
    BridgeUnix {
        /// Unix domain socket path inside the sandbox container.
        #[arg(long)]
        socket: PathBuf,
    },
    /// Manage pinned host fingerprints (TOFU) and trusted shared `kuipa` fleet seals.
    Trust {
        #[command(subcommand)]
        command: TrustCommand,
    },
}

#[derive(Debug, Args)]
struct HostArgs {
    /// Host agent configuration file (`host.toml`).
    #[arg(long)]
    host_config: Option<PathBuf>,
    /// Validate local Podman/OpenSSL/profile readiness and exit without connecting.
    #[arg(long)]
    check: bool,
    /// Quick ad-hoc rootless Podman image (used when `--host-config` is omitted).
    #[arg(long, default_value = "localhost/pqpn-sandbox-rdp:dev")]
    image: String,
    /// Quick ad-hoc local RDP target (`127.0.0.1:3389` or `unix:/path`) instead of Podman.
    #[arg(long)]
    local_target: Option<String>,
    /// Allow any viewer admitted by the gateway's `[access.screenshare]` policy.
    #[arg(long)]
    allow_any_gateway_viewer: bool,
    /// Explicitly allow a viewer peer ID (repeat for several).
    #[arg(long = "allow-peer")]
    allow_peers: Vec<PeerId>,
    /// Path to ML-DSA fleet attestation key (`identity.json` or `.sealed`) for shared `kuipa` seal proof.
    #[arg(long)]
    fleet_attest_key: Option<PathBuf>,
    /// 32-hex `kuipa` `SealId` matching `--fleet-attest-key`.
    #[arg(long)]
    fleet_seal_id: Option<SealId>,
    /// `podman --connection` / `podman machine` VM name (or `"auto"`) for container profiles.
    #[arg(long)]
    podman_connection: Option<PodmanConnection>,
    /// File transfer policy (`disabled`, `to-host`, `from-host`, or `bidirectional`).
    #[arg(long, value_parser = parse_file_transfer_policy)]
    file_transfer: Option<pqpn_transport::FileTransferPolicy>,
    /// Directory where incoming transferred files are stored on the host.
    #[arg(long)]
    transfer_dir: Option<PathBuf>,
    #[command(flatten)]
    dir: DirectoryArgs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ViewerKind {
    /// Auto-detect integrated `PQPN` `IronRDP` viewer, embedded `IronRDP`, `wlfreerdp3`, `xfreerdp3`, or `gnome-connections`.
    Auto,
    /// Open `pqpn-editor`'s integrated GTK4/GStreamer `IronRDP` viewer (zero loopback TCP port).
    Integrated,
    /// Stream binary `ViewerEvent`/`ViewerCommand` frames over stdio pipes (used by the integrated viewer).
    Pipe,
    /// In-memory Rust `IronRDP` viewer directly over E2E `pqpn/v1` (zero loopback TCP port).
    Embedded,
    /// Launch `FreeRDP` 3 (`wlfreerdp3` or `xfreerdp3`).
    Freerdp,
    /// Launch `gnome-connections`.
    Connections,
    /// Do not spawn a viewer; print the local loopback `127.0.0.1:<port>` for any RDP client.
    None,
}

#[derive(Debug, Args)]
struct ServeDesktopArgs {
    /// Private `0600` Unix domain socket path to listen on.
    #[arg(long)]
    socket: PathBuf,
    /// Desktop capture geometry (`WxH`).
    #[arg(long, default_value = "1280x720")]
    geometry: FrameDimensions,
    /// Capture source (`primary`, `virtual`, or an explicit Mutter connector like `Meta-0`).
    #[arg(long, default_value = "primary")]
    capture: String,
    /// Disable desktop audio capture.
    #[arg(long)]
    no_audio: bool,
    /// File transfer policy (`disabled`, `to-host`, `from-host`, or `bidirectional`).
    #[arg(long, value_parser = parse_file_transfer_policy, default_value = "disabled")]
    file_transfer: pqpn_transport::FileTransferPolicy,
    /// Directory where incoming transferred files are staged and committed.
    #[arg(long)]
    transfer_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
struct ViewerLaunchArgs {
    /// Local viewer to launch (`auto`, `embedded`, `freerdp`, `connections`, or `none`).
    #[arg(long, value_enum, default_value_t = ViewerKind::Auto)]
    viewer: ViewerKind,
    /// Capture one decoded RGBA frame to a PPM file using the embedded `IronRDP` viewer and exit.
    #[arg(long)]
    snapshot: Option<PathBuf>,
    /// Local loopback address for the RDP bridge (`127.0.0.1:0` picks an ephemeral port).
    #[arg(long, default_value = "127.0.0.1:0")]
    listen: LoopbackSocketAddr,
    /// Host identity trust mode (`kuipa-seal-or-tofu`, `kuipa-seal`, or `tofu`).
    #[arg(long, value_parser = parse_trust_mode)]
    trust: Option<HostTrustMode>,
    /// Accept and pin a previously unseen host under TOFU without an interactive prompt.
    #[arg(long)]
    accept_new: bool,
}

#[derive(Debug, Args)]
struct ConnectArgs {
    /// Screenshare host name or peer-ID prefix (see `pqpn screenshare list`).
    host: String,
    /// Profile offered by the host (e.g. `desktop` or `app:firefox`).
    #[arg(long = "session-profile", default_value = "desktop")]
    session_profile: String,
    /// Initial desktop geometry (`WxH`).
    #[arg(long, default_value = "1280x720")]
    geometry: FrameDimensions,
    /// Optional display DPI hint.
    #[arg(long)]
    dpi: Option<u32>,
    /// Request read-only observation mode.
    #[arg(long)]
    view_only: bool,
    /// Disable audio redirection even if host and gateway policy allow it.
    #[arg(long)]
    no_audio: bool,
    #[command(flatten)]
    launch: ViewerLaunchArgs,
    #[command(flatten)]
    dir: DirectoryArgs,
}

/// Validated attach mode parsed from [`AttachArgs`]: `--takeover` and `--shadow`
/// are mutually exclusive and shadow viewers are always read-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CliAttachMode {
    Reattach { view_only: bool },
    Takeover { view_only: bool },
    Shadow,
}

#[derive(Debug, Args)]
struct AttachArgs {
    /// Session ID returned by `pqpn screenshare list` / `connect`.
    session_id: ScreenshareSessionId,
    /// Replace your own currently attached viewer (single-viewer owner takeover).
    #[arg(long, conflicts_with = "shadow")]
    takeover: bool,
    /// Attach as a concurrent read-only shadow observer alongside the active viewer.
    #[arg(long, conflicts_with = "takeover")]
    shadow: bool,
    /// Request read-only observation mode.
    #[arg(long)]
    view_only: bool,
    #[command(flatten)]
    launch: ViewerLaunchArgs,
    #[command(flatten)]
    dir: DirectoryArgs,
}

impl AttachArgs {
    const fn mode(&self) -> CliAttachMode {
        if self.shadow {
            CliAttachMode::Shadow
        } else if self.takeover {
            CliAttachMode::Takeover {
                view_only: self.view_only,
            }
        } else {
            CliAttachMode::Reattach {
                view_only: self.view_only,
            }
        }
    }
}

#[derive(Debug, Args)]
struct StopArgs {
    /// Session ID to stop.
    session_id: ScreenshareSessionId,
    #[command(flatten)]
    dir: DirectoryArgs,
}

#[derive(Debug, Subcommand)]
enum TrustCommand {
    /// Show pinned TOFU hosts and trusted shared `kuipa` fleet seals.
    List,
    /// Add a trusted shared `kuipa` fleet seal attestation public key (or `PeerId`).
    AddSeal {
        /// Human-readable name (e.g. `corp-screenshare-hosts`).
        #[arg(long)]
        name: String,
        /// 32-hex `kuipa` `SealId`.
        #[arg(long)]
        seal_id: SealId,
        /// Base64 ML-DSA public key or 64-hex `PeerId` of the fleet attestation key.
        #[arg(long)]
        pubkey: String,
    },
    /// Remove a pinned TOFU host entry by name or peer-ID prefix.
    Remove {
        /// Host name or peer-ID prefix.
        host: String,
    },
}

pub(crate) fn parse_trust_mode(s: &str) -> Result<HostTrustMode, String> {
    s.parse()
        .map_err(|e: pqpn_screenshare::Error| e.to_string())
}

fn parse_file_transfer_policy(s: &str) -> Result<pqpn_transport::FileTransferPolicy, String> {
    s.parse()
        .map_err(|e: pqpn_transport::ParseFileTransferPolicyError| e.to_string())
}

pub(crate) fn known_hosts_path() -> PathBuf {
    config::config_dir().join("screenshare_known_hosts")
}

fn seals_store_path() -> PathBuf {
    config::config_dir().join("screenshare_seals.toml")
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct SealsFile {
    #[serde(default)]
    seals: Vec<TrustedFleetSeal>,
}

pub(crate) fn load_saved_seals() -> Result<Vec<TrustedFleetSeal>, CliError> {
    let path = seals_store_path();
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let parsed: SealsFile = toml::from_str(&text)?;
    Ok(parsed.seals)
}

fn save_seals(seals: &[TrustedFleetSeal]) -> Result<(), CliError> {
    let path = seals_store_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let text = toml::to_string_pretty(&SealsFile {
        seals: seals.to_vec(),
    })?;
    std::fs::write(path, text)?;
    Ok(())
}

pub(crate) async fn run_screenshare(args: ScreenshareArgs) -> Result<(), CliError> {
    match args.command {
        ScreenshareCommand::Host(a) => run_host(a).await,
        ScreenshareCommand::List(dir) => run_list(dir).await,
        ScreenshareCommand::Connect(a) => run_connect(a).await,
        ScreenshareCommand::Attach(a) => run_attach(a).await,
        ScreenshareCommand::Stop(a) => run_stop(a).await,
        ScreenshareCommand::ServeDesktop(a) => run_serve_desktop(a).await,
        ScreenshareCommand::BridgeUnix { socket } => run_bridge_unix(socket).await,
        ScreenshareCommand::Trust { command } => run_trust(command),
    }
}

fn load_host_config(args: &HostArgs) -> Result<HostConfig, CliError> {
    let mut cfg = if let Some(path) = &args.host_config {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        toml::from_str::<HostConfig>(&text)
            .map_err(|e| format!("invalid {}: {e}", path.display()))?
    } else {
        HostConfig::default()
    };
    if args.allow_any_gateway_viewer {
        cfg.allow_any_gateway_viewer = true;
    }
    cfg.allow_peers.extend(args.allow_peers.iter().copied());
    if let Some(key) = &args.fleet_attest_key {
        cfg.fleet_attest_key = Some(key.clone());
    }
    if let Some(seal) = args.fleet_seal_id {
        cfg.fleet_seal_id = Some(seal);
    }
    if let Some(conn) = &args.podman_connection {
        cfg.podman_connection = Some(conn.clone());
    }
    if let Some(ft) = args.file_transfer {
        cfg.file_transfer = ft;
    }
    if let Some(dir) = &args.transfer_dir {
        cfg.transfer_dir = Some(dir.clone());
    }
    if cfg.profiles.is_empty() {
        let mut profiles = BTreeMap::new();
        if let Some(target) = &args.local_target {
            profiles.insert(
                "desktop".to_owned(),
                ProfileConfig {
                    mode: ProfileMode::Local,
                    backend: DisplayBackend::Rdp,
                    persistent: true,
                    local_target: Some(target.clone()),
                    ..ProfileConfig::default()
                },
            );
        } else {
            profiles.insert(
                "desktop".to_owned(),
                ProfileConfig {
                    mode: ProfileMode::Container,
                    backend: DisplayBackend::Rdp,
                    persistent: true,
                    image: Some(args.image.clone()),
                    shell: WestonShell::Kiosk,
                    ..ProfileConfig::default()
                },
            );
        }
        cfg.profiles = profiles;
    }
    Ok(cfg)
}

async fn run_host(args: HostArgs) -> Result<(), CliError> {
    let cfg = load_host_config(&args)?;
    if args.check {
        let mut profiles_for_check = cfg.profiles.clone();
        for p in profiles_for_check.values_mut() {
            if p.podman_connection.is_none() {
                p.podman_connection.clone_from(&cfg.podman_connection);
            }
        }
        let report = check_host_readiness(&profiles_for_check).await;
        println!(
            "podman:  {}",
            if report.podman_ok { "ok" } else { "MISSING" }
        );
        if !report.podman_machines.is_empty() {
            let list: Vec<String> = report
                .podman_machines
                .iter()
                .map(|m| {
                    let star = if m.default { "*" } else { "" };
                    let state = if m.running { "running" } else { "stopped" };
                    format!("{}{star} ({}, {state})", m.name, m.vm_type)
                })
                .collect();
            println!("podman machines: {}", list.join(", "));
        }
        println!(
            "openssl: {}",
            if report.openssl_ok { "ok" } else { "MISSING" }
        );
        let mut failed = false;
        for (name, res) in &report.profiles {
            match res {
                Ok(msg) => println!("profile `{name}`: ok ({msg})"),
                Err(err) => {
                    println!("profile `{name}`: FAIL ({err})");
                    failed = true;
                }
            }
        }
        if failed {
            return Err("one or more screenshare host profiles failed readiness checks".into());
        }
        return Ok(());
    }

    let attest_cfg = cfg.fleet_attest_config()?;
    let extra_key_path = attest_cfg.map(|(p, _)| p.to_path_buf());
    let link = mgmt_cli::open_screenshare_link(&args.dir, extra_key_path.as_deref()).await?;

    let fleet_signer = match (link.extra_key, attest_cfg) {
        (Some(key), Some((_, seal_id))) => Some(FleetAttestSigner { seal_id, key }),
        (None, None) => None,
        _ => return Err("failed to unlock configured fleet_attest_key".into()),
    };

    let host_kem = KemKeyPair::generate(link.suite.kem())?;
    let host_peer_id = link.identity.peer_id();
    let profiles_desc: Vec<&str> = cfg.profiles.keys().map(String::as_str).collect();
    println!(
        "Starting pqpn screenshare host ({}) with profiles: {}",
        host_peer_id.short_fingerprint(),
        profiles_desc.join(", ")
    );
    if let Some(signer) = &fleet_signer {
        println!(
            "Shared kuipa fleet seal attestation enabled (seal {}).",
            signer.seal_id
        );
    }

    let agent = Arc::new(HostAgent::new(cfg, link.identity, host_kem, fleet_signer)?);
    let stop = Box::pin(wait_for_signal());
    agent.run(link.mux, stop).await?;
    println!("Screenshare host stopped cleanly.");
    Ok(())
}

#[derive(Debug, Deserialize)]
struct ListReply {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    hosts: Vec<ListHost>,
    #[serde(default)]
    sessions: Vec<ListSession>,
}

#[derive(Debug, Deserialize)]
struct ListHost {
    #[serde(default)]
    name: String,
    #[serde(default)]
    peer_id: String,
    #[serde(default)]
    active_sessions: u64,
    #[serde(default)]
    max_sessions: u64,
    #[serde(default)]
    profiles: Vec<ListProfile>,
}

#[derive(Debug, Deserialize)]
struct ListProfile {
    name: String,
}

#[derive(Debug, Deserialize)]
struct ListSession {
    #[serde(default)]
    session_id: String,
    host_name: Option<String>,
    #[serde(default)]
    host_peer_id: String,
    #[serde(default)]
    profile: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    shadow_viewers: u64,
}

async fn run_list(dir: DirectoryArgs) -> Result<(), CliError> {
    let link = mgmt_cli::open_screenshare_link(&dir, None).await?;
    let res = mgmt_call(&link.mux, "screenshare.list", serde_json::json!({})).await?;
    if dir.json {
        println!("{}", serde_json::to_string_pretty(&res)?);
        return Ok(());
    }
    let reply: ListReply = serde_json::from_value(res)?;
    if !reply.enabled {
        println!("Screenshare is disabled on this gateway.");
        return Ok(());
    }
    if reply.hosts.is_empty() {
        println!("No online screenshare hosts available.");
    } else {
        println!("Online screenshare hosts:");
        for h in &reply.hosts {
            let name = if h.name.is_empty() {
                "(unnamed)"
            } else {
                h.name.as_str()
            };
            let profiles: Vec<&str> = h.profiles.iter().map(|p| p.name.as_str()).collect();
            let short = h.peer_id.get(..12).unwrap_or(&h.peer_id);
            println!(
                "  {name:<18} {short}  sessions={}/{}  profiles=[{}]",
                h.active_sessions,
                h.max_sessions,
                profiles.join(", ")
            );
        }
    }
    if !reply.sessions.is_empty() {
        println!("\nSessions:");
        for s in &reply.sessions {
            let host = s.host_name.as_deref().unwrap_or(&s.host_peer_id);
            if s.shadow_viewers > 0 {
                println!(
                    "  {}  host={host}  profile={}  state={}  shadows={}",
                    s.session_id, s.profile, s.state, s.shadow_viewers
                );
            } else {
                println!(
                    "  {}  host={host}  profile={}  state={}",
                    s.session_id, s.profile, s.state
                );
            }
        }
    }
    Ok(())
}

async fn run_connect(args: ConnectArgs) -> Result<(), CliError> {
    let link = mgmt_cli::open_screenshare_link(&args.dir, None).await?;
    let mut params = serde_json::json!({
        "host": args.host,
        "profile": args.session_profile,
        "geometry": args.geometry.to_string(),
        "view_only": args.view_only.to_string(),
        "audio": (!args.no_audio).to_string(),
    });
    if let Some(dpi) = args.dpi
        && let Some(obj) = params.as_object_mut()
    {
        obj.insert("dpi".to_owned(), serde_json::Value::String(dpi.to_string()));
    }
    let start_val = mgmt_call(&link.mux, "screenshare.start", params).await?;
    let start_reply: SessionStartReply = serde_json::from_value(start_val)?;
    run_viewer_session(
        link,
        start_reply,
        args.launch,
        Some(args.geometry),
        Some(&args.host),
    )
    .await
}

async fn run_attach(args: AttachArgs) -> Result<(), CliError> {
    let link = mgmt_cli::open_screenshare_link(&args.dir, None).await?;
    let (takeover, shadow, view_only) = match args.mode() {
        CliAttachMode::Reattach { view_only } => (false, false, view_only),
        CliAttachMode::Takeover { view_only } => (true, false, view_only),
        CliAttachMode::Shadow => (false, true, true),
    };
    let start_val = mgmt_call(
        &link.mux,
        "screenshare.attach",
        serde_json::json!({
            "session_id": args.session_id.as_str(),
            "takeover": takeover.to_string(),
            "shadow": shadow.to_string(),
            "view_only": view_only.to_string(),
        }),
    )
    .await?;
    let start_reply: SessionStartReply = serde_json::from_value(start_val)?;
    run_viewer_session(link, start_reply, args.launch, None, None).await
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ResolvedViewerPlan {
    Pipe,
    Integrated {
        bin: String,
        args: Vec<String>,
    },
    Embedded {
        snapshot: Option<PathBuf>,
    },
    Loopback {
        listen: LoopbackSocketAddr,
        viewer: Option<SelectedViewer>,
    },
}

fn resolve_viewer_plan(
    launch: &ViewerLaunchArgs,
    transport: &RdpTransportMode,
    has_gui: bool,
    integrated_cmd: Option<(String, Vec<String>)>,
) -> Result<ResolvedViewerPlan, CliError> {
    if launch.viewer == ViewerKind::Pipe {
        return Ok(ResolvedViewerPlan::Pipe);
    }
    if let Some(snapshot) = &launch.snapshot {
        return Ok(ResolvedViewerPlan::Embedded {
            snapshot: Some(snapshot.clone()),
        });
    }
    match launch.viewer {
        ViewerKind::Integrated => {
            let (bin, args) = integrated_cmd.ok_or(
                "integrated viewer (`pqpn-viewer` / `pqpn-editor`) not found; pass `--viewer pipe` or `--viewer embedded`",
            )?;
            Ok(ResolvedViewerPlan::Integrated { bin, args })
        }
        ViewerKind::Embedded => Ok(ResolvedViewerPlan::Embedded { snapshot: None }),
        ViewerKind::Auto if transport.is_plain_in_e2e() => {
            if has_gui && let Some((bin, args)) = integrated_cmd {
                Ok(ResolvedViewerPlan::Integrated { bin, args })
            } else {
                Ok(ResolvedViewerPlan::Embedded { snapshot: None })
            }
        }
        ViewerKind::Auto | ViewerKind::Freerdp | ViewerKind::Connections | ViewerKind::None => {
            Ok(ResolvedViewerPlan::Loopback {
                listen: launch.listen,
                viewer: select_viewer_binary(launch.viewer),
            })
        }
        ViewerKind::Pipe => unreachable!("handled above"),
    }
}

async fn run_viewer_session(
    link: mgmt_cli::ScreenshareLink,
    start_reply: SessionStartReply,
    launch: ViewerLaunchArgs,
    geometry: Option<FrameDimensions>,
    expected_host_name: Option<&str>,
) -> Result<(), CliError> {
    let trust_mode = match (launch.trust, link.client_trust_mode.as_deref()) {
        (Some(m), _) => m,
        (None, Some(s)) => s.parse()?,
        (None, None) => HostTrustMode::KuipaSealOrTofu,
    };
    let mut trusted_seals = load_saved_seals()?;
    trusted_seals.extend(link.client_trusted_seals);
    let store = KnownHostStore::new(known_hosts_path());

    let trust = HostTrustPolicy::from_mode(
        trust_mode,
        &trusted_seals,
        TofuBackend::file_store(&store, link.mux.peer_id(), |host_name, host_peer_id| {
            confirm_tofu(host_name, host_peer_id, launch.accept_new)
        }),
    );
    let verified = connect_and_verify(
        &link.mux,
        ConnectParams {
            suite: link.suite,
            client_identity: &link.identity,
            expected_host_name,
            trust,
            start_reply,
        },
    )
    .await?;

    let trust_note = match verified.trust() {
        TrustOutcome::FleetSeal { seal_name } => {
            format!("verified by shared kuipa fleet seal `{seal_name}`")
        }
        TrustOutcome::Pinned => "verified by pinned TOFU host identity".to_owned(),
        TrustOutcome::PinnedNew => "pinned new host identity (TOFU)".to_owned(),
        _ => "verified host identity".to_owned(),
    };
    let host_label = verified
        .meta()
        .host_name
        .clone()
        .unwrap_or_else(|| verified.meta().host_peer_id.clone());

    let has_gui = cfg!(target_os = "macos") && std::env::var_os("SSH_CONNECTION").is_none()
        || std::env::var_os("WAYLAND_DISPLAY").is_some()
        || std::env::var_os("DISPLAY").is_some();
    let plan = resolve_viewer_plan(
        &launch,
        &verified.handoff().transport,
        has_gui,
        find_integrated_viewer_cmd(),
    )?;

    if matches!(plan, ResolvedViewerPlan::Pipe) {
        eprintln!(
            "E2E session {} on `{host_label}` ({}) established — {trust_note}.",
            verified.meta().session_id,
            verified.meta().profile
        );
    } else {
        println!(
            "E2E session {} on `{host_label}` ({}) established — {trust_note}.",
            verified.meta().session_id,
            verified.meta().profile
        );
    }

    match plan {
        ResolvedViewerPlan::Pipe => {
            Box::pin(run_pipe_viewer_io(
                verified,
                geometry,
                &host_label,
                &trust_note,
                tokio::io::stdin(),
                tokio::io::stdout(),
            ))
            .await
        }
        ResolvedViewerPlan::Integrated { bin, args } => {
            Box::pin(run_integrated_viewer(
                verified,
                geometry,
                &host_label,
                &trust_note,
                &bin,
                &args,
            ))
            .await
        }
        ResolvedViewerPlan::Embedded { snapshot } => {
            Box::pin(run_embedded_viewer(verified, geometry, snapshot.as_deref())).await
        }
        ResolvedViewerPlan::Loopback { listen, viewer } => {
            run_loopback_viewer(verified, &host_label, listen, viewer, geometry).await
        }
    }
}

async fn run_loopback_viewer(
    verified: pqpn_screenshare::VerifiedViewerSession,
    host_label: &str,
    listen: LoopbackSocketAddr,
    selected_viewer: Option<SelectedViewer>,
    geometry: Option<FrameDimensions>,
) -> Result<(), CliError> {
    let title = format!("PQPN {host_label}: {}", verified.meta().profile);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let bridge_task = tokio::spawn(verified.serve_one_loopback(listen, move |addr, handoff| {
        let _ = ready_tx.send((addr, handoff.clone()));
    }));

    let (bound, handoff) = ready_rx
        .await
        .map_err(|_| "local viewer bridge exited before binding")?;

    match selected_viewer {
        Some(SelectedViewer::Freerdp(bin)) => {
            spawn_freerdp_child(&bin, bound, &handoff, &title, geometry).await?;
        }
        Some(SelectedViewer::Connections) => {
            println!("Launching gnome-connections -> rdp://{bound}");
            let _ = Command::new("gnome-connections")
                .arg(format!("rdp://{bound}"))
                .status()
                .await;
        }
        None => {
            println!("RDP bridge listening at {bound} (end-to-end PQPN encrypted).");
            if let Some(pin) = handoff.transport.cert_sha256() {
                println!("RDP TLS cert SHA-256: {pin}");
            }
            println!("Connect your RDP client to {bound}. Ctrl-C ends the bridge.");
            tokio::select! {
                res = bridge_task => { res??; return Ok(()); }
                () = wait_for_signal() => { return Ok(()); }
            }
        }
    }

    bridge_task.abort();
    Ok(())
}

async fn spawn_freerdp_child(
    bin: &str,
    bound: SocketAddr,
    handoff: &pqpn_screenshare::E2eHandoff,
    title: &str,
    geometry: Option<FrameDimensions>,
) -> Result<(), CliError> {
    let mut args = freerdp_args(bound, handoff, title)?;
    if let Some(geom) = geometry {
        args.push(format!("/size:{geom}"));
    }
    println!("Launching {bin} -> {bound}");
    let mut cmd = Command::new(bin);
    cmd.args(&args);
    let secret = handoff.transport.secret();
    if secret.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn()?;
    if let (Some(secret), Some(mut stdin)) = (secret, child.stdin.take()) {
        let _ = stdin.write_all(format!("{secret}\n").as_bytes()).await;
        let _ = stdin.shutdown().await;
    }
    let _ = child.wait().await;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SelectedViewer {
    Freerdp(String),
    Connections,
}

fn viewer_initial_dims(geometry: Option<FrameDimensions>) -> (u16, u16) {
    let dims = geometry.unwrap_or(FrameDimensions::DEFAULT_HD);
    (dims.width().max(320), dims.height().max(240))
}

async fn run_embedded_viewer(
    verified: pqpn_screenshare::VerifiedViewerSession,
    geometry: Option<FrameDimensions>,
    snapshot: Option<&std::path::Path>,
) -> Result<(), CliError> {
    let (w, h) = viewer_initial_dims(geometry);
    let mut viewer = EmbeddedRdpViewer::connect_session_headless(verified, w, h).await?;
    let frame = viewer.capture_complete_frame().await?;
    println!(
        "Embedded IronRDP viewer connected (zero loopback port): {}x{} RGBA frame received.",
        frame.width, frame.height
    );
    if let Some(path) = snapshot {
        frame.write_ppm(path)?;
        println!("Saved decoded frame snapshot to {}.", path.display());
        viewer.shutdown().await?;
        return Ok(());
    }
    println!("Receiving live IronRDP frames in-memory. Press Ctrl-C to disconnect.");
    loop {
        tokio::select! {
            res = viewer.read_next_bitmap_update() => {
                if res.is_err() {
                    break;
                }
            }
            () = wait_for_signal() => {
                viewer.shutdown().await?;
                break;
            }
        }
    }
    Ok(())
}

fn which_exists(bin: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(bin).is_file()))
}

fn select_viewer_binary(kind: ViewerKind) -> Option<SelectedViewer> {
    let freerdp = || {
        let candidates: &[&str] = if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            &[
                "wlfreerdp",
                "wlfreerdp3",
                "xfreerdp",
                "xfreerdp3",
                "sdl-freerdp",
            ]
        } else {
            &[
                "xfreerdp",
                "xfreerdp3",
                "sdl-freerdp",
                "wlfreerdp",
                "wlfreerdp3",
            ]
        };
        candidates
            .iter()
            .find(|b| which_exists(b))
            .map(|b| SelectedViewer::Freerdp((*b).to_owned()))
    };
    match kind {
        ViewerKind::Embedded | ViewerKind::Pipe | ViewerKind::Integrated | ViewerKind::None => None,
        ViewerKind::Freerdp => freerdp(),
        ViewerKind::Connections => {
            which_exists("gnome-connections").then_some(SelectedViewer::Connections)
        }
        ViewerKind::Auto => freerdp()
            .or_else(|| which_exists("gnome-connections").then_some(SelectedViewer::Connections)),
    }
}

fn confirm_tofu(host_name: &str, host_peer_id: PeerId, accept_new: bool) -> TofuDecision {
    if accept_new {
        return TofuDecision::AcceptAndPin;
    }
    eprint!(
        "First connection to screenshare host `{host_name}`.\n\
         ML-DSA fingerprint: {} ({host_peer_id})\n\
         Trust and pin this host? [y/N]: ",
        host_peer_id.short_fingerprint()
    );
    let _ = io::stderr().flush();
    let mut line = String::new();
    if io::stdin().read_line(&mut line).is_ok()
        && matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    {
        TofuDecision::AcceptAndPin
    } else {
        TofuDecision::Reject
    }
}

async fn run_stop(args: StopArgs) -> Result<(), CliError> {
    let link = mgmt_cli::open_screenshare_link(&args.dir, None).await?;
    let res = mgmt_call(
        &link.mux,
        "screenshare.stop",
        serde_json::json!({ "session_id": args.session_id }),
    )
    .await?;
    if args.dir.json {
        println!("{}", serde_json::to_string_pretty(&res)?);
    } else if res.get("stopped").and_then(serde_json::Value::as_bool) == Some(true) {
        println!("Stopped screenshare session {}.", args.session_id);
    } else {
        println!("No active screenshare session `{}`.", args.session_id);
    }
    Ok(())
}

fn run_trust(command: TrustCommand) -> Result<(), CliError> {
    let store = KnownHostStore::new(known_hosts_path());
    match command {
        TrustCommand::List => {
            let seals = load_saved_seals()?;
            if seals.is_empty() {
                println!("Trusted shared kuipa fleet seals: (none)");
            } else {
                println!("Trusted shared kuipa fleet seals:");
                for s in &seals {
                    println!(
                        "  {}  seal={}  key={}",
                        s.name, s.seal_id, s.pubkey_or_peer_id
                    );
                }
            }
            let hosts = store.list()?;
            if hosts.is_empty() {
                println!("Pinned TOFU hosts: (none)");
            } else {
                println!("Pinned TOFU hosts:");
                for h in &hosts {
                    println!(
                        "  {}  {}  ({})  source={}",
                        h.host_name,
                        h.host_peer_id.short_fingerprint(),
                        h.host_peer_id,
                        h.source
                    );
                }
            }
        }
        TrustCommand::AddSeal {
            name,
            seal_id,
            pubkey,
        } => {
            let mut seals = load_saved_seals()?;
            seals.retain(|s| s.name != name);
            seals.push(TrustedFleetSeal {
                name: name.clone(),
                seal_id,
                pubkey_or_peer_id: pubkey,
            });
            save_seals(&seals)?;
            println!("Saved trusted fleet seal `{name}` ({seal_id}).");
        }
        TrustCommand::Remove { host } => {
            let removed = store.remove(&host)?;
            println!("Removed {removed} pinned host entry(ies) matching `{host}`.");
        }
    }
    Ok(())
}

async fn wait_for_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let Ok(mut term) = signal(SignalKind::terminate()) else {
        let _ = tokio::signal::ctrl_c().await;
        return;
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

// ── Binary Pipe Protocol & Integrated Viewer Launcher ───────────────────────

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PipeEventTag {
    Hello = 0x01,
    Resize = 0x02,
    RgbaRect = 0x03,
    H264Frame = 0x04,
    Audio = 0x05,
    Closed = 0x06,
    ClipboardText = 0x07,
    FileEvent = 0x08,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PipeCmdTag {
    MouseMove = 0x10,
    MouseButton = 0x11,
    Wheel = 0x12,
    Key = 0x13,
    ResizeReq = 0x14,
    Quit = 0x15,
    ClipboardText = 0x16,
    FileCmd = 0x17,
}

impl TryFrom<u8> for PipeCmdTag {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x10 => Ok(Self::MouseMove),
            0x11 => Ok(Self::MouseButton),
            0x12 => Ok(Self::Wheel),
            0x13 => Ok(Self::Key),
            0x14 => Ok(Self::ResizeReq),
            0x15 => Ok(Self::Quit),
            0x16 => Ok(Self::ClipboardText),
            0x17 => Ok(Self::FileCmd),
            other => Err(other),
        }
    }
}

#[derive(Debug, Serialize)]
struct PipeHello<'a> {
    width: u16,
    height: u16,
    host: &'a str,
    profile: &'a str,
    session_id: &'a str,
    trust: &'a str,
    view_only: bool,
    audio: bool,
    clipboard: &'a str,
    file_transfer: &'a str,
    transport: &'a str,
}

mod pipe_state {
    pub trait Sealed {}
    pub struct Unstarted;
    pub struct Active;
    impl Sealed for Unstarted {}
    impl Sealed for Active {}
}

/// Typestate binary pipe writer guaranteeing the exact wire lifecycle:
/// `Hello` (once, first) -> zero or more `ViewerEvent` frames -> `Closed` (once, consuming).
struct PipeWriter<W, S: pipe_state::Sealed> {
    inner: W,
    _state: PhantomData<S>,
}

impl<W: tokio::io::AsyncWrite + Unpin> PipeWriter<W, pipe_state::Unstarted> {
    const fn new(inner: W) -> Self {
        Self {
            inner,
            _state: PhantomData,
        }
    }

    async fn send_hello(
        mut self,
        hello: &PipeHello<'_>,
    ) -> io::Result<PipeWriter<W, pipe_state::Active>> {
        let json =
            serde_json::to_vec(hello).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        write_pipe_frame(&mut self.inner, PipeEventTag::Hello, &json).await?;
        self.inner.flush().await?;
        Ok(PipeWriter {
            inner: self.inner,
            _state: PhantomData,
        })
    }
}

impl<W: tokio::io::AsyncWrite + Unpin> PipeWriter<W, pipe_state::Active> {
    async fn send_event(&mut self, ev: &ViewerEvent) -> io::Result<()> {
        write_viewer_event_frame(&mut self.inner, ev).await?;
        self.inner.flush().await
    }

    async fn close(mut self, reason: &str) -> io::Result<()> {
        write_pipe_frame(&mut self.inner, PipeEventTag::Closed, reason.as_bytes()).await?;
        self.inner.flush().await
    }
}

fn find_integrated_viewer_cmd() -> Option<(String, Vec<String>)> {
    if which_exists("pqpn-viewer") {
        return Some(("pqpn-viewer".to_owned(), vec!["--stdio".to_owned()]));
    }
    if which_exists("pqpn-editor") {
        return Some(("pqpn-editor".to_owned(), vec!["--viewer-stdio".to_owned()]));
    }
    // Check sibling desktop/ directory when running from a source checkout.
    if let Ok(exe) = std::env::current_exe()
        && let Some(repo) = exe
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
        && repo.join("desktop/pqpn-editor").is_file()
    {
        return Some((
            "python3".to_owned(),
            vec![
                repo.join("desktop/pqpn-editor")
                    .to_string_lossy()
                    .into_owned(),
                "--viewer-stdio".to_owned(),
            ],
        ));
    }
    None
}

async fn run_integrated_viewer(
    verified: pqpn_screenshare::VerifiedViewerSession,
    geometry: Option<FrameDimensions>,
    host_label: &str,
    trust_note: &str,
    bin: &str,
    args: &[String],
) -> Result<(), CliError> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let child_in = child
        .stdin
        .take()
        .ok_or("integrated viewer stdin unavailable")?;
    let child_out = child
        .stdout
        .take()
        .ok_or("integrated viewer stdout unavailable")?;
    let res = run_pipe_viewer_io(
        verified, geometry, host_label, trust_note, child_out, child_in,
    )
    .await;
    let _ = child.wait().await;
    res
}

async fn run_pipe_viewer_io<R, W>(
    verified: pqpn_screenshare::VerifiedViewerSession,
    geometry: Option<FrameDimensions>,
    host_label: &str,
    trust_note: &str,
    mut cmd_in: R,
    ev_out: W,
) -> Result<(), CliError>
where
    R: tokio::io::AsyncRead + Send + Unpin + 'static,
    W: tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let (w, h) = viewer_initial_dims(geometry);
    let profile_name = verified.meta().profile.clone();
    let session_id = verified.meta().session_id.to_string();
    let view_only = verified.handoff().caps.view_only;
    let audio = verified.handoff().caps.audio;
    let clipboard = verified.handoff().clipboard_policy().as_str().to_owned();
    let file_transfer = verified
        .handoff()
        .file_transfer_policy()
        .as_str()
        .to_owned();
    let transport = verified.handoff().transport.as_wire_str().to_owned();

    let mut viewer = EmbeddedRdpViewer::connect_session(verified, w, h).await?;
    let (fw, fh) = (viewer.frame().width, viewer.frame().height);

    let hello = PipeHello {
        width: fw,
        height: fh,
        host: host_label,
        profile: &profile_name,
        session_id: &session_id,
        trust: trust_note,
        view_only,
        audio,
        clipboard: &clipboard,
        file_transfer: &file_transfer,
        transport: &transport,
    };
    let mut writer = PipeWriter::new(ev_out).send_hello(&hello).await?;

    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<ViewerCommand>(128);
    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel::<ViewerEvent>(64);

    let ev_tx_for_reader = ev_tx.clone();
    let reader_task = tokio::spawn(async move {
        loop {
            match read_pipe_command(&mut cmd_in).await {
                Ok(Some(ParsedPipeCmd::Command(cmd))) => {
                    let is_quit = cmd == ViewerCommand::Quit;
                    if cmd_tx.send(cmd).await.is_err() || is_quit {
                        break;
                    }
                }
                Ok(Some(ParsedPipeCmd::RejectedFile {
                    transfer_id,
                    outbound,
                    reason,
                })) => {
                    let _ = ev_tx_for_reader
                        .send(ViewerEvent::FileTransfer(
                            pqpn_screenshare::FileTransferEvent::Failed {
                                transfer_id,
                                outbound,
                                reason,
                            },
                        ))
                        .await;
                }
                Ok(None) => break,
                Err(e) => {
                    tracing::warn!(error = %e, "viewer pipe command reader closed with error");
                    break;
                }
            }
        }
        drop(ev_tx_for_reader);
    });

    let writer_task = tokio::spawn(async move {
        while let Some(ev) = ev_rx.recv().await {
            if writer.send_event(&ev).await.is_err() {
                break;
            }
        }
        let _ = writer.close("session ended").await;
    });

    let loop_res = tokio::select! {
        r = viewer.run_event_loop(cmd_rx, ev_tx) => r,
        () = wait_for_signal() => Ok(()),
    };
    let _ = viewer.shutdown().await;
    reader_task.abort();
    let _ = writer_task.await;
    loop_res.map_err(Into::into)
}

async fn write_pipe_frame<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    tag: PipeEventTag,
    payload: &[u8],
) -> io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pipe frame too large"))?;
    let mut hdr = [0u8; 5];
    hdr[0] = tag as u8;
    hdr[1..5].copy_from_slice(&len.to_be_bytes());
    w.write_all(&hdr).await?;
    if !payload.is_empty() {
        w.write_all(payload).await?;
    }
    Ok(())
}

async fn write_viewer_event_frame<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    ev: &ViewerEvent,
) -> io::Result<()> {
    match ev {
        ViewerEvent::Resize { width, height } => {
            let mut body = [0u8; 4];
            body[0..2].copy_from_slice(&width.to_be_bytes());
            body[2..4].copy_from_slice(&height.to_be_bytes());
            write_pipe_frame(w, PipeEventTag::Resize, &body).await
        }
        ViewerEvent::RgbaRect {
            x,
            y,
            width,
            height,
            rgba,
        } => {
            let mut body = Vec::with_capacity(8 + rgba.len());
            body.extend_from_slice(&x.to_be_bytes());
            body.extend_from_slice(&y.to_be_bytes());
            body.extend_from_slice(&width.to_be_bytes());
            body.extend_from_slice(&height.to_be_bytes());
            body.extend_from_slice(rgba);
            write_pipe_frame(w, PipeEventTag::RgbaRect, &body).await
        }
        ViewerEvent::H264Frame {
            width,
            height,
            nal_data,
        } => {
            let mut body = Vec::with_capacity(4 + nal_data.len());
            body.extend_from_slice(&width.to_be_bytes());
            body.extend_from_slice(&height.to_be_bytes());
            body.extend_from_slice(nal_data);
            write_pipe_frame(w, PipeEventTag::H264Frame, &body).await
        }
        ViewerEvent::Audio(pkt) => {
            let mut body = Vec::with_capacity(10 + pkt.data.len());
            body.push(match pkt.codec {
                AudioCodec::Pcm => 1,
                AudioCodec::Opus => 2,
            });
            body.push(u8::try_from(pkt.channels).unwrap_or(2));
            body.extend_from_slice(&pkt.sample_rate.to_be_bytes());
            body.extend_from_slice(&pkt.timestamp_ms.to_be_bytes());
            body.extend_from_slice(&pkt.data);
            write_pipe_frame(w, PipeEventTag::Audio, &body).await
        }
        ViewerEvent::ClipboardText(text) => {
            write_pipe_frame(w, PipeEventTag::ClipboardText, text.as_bytes()).await
        }
        ViewerEvent::FileTransfer(ft_ev) => {
            let json = encode_pipe_file_event(ft_ev);
            write_pipe_frame(w, PipeEventTag::FileEvent, json.as_bytes()).await
        }
    }
}

fn hex_sha256(digest: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn encode_pipe_file_event(ev: &pqpn_screenshare::FileTransferEvent) -> String {
    let val = match ev {
        pqpn_screenshare::FileTransferEvent::IncomingOffer {
            transfer_id,
            name,
            size_bytes,
        } => serde_json::json!({
            "event": "offer",
            "transfer_id": transfer_id,
            "name": name.as_str(),
            "size_bytes": size_bytes,
        }),
        pqpn_screenshare::FileTransferEvent::Progress {
            transfer_id,
            outbound,
            transferred_bytes,
            total_bytes,
        } => serde_json::json!({
            "event": "progress",
            "transfer_id": transfer_id,
            "outbound": outbound,
            "transferred_bytes": transferred_bytes,
            "total_bytes": total_bytes,
        }),
        pqpn_screenshare::FileTransferEvent::Completed {
            transfer_id,
            outbound,
            name,
            size_bytes,
            sha256,
            saved_path,
            ..
        } => serde_json::json!({
            "event": "completed",
            "transfer_id": transfer_id,
            "outbound": outbound,
            "name": name.as_str(),
            "size_bytes": size_bytes,
            "sha256": hex_sha256(sha256),
            "saved_path": saved_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
        }),
        pqpn_screenshare::FileTransferEvent::Failed {
            transfer_id,
            outbound,
            reason,
        } => serde_json::json!({
            "event": "failed",
            "transfer_id": transfer_id,
            "outbound": outbound,
            "reason": reason,
        }),
        _ => serde_json::json!({ "event": "unknown" }),
    };
    val.to_string()
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedPipeCmd {
    Command(ViewerCommand),
    RejectedFile {
        transfer_id: u32,
        outbound: bool,
        reason: String,
    },
}

fn parse_pipe_file_cmd(payload: &[u8]) -> Option<ParsedPipeCmd> {
    let val: serde_json::Value = serde_json::from_slice(payload).ok()?;
    let cmd = val.get("cmd")?.as_str()?;
    let transfer_id = u32::try_from(val.get("transfer_id")?.as_u64()?).ok()?;
    if transfer_id == 0 {
        return None;
    }
    match cmd {
        "send" => {
            let Some(raw_path) = val.get("path").and_then(serde_json::Value::as_str) else {
                return Some(ParsedPipeCmd::RejectedFile {
                    transfer_id,
                    outbound: true,
                    reason: "missing file path".to_owned(),
                });
            };
            let path = PathBuf::from(raw_path);
            if !path.is_absolute() {
                return Some(ParsedPipeCmd::RejectedFile {
                    transfer_id,
                    outbound: true,
                    reason: "file path must be absolute".to_owned(),
                });
            }
            let name = match pqpn_screenshare::SanitizedFileName::from_path(&path) {
                Ok(n) => n,
                Err(e) => {
                    return Some(ParsedPipeCmd::RejectedFile {
                        transfer_id,
                        outbound: true,
                        reason: format!("invalid file name: {e}"),
                    });
                }
            };
            Some(ParsedPipeCmd::Command(ViewerCommand::FileTransfer(
                pqpn_screenshare::FileTransferCommand::SendFile {
                    transfer_id,
                    name,
                    source: pqpn_screenshare::FileTransferSource::Path(path),
                },
            )))
        }
        "accept" => {
            let Some(raw_dir) = val.get("dir").and_then(serde_json::Value::as_str) else {
                return Some(ParsedPipeCmd::RejectedFile {
                    transfer_id,
                    outbound: false,
                    reason: "missing destination directory".to_owned(),
                });
            };
            let dir = PathBuf::from(raw_dir);
            if !dir.is_absolute() {
                return Some(ParsedPipeCmd::RejectedFile {
                    transfer_id,
                    outbound: false,
                    reason: "destination directory must be absolute".to_owned(),
                });
            }
            Some(ParsedPipeCmd::Command(ViewerCommand::FileTransfer(
                pqpn_screenshare::FileTransferCommand::Accept {
                    transfer_id,
                    destination: pqpn_screenshare::FileTransferDestination::Directory(dir),
                },
            )))
        }
        "reject" => {
            let reason = val
                .get("reason")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("declined by user")
                .to_owned();
            Some(ParsedPipeCmd::Command(ViewerCommand::FileTransfer(
                pqpn_screenshare::FileTransferCommand::Reject {
                    transfer_id,
                    reason,
                },
            )))
        }
        "cancel" => {
            let reason = val
                .get("reason")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("cancelled by user")
                .to_owned();
            Some(ParsedPipeCmd::Command(ViewerCommand::FileTransfer(
                pqpn_screenshare::FileTransferCommand::Cancel {
                    transfer_id,
                    reason,
                },
            )))
        }
        _ => None,
    }
}

fn decode_pipe_command(tag: PipeCmdTag, payload: Vec<u8>) -> io::Result<Option<ParsedPipeCmd>> {
    let cmd = match tag {
        PipeCmdTag::MouseMove if payload.len() >= 4 => {
            ParsedPipeCmd::Command(ViewerCommand::MouseMove {
                x: u16::from_be_bytes([payload[0], payload[1]]),
                y: u16::from_be_bytes([payload[2], payload[3]]),
            })
        }
        PipeCmdTag::MouseButton if payload.len() >= 2 => {
            let button = match payload[0] {
                1 => MouseButton::Left,
                2 => MouseButton::Middle,
                3 => MouseButton::Right,
                4 => MouseButton::X1,
                5 => MouseButton::X2,
                _ => return Ok(None),
            };
            ParsedPipeCmd::Command(ViewerCommand::MouseButton {
                button,
                state: if payload[1] != 0 {
                    PressState::Pressed
                } else {
                    PressState::Released
                },
            })
        }
        PipeCmdTag::Wheel if payload.len() >= 3 => ParsedPipeCmd::Command(ViewerCommand::Wheel {
            axis: if payload[0] != 0 {
                ScrollAxis::Horizontal
            } else {
                ScrollAxis::Vertical
            },
            steps: i16::from_be_bytes([payload[1], payload[2]]),
        }),
        PipeCmdTag::Key if payload.len() >= 3 => ParsedPipeCmd::Command(ViewerCommand::Key {
            scancode: RdpScancode {
                code: payload[0],
                extended: payload[1] != 0,
            },
            state: if payload[2] != 0 {
                PressState::Pressed
            } else {
                PressState::Released
            },
        }),
        PipeCmdTag::ResizeReq if payload.len() >= 4 => {
            ParsedPipeCmd::Command(ViewerCommand::ResizeRequest {
                width: u16::from_be_bytes([payload[0], payload[1]]),
                height: u16::from_be_bytes([payload[2], payload[3]]),
            })
        }
        PipeCmdTag::ClipboardText => {
            if let Ok(text) = String::from_utf8(payload) {
                ParsedPipeCmd::Command(ViewerCommand::SetClipboardText(text))
            } else {
                tracing::warn!("ignoring non-UTF-8 clipboard frame from viewer pipe");
                return Ok(None);
            }
        }
        PipeCmdTag::FileCmd => {
            if let Some(cmd) = parse_pipe_file_cmd(&payload) {
                cmd
            } else {
                tracing::warn!("ignoring malformed file transfer command from viewer pipe");
                return Ok(None);
            }
        }
        PipeCmdTag::Quit => ParsedPipeCmd::Command(ViewerCommand::Quit),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "truncated viewer pipe command {tag:?} ({} bytes)",
                    payload.len()
                ),
            ));
        }
    };
    Ok(Some(cmd))
}

async fn read_pipe_command<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> io::Result<Option<ParsedPipeCmd>> {
    loop {
        let mut hdr = [0u8; 5];
        match r.read_exact(&mut hdr).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }
        let Ok(tag) = PipeCmdTag::try_from(hdr[0]) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown viewer pipe command tag {:#x}", hdr[0]),
            ));
        };
        let len =
            usize::try_from(u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]])).unwrap_or(0);
        if len > pqpn_screenshare::ironrdp_clip::MAX_CLIPBOARD_TEXT_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "pipe command exceeds limit",
            ));
        }
        let mut payload = vec![0u8; len];
        if len > 0 {
            r.read_exact(&mut payload).await?;
        }
        if let Some(cmd) = decode_pipe_command(tag, payload)? {
            return Ok(Some(cmd));
        }
    }
}

async fn run_serve_desktop(args: ServeDesktopArgs) -> Result<(), CliError> {
    let dims = args.geometry;
    let target = match args.capture.as_str() {
        "primary" => DesktopCaptureTarget::PrimaryMonitor,
        "virtual" => DesktopCaptureTarget::Virtual,
        other => DesktopCaptureTarget::Monitor(other.to_owned()),
    };
    if let Some(parent) = args.socket.parent() {
        use std::os::unix::fs::DirBuilderExt as _;
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(parent)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    let _ = std::fs::remove_file(&args.socket);
    let listener = UnixListener::bind(&args.socket)?;
    std::fs::set_permissions(&args.socket, std::fs::Permissions::from_mode(0o600))?;
    eprintln!(
        "PQPN IronRDP desktop server listening on {} ({dims}, audio={}).",
        args.socket.display(),
        !args.no_audio
    );
    let caps = pqpn_transport::ScreenshareCaps {
        audio: !args.no_audio,
        clipboard: pqpn_transport::ClipboardPolicy::Bidirectional,
        file_transfer: args.file_transfer,
        ..pqpn_transport::ScreenshareCaps::default()
    };
    let transfer_dir = args
        .transfer_dir
        .clone()
        .unwrap_or_else(pqpn_screenshare::default_host_transfer_dir);
    loop {
        let accepted = tokio::select! {
            r = listener.accept() => r,
            () = wait_for_signal() => break,
        };
        let (stream, _) = accepted?;
        let cfg = DesktopBridgeConfig {
            target: target.clone(),
            dimensions: dims,
            audio: if args.no_audio {
                AudioCapture::Disabled
            } else {
                AudioCapture::Enabled
            },
            clipboard: caps.clipboard,
        };
        match pqpn_screenshare::start_desktop_bridge(cfg).await {
            Ok(mut started) => {
                started.streams.file_transfer =
                    pqpn_screenshare::ActiveFileTransferPolicy::try_from_policy(caps.file_transfer)
                        .map(|_| pqpn_screenshare::HostFileTransferConfig {
                            limits: pqpn_screenshare::TransferLimits::default(),
                            transfer_dir: transfer_dir.clone(),
                            event_tx: None,
                            cmd_rx: None,
                        });
                if let Err(e) =
                    serve_ironrdp_live_session(stream, caps, started.streams, started.input_sink)
                        .await
                {
                    eprintln!("IronRDP desktop session ended: {e}");
                }
                started.bridge.stop().await;
            }
            Err(e) => {
                eprintln!("Failed to start live desktop bridge: {e}");
            }
        }
    }
    let _ = std::fs::remove_file(&args.socket);
    Ok(())
}

async fn run_bridge_unix(socket: PathBuf) -> Result<(), CliError> {
    let stream = tokio::net::UnixStream::connect(&socket)
        .await
        .map_err(|e| format!("connect {}: {e}", socket.display()))?;
    let (mut sock_r, mut sock_w) = tokio::io::split(stream);
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let c2s = tokio::io::copy(&mut stdin, &mut sock_w);
    let s2c = tokio::io::copy(&mut sock_r, &mut stdout);
    let _ = tokio::try_join!(c2s, s2c);
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;

    #[derive(Debug, clap::Parser)]
    struct TestCli {
        #[command(flatten)]
        args: ScreenshareArgs,
    }

    #[test]
    fn cli_rejects_conflicting_attach_flags_and_invalid_domain_args() {
        // --takeover and --shadow are mutually exclusive at CLI parse time.
        let conflict =
            TestCli::try_parse_from(["test", "attach", "ss-1", "--takeover", "--shadow"]);
        assert!(conflict.is_err());

        // Non-loopback --listen is rejected at parse time.
        let non_loopback =
            TestCli::try_parse_from(["test", "connect", "host1", "--listen", "0.0.0.0:3389"]);
        assert!(non_loopback.is_err());

        // Malformed geometry is rejected at parse time.
        let bad_geom = TestCli::try_parse_from(["test", "connect", "host1", "--geometry", "0x720"]);
        assert!(bad_geom.is_err());

        // Valid shadow attach resolves to CliAttachMode::Shadow.
        let parsed = TestCli::try_parse_from(["test", "attach", "ss-42", "--shadow"]).unwrap();
        let ScreenshareCommand::Attach(attach) = parsed.args.command else {
            panic!("expected Attach");
        };
        assert_eq!(attach.mode(), CliAttachMode::Shadow);
    }

    #[test]
    fn viewer_plan_resolution_is_deterministic() {
        let listen: LoopbackSocketAddr = "127.0.0.1:0".parse().unwrap();
        let base = ViewerLaunchArgs {
            viewer: ViewerKind::Auto,
            snapshot: None,
            listen,
            trust: None,
            accept_new: false,
        };
        let in_e2e = RdpTransportMode::PlainInE2e;
        let tls = RdpTransportMode::RdpTls {
            cert_sha256: None,
            username: None,
            secret: None,
        };

        // Auto + plain-in-e2e + GUI + integrated cmd -> Integrated
        let plan = resolve_viewer_plan(
            &base,
            &in_e2e,
            true,
            Some(("pqpn-viewer".to_owned(), vec!["--stdio".to_owned()])),
        )
        .unwrap();
        assert_eq!(
            plan,
            ResolvedViewerPlan::Integrated {
                bin: "pqpn-viewer".to_owned(),
                args: vec!["--stdio".to_owned()],
            }
        );

        // Auto + plain-in-e2e without GUI -> Embedded
        let plan = resolve_viewer_plan(&base, &in_e2e, false, None).unwrap();
        assert_eq!(plan, ResolvedViewerPlan::Embedded { snapshot: None });

        // Explicit Integrated without binary fails with clear error.
        let integrated = ViewerLaunchArgs {
            viewer: ViewerKind::Integrated,
            ..base.clone()
        };
        assert!(resolve_viewer_plan(&integrated, &in_e2e, true, None).is_err());

        // Auto + rdp-tls -> Loopback
        let plan = resolve_viewer_plan(
            &ViewerLaunchArgs {
                viewer: ViewerKind::None,
                ..base
            },
            &tls,
            true,
            None,
        )
        .unwrap();
        assert_eq!(
            plan,
            ResolvedViewerPlan::Loopback {
                listen,
                viewer: None,
            }
        );
    }

    #[tokio::test]
    async fn pipe_writer_typestate_and_command_reader_roundtrip() {
        let mut wire = Vec::new();
        let hello = PipeHello {
            width: 1280,
            height: 720,
            host: "client2",
            profile: "gnome",
            session_id: "ss-1",
            trust: "kuipa",
            view_only: false,
            audio: true,
            clipboard: "bidirectional",
            file_transfer: "to-host",
            transport: "plain-in-e2e",
        };
        let mut active = PipeWriter::new(&mut wire).send_hello(&hello).await.unwrap();
        active
            .send_event(&ViewerEvent::Resize {
                width: 1920,
                height: 1080,
            })
            .await
            .unwrap();
        active.close("done").await.unwrap();

        // First frame must be TAG_HELLO (0x01).
        assert_eq!(wire[0], PipeEventTag::Hello as u8);
        let hello_len = u32::from_be_bytes([wire[1], wire[2], wire[3], wire[4]]) as usize;
        let hello_json: serde_json::Value =
            serde_json::from_slice(&wire[5..5 + hello_len]).unwrap();
        assert_eq!(hello_json["width"], 1280);
        assert_eq!(hello_json["transport"], "plain-in-e2e");

        // Second frame must be TAG_RESIZE (0x02) with 4-byte payload.
        let off = 5 + hello_len;
        assert_eq!(wire[off], PipeEventTag::Resize as u8);
        assert_eq!(&wire[off + 1..off + 5], &4u32.to_be_bytes());
        assert_eq!(&wire[off + 5..off + 7], &1920u16.to_be_bytes());
        assert_eq!(&wire[off + 7..off + 9], &1080u16.to_be_bytes());

        // Final frame must be TAG_CLOSED (0x06) with "done".
        let off2 = off + 9;
        assert_eq!(wire[off2], PipeEventTag::Closed as u8);
        assert_eq!(&wire[off2 + 5..], b"done");

        // Command reader decodes key + rejected relative file send + quit frames cleanly.
        let mut cmds = Vec::new();
        cmds.extend_from_slice(&[PipeCmdTag::Key as u8, 0, 0, 0, 3, 0x1e, 0, 1]);
        let bad_file = br#"{"cmd":"send","transfer_id":7,"path":"relative/secret.txt"}"#;
        cmds.push(PipeCmdTag::FileCmd as u8);
        cmds.extend_from_slice(&u32::try_from(bad_file.len()).unwrap().to_be_bytes());
        cmds.extend_from_slice(bad_file);
        cmds.extend_from_slice(&[PipeCmdTag::Quit as u8, 0, 0, 0, 0]);
        let mut cursor = std::io::Cursor::new(cmds);
        assert_eq!(
            read_pipe_command(&mut cursor).await.unwrap(),
            Some(ParsedPipeCmd::Command(ViewerCommand::Key {
                scancode: RdpScancode {
                    code: 0x1e,
                    extended: false,
                },
                state: PressState::Pressed,
            }))
        );
        assert!(matches!(
            read_pipe_command(&mut cursor).await.unwrap(),
            Some(ParsedPipeCmd::RejectedFile {
                transfer_id: 7,
                outbound: true,
                ..
            })
        ));
        assert_eq!(
            read_pipe_command(&mut cursor).await.unwrap(),
            Some(ParsedPipeCmd::Command(ViewerCommand::Quit))
        );
        assert_eq!(read_pipe_command(&mut cursor).await.unwrap(), None);
    }
}
