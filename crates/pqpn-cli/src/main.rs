//! `pqpn` — Unprivileged post-quantum VPN client and HTTPS/2 gateway.

mod config;
mod init;
#[cfg(target_os = "linux")]
mod nm;

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{CommandFactory, Parser, Subcommand};
use config::{CliError, Report, SuiteArg};
use pqpn_crypto::{CipherSuite, IdentityKeyPair, KemKeyPair, PeerId};
use pqpn_proto::{AclRule, DestinationAcl, IpNet, RouteAction, SplitTunnelPolicy};
use pqpn_transport::{
    Gateway, GatewayConfig, IpPool, PeerAllowlist, ProxyServer, TlsCertPolicy, Tunnel,
};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "pqpn",
    version,
    about = "Unprivileged post-quantum VPN over HTTPS/2 (ML-KEM + ML-DSA + AES-256-GCM)",
    after_help = "Quick start:\n  pqpn init server --hostname vpn.example.com   # on the gateway\n  pqpn init client --server vpn.example.com:8443 --server-peer-id <ID>\n  pqpn authorize <CLIENT_ID> --name laptop       # on the gateway\n  pqpn connect                                   # on the client"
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
    /// Authorize a client peer ID on the gateway.
    Authorize(init::AuthorizeArgs),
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
    },
    /// Run the scalable HTTPS/2 post-quantum VPN gateway.
    Server(ServerArgs),
    /// Connect to a gateway (local SOCKS5/CONNECT proxy, or `--netns` rootless L3 mode).
    Connect(ConnectArgs),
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
#[derive(Debug, clap::Args)]
struct ServerArgs {
    /// Config file (TOML). Flags override its values; list flags add to them.
    #[arg(short, long)]
    config: Option<PathBuf>,
    /// Validate the configuration, print the effective settings and exit.
    #[arg(long)]
    check: bool,
    /// Address to listen on [default: 127.0.0.1:8443].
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
    /// Virtual IPv4 CIDR pool assigned to connected peers [default: 10.100.0.0/16].
    #[arg(long)]
    subnet: Option<IpNet>,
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
}

/// Client options. Anything not given here is read from the profile
/// (`pqpn connect [PROFILE]`: `~/.config/pqpn/<PROFILE>.toml`, default `client`).
#[derive(Debug, clap::Args)]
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
    /// TLS SNI / HTTP/2 authority [default: host part of --server].
    #[arg(long)]
    sni: Option<String>,
    /// Pinned gateway ML-DSA `PeerId`.
    #[arg(long)]
    server_peer_id: Option<PeerId>,
    /// Path to client ML-DSA `identity.json`.
    #[arg(long)]
    identity: Option<PathBuf>,
    /// PEM CA bundle for outer TLS verification (default: trust the inner ML-DSA pin only).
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
    /// Parallel tunnel connections (1-16) for multi-flow throughput (`--netns` mode).
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..=16))]
    shards: Option<u8>,
    /// Rootless full L3 mode: run COMMAND in a private user+network namespace whose
    /// routes go through the tunnel, so any program works unmodified. No root needed.
    #[arg(long)]
    netns: bool,
    /// Force proxy mode even if the profile sets `netns = true`.
    #[arg(long, conflicts_with = "netns")]
    proxy: bool,
    /// TUN interface name inside the namespace [default: pqpn0].
    #[arg(long)]
    ifname: Option<String>,
    /// Command to run inside the namespace (after `--`) [default: your $SHELL].
    #[arg(last = true)]
    command: Vec<OsString>,
}

/// Fully resolved gateway settings.
struct ServerSettings {
    listen: String,
    identity: PathBuf,
    kem: PathBuf,
    tls_cert: PathBuf,
    tls_key: PathBuf,
    allow_peers: Vec<PeerId>,
    allow_any: bool,
    subnet: IpNet,
    push_routes: Vec<IpNet>,
    dns_servers: Vec<IpAddr>,
    mtu: u16,
    deny_cidrs: Vec<IpNet>,
    allow_cidrs: Vec<IpNet>,
}

/// Fully resolved client settings.
struct ConnectSettings {
    server: String,
    sni: String,
    server_peer_id: PeerId,
    identity: PathBuf,
    ca_cert: Option<PathBuf>,
    proxy_listen: String,
    suite: SuiteArg,
    routes: Vec<IpNet>,
    exclude_routes: Vec<IpNet>,
    shards: u8,
    netns: bool,
    ifname: String,
    command: Vec<OsString>,
}

/// Pick `flag > config > default`, remembering the origin for `--check`.
fn pick<T>(flag: Option<T>, file: Option<T>, default: Option<T>) -> Option<(T, &'static str)> {
    flag.map(|v| (v, "flag"))
        .or_else(|| file.map(|v| (v, "config")))
        .or_else(|| default.map(|v| (v, "default")))
}

fn missing(setting: &str, flag: &str, hint: &str) -> CliError {
    format!(
        "missing required setting `{setting}`: set it in the config file or pass {flag}\n{hint}"
    )
    .into()
}

fn require_file(label: &str, path: &Path) -> Result<(), CliError> {
    if path.is_file() {
        Ok(())
    } else {
        Err(format!("{label}: file not found: {}", path.display()).into())
    }
}

fn resolve_server(args: ServerArgs) -> Result<(ServerSettings, Report), CliError> {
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

    let (listen, o) = pick(args.listen, file.listen, Some("127.0.0.1:8443".to_owned())).unwrap();
    report.line("listen", &listen, o);
    let (subnet, o) = pick(args.subnet, file.subnet, Some(IpPool::default_subnet())).unwrap();
    report.line("subnet", subnet, o);
    let (mtu, o) = pick(args.mtu, file.mtu, Some(pqpn_proto::DEFAULT_MTU)).unwrap();
    if !(576..=65000).contains(&mtu) {
        return Err(format!("mtu {mtu} out of range (576-65000)").into());
    }
    report.line("mtu", mtu, o);

    let mut allow_peers = Vec::new();
    for text in &file.allow_peers {
        allow_peers.push(config::parse_peer(text, "allow_peers")?);
    }
    let peers_file = args
        .allow_peers_file
        .clone()
        .or(file.allow_peers_file.clone());
    if let Some(f) = &peers_file {
        allow_peers.extend(config::read_peers_file(f)?);
    }
    let allow_peers = config::merge_lists(&allow_peers, &args.allow_peers);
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
    if !allow_any && allow_peers.is_empty() {
        eprintln!(
            "warning: no authorized peers configured; nobody can connect. Use \
             `pqpn authorize <PEER_ID>` (or allow_peers / allow_peers_file)."
        );
    }

    let push_routes = config::merge_lists(&file.push_routes, &args.push_routes);
    let dns_servers = config::merge_lists(&file.dns, &args.dns_servers);
    let deny_cidrs = config::merge_lists(&file.deny_cidrs, &args.deny_cidrs);
    let allow_cidrs = config::merge_lists(&file.allow_cidrs, &args.allow_cidrs);
    report.line("push_routes", format!("{push_routes:?}"), "config+flag");
    report.line("dns", format!("{dns_servers:?}"), "config+flag");

    Ok((
        ServerSettings {
            listen,
            identity,
            kem,
            tls_cert,
            tls_key,
            allow_peers,
            allow_any,
            subnet,
            push_routes,
            dns_servers,
            mtu,
            deny_cidrs,
            allow_cidrs,
        },
        report,
    ))
}

#[expect(clippy::too_many_lines, reason = "flat settings resolution")]
fn resolve_connect(args: ConnectArgs) -> Result<(ConnectSettings, Report), CliError> {
    let hint = "Run `pqpn init client --server HOST:PORT --server-peer-id ID` to create a profile.";
    // Explicit profile/--config must exist; the default profile is optional.
    let explicit = args
        .config
        .clone()
        .or_else(|| args.profile.as_deref().map(config::client_profile_path));
    let cfg_path = match explicit {
        Some(p) if p.is_file() => Some(p),
        Some(p) => {
            return Err(format!(
                "profile not found: {}\nCreate it with `pqpn init client ...` or pass a valid path.",
                p.display()
            )
            .into());
        }
        None => Some(config::client_profile_path("client")).filter(|p| p.is_file()),
    };
    let (file, source): (config::ClientFile, String) = match &cfg_path {
        Some(p) => (config::load(p)?, p.display().to_string()),
        None => (config::ClientFile::default(), "no config file".into()),
    };
    let mut report = Report::new(&format!("Client configuration ({source})"));

    let (server, o) =
        pick(args.server, file.server, None).ok_or_else(|| missing("server", "--server", hint))?;
    report.line("server", &server, o);
    let (sni, o) = pick(
        args.sni,
        file.sni,
        Some(config::host_of(&server).to_owned()),
    )
    .unwrap();
    report.line("sni", &sni, o);

    let (peer_text, o) = match (args.server_peer_id, file.server_peer_id) {
        (Some(id), _) => (id.to_string(), "flag"),
        (None, Some(t)) => (t, "config"),
        (None, None) => return Err(missing("server_peer_id", "--server-peer-id", hint)),
    };
    let server_peer_id = config::parse_peer(&peer_text, "server_peer_id")?;
    report.line("server_peer_id", server_peer_id, o);

    let (identity, o) = pick(args.identity, file.identity, None)
        .ok_or_else(|| missing("identity", "--identity", hint))?;
    require_file("identity", &identity)?;
    report.line("identity", identity.display(), o);

    let ca_cert = args.ca_cert.or(file.ca_cert);
    if let Some(ca) = &ca_cert {
        require_file("ca_cert", ca)?;
        report.line("ca_cert", ca.display(), "config");
    } else {
        report.line(
            "ca_cert",
            "(none: outer TLS not verified, inner pin only)",
            "default",
        );
    }

    let suite = match (args.suite, file.suite.as_deref()) {
        (Some(s), _) => s,
        (None, Some("768") | None) => SuiteArg::Cat3,
        (None, Some("1024")) => SuiteArg::Cat5,
        (None, Some(other)) => {
            return Err(format!("suite `{other}` is not valid; use 768 or 1024").into());
        }
    };
    let (proxy_listen, o) = pick(
        args.proxy_listen,
        file.proxy_listen,
        Some("127.0.0.1:1080".to_owned()),
    )
    .unwrap();
    let netns = !args.proxy && (args.netns || file.netns);
    report.line(
        "mode",
        if netns {
            "netns (rootless L3)"
        } else {
            "proxy (SOCKS5/CONNECT)"
        },
        if args.netns || args.proxy {
            "flag"
        } else {
            "config"
        },
    );
    if netns {
        report.line("ifname", "pqpn0", "default");
    } else {
        report.line("proxy_listen", &proxy_listen, o);
    }
    let (shards, o) = pick(args.shards, file.shards, Some(1)).unwrap();
    if !(1..=16).contains(&shards) {
        return Err(format!("shards {shards} out of range (1-16)").into());
    }
    if netns {
        report.line("shards", shards, o);
    }
    let (ifname, _) = pick(args.ifname, file.ifname, Some("pqpn0".to_owned())).unwrap();
    let command: Vec<OsString> = if args.command.is_empty() {
        file.command.iter().map(OsString::from).collect()
    } else {
        args.command
    };

    Ok((
        ConnectSettings {
            server,
            sni,
            server_peer_id,
            identity,
            ca_cert,
            proxy_listen,
            suite,
            routes: config::merge_lists(&file.routes, &args.routes),
            exclude_routes: config::merge_lists(&file.exclude_routes, &args.exclude_routes),
            shards,
            netns,
            ifname,
            command,
        },
        report,
    ))
}

/// Read a secret key file, warning if it is accessible to group or others.
fn read_secret_file(path: &Path) -> Result<Vec<u8>, CliError> {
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
    Ok(fs::read(path)?)
}

async fn run_server(args: ServerSettings) -> Result<(), CliError> {
    let id = IdentityKeyPair::from_seed_json(&read_secret_file(&args.identity)?)?;
    let kem = KemKeyPair::from_seed_json(&read_secret_file(&args.kem)?)?;
    let cert_pem = fs::read(&args.tls_cert)?;
    let key_pem = read_secret_file(&args.tls_key)?;

    if args.allow_any {
        eprintln!(
            "warning: --allow-any lets any ML-DSA identity connect and use gateway egress; \
             use only for development"
        );
    }
    let allowlist = if args.allow_any {
        PeerAllowlist::AllowAny
    } else {
        let set: HashSet<PeerId> = args.allow_peers.into_iter().collect();
        PeerAllowlist::AllowSet(set)
    };

    let mut acl = DestinationAcl::default_secure();
    for net in args.deny_cidrs {
        acl.add_rule(AclRule {
            net,
            port_range: None,
            action: RouteAction::Deny,
        });
    }
    for net in args.allow_cidrs {
        acl.add_rule(AclRule {
            net,
            port_range: None,
            action: RouteAction::Allow,
        });
    }

    let pushed_routes = if args.push_routes.is_empty() {
        vec![args.subnet]
    } else {
        args.push_routes
    };
    let _ = IpPool::new_v4(args.subnet);
    let gw_cfg = GatewayConfig {
        subnet: args.subnet,
        pushed_routes,
        dns_servers: args.dns_servers,
        acl,
        mtu: args.mtu,
    };

    let gateway = Arc::new(Gateway::with_config(id, kem, allowlist, gw_cfg));
    println!(
        "PQPN gateway PeerId: {} (subnet {})",
        gateway.peer_id(),
        args.subnet
    );
    gateway
        .serve_https(&args.listen, &cert_pem, &key_pem)
        .await?;
    Ok(())
}

/// An authenticated tunnel plus the configuration pushed by the gateway.
struct Established {
    mux: pqpn_transport::TunnelMux,
    route: pqpn_proto::RouteConfig,
}

fn tls_policy_for(args: &ConnectSettings) -> Result<TlsCertPolicy, CliError> {
    Ok(if let Some(path) = &args.ca_cert {
        TlsCertPolicy::CaRootsPem(fs::read(path)?)
    } else {
        eprintln!(
            "warning: no ca_cert/--ca-cert given; outer TLS certificate is not verified (the \
             gateway is still authenticated by its pinned PeerId, but an on-path \
             attacker can observe or disrupt traffic metadata)"
        );
        TlsCertPolicy::InnerPinOnly
    })
}

/// Connect, authenticate, receive the gateway's configuration and attach
/// `shards - 1` extra data connections. Shared by the CLI and the
/// `NetworkManager` service.
async fn open_session(args: &ConnectSettings, shards: u8) -> Result<Established, CliError> {
    let suite: CipherSuite = args.suite.into();
    let id = IdentityKeyPair::from_seed_json(&read_secret_file(&args.identity)?)?;
    let tls_policy = tls_policy_for(args)?;

    let active = Tunnel::new()
        .connect_https(&args.server, &args.sni, &tls_policy)
        .await?
        .handshake(suite, &id, args.server_peer_id)
        .await?;
    println!(
        "Connected to PQPN gateway {} (session {}, suite {suite})",
        active.peer_id(),
        active.session_id()
    );
    let mut mux = active.into_multiplexed();
    let route = mux.wait_route_config().await.unwrap_or_default();
    if let Some(ip) = route.assigned_ipv4 {
        println!("Assigned virtual IP: {ip} (MTU {})", route.mtu);
    }
    for n in 1..shards {
        let shard = Tunnel::new()
            .connect_https(&args.server, &args.sni, &tls_policy)
            .await?
            .handshake(suite, &id, args.server_peer_id)
            .await?;
        mux.attach_shard(shard).await?;
        tracing::debug!(shard = n, "attached data shard");
    }
    if shards > 1 {
        println!("Using {} parallel tunnel connections", mux.shard_count());
    }
    Ok(Established { mux, route })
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

    let Established { mux, route } =
        open_session(&args, if args.netns { args.shards } else { 1 }).await?;
    let mut pushed = route.routes.clone();
    #[cfg(target_os = "linux")]
    let (dns, assigned, mtu) = (route.dns_servers.clone(), route.assigned_ipv4, route.mtu);
    pushed.extend(args.routes);
    #[cfg(not(target_os = "linux"))]
    if args.netns {
        return Err("--netns is only supported on Linux".into());
    }
    #[cfg(target_os = "linux")]
    if args.netns {
        let code = run_netns(
            mux,
            assigned,
            mtu,
            &pushed,
            dns,
            &args.exclude_routes,
            args.ifname,
            args.command,
        )
        .await?;
        std::process::exit(code);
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
    Ok(())
}

#[cfg(target_os = "linux")]
/// Rootless L3 mode: spawn COMMAND in a private user+net namespace and bridge
/// its TUN device to the tunnel. Returns the command's exit status.
#[allow(clippy::too_many_arguments)]
async fn run_netns(
    mux: pqpn_transport::TunnelMux,
    assigned: Option<std::net::Ipv4Addr>,
    mtu: u16,
    routes: &[IpNet],
    dns: Vec<IpAddr>,
    exclude_routes: &[IpNet],
    ifname: String,
    mut command: Vec<OsString>,
) -> Result<i32, CliError> {
    use std::os::unix::process::ExitStatusExt;

    let addr = assigned.ok_or("gateway did not assign an IPv4 address; --netns needs one")?;
    if !exclude_routes.is_empty() {
        eprintln!(
            "warning: --exclude-route is ignored with --netns (the namespace has no direct \
             uplink; unmatched destinations are unreachable)"
        );
    }
    let mut v4 = Vec::new();
    for net in routes {
        if let IpNet::V4 {
            network,
            prefix_len,
        } = *net
        {
            v4.push((network, prefix_len));
        } else {
            eprintln!("warning: skipping IPv6 route {net} (not supported with --netns yet)");
        }
    }
    if command.is_empty() {
        command.push(std::env::var_os("SHELL").unwrap_or_else(|| "/bin/sh".into()));
    }
    let spec = pqpn_tun::NetnsSpec {
        ifname,
        addr,
        mtu,
        routes: v4,
        dns,
    };
    let netns = pqpn_tun::spawn_netns(&spec, &command).await?;
    println!(
        "Rootless namespace ready: {} = {addr}/32, {} route(s) via the tunnel",
        spec.ifname,
        if spec.routes.is_empty() {
            "default".to_owned()
        } else {
            spec.routes.len().to_string()
        }
    );
    let mut child = netns.child;
    let bridge = mux.bridge_packet_device(Arc::new(netns.device)).await?;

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

async fn run(cli: Cli) -> Result<(), CliError> {
    match cli.command {
        Command::Init(InitCommand::Server(args)) => init::init_server(args)?,
        Command::Init(InitCommand::Client(args)) => init::init_client(args)?,
        Command::Authorize(args) => init::authorize(&args)?,
        Command::Keygen { dir, suite } => {
            init::keygen(&dir, suite.into())?;
        }
        Command::PeerId { identity } => {
            let bytes = fs::read(&identity)
                .map_err(|e| format!("cannot read {}: {e}", identity.display()))?;
            let id = IdentityKeyPair::from_seed_json(&bytes)?;
            println!("{}", id.peer_id());
        }
        Command::Server(args) => {
            let check = args.check;
            let (settings, report) = resolve_server(args)?;
            if check {
                report.print();
                println!("Configuration OK");
                return Ok(());
            }
            run_server(settings).await?;
        }
        Command::Connect(args) => {
            let check = args.check;
            let (settings, report) = resolve_connect(args)?;
            if check {
                report.print();
                println!("Configuration OK");
                return Ok(());
            }
            run_connect(settings).await?;
        }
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
    if argv
        .first()
        .and_then(|a| Path::new(a).file_name())
        .is_some_and(|n| n == "nm-pqpn-service")
    {
        return nm::service_main(&argv[1..]);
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
