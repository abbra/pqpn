//! `pqpn` — Unprivileged post-quantum VPN client and HTTPS/2 gateway.

use std::collections::HashSet;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand, ValueEnum};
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
    about = "Unprivileged post-quantum VPN over HTTPS/2 (ML-KEM + ML-DSA + AES-256-GCM)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SuiteArg {
    /// ML-KEM-768 + ML-DSA-65 + AES-256-GCM (NIST category 3, default).
    #[value(name = "768")]
    Cat3,
    /// ML-KEM-1024 + ML-DSA-87 + AES-256-GCM (NIST category 5, CNSA 2.0).
    #[value(name = "1024")]
    Cat5,
}

impl From<SuiteArg> for CipherSuite {
    fn from(arg: SuiteArg) -> Self {
        match arg {
            SuiteArg::Cat3 => Self::MlKem768MlDsa65Aes256Gcm,
            SuiteArg::Cat5 => Self::MlKem1024MlDsa87Aes256Gcm,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Command {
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
    /// Connect as an unprivileged user and expose a local SOCKS5 + HTTP CONNECT proxy.
    Connect(ConnectArgs),
}

#[derive(Debug, clap::Args)]
struct ServerArgs {
    /// Address to listen on (e.g. `0.0.0.0:8443` for unprivileged operation).
    #[arg(long, default_value = "127.0.0.1:8443")]
    listen: String,
    /// Path to server ML-DSA `identity.json`.
    #[arg(long)]
    identity: PathBuf,
    /// Path to server ML-KEM `kem.json`.
    #[arg(long)]
    kem: PathBuf,
    /// Path to TLS certificate chain PEM.
    #[arg(long)]
    tls_cert: PathBuf,
    /// Path to TLS private key PEM.
    #[arg(long)]
    tls_key: PathBuf,
    /// Authorized client `PeerId`s (repeat for multiple peers).
    #[arg(long = "allow-peer")]
    allow_peers: Vec<PeerId>,
    /// Allow any valid ML-DSA peer (development/testing only).
    #[arg(long)]
    allow_any: bool,
    /// Virtual IPv4 CIDR pool assigned to connected peers.
    #[arg(long, default_value = "10.100.0.0/16")]
    subnet: IpNet,
    /// CIDR routes pushed to clients (repeat for multiple; defaults to `--subnet`).
    #[arg(long = "push-route")]
    push_routes: Vec<IpNet>,
    /// DNS server IPs pushed to clients (repeat for multiple).
    #[arg(long = "dns")]
    dns_servers: Vec<IpAddr>,
    /// Additional CIDR destinations to deny on gateway egress (anti-SSRF defaults always apply).
    #[arg(long = "deny-cidr")]
    deny_cidrs: Vec<IpNet>,
    /// Explicit CIDR destinations to allow on gateway egress (overrides default denies).
    #[arg(long = "allow-cidr")]
    allow_cidrs: Vec<IpNet>,
}

#[derive(Debug, clap::Args)]
struct ConnectArgs {
    /// Gateway `host:port` address.
    #[arg(long)]
    server: String,
    /// TLS SNI / HTTP/2 authority hostname.
    #[arg(long, default_value = "localhost")]
    sni: String,
    /// Pinned gateway ML-DSA `PeerId`.
    #[arg(long)]
    server_peer_id: PeerId,
    /// Path to client ML-DSA `identity.json`.
    #[arg(long)]
    identity: PathBuf,
    /// Optional PEM CA bundle for outer TLS verification (defaults to inner ML-DSA pin).
    #[arg(long)]
    ca_cert: Option<PathBuf>,
    /// Local bind address for the unprivileged SOCKS5 / HTTP CONNECT proxy.
    #[arg(long, default_value = "127.0.0.1:1080")]
    proxy_listen: String,
    /// Post-quantum cipher suite strength.
    #[arg(long, value_enum, default_value_t = SuiteArg::Cat3)]
    suite: SuiteArg,
    /// Additional CIDRs to route through the tunnel (combined with gateway-pushed routes).
    #[arg(long = "route")]
    routes: Vec<IpNet>,
    /// CIDRs to bypass the VPN tunnel and connect directly (split-tunnel exclusion).
    #[arg(long = "exclude-route")]
    exclude_routes: Vec<IpNet>,
}

fn write_secret_file(path: &Path, data: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    let mut opts = fs::OpenOptions::new();
    // `create_new` refuses to overwrite (or follow a symlink to) an existing key.
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Create with 0600 atomically so the secret is never world-readable.
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

/// Read a secret key file, warning if it is accessible to group or others.
fn read_secret_file(path: &Path) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)?.permissions().mode();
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

async fn run_server(args: ServerArgs) -> Result<(), Box<dyn std::error::Error>> {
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
        ..GatewayConfig::default()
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

async fn run_connect(args: ConnectArgs) -> Result<(), Box<dyn std::error::Error>> {
    let suite: CipherSuite = args.suite.into();
    let id = IdentityKeyPair::from_seed_json(&read_secret_file(&args.identity)?)?;
    let tls_policy = if let Some(path) = args.ca_cert {
        TlsCertPolicy::CaRootsPem(fs::read(path)?)
    } else {
        eprintln!(
            "warning: no --ca-cert given; outer TLS certificate is not verified (the \
             gateway is still authenticated by its pinned PeerId, but an on-path \
             attacker can observe or disrupt traffic metadata)"
        );
        TlsCertPolicy::InnerPinOnly
    };
    if let Ok(addr) = args.proxy_listen.parse::<std::net::SocketAddr>()
        && !addr.ip().is_loopback()
    {
        eprintln!(
            "warning: --proxy-listen {addr} is not loopback; the local proxy has no \
             authentication and exposes your tunnel to the network"
        );
    }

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
    let mut pushed = Vec::new();
    if let Ok(cfg) = mux.wait_route_config().await {
        if let Some(ip) = cfg.assigned_ipv4 {
            println!("Assigned virtual IP: {ip} (MTU {})", cfg.mtu);
        }
        pushed = cfg.routes;
    }
    pushed.extend(args.routes);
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

async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Command::Keygen { dir, suite } => {
            let suite: CipherSuite = suite.into();
            fs::create_dir_all(&dir)?;
            let id = IdentityKeyPair::generate(suite.sig())?;
            let kem = KemKeyPair::generate(suite.kem())?;

            let id_path = dir.join("identity.json");
            let kem_path = dir.join("kem.json");
            write_secret_file(&id_path, id.to_seed_json()?.as_ref())?;
            write_secret_file(&kem_path, kem.to_seed_json()?.as_ref())?;

            println!("Generated post-quantum keys ({suite}):");
            println!("  identity: {}", id_path.display());
            println!("  kem:      {}", kem_path.display());
            println!("  peer-id:  {}", id.peer_id());
        }
        Command::PeerId { identity } => {
            let bytes = fs::read(&identity)?;
            let id = IdentityKeyPair::from_seed_json(&bytes)?;
            println!("{}", id.peer_id());
        }
        Command::Server(args) => run_server(args).await?,
        Command::Connect(args) => run_connect(args).await?,
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
