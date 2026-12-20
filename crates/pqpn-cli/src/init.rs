//! `pqpn init` and `pqpn authorize`: one-command setup helpers.

use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use pqpn_crypto::{CipherSuite, IdentityKeyPair, KemKeyPair, PeerId};
use pqpn_proto::IpNet;

use crate::config::{self, CliError, SuiteArg};

/// Write a secret with mode 0600, refusing to overwrite or follow symlinks.
pub fn write_secret_file(path: &Path, data: &[u8]) -> Result<(), CliError> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

/// Write a non-secret file (0644) without overwriting unless `force`.
fn write_text(path: &Path, text: &str, force: bool) -> Result<(), CliError> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    let mut f = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "{} already exists (use --force to overwrite)",
                path.display()
            )
        } else {
            format!("cannot write {}: {e}", path.display())
        }
    })?;
    f.write_all(text.as_bytes())?;
    Ok(())
}

/// Generate `identity.json` and `kem.json` in `dir`.
pub fn keygen(dir: &Path, suite: CipherSuite) -> Result<PeerId, CliError> {
    fs::create_dir_all(dir)?;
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
    Ok(id.peer_id())
}

/// Reuse existing keys in `dir` or generate new ones; returns the peer ID.
fn ensure_keys(dir: &Path, suite: CipherSuite) -> Result<PeerId, CliError> {
    let id_path = dir.join("identity.json");
    let kem_path = dir.join("kem.json");
    match (id_path.exists(), kem_path.exists()) {
        (true, true) => {
            println!("Reusing existing keys in {}", dir.display());
            Ok(IdentityKeyPair::from_seed_json(&fs::read(&id_path)?)?.peer_id())
        }
        (false, false) => keygen(dir, suite),
        _ => Err(format!(
            "{} has only one of identity.json / kem.json; remove it or fix the directory",
            dir.display()
        )
        .into()),
    }
}

fn display_path(p: &Path) -> String {
    let p = p.display().to_string();
    match std::env::var("HOME") {
        Ok(home) if p.starts_with(&home) => format!("~{}", &p[home.len()..]),
        _ => p,
    }
}

/// Deployment preset for `pqpn init server`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ServerPreset {
    /// Home LAN gateway (`join_dir = "join"`, `tun_ifname = "pqpn-gw0"`, MTU 1400).
    HomeLan,
    /// Cloud exit-node gateway (port 443, `join_dir = "join"`, `tun_ifname = "pqpn-gw0"`, anti-SSRF `deny_cidrs`).
    CloudExit,
}

/// Arguments of `pqpn init server`.
#[derive(Debug, clap::Args)]
pub struct InitServerArgs {
    /// Directory for keys, certificate and `server.toml` (default: the user config dir).
    #[arg(long)]
    dir: Option<PathBuf>,
    /// Deployment preset (`home-lan` or `cloud-exit`).
    #[arg(long, value_enum)]
    preset: Option<ServerPreset>,
    /// Address the gateway will listen on.
    #[arg(long, default_value = "0.0.0.0:8444")]
    listen: String,
    /// Public host name of this gateway; used for the self-signed certificate
    /// and printed in the client command.
    #[arg(long, default_value = "localhost")]
    hostname: String,
    /// Post-quantum suite for the generated keys.
    #[arg(long, value_enum, default_value_t = SuiteArg::Cat3)]
    suite: SuiteArg,
    /// Tunnel MTU to push to clients.
    #[arg(long, default_value_t = 9000)]
    mtu: u16,
    /// DNS resolver to push to clients (repeatable). The default is outside the
    /// tunnel routes, so clients reach it directly, not through the gateway.
    #[arg(long = "dns", default_values_t = [std::net::IpAddr::from([1, 1, 1, 1])])]
    dns: Vec<std::net::IpAddr>,
    /// Do not generate a self-signed TLS certificate (supply your own).
    #[arg(long)]
    no_cert: bool,
    /// Overwrite an existing `server.toml`.
    #[arg(long)]
    force: bool,
}

/// Reuse or create the gateway's TLS pair; returns the config comment that
/// tells the operator what is still missing, if anything.
fn ensure_tls(hostname: &str, no_cert: bool, cert: &Path, key: &Path) -> &'static str {
    if cert.exists() && key.exists() {
        println!("Reusing existing TLS certificate {}", cert.display());
        ""
    } else if no_cert {
        "# Put your TLS certificate chain and key here (e.g. from Let's Encrypt).\n"
    } else {
        match self_signed_cert(hostname, cert, key) {
            Ok(()) => {
                println!("Generated self-signed TLS certificate for `{hostname}` (10 years)");
                ""
            }
            Err(e) => {
                eprintln!("warning: could not create a TLS certificate: {e}");
                "# TLS certificate not generated; provide cert.pem / key.pem.\n"
            }
        }
    }
}

fn render_server_toml(
    listen: &str,
    mtu: u16,
    dns: &[std::net::IpAddr],
    cert_note: &str,
    preset: Option<ServerPreset>,
) -> String {
    let dns_list = dns
        .iter()
        .map(|ip| format!("\"{ip}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let join_line = if preset.is_some() {
        "join_dir = \"join\"\n"
    } else {
        "# join_dir = \"join\"\n"
    };
    let (subnet, push_line, tun_line, deny_line) = match preset {
        Some(ServerPreset::HomeLan) => (
            "10.100.0.0/24",
            "push_routes = [\"10.100.0.0/24\"]\n",
            "tun_ifname = \"pqpn-gw0\"\n",
            "# deny_cidrs = []\n",
        ),
        Some(ServerPreset::CloudExit) => (
            "10.100.0.0/24",
            "push_routes = [\"10.100.0.0/24\"]\n",
            "tun_ifname = \"pqpn-gw0\"\n",
            "deny_cidrs = [\"169.254.0.0/16\", \"127.0.0.0/8\", \"10.0.0.0/8\", \"172.16.0.0/12\"]\n",
        ),
        None => (
            "10.100.0.0/16",
            "# push_routes = [\"10.100.0.0/16\"]\n",
            "",
            "# deny_cidrs = []\n",
        ),
    };
    format!(
        "# pqpn gateway configuration (see `pqpn server --help`; flags override this file).\n\
         # Relative paths are relative to this file.\n\n\
         listen = \"{listen}\"\n\
         identity = \"identity.json\"\n\
         kem = \"kem.json\"\n\
         {cert_note}tls_cert = \"cert.pem\"\n\
         tls_key = \"key.pem\"\n\n\
         # Who may connect: peer IDs here and/or in the file below.\n\
         allow_peers = []\n\
         allow_peers_file = \"authorized_peers\"\n\
         # One-time invites for new devices (`pqpn invite`):\n\
         {join_line}\n\
         # Virtual network handed out to clients.\n\
         subnet = \"{subnet}\"\n\
         {push_line}\
         dns = [{dns_list}]\n\
         # The outer transport is a reliable stream, so a large MTU is safe and fast.\n\
         mtu = {mtu}\n\
         {tun_line}\n\
         # Egress policy (anti-SSRF defaults always apply):\n\
         {deny_line}\
         # allow_cidrs = []\n\n\
         # Optional pre-auth kuipa recovery relay (for kuipa-sealed client identities):\n\
         # [kuipa]\n\
         # servers = {{ \"ipa1.corp.example\" = \"https://ipa1.corp.example/ipa/ku/\" }}\n\
         # ca_cert = \"/etc/ipa/ca.crt\"\n\
         # require_fresh_unlock = true\n"
    )
}

/// `pqpn init server`.
pub fn init_server(args: InitServerArgs) -> Result<(), CliError> {
    let dir = args.dir.unwrap_or_else(config::config_dir);
    fs::create_dir_all(&dir)?;
    let suite: CipherSuite = args.suite.into();
    let cfg_path = dir.join("server.toml");
    if cfg_path.exists() && !args.force {
        return Err(format!(
            "{} already exists (use --force to overwrite, or edit it directly)",
            cfg_path.display()
        )
        .into());
    }

    let listen = if args.preset == Some(ServerPreset::CloudExit) && args.listen == "0.0.0.0:8444" {
        "0.0.0.0:443".to_owned()
    } else {
        args.listen
    };
    let mtu = if args.preset.is_some() && args.mtu == 9000 {
        1400
    } else {
        args.mtu
    };
    if args.preset.is_some() {
        let join_dir = dir.join("join");
        fs::create_dir_all(&join_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&join_dir, fs::Permissions::from_mode(0o700));
        }
    }

    let peer_id = ensure_keys(&dir, suite)?;

    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    let cert_note = ensure_tls(&args.hostname, args.no_cert, &cert, &key);

    let peers = dir.join("authorized_peers");
    if !peers.exists() {
        write_text(
            &peers,
            "# Authorized client peer IDs, one per line. `#` starts a comment.\n\
             # Add one with: pqpn authorize <PEER_ID> --name laptop\n",
            false,
        )?;
    }

    let toml = render_server_toml(&listen, mtu, &args.dns, cert_note, args.preset);
    write_text(&cfg_path, &toml, args.force)?;
    #[cfg(unix)]
    adopt_service_ownership(&dir);

    let port = listen.rsplit_once(':').map_or("8444", |(_, p)| p);
    let cfg_flag = if dir == config::config_dir() {
        String::new()
    } else {
        format!(" --config {}", display_path(&cfg_path))
    };
    println!("\nGateway configured in {}", display_path(&dir));
    println!("  server peer-id:     {peer_id}");
    println!("  server fingerprint: {}", peer_id.short_fingerprint());
    println!("\nNext steps:");
    println!("  1. Start the gateway:        pqpn server{cfg_flag}");
    if args.preset.is_some() {
        println!(
            "  2. Mint a device invite:     pqpn invite{cfg_flag} --server {}:{port} --ca-cert {} --name phone",
            args.hostname,
            display_path(&cert)
        );
    } else {
        println!(
            "  2. On each client machine:   pqpn init client --server {}:{port} --server-peer-id {peer_id}",
            args.hostname
        );
    }
    if args.preset == Some(ServerPreset::CloudExit) {
        println!(
            "  3. Enable forwarding & NAT:  sysctl -w net.ipv4.ip_forward=1 (plus nftables masquerade on pqpn-gw0)"
        );
    }
    println!(
        "  3. Authorize that client:    pqpn authorize <CLIENT_PEER_ID> --name <label>{}",
        if dir == config::config_dir() {
            String::new()
        } else {
            format!(" --config {}", display_path(&cfg_path))
        }
    );
    println!("     (restart the gateway to pick up new peers)");
    Ok(())
}

/// When `pqpn init server` runs as root into a directory owned by the `pqpn`
/// service group (such as `/etc/pqpn`), transfer ownership of the `0600`
/// secret key files to `pqpn:pqpn` and the config/cert/peers files to group
/// `pqpn` so `pqpn-server.service` can read them immediately.
#[cfg(unix)]
fn adopt_service_ownership(dir: &Path) {
    use std::os::unix::fs::{MetadataExt, chown};

    let Ok(passwd) = fs::read_to_string("/etc/passwd") else {
        return;
    };
    let Some((uid, gid)) = passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        if fields.next()? != "pqpn" {
            return None;
        }
        let _pw = fields.next()?;
        let uid: u32 = fields.next()?.parse().ok()?;
        let gid: u32 = fields.next()?.parse().ok()?;
        Some((uid, gid))
    }) else {
        return;
    };
    let Ok(meta) = fs::metadata(dir) else {
        return;
    };
    if meta.gid() != gid {
        return;
    }
    for name in ["identity.json", "kem.json", "key.pem"] {
        let _ = chown(dir.join(name), Some(uid), Some(gid));
    }
    for name in ["server.toml", "cert.pem", "authorized_peers"] {
        let _ = chown(dir.join(name), None, Some(gid));
    }
}

/// Whether `host` is an IP address or a plain DNS name (labels of ASCII
/// letters, digits and inner hyphens). This excludes every character that is
/// special in an OpenSSL `-subj` string or `subjectAltName` list (`/`, `+`,
/// `,`, `=`, `:`, `\\`, whitespace, ...).
fn is_valid_cert_host(host: &str) -> bool {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn self_signed_cert(host: &str, cert: &Path, key: &Path) -> Result<(), CliError> {
    if !is_valid_cert_host(host) {
        return Err(format!("`{host}` is not a valid IP address or DNS name").into());
    }
    let san = if host.parse::<std::net::IpAddr>().is_ok() {
        format!("subjectAltName=IP:{host}")
    } else {
        format!("subjectAltName=DNS:{host}")
    };
    let out = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
        ])
        .args([
            "-nodes",
            "-days",
            "3650",
            "-subj",
            &format!("/CN={host}"),
            "-addext",
            &san,
            // A self-signed leaf is also the client's trust anchor (`ca_cert`,
            // invites). webpki refuses an anchor that claims to be a CA when
            // it is used as the end-entity certificate.
            "-addext",
            "basicConstraints=critical,CA:FALSE",
        ])
        // Both PEM blocks go to stdout so openssl never opens a path we chose:
        // a pre-existing file or symlink at `key`/`cert` cannot be followed or
        // overwritten. We write the files ourselves with `create_new`.
        .args(["-keyout", "/dev/stdout", "-out", "/dev/stdout"])
        .output()
        .map_err(|e| format!("`openssl` not found ({e}); install it or use --no-cert"))?;
    if !out.status.success() {
        return Err(format!(
            "openssl failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )
        .into());
    }
    let pem = String::from_utf8(out.stdout).map_err(|_| "openssl produced non-UTF-8 output")?;
    let (cert_pem, key_pem) = split_cert_and_key(&pem)?;

    write_text(cert, &cert_pem, false)?;
    if let Err(e) = write_secret_file(key, key_pem.as_bytes()) {
        let _ = fs::remove_file(cert);
        return Err(format!("cannot create {}: {e}", key.display()).into());
    }
    Ok(())
}

/// Split concatenated PEM output into the certificate and private-key blocks.
fn split_cert_and_key(pem: &str) -> Result<(String, String), CliError> {
    let mut cert = String::new();
    let mut key = String::new();
    let mut rest = pem;
    while let Some(start) = rest.find("-----BEGIN ") {
        let tail = &rest[start..];
        let Some(end_marker) = tail.find("-----END ") else {
            break;
        };
        let after = &tail[end_marker..];
        let line_end = after.find('\n').map_or(after.len(), |i| i + 1);
        let block = &tail[..end_marker + line_end];
        let label = block
            .strip_prefix("-----BEGIN ")
            .and_then(|b| b.split_once("-----"))
            .map_or("", |(l, _)| l);
        if label == "CERTIFICATE" {
            cert.push_str(block);
        } else if label.ends_with("PRIVATE KEY") {
            key.push_str(block);
        }
        rest = &tail[end_marker + line_end..];
    }
    if cert.is_empty() || key.is_empty() {
        return Err("openssl output lacked a certificate or private key".into());
    }
    Ok((cert, key))
}

/// Arguments of `pqpn init client`.
#[derive(Debug, clap::Args)]
pub struct InitClientArgs {
    /// Gateway `host:port`.
    #[arg(long)]
    server: String,
    /// Gateway peer ID (printed by `pqpn init server`).
    #[arg(long)]
    server_peer_id: PeerId,
    /// Profile name; the file is `<dir>/<name>.toml` and is used by `pqpn connect <name>`.
    #[arg(long, default_value = "client")]
    name: String,
    /// Directory for the profile and its keys (default: the user config dir).
    #[arg(long)]
    dir: Option<PathBuf>,
    /// TLS SNI / authority if different from the server host.
    #[arg(long)]
    sni: Option<String>,
    /// CA bundle verifying the gateway's TLS certificate (recommended with a real certificate).
    #[arg(long)]
    ca_cert: Option<PathBuf>,
    /// Post-quantum suite for the generated keys.
    #[arg(long, value_enum, default_value_t = SuiteArg::Cat3)]
    suite: SuiteArg,
    /// Default to rootless L3 mode (`pqpn connect` runs a command in a private network namespace).
    #[arg(long)]
    netns: bool,
    /// Parallel connections for `--netns` mode.
    #[arg(long, default_value_t = 1)]
    shards: u8,
    /// Overwrite an existing profile.
    #[arg(long)]
    force: bool,
    /// The gateway already authorized this client (`pqpn join`).
    #[arg(skip)]
    joined: bool,
}

/// `pqpn init client`.
pub fn init_client(args: InitClientArgs) -> Result<(), CliError> {
    if args.name.contains('/') || args.name.is_empty() {
        return Err("--name must be a simple profile name".into());
    }
    let dir = args.dir.unwrap_or_else(config::config_dir);
    fs::create_dir_all(&dir)?;
    let suite: CipherSuite = args.suite.into();
    let profile = dir.join(format!("{}.toml", args.name));
    if profile.exists() && !args.force {
        return Err(format!(
            "{} already exists (use --force to overwrite, or choose another --name)",
            profile.display()
        )
        .into());
    }
    let key_dir = dir.join(&args.name);
    let my_id = ensure_keys(&key_dir, suite)?;

    let mut toml = format!(
        "# pqpn client profile; run with `pqpn connect{}`.\n\
         # Command-line flags override this file. Relative paths are relative to it.\n\n\
         server = \"{}\"\n\
         server_peer_id = \"{}\"\n\
         identity = \"{}/identity.json\"\n",
        if args.name == "client" {
            String::new()
        } else {
            format!(" {}", args.name)
        },
        args.server,
        args.server_peer_id,
        args.name,
    );
    if let Some(sni) = &args.sni {
        let _ = writeln!(toml, "sni = \"{sni}\"");
    }
    match &args.ca_cert {
        Some(ca) => {
            let _ = writeln!(toml, "ca_cert = \"{}\"", ca.display());
        }
        None => toml.push_str("# ca_cert = \"ca.pem\"   # verify the gateway's TLS certificate\n"),
    }
    if suite != CipherSuite::MlKem768MlDsa65Aes256Gcm {
        toml.push_str("suite = 1024\n");
    }
    toml.push_str("\n# Local SOCKS5 / HTTP CONNECT proxy (default mode):\n");
    toml.push_str("# proxy_listen = \"127.0.0.1:1080\"\n");
    toml.push_str("\n# Rootless L3 mode: run a command in a private network namespace.\n");
    let _ = writeln!(toml, "netns = {}", args.netns);
    let _ = writeln!(
        toml,
        "# shards = {}   # parallel connections for multi-flow throughput",
        args.shards.max(1)
    );
    if args.shards > 1 {
        let _ = writeln!(toml, "shards = {}", args.shards);
    }
    toml.push_str("# command = [\"ssh\", \"10.100.0.7\"]   # default: your $SHELL\n");
    toml.push_str("\n# routes = []          # extra CIDRs to send through the tunnel\n# exclude_routes = []  # CIDRs that bypass it (proxy mode)\n");
    write_text(&profile, &toml, args.force)?;

    println!("\nClient profile written to {}", display_path(&profile));
    println!("\nNext steps:");
    if !args.joined {
        println!("  1. On the gateway, authorize this client:");
        println!("       pqpn authorize {my_id} --name {}", args.name);
        println!("     and restart the gateway.");
    }
    println!(
        "  {}. Connect:  pqpn connect{}{}",
        if args.joined { 1 } else { 2 },
        if args.name == "client" {
            String::new()
        } else {
            format!(" {}", args.name)
        },
        if args.netns { " -- <command>" } else { "" },
    );
    Ok(())
}

/// Arguments of `pqpn authorize`.
#[derive(Debug, clap::Args)]
pub struct AuthorizeArgs {
    /// Client peer ID to authorize.
    peer_id: PeerId,
    /// Label recorded next to the ID.
    #[arg(long)]
    name: Option<String>,
    /// Optional IPA principal (e.g. `alice@CORP.EXAMPLE`) required for `kuipa`
    /// fresh-unlock binding on this peer.
    #[arg(long)]
    principal: Option<String>,
    /// Client-side subnet(s) routed behind this peer (site-to-site / legacy
    /// host gateway mode; repeatable, e.g. `--route 192.168.50.0/24`).
    #[arg(long = "route")]
    routes: Vec<IpNet>,
    /// Server config whose `allow_peers_file` receives the entry.
    #[arg(short, long, conflicts_with = "file")]
    config: Option<PathBuf>,
    /// Authorized-peers file to append to directly.
    #[arg(long)]
    file: Option<PathBuf>,
}

/// `pqpn authorize`.
pub fn authorize(args: &AuthorizeArgs) -> Result<(), CliError> {
    let file = if let Some(f) = &args.file {
        f.clone()
    } else {
        let cfg_path = match &args.config {
            Some(c) => c.clone(),
            None => config::first_existing(&config::server_config_candidates()).ok_or(
                "no server config found; pass --config <server.toml> or --file <authorized_peers>",
            )?,
        };
        let cfg: config::ServerFile = config::load(&cfg_path)?;
        cfg.allow_peers_file.ok_or_else(|| {
            format!(
                "{} has no `allow_peers_file`; add one (e.g. `allow_peers_file = \"authorized_peers\"`) or use --file",
                cfg_path.display()
            )
        })?
    };
    let existing = if file.exists() {
        config::read_peers_file(&file)?
    } else {
        Vec::new()
    };
    if existing.contains(&args.peer_id) {
        println!(
            "{} is already authorized in {}",
            args.peer_id,
            file.display()
        );
        return Ok(());
    }
    if let Some(p) = &args.principal
        && !pqpn_proto::is_plausible_principal(p)
    {
        return Err(format!("invalid IPA principal `{p}`").into());
    }
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&file)?;
    let mut line = args.peer_id.to_string();
    if let Some(p) = &args.principal {
        let _ = write!(line, "  principal={p}");
    }
    if !args.routes.is_empty() {
        let joined: Vec<String> = args.routes.iter().map(ToString::to_string).collect();
        let _ = write!(line, "  routes={}", joined.join(","));
    }
    if let Some(n) = &args.name {
        let _ = write!(line, "  # {}", n.replace('\n', " "));
    }
    writeln!(f, "{line}")?;
    println!("Authorized {} in {}", args.peer_id, file.display());
    println!(
        "A running gateway reloads the file automatically (or send SIGHUP / `systemctl reload pqpn-server`)."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_host_validation_rejects_openssl_delimiters() {
        for ok in [
            "localhost",
            "vpn.example.com",
            "10.0.0.1",
            "::1",
            "a-b.c1.example.",
        ] {
            assert!(is_valid_cert_host(ok), "{ok}");
        }
        for bad in [
            "",
            "a,DNS:evil.example",
            "gateway+OU=unexpected",
            "a/CN=b",
            "a=b",
            "a b",
            "-a.example",
            "a..b",
            "a_b",
            "x:y",
            "a\\b",
        ] {
            assert!(!is_valid_cert_host(bad), "{bad}");
        }
    }

    #[test]
    fn split_pem_separates_key_and_certificate() {
        let pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n\
                   -----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n";
        let (cert, key) = split_cert_and_key(pem).unwrap();
        assert!(cert.contains("BBBB") && !cert.contains("AAAA"));
        assert!(key.contains("AAAA") && !key.contains("BBBB"));
        assert!(
            split_cert_and_key("-----BEGIN CERTIFICATE-----\nB\n-----END CERTIFICATE-----\n")
                .is_err()
        );
    }

    #[test]
    fn self_signed_cert_never_follows_existing_key_path() {
        let dir = std::env::temp_dir().join(format!("pqpn-ss-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim");
        fs::write(&victim, "keep").unwrap();
        let key = dir.join("key.pem");
        std::os::unix::fs::symlink(&victim, &key).unwrap();
        let res = self_signed_cert("localhost", &dir.join("cert.pem"), &key);
        assert!(res.is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
        assert!(!dir.join("cert.pem").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn authorize_appends_once_and_is_readable() {
        let dir = std::env::temp_dir().join(format!("pqpn-auth-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("peers");
        let id = PeerId::from_bytes([7; 32]);
        let args = AuthorizeArgs {
            peer_id: id,
            name: Some("laptop".into()),
            principal: Some("alice@CORP.EXAMPLE".into()),
            routes: vec!["192.168.50.0/24".parse().unwrap()],
            config: None,
            file: Some(file.clone()),
        };
        authorize(&args).unwrap();
        authorize(&args).unwrap();
        let text = fs::read_to_string(&file).unwrap();
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(text.contains("# laptop"));
        assert!(text.contains("principal=alice@CORP.EXAMPLE"));
        assert!(text.contains("routes=192.168.50.0/24"));
        let entries = config::read_peers_file_entries(&file).unwrap();
        assert_eq!(entries[0].routes, args.routes);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].peer_id, id);
        assert_eq!(entries[0].principal.as_deref(), Some("alice@CORP.EXAMPLE"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn server_presets_render_valid_server_toml() {
        let dns = [std::net::IpAddr::from([1, 1, 1, 1])];
        for preset in [
            None,
            Some(ServerPreset::HomeLan),
            Some(ServerPreset::CloudExit),
        ] {
            let toml = render_server_toml("0.0.0.0:443", 1400, &dns, "", preset);
            let parsed: config::ServerFile =
                toml::from_str(&toml).expect("preset TOML must parse cleanly");
            if preset.is_some() {
                assert_eq!(parsed.join_dir.as_deref(), Some(Path::new("join")));
                assert_eq!(parsed.tun_ifname.as_deref(), Some("pqpn-gw0"));
            }
            if preset == Some(ServerPreset::CloudExit) {
                assert!(!parsed.deny_cidrs.is_empty());
            }
        }
    }
}

/// Arguments of `pqpn join`.
#[derive(Debug, clap::Args)]
pub struct JoinArgs {
    /// The `pqpn://join?...` link from `pqpn invite`.
    invite: pqpn_client::Invite,
    /// Profile name; the file is `<dir>/<name>.toml`.
    #[arg(long, default_value = "client")]
    name: String,
    /// Directory for the profile and its keys (default: the user config dir).
    #[arg(long)]
    dir: Option<PathBuf>,
    /// Overwrite an existing profile.
    #[arg(long)]
    force: bool,
    /// Also register the joined profile in `NetworkManager` (`pqpn nm add`).
    #[cfg(target_os = "linux")]
    #[arg(long)]
    nm: bool,
}

/// `pqpn join`: generate keys, redeem the invite, write the profile.
pub async fn join(args: JoinArgs) -> Result<(), CliError> {
    if args.name.contains('/') || args.name.is_empty() {
        return Err("--name must be a simple profile name".into());
    }
    let dir = args.dir.unwrap_or_else(config::config_dir);
    fs::create_dir_all(&dir)?;
    let profile = dir.join(format!("{}.toml", args.name));
    if profile.exists() && !args.force {
        return Err(format!(
            "{} already exists (use --force to overwrite, or choose another --name)",
            profile.display()
        )
        .into());
    }
    let invite = args.invite;
    let my_id = ensure_keys(&dir.join(&args.name), CipherSuite::MlKem768MlDsa65Aes256Gcm)?;
    let resolved_ca = pqpn_client::join_and_resolve_ca(&invite, my_id, None).await?;
    println!("Joined {}", invite.server());
    let ca_cert = match resolved_ca {
        Some(pem) => {
            let file = PathBuf::from(format!("{}-ca.pem", args.name));
            write_text(&dir.join(&file), &String::from_utf8_lossy(&pem), args.force)?;
            Some(file)
        }
        None => None,
    };

    init_client(InitClientArgs {
        server: invite.server().to_owned(),
        server_peer_id: invite.server_peer_id(),
        name: args.name,
        dir: Some(dir),
        sni: invite.sni().map(str::to_owned),
        ca_cert,
        suite: SuiteArg::Cat3,
        netns: false,
        shards: 1,
        force: args.force,
        joined: true,
    })?;
    #[cfg(target_os = "linux")]
    if args.nm {
        crate::nm::add_profile(&profile.to_string_lossy())?;
    }
    Ok(())
}
