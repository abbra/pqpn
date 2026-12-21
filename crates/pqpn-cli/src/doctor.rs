//! Diagnostic self-check command (`pqpn doctor`).

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use clap::{Args, Subcommand};
use pqpn_crypto::{CipherSuite, IdentityKeyPair, KemKeyPair};
use serde::Serialize;

use crate::config::{self, CliError, ClientFile, Rebase, ServerFile};
use crate::{join, read_secret_file};

const CAP_NET_BIND_SERVICE: u32 = 10;
const CAP_NET_ADMIN: u32 = 12;

/// Run diagnostic checks on PQPN crypto, configuration, and connectivity.
#[derive(Debug, Args)]
pub(crate) struct DoctorArgs {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    target: Option<DoctorTarget>,
}

#[derive(Debug, Subcommand)]
enum DoctorTarget {
    /// Check gateway configuration, keys, capabilities, and kernel settings.
    Server {
        /// Path to `server.toml`.
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Check client profile, identity key, TUN permissions, and gateway reachability.
    Client {
        /// Profile name (`~/.config/pqpn/<name>.toml`) or path [default: `client`].
        #[arg(short, long)]
        profile: Option<String>,
        /// Config file (TOML).
        #[arg(short, long, conflicts_with = "profile")]
        config: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
struct CheckReport {
    name: &'static str,
    status: CheckStatus,
    detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<String>,
}

impl CheckReport {
    fn ok(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            status: CheckStatus::Ok,
            detail: detail.into(),
            hint: None,
        }
    }

    fn warn(name: &'static str, detail: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            name,
            status: CheckStatus::Warn,
            detail: detail.into(),
            hint: Some(hint.into()),
        }
    }

    fn fail(name: &'static str, detail: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            name,
            status: CheckStatus::Fail,
            detail: detail.into(),
            hint: Some(hint.into()),
        }
    }
}

/// Entry point for `pqpn doctor`.
pub(crate) async fn run_doctor(args: &DoctorArgs) -> Result<(), CliError> {
    let mut checks = vec![check_openssl_pq()];
    match &args.target {
        Some(DoctorTarget::Server { config }) => {
            doctor_server(config.as_deref(), &mut checks);
        }
        Some(DoctorTarget::Client { profile, config }) => {
            doctor_client(profile.as_deref(), config.as_deref(), &mut checks).await;
        }
        None => {
            if let Some(path) = config::first_existing(&config::server_config_candidates()) {
                doctor_server(Some(&path), &mut checks);
            } else {
                doctor_client(None, None, &mut checks).await;
            }
        }
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&checks)?);
    } else {
        print_checks(&checks);
    }

    if checks.iter().any(|c| c.status == CheckStatus::Fail) {
        return Err("one or more diagnostic checks failed".into());
    }
    Ok(())
}

fn print_checks(checks: &[CheckReport]) {
    let mut out = String::new();
    for c in checks {
        let tag = match c.status {
            CheckStatus::Ok => "OK  ",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
        };
        let _ = writeln!(out, "[{tag}] {}: {}", c.name, c.detail);
        if let Some(hint) = &c.hint {
            let _ = writeln!(out, "       hint: {hint}");
        }
    }
    print!("{out}");
}

fn check_openssl_pq() -> CheckReport {
    let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
    match IdentityKeyPair::generate(suite.sig()).and_then(|_| KemKeyPair::generate(suite.kem())) {
        Ok(_) => CheckReport::ok("openssl_pq", "ML-DSA-65 + ML-KEM-768 available"),
        Err(e) => CheckReport::fail(
            "openssl_pq",
            format!("OpenSSL post-quantum probe failed: {e}"),
            "ensure OpenSSL >= 3.5 (4.0 recommended) is installed and permitted by crypto policy",
        ),
    }
}

fn doctor_server(explicit: Option<&Path>, checks: &mut Vec<CheckReport>) {
    let path = if let Some(p) = explicit {
        p.to_path_buf()
    } else if let Some(p) = config::first_existing(&config::server_config_candidates()) {
        p
    } else {
        checks.push(CheckReport::fail(
            "server_config",
            "no server.toml found",
            "run `pqpn init server --hostname <host>` or pass `--config <path>`",
        ));
        return;
    };
    let mut cfg: ServerFile = match config::load(&path) {
        Ok(c) => {
            checks.push(CheckReport::ok(
                "server_config",
                format!("parsed {}", path.display()),
            ));
            c
        }
        Err(e) => {
            checks.push(CheckReport::fail(
                "server_config",
                format!("cannot parse {}: {e}", path.display()),
                "fix TOML syntax or unknown keys in server.toml",
            ));
            return;
        }
    };
    if let Some(dir) = path.parent() {
        cfg.rebase(dir);
    }
    check_server_identity(&cfg, checks);
    check_server_peers(&cfg, checks);
    check_server_runtime(&cfg, checks);
}

fn check_server_identity(cfg: &ServerFile, checks: &mut Vec<CheckReport>) {
    let Some(id_path) = &cfg.identity else {
        checks.push(CheckReport::fail(
            "gateway_identity",
            "missing `identity` in server.toml",
            "set `identity = \"identity.json\"` or run `pqpn init server`",
        ));
        return;
    };
    match read_secret_file(id_path).and_then(|b| Ok(IdentityKeyPair::from_key_bytes(&b)?)) {
        Ok(id) => {
            let pid = id.peer_id();
            checks.push(CheckReport::ok(
                "gateway_identity",
                format!("{pid} (fingerprint {})", pid.short_fingerprint()),
            ));
        }
        Err(e) => checks.push(CheckReport::fail(
            "gateway_identity",
            format!("cannot load {}: {e}", id_path.display()),
            "check file permissions and path",
        )),
    }
    for (name, opt) in [
        ("kem_key", &cfg.kem),
        ("tls_cert", &cfg.tls_cert),
        ("tls_key", &cfg.tls_key),
    ] {
        match opt {
            Some(p) if p.is_file() => {
                checks.push(CheckReport::ok(name, format!("{}", p.display())));
            }
            Some(p) => checks.push(CheckReport::fail(
                name,
                format!("missing file {}", p.display()),
                "generate or restore the missing file",
            )),
            None => checks.push(CheckReport::fail(
                name,
                format!("missing `{name}` in server.toml"),
                "set the path in server.toml",
            )),
        }
    }
}

fn check_server_peers(cfg: &ServerFile, checks: &mut Vec<CheckReport>) {
    if cfg.allow_any {
        checks.push(CheckReport::warn(
            "authorized_peers",
            "allow_any = true (any ML-DSA peer accepted)",
            "disable allow_any in production",
        ));
        return;
    }
    let mut count = cfg.allow_peers.len();
    if let Some(p) = &cfg.allow_peers_file
        && p.exists()
        && let Ok(entries) = config::read_peers_file_entries(p)
    {
        count += entries.len();
    }
    if let Some(dir) = &cfg.join_dir {
        let jp = join::peers_file(dir);
        if jp.exists()
            && let Ok(entries) = config::read_peers_file_entries(&jp)
        {
            count += entries.len();
        }
    }
    if count == 0 && cfg.client_ca.is_none() && cfg.kuipa.is_none() {
        checks.push(CheckReport::warn(
            "authorized_peers",
            "0 authorized peers configured",
            "authorize a client with `pqpn authorize <PEER_ID>` or mint an invite with `pqpn invite`",
        ));
    } else {
        checks.push(CheckReport::ok(
            "authorized_peers",
            format!("{count} allowlisted peer(s)"),
        ));
    }
}

fn check_server_runtime(cfg: &ServerFile, checks: &mut Vec<CheckReport>) {
    if let Some(listen) = &cfg.listen
        && let Some(port_str) = listen.rsplit(':').next()
        && let Ok(port) = port_str.parse::<u16>()
        && port < 1024
        && !has_linux_cap(CAP_NET_BIND_SERVICE)
    {
        checks.push(CheckReport::warn(
            "bind_port",
            format!("port {port} < 1024 without CAP_NET_BIND_SERVICE in current shell"),
            "run via systemd unit with AmbientCapabilities=CAP_NET_BIND_SERVICE or use port >= 1024",
        ));
    }
    if let Some(ifname) = &cfg.tun_ifname {
        check_tun_prereqs(ifname, checks);
        if let Ok(val) = fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
            && val.trim() != "1"
        {
            checks.push(CheckReport::warn(
                "ip_forward",
                "net.ipv4.ip_forward is 0",
                "enable with `sysctl -w net.ipv4.ip_forward=1` for L3 egress routing",
            ));
        }
    }
}

async fn doctor_client(
    profile: Option<&str>,
    explicit: Option<&Path>,
    checks: &mut Vec<CheckReport>,
) {
    let path = if let Some(p) = explicit {
        p.to_path_buf()
    } else {
        let name = profile.unwrap_or("client");
        let candidate = config::client_profile_path(name);
        if candidate.exists() {
            candidate
        } else {
            checks.push(CheckReport::fail(
                "client_config",
                format!("profile not found: {}", candidate.display()),
                "run `pqpn join <pqpn://...>` or `pqpn init client`",
            ));
            return;
        }
    };
    let mut cfg: ClientFile = match config::load(&path) {
        Ok(c) => {
            checks.push(CheckReport::ok(
                "client_config",
                format!("parsed {}", path.display()),
            ));
            c
        }
        Err(e) => {
            checks.push(CheckReport::fail(
                "client_config",
                format!("cannot parse {}: {e}", path.display()),
                "fix TOML syntax or unknown keys in client config",
            ));
            return;
        }
    };
    if let Some(dir) = path.parent() {
        cfg.rebase(dir);
    }
    if let Some(id_path) = &cfg.identity {
        match read_secret_file(id_path).and_then(|b| Ok(IdentityKeyPair::from_key_bytes(&b)?)) {
            Ok(id) => {
                let pid = id.peer_id();
                checks.push(CheckReport::ok(
                    "client_identity",
                    format!("{pid} (fingerprint {})", pid.short_fingerprint()),
                ));
            }
            Err(e) => checks.push(CheckReport::fail(
                "client_identity",
                format!("cannot load {}: {e}", id_path.display()),
                "verify identity file path and permissions",
            )),
        }
    }
    if let Some(ca) = &cfg.ca_cert
        && !ca.is_file()
    {
        checks.push(CheckReport::fail(
            "ca_cert",
            format!("missing CA cert {}", ca.display()),
            "restore the gateway certificate or update `ca_cert`",
        ));
    }
    if let Some(server) = &cfg.server {
        if check_tcp_reachability(server, checks).await {
            check_tls_h2(&cfg, server, checks).await;
        }
    } else {
        checks.push(CheckReport::fail(
            "gateway_server",
            "missing `server` in client profile",
            "set `server = \"host:port\"`",
        ));
    }
    if cfg.tun {
        check_tun_prereqs(cfg.ifname.as_deref().unwrap_or("pqpn0"), checks);
    }
}

/// Open the outer TLS + HTTP/2 connection the tunnel will use, so a proxy in
/// the path that breaks ALPN, HTTP/2, or the certificate shows up here.
async fn check_tls_h2(cfg: &ClientFile, server: &str, checks: &mut Vec<CheckReport>) {
    let Some(peer_id) = cfg.server_peer_id.as_deref().and_then(|s| s.parse().ok()) else {
        checks.push(CheckReport::warn(
            "gateway_tls",
            "skipped: no valid `server_peer_id` in the profile",
            "set the gateway's pinned peer ID",
        ));
        return;
    };
    // An unreadable `ca_cert` is already reported by its own check.
    let Ok(ca_pem) = cfg.ca_cert.as_deref().map(fs::read).transpose() else {
        return;
    };
    let sni = cfg
        .sni
        .clone()
        .unwrap_or_else(|| config::host_of(server).to_owned());
    let params = pqpn_client::SessionParams {
        gateways: vec![(server.to_owned(), sni.clone())],
        server_peer_id: peer_id,
        suite: CipherSuite::MlKem768MlDsa65Aes256Gcm,
        ca_pem,
        client_cert_chain: Vec::new(),
        shards: 1,
        socket_hook: None,
        liveness: pqpn_transport::Liveness::DEFAULT,
    };
    let start = Instant::now();
    let res = tokio::time::timeout(
        Duration::from_secs(10),
        pqpn_client::Session::new(params).connect(server, &sni),
    )
    .await;
    match res {
        Ok(Ok(_)) => checks.push(CheckReport::ok(
            "gateway_tls",
            format!("TLS + HTTP/2 up to {server} as {sni} ({} ms)", start.elapsed().as_millis()),
        )),
        Ok(Err(e)) => checks.push(CheckReport::fail(
            "gateway_tls",
            format!("TLS/HTTP/2 to {server} failed: {e}"),
            "a fronting proxy must offer ALPN h2 and a certificate the client trusts (`ca_cert`); see the fronting-proxy scenario",
        )),
        Err(_) => checks.push(CheckReport::fail(
            "gateway_tls",
            format!("TLS/HTTP/2 to {server} timed out after 10s"),
            "the path accepts TCP but does not complete TLS: check the proxy's SNI routing",
        )),
    }
}

async fn check_tcp_reachability(server: &str, checks: &mut Vec<CheckReport>) -> bool {
    let start = Instant::now();
    let res = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(server),
    )
    .await;
    match res {
        Ok(Ok(_)) => {
            checks.push(CheckReport::ok(
                "gateway_tcp",
                format!("reachable at {server} ({} ms)", start.elapsed().as_millis()),
            ));
            return true;
        }
        Ok(Err(e)) => checks.push(CheckReport::fail(
            "gateway_tcp",
            format!("cannot connect to {server}: {e}"),
            "check DNS, gateway process, and firewall port",
        )),
        Err(_) => checks.push(CheckReport::fail(
            "gateway_tcp",
            format!("timed out connecting to {server} after 5s"),
            "check firewall rules and network reachability",
        )),
    }
    false
}

fn check_tun_prereqs(ifname: &str, checks: &mut Vec<CheckReport>) {
    if Path::new("/dev/net/tun").exists() {
        checks.push(CheckReport::ok(
            "tun_device",
            format!("/dev/net/tun present (ifname {ifname})"),
        ));
    } else {
        checks.push(CheckReport::fail(
            "tun_device",
            "/dev/net/tun not found",
            "load the `tun` kernel module (`modprobe tun` / install `kmod-tun` on OpenWrt)",
        ));
    }
    if !has_linux_cap(CAP_NET_ADMIN) {
        checks.push(CheckReport::warn(
            "cap_net_admin",
            "CAP_NET_ADMIN not present in current shell",
            "run as root / with CAP_NET_ADMIN for `--tun`, or use `--netns` / proxy mode unprivileged",
        ));
    }
}

fn has_linux_cap(bit: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        fs::read_to_string("/proc/self/status").is_ok_and(|s| parse_cap_eff(&s, bit))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = bit;
        false
    }
}

fn parse_cap_eff(proc_status: &str, bit: u32) -> bool {
    let Some(line) = proc_status.lines().find(|l| l.starts_with("CapEff:")) else {
        return false;
    };
    let Some(hex) = line.split_whitespace().nth(1) else {
        return false;
    };
    let Ok(mask) = u64::from_str_radix(hex, 16) else {
        return false;
    };
    bit < 64 && (mask & (1u64 << bit)) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_eff_parsing_checks_target_bit() {
        let status = "Name:\tpqpn\nCapEff:\t0000000000001400\n";
        assert!(parse_cap_eff(status, CAP_NET_BIND_SERVICE));
        assert!(parse_cap_eff(status, CAP_NET_ADMIN));
        assert!(!parse_cap_eff(status, 0));
    }

    #[test]
    fn openssl_pq_probe_succeeds() {
        let r = check_openssl_pq();
        assert_eq!(r.status, CheckStatus::Ok, "{r:?}");
    }
}
