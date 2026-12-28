//! Diagnostic self-check command (`pqpn doctor`).

use std::fmt::Write as _;
use std::fs;
use std::net::SocketAddr;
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
        /// Active host TUN interface for optional connectivity checks.
        #[arg(long)]
        tunnel_iface: Option<String>,
        /// Internal DNS server IP and port.
        #[arg(long, requires = "dns_name")]
        dns_server: Option<SocketAddr>,
        /// Internal DNS name to query for an IPv4 address.
        #[arg(long, requires = "dns_server")]
        dns_name: Option<String>,
        /// TCP destination IP and port.
        #[arg(long)]
        destination: Option<SocketAddr>,
        /// `host:port` for the gateway to connect to, using a new session from the profile.
        /// Works in every mode (proxy, namespace, TUN); the name is resolved by the gateway.
        #[arg(long)]
        probe: Option<String>,
        /// Measure latency to the gateway, download throughput, and path MTU
        /// (opens a session and moves about 2 MiB). With `--probe`, also the
        /// gateway's connect time to that destination, reported separately.
        #[arg(long)]
        perf: bool,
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
        Some(DoctorTarget::Client {
            profile,
            config,
            tunnel_iface,
            dns_server,
            dns_name,
            destination,
            probe,
            perf,
        }) => {
            doctor_client(profile.as_deref(), config.as_deref(), &mut checks).await;
            if let Some(target) = probe {
                check_gateway_probe(profile.as_deref(), config.as_deref(), target, &mut checks)
                    .await;
            }
            if *perf {
                check_perf(
                    profile.as_deref(),
                    config.as_deref(),
                    probe.as_deref(),
                    &mut checks,
                )
                .await;
            }
            if dns_server.is_some() || destination.is_some() {
                #[cfg(target_os = "linux")]
                check_tunnel(
                    tunnel_iface.as_deref(),
                    *dns_server,
                    dns_name.as_deref(),
                    *destination,
                    &mut checks,
                )
                .await;
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = dns_name;
                    check_tunnel(tunnel_iface.as_deref(), &mut checks);
                }
            }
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
                "run `pqpn join` with an invite link or `pqpn init client`",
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

async fn check_gateway_probe(
    profile: Option<&str>,
    config: Option<&Path>,
    target: &str,
    checks: &mut Vec<CheckReport>,
) {
    use pqpn_proto::OpenFailure;
    use pqpn_transport::TcpProbe;
    if !target
        .rsplit_once(':')
        .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok())
    {
        checks.push(CheckReport::fail(
            "gateway_probe",
            format!("`{target}` is not host:port"),
            "pass --probe with a host name or IP and a port, e.g. wiki.internal:443",
        ));
        return;
    }
    let profile = config
        .is_none()
        .then(|| profile.unwrap_or("client").to_owned());
    let result = tokio::time::timeout(
        Duration::from_secs(20),
        crate::mgmt_cli::probe_through_gateway(
            profile,
            config.map(Path::to_path_buf),
            target,
            Duration::from_secs(10),
        ),
    )
    .await;
    checks.push(match result {
        Err(_) => CheckReport::fail(
            "gateway_probe",
            "the gateway session did not open within 20s",
            "run the client checks above: gateway reachability, TLS and identity",
        ),
        Ok(Err(e)) => CheckReport::fail(
            "gateway_probe",
            format!("could not open a gateway session: {e}"),
            "check that this device is authorized and the profile is current",
        ),
        Ok(Ok(TcpProbe::Connected)) => CheckReport::ok(
            "gateway_probe",
            format!("the gateway connected to {target} (a new session; the gateway resolved the name)"),
        ),
        Ok(Ok(TcpProbe::Refused(reason))) => {
            let (stage, action) = match reason {
                Some(OpenFailure::ResolveFailed) => (
                    "the name did not resolve on the gateway",
                    "check the spelling, or that the gateway's resolver can see this internal name",
                ),
                Some(OpenFailure::Denied) => (
                    "the gateway's egress policy blocks this destination for this device",
                    "ask the gateway administrator to allow it (allow_cidrs / destination ACL)",
                ),
                Some(OpenFailure::ConnectFailed) => (
                    "the destination refused the connection or is unreachable from the gateway",
                    "check that the service is running and listening on that port",
                ),
                Some(OpenFailure::Timeout) => (
                    "the destination did not answer before the gateway's connect timeout",
                    "check for a firewall dropping traffic between the gateway and the destination",
                ),
                Some(OpenFailure::Busy) => (
                    "this session has too many open streams",
                    "close other connections and retry",
                ),
                None => (
                    "the gateway closed the connection without giving a reason",
                    "the gateway predates failure reasons, or the tunnel ended; upgrade it, or check its logs",
                ),
            };
            CheckReport::fail("gateway_probe", format!("{target}: {stage}"), action)
        }
        Ok(Ok(TcpProbe::NoAnswer)) => CheckReport::warn(
            "gateway_probe",
            format!("no answer from the gateway for {target} within 10s"),
            "the connection may be slow or filtered, or the gateway predates connection acknowledgements; upgrade it",
        ),
    });
}

async fn check_perf(
    profile: Option<&str>,
    config: Option<&Path>,
    dest: Option<&str>,
    checks: &mut Vec<CheckReport>,
) {
    let profile = config
        .is_none()
        .then(|| profile.unwrap_or("client").to_owned());
    let r = tokio::time::timeout(
        Duration::from_secs(90),
        crate::mgmt_cli::measure_through_gateway(profile, config.map(Path::to_path_buf), dest),
    )
    .await;
    let r = match r {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            checks.push(CheckReport::fail(
                "perf",
                format!("could not measure: {e}"),
                "run the client checks above: reachability, identity and authorization",
            ));
            return;
        }
        Err(_) => {
            checks.push(CheckReport::fail(
                "perf",
                "measurements did not finish within 90s",
                "the path to the gateway is very slow or lossy",
            ));
            return;
        }
    };
    checks.extend(perf_checks(&r));
}

fn perf_checks(r: &crate::mgmt_cli::PerfReport) -> Vec<CheckReport> {
    let ms = |d: Duration| d.as_secs_f64() * 1000.0;
    let mut out = Vec::new();
    let mut rtts: Vec<f64> = r.rpc_rtts.iter().map(|d| ms(*d)).collect();
    rtts.sort_by(f64::total_cmp);
    let (min, median, max) = (rtts[0], rtts[rtts.len() / 2], rtts[rtts.len() - 1]);
    let detail = format!(
        "client to gateway round trip over {} requests: min {min:.0} ms, median {median:.0} ms, max {max:.0} ms (excludes any destination)",
        rtts.len()
    );
    out.push(if median > 300.0 {
        CheckReport::warn("perf_latency", detail, "a high delay to the gateway slows every connection; try a closer gateway or a different network")
    } else {
        CheckReport::ok("perf_latency", detail)
    });
    out.push(match r.download_bps {
        Some(bps) => CheckReport::ok(
            "perf_throughput",
            format!(
                "download from the gateway {:.1} Mbit/s over one stream (a single-connection lower bound; the gateway's own work, not any destination)",
                bps / 1e6
            ),
        ),
        None => CheckReport::warn(
            "perf_throughput",
            "the gateway does not offer the throughput test",
            "upgrade the gateway to measure throughput",
        ),
    });
    out.push(match r.outer_path_mtu {
        Some(m) if m < 1280 => CheckReport::warn(
            "perf_path_mtu",
            format!("path MTU to the gateway is {m} bytes"),
            "very small; tunnels over this path may fragment or stall. Check for PPPoE or nested VPNs",
        ),
        Some(m) => CheckReport::ok(
            "perf_path_mtu",
            format!("path MTU to the gateway is {m} bytes (the TCP connection's outer path; the tunnel MTU pushed by the gateway should be at most {} to avoid fragmentation)", m.saturating_sub(100)),
        ),
        None => CheckReport::warn(
            "perf_path_mtu",
            "could not read the path MTU (not Linux, or the gateway did not accept a plain connection)",
            "run `pqpn doctor client` reachability checks",
        ),
    });
    if !r.dest_connects.is_empty() {
        let ok: Vec<f64> = r.dest_connects.iter().flatten().map(|d| ms(*d)).collect();
        out.push(if ok.is_empty() {
            CheckReport::fail(
                "perf_destination",
                "the gateway could not connect to the destination in any of 5 attempts",
                "this is a destination problem, not gateway speed: use `--probe` alone for the stage",
            )
        } else {
            let avg = ok.iter().sum::<f64>() / f64::from(u32::try_from(ok.len()).unwrap_or(u32::MAX));
            CheckReport::ok(
                "perf_destination",
                format!(
                    "gateway connected to the destination in {avg:.0} ms on average ({}/5 succeeded), of which about {median:.0} ms is the client-gateway round trip; the rest ({:.0} ms) is gateway to destination",
                    ok.len(),
                    (avg - median).max(0.0)
                ),
            )
        });
    }
    out
}

#[cfg(not(target_os = "linux"))]
fn check_tunnel(ifname: Option<&str>, checks: &mut Vec<CheckReport>) {
    let Some(ifname) = ifname else {
        checks.push(CheckReport::fail(
            "tunnel",
            "no tunnel interface selected",
            "pass --tunnel-iface with the interface shown by `pqpn status`",
        ));
        return;
    };
    let active = crate::status::active_clients();
    if let Err(detail) = select_tunnel(&active, ifname) {
        checks.push(CheckReport::fail(
            "tunnel",
            detail,
            "start a host TUN connection and select its interface from `pqpn status`; proxy and namespace modes cannot be tested this way",
        ));
        return;
    }
    checks.push(CheckReport::fail(
        "tunnel",
        "interface-bound probes are only supported on Linux",
        "run the checks on a Linux host with an active TUN connection",
    ));
}

#[cfg(target_os = "linux")]
async fn check_tunnel(
    ifname: Option<&str>,
    dns_server: Option<SocketAddr>,
    dns_name: Option<&str>,
    destination: Option<SocketAddr>,
    checks: &mut Vec<CheckReport>,
) {
    let Some(ifname) = ifname else {
        checks.push(CheckReport::fail(
            "tunnel",
            "no tunnel interface selected",
            "pass --tunnel-iface with the interface shown by `pqpn status`",
        ));
        return;
    };
    let active = crate::status::active_clients();
    if let Err(detail) = select_tunnel(&active, ifname) {
        checks.push(CheckReport::fail(
            "tunnel",
            detail,
            "start a host TUN connection and select its interface from `pqpn status`; proxy and namespace modes cannot be tested this way",
        ));
        return;
    }
    checks.push(CheckReport::ok(
        "tunnel",
        format!("selected active TUN {ifname}"),
    ));
    if let (Some(server), Some(name)) = (dns_server, dns_name) {
        let result =
            tokio::time::timeout(Duration::from_secs(5), probe_dns(ifname, server, name)).await;
        match result {
            Ok(Ok(())) => checks.push(CheckReport::ok(
                "internal_dns",
                format!("{name} resolved by {server} through {ifname}"),
            )),
            Ok(Err(e)) => checks.push(CheckReport::fail(
                "internal_dns",
                format!("DNS query to {server} through {ifname} failed: {e}"),
                "check the DNS name, server, tunnel route, gateway forwarding and DNS firewall",
            )),
            Err(_) => checks.push(CheckReport::fail(
                "internal_dns",
                format!("DNS query to {server} through {ifname} timed out after 5s"),
                "check the tunnel route, DNS server and UDP firewall",
            )),
        }
    }
    if let Some(address) = destination {
        let result = tokio::time::timeout(Duration::from_secs(5), probe_tcp(ifname, address)).await;
        match result {
            Ok(Ok(())) => checks.push(CheckReport::ok(
                "tunnel_destination",
                format!("TCP {address} reachable through {ifname}"),
            )),
            Ok(Err(e)) => checks.push(CheckReport::fail(
                "tunnel_destination",
                format!("TCP {address} through {ifname} failed: {e}"),
                "check the tunnel route, gateway forwarding, destination service and firewall",
            )),
            Err(_) => checks.push(CheckReport::fail(
                "tunnel_destination",
                format!("TCP {address} through {ifname} timed out after 5s"),
                "check gateway forwarding, return routes and the destination firewall",
            )),
        }
    }
}

fn select_tunnel(active: &[crate::status::ClientStatus], ifname: &str) -> Result<(), String> {
    let matches: Vec<_> = active.iter().filter(|s| s.ifname == ifname).collect();
    match matches.as_slice() {
        [] => Err(format!("no active connection reports interface {ifname}")),
        [status] if status.mode == "tun" => Ok(()),
        [_] => Err(format!("{ifname} is not a host TUN connection")),
        _ => Err(format!(
            "multiple active connections report interface {ifname}"
        )),
    }
}

#[cfg(target_os = "linux")]
fn bind_device(socket: &impl std::os::fd::AsRawFd, ifname: &str) -> std::io::Result<()> {
    use std::ffi::CString;
    let name = CString::new(ifname).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid interface name")
    })?;
    // SAFETY: name is NUL terminated and remains alive for the setsockopt call.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            libc::socklen_t::try_from(name.as_bytes_with_nul().len())
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn reject_local_address(address: SocketAddr) -> std::io::Result<()> {
    let ip = address.ip();
    if ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || matches!(ip, std::net::IpAddr::V4(v4) if v4.is_broadcast())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "destination is not a remote unicast address",
        ));
    }
    let mut list = std::ptr::null_mut();
    // SAFETY: list is a valid out-pointer; on success freeifaddrs owns the result.
    if unsafe { libc::getifaddrs(&raw mut list) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut entry = list;
    let mut local = false;
    while !entry.is_null() {
        // SAFETY: getifaddrs returns a linked list valid until freeifaddrs.
        unsafe {
            let addr = (*entry).ifa_addr;
            if !addr.is_null() {
                let found = match i32::from((*addr).sa_family) {
                    libc::AF_INET => {
                        let v4 = &*(addr.cast::<libc::sockaddr_in>());
                        Some(std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                            v4.sin_addr.s_addr.to_ne_bytes(),
                        )))
                    }
                    libc::AF_INET6 => {
                        let v6 = &*(addr.cast::<libc::sockaddr_in6>());
                        Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(
                            v6.sin6_addr.s6_addr,
                        )))
                    }
                    _ => None,
                };
                local |= found == Some(ip);
            }
            entry = (*entry).ifa_next;
        }
    }
    // SAFETY: list was returned by a successful getifaddrs call and is freed once.
    unsafe { libc::freeifaddrs(list) };
    if local {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "destination is an address on this host",
        ))
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
async fn probe_tcp(ifname: &str, address: SocketAddr) -> std::io::Result<()> {
    reject_local_address(address)?;
    let socket = if address.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    bind_device(&socket, ifname)?;
    socket.connect(address).await?;
    Ok(())
}

#[cfg(target_os = "linux")]
async fn probe_dns(ifname: &str, server: SocketAddr, name: &str) -> Result<(), String> {
    reject_local_address(server).map_err(|e| e.to_string())?;
    let id = u16::try_from((u64::from(std::process::id()) ^ crate::status::now_unix()) & 0xffff)
        .unwrap_or_default();
    let query = dns_query(name, id)?;
    let bind = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = tokio::net::UdpSocket::bind(bind)
        .await
        .map_err(|e| e.to_string())?;
    bind_device(&socket, ifname).map_err(|e| e.to_string())?;
    exchange_dns(&socket, server, &query).await
}

#[cfg(target_os = "linux")]
async fn exchange_dns(
    socket: &tokio::net::UdpSocket,
    server: SocketAddr,
    query: &[u8],
) -> Result<(), String> {
    socket.connect(server).await.map_err(|e| e.to_string())?;
    socket.send(query).await.map_err(|e| e.to_string())?;
    let mut response = [0u8; 4096];
    let len = socket
        .recv(&mut response)
        .await
        .map_err(|e| e.to_string())?;
    check_dns_response(query, &response[..len])
}

#[cfg(target_os = "linux")]
fn dns_query(name: &str, id: u16) -> Result<Vec<u8>, String> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > 253 {
        return Err("invalid DNS name".into());
    }
    let [id_hi, id_lo] = id.to_be_bytes();
    let mut query = vec![id_hi, id_lo, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label.is_ascii()
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("invalid DNS label".into());
        }
        // The length check above bounds it to 63.
        query.push(u8::try_from(label.len()).map_err(|_| "invalid DNS label")?);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    Ok(query)
}

#[cfg(target_os = "linux")]
fn check_dns_response(query: &[u8], response: &[u8]) -> Result<(), String> {
    if response.len() < query.len()
        || response[..2] != query[..2]
        || response[2] & 0x80 == 0
        || response[2] & 0x02 != 0
        || response[4..6] != [0, 1]
        || response[12..query.len()] != query[12..]
    {
        return Err("invalid or truncated DNS response".into());
    }
    let rcode = response[3] & 0x0f;
    if rcode != 0 {
        return Err(format!("DNS server returned response code {rcode}"));
    }
    let answers = u16::from_be_bytes([response[6], response[7]]);
    let mut pos = query.len();
    for _ in 0..answers {
        loop {
            let Some(&len) = response.get(pos) else {
                return Err("truncated DNS answer".into());
            };
            pos += 1;
            if len == 0 {
                break;
            }
            if len & 0xc0 == 0xc0 {
                if response.get(pos).is_none() {
                    return Err("truncated DNS name".into());
                }
                pos += 1;
                break;
            }
            if len & 0xc0 != 0 || pos + usize::from(len) > response.len() {
                return Err("invalid DNS name in answer".into());
            }
            pos += usize::from(len);
        }
        let Some(header) = response.get(pos..pos + 10) else {
            return Err("truncated DNS answer".into());
        };
        let data_len = usize::from(u16::from_be_bytes([header[8], header[9]]));
        pos += 10;
        if pos + data_len > response.len() {
            return Err("truncated DNS answer data".into());
        }
        if header[..4] == [0, 1, 0, 1] && data_len == 4 {
            return Ok(());
        }
        pos += data_len;
    }
    Err("DNS response contains no IPv4 answer".into())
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
        allow_default_route: None,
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

#[cfg(any(target_os = "linux", test))]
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
#[test]
fn perf_report_separates_gateway_speed_from_destination_time() {
    use crate::mgmt_cli::PerfReport;
    let ms = Duration::from_millis;
    let r = PerfReport {
        rpc_rtts: vec![ms(40); 10],
        download_bps: Some(80e6),
        dest_connects: vec![
            Some(ms(100)),
            None,
            Some(ms(120)),
            Some(ms(100)),
            Some(ms(100)),
        ],
        outer_path_mtu: Some(1500),
    };
    let c = perf_checks(&r);
    let by = |n: &str| {
        c.iter()
            .find(|c| c.name == n)
            .unwrap_or_else(|| panic!("{n}"))
    };
    assert_eq!(by("perf_latency").status, CheckStatus::Ok);
    assert!(by("perf_throughput").detail.contains("80.0 Mbit/s"));
    assert!(
        by("perf_destination").detail.contains("4/5"),
        "{:?}",
        by("perf_destination").detail
    );
    assert!(by("perf_destination").detail.contains("about 40 ms"));
    let slow = PerfReport {
        rpc_rtts: vec![ms(500); 10],
        download_bps: None,
        dest_connects: vec![None; 5],
        outer_path_mtu: Some(1000),
    };
    let c = perf_checks(&slow);
    let by = |n: &str| c.iter().find(|c| c.name == n).unwrap();
    assert_eq!(by("perf_latency").status, CheckStatus::Warn);
    assert_eq!(by("perf_throughput").status, CheckStatus::Warn);
    assert_eq!(by("perf_path_mtu").status, CheckStatus::Warn);
    assert_eq!(by("perf_destination").status, CheckStatus::Fail);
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

    fn status(mode: &str, ifname: &str) -> crate::status::ClientStatus {
        serde_json::from_value(serde_json::json!({
            "pid": 42, "server": "gateway:443", "gateway_peer_id": "id",
            "gateway_fingerprint": "fingerprint", "session_id": "session",
            "suite": "suite", "mode": mode, "ifname": ifname,
            "assigned_ipv4": "10.0.0.2", "assigned_ipv6": null, "mtu": 1380,
            "shards": 1, "exit_node": false, "started_at_unix": 0, "routes": []
        }))
        .expect("valid tunnel status")
    }

    #[test]
    fn selects_only_an_unambiguous_host_tun() {
        assert!(select_tunnel(&[], "pqpn0").is_err());
        assert!(select_tunnel(&[status("proxy", "pqpn0")], "pqpn0").is_err());
        assert!(select_tunnel(&[status("netns", "pqpn0")], "pqpn0").is_err());
        assert!(select_tunnel(&[status("tun", "pqpn0")], "pqpn0").is_ok());
        assert!(select_tunnel(&[status("tun", "pqpn0"), status("tun", "pqpn0")], "pqpn0").is_err());
    }

    #[tokio::test]
    async fn missing_interface_fails_before_network_probes() {
        let mut checks = Vec::new();
        #[cfg(target_os = "linux")]
        check_tunnel(
            None,
            Some("192.0.2.1:53".parse().unwrap()),
            Some("internal.example"),
            Some("192.0.2.2:443".parse().unwrap()),
            &mut checks,
        )
        .await;
        #[cfg(not(target_os = "linux"))]
        check_tunnel(None, &mut checks);
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].name, "tunnel");
        assert_eq!(checks[0].status, CheckStatus::Fail);
        assert!(checks[0].hint.is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn dns_checks_matching_answer_and_errors() {
        let query = dns_query("host.internal.", 123).unwrap();
        let mut response = query.clone();
        response[2] = 0x81;
        response[3] = 0x80;
        response[7] = 1;
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 10, 0, 0, 1]);
        assert!(check_dns_response(&query, &response).is_ok());
        response[1] ^= 1;
        assert!(check_dns_response(&query, &response).is_err());
        response[1] ^= 1;
        response.pop();
        assert!(check_dns_response(&query, &response).is_err());
        response[3] = 0x83;
        assert!(
            check_dns_response(&query, &response)
                .unwrap_err()
                .contains("response code 3")
        );
        assert!(dns_query("bad..internal", 1).is_err());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dns_exchange_queries_the_selected_server() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut packet = [0u8; 512];
            let (len, peer) = server.recv_from(&mut packet).await.unwrap();
            let mut reply = packet[..len].to_vec();
            reply[2] = 0x81;
            reply[3] = 0x80;
            reply[7] = 1;
            reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 10, 0, 0, 1]);
            server.send_to(&reply, peer).await.unwrap();
        });
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let query = dns_query("host.internal", 123).unwrap();
        tokio::time::timeout(
            Duration::from_secs(1),
            exchange_dns(&client, address, &query),
        )
        .await
        .unwrap()
        .unwrap();
        task.await.unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn probes_reject_local_destinations_without_connecting() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        assert!(probe_tcp("lo", address).await.is_err());
        assert!(probe_dns("lo", address, "host.internal").await.is_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
    }
}
