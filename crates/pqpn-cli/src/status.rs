//! Live client tunnel status reporting (`pqpn status`).

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Args;
use pqpn_proto::IpNet;
use serde::{Deserialize, Serialize};

use crate::config::CliError;

/// Show currently active local PQPN client connections.
#[derive(Debug, Args)]
pub(crate) struct StatusArgs {
    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
    /// Print only route and DNS conflicts between simultaneous tunnels (with
    /// `--json`, an array of strings; empty when there are none).
    #[arg(long)]
    conflicts: bool,
}

/// Snapshot written by an active `pqpn connect` process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ClientStatus {
    pub(crate) pid: u32,
    pub(crate) server: String,
    pub(crate) gateway_peer_id: String,
    pub(crate) gateway_fingerprint: String,
    pub(crate) session_id: String,
    pub(crate) suite: String,
    pub(crate) mode: String,
    pub(crate) ifname: String,
    pub(crate) assigned_ipv4: Option<String>,
    pub(crate) assigned_ipv6: Option<String>,
    pub(crate) mtu: u16,
    pub(crate) shards: u8,
    pub(crate) exit_node: bool,
    pub(crate) started_at_unix: u64,
    pub(crate) routes: Vec<String>,
    #[serde(default)]
    pub(crate) gateway_routes: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) local_routes: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) exclude_routes: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) dns_servers: Option<Vec<String>>,
    /// Resolvers the gateway pushed, whether or not this session applied them.
    #[serde(default)]
    pub(crate) gateway_dns: Option<Vec<String>>,
    /// Domains the pushed resolvers are limited to (split DNS); empty = all names.
    #[serde(default)]
    pub(crate) dns_domains: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) latency_ms: Option<u64>,
    #[serde(default)]
    pub(crate) tx_bytes: Option<u64>,
    #[serde(default)]
    pub(crate) rx_bytes: Option<u64>,
    #[serde(default)]
    pub(crate) last_reconnect: Option<ReconnectInfo>,
    /// Services shared with this device (`shares.list` rows), as pushed by the
    /// gateway; `None` if it does not push them.
    #[serde(default)]
    pub(crate) shares: Option<Vec<serde_json::Value>>,
    /// Canonical path of the saved profile this session was started from.
    #[serde(default)]
    pub(crate) profile: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ReconnectInfo {
    pub(crate) reason: ReconnectReason,
    pub(crate) disconnected_at_unix: u64,
    pub(crate) reconnected_at_unix: u64,
    #[serde(default)]
    pub(crate) last_attempt_failed_at_unix: Option<u64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReconnectReason {
    PacketBridgeEnded,
    GatewayTimeout,
    GatewayClosed,
    TunnelEof,
    TunnelReadFailed,
    TunnelWriteFailed,
    TunnelFrameFailed,
    PacketDeviceEof,
    PacketDeviceReadFailed,
    PacketDeviceWriteFailed,
    PacketSendFailed,
    #[serde(other)]
    Unknown,
}

impl ReconnectReason {
    #[cfg(target_os = "linux")]
    pub(crate) fn from_observation(reason: &str) -> Self {
        match reason {
            "packet_bridge_ended" => Self::PacketBridgeEnded,
            "gateway_timeout" => Self::GatewayTimeout,
            "gateway_closed" => Self::GatewayClosed,
            "tunnel_eof" => Self::TunnelEof,
            "tunnel_read_failed" => Self::TunnelReadFailed,
            "tunnel_write_failed" => Self::TunnelWriteFailed,
            "tunnel_frame_failed" => Self::TunnelFrameFailed,
            "packet_device_eof" => Self::PacketDeviceEof,
            "packet_device_read_failed" => Self::PacketDeviceReadFailed,
            "packet_device_write_failed" => Self::PacketDeviceWriteFailed,
            "packet_send_failed" => Self::PacketSendFailed,
            _ => Self::Unknown,
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Default)]
pub(crate) struct ReconnectTracker {
    disconnected: Option<(ReconnectReason, u64)>,
    last_attempt_failed_at: Option<u64>,
}

#[cfg(target_os = "linux")]
impl ReconnectTracker {
    pub(crate) fn disconnected(&mut self, reason: ReconnectReason, time: u64) {
        self.disconnected = Some((reason, time));
        self.last_attempt_failed_at = None;
    }

    pub(crate) fn attempt_failed(&mut self, time: u64) {
        if self.disconnected.is_some() {
            self.last_attempt_failed_at = Some(time);
        }
    }

    fn snapshot(&self) -> (Option<(ReconnectReason, u64)>, Option<u64>) {
        (self.disconnected, self.last_attempt_failed_at)
    }

    pub(crate) fn connected(&mut self, time: u64) -> Option<ReconnectInfo> {
        self.disconnected
            .take()
            .map(|(reason, disconnected_at_unix)| ReconnectInfo {
                reason,
                disconnected_at_unix,
                reconnected_at_unix: time,
                last_attempt_failed_at_unix: self.last_attempt_failed_at.take(),
            })
    }
}

/// State of an on-demand TUN client that has no open tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum IdleState {
    /// Interface is up; the tunnel opens on the next IPv4 packet.
    Waiting,
    /// A packet arrived and a session is being opened.
    Connecting,
}

/// Snapshot of an on-demand TUN client between tunnels (`idle-PID.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct IdleStatus {
    pub(crate) pid: u32,
    pub(crate) server: String,
    pub(crate) ifname: String,
    pub(crate) state: IdleState,
    pub(crate) updated_at_unix: u64,
    /// The first observed reason the previous tunnel ended, if one was open.
    pub(crate) disconnected_reason: Option<ReconnectReason>,
    pub(crate) disconnected_at_unix: Option<u64>,
    pub(crate) last_attempt_failed_at_unix: Option<u64>,
    #[serde(default)]
    pub(crate) profile: Option<String>,
}

/// The per-process idle status file; removed when dropped.
#[cfg(target_os = "linux")]
pub(crate) struct IdleFile(PathBuf, Option<String>);

#[cfg(target_os = "linux")]
impl IdleFile {
    pub(crate) fn new(profile: Option<String>) -> Self {
        Self::in_dir(&status_dir(), profile)
    }

    fn in_dir(dir: &Path, profile: Option<String>) -> Self {
        Self(
            dir.join(format!("idle-{}.json", std::process::id())),
            profile,
        )
    }

    pub(crate) fn publish(
        &self,
        server: &str,
        ifname: &str,
        state: IdleState,
        tracker: &ReconnectTracker,
    ) {
        let (disconnected, last_attempt_failed_at_unix) = tracker.snapshot();
        self.write(&IdleStatus {
            pid: std::process::id(),
            server: server.to_owned(),
            ifname: ifname.to_owned(),
            state,
            updated_at_unix: now_unix(),
            disconnected_reason: disconnected.map(|(r, _)| r),
            disconnected_at_unix: disconnected.map(|(_, t)| t),
            last_attempt_failed_at_unix,
            profile: self.1.clone(),
        });
    }

    /// Best effort, like the connected status file.
    fn write(&self, status: &IdleStatus) {
        if let Some(dir) = self.0.parent()
            && fs::create_dir_all(dir).is_ok()
        {
            let _ = write_snapshot(&self.0, status);
        }
    }

    pub(crate) fn clear(&self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(target_os = "linux")]
impl Drop for IdleFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        let _ = fs::remove_file(self.0.with_extension("tmp"));
    }
}

/// Removes the per-process status file when dropped.
pub(crate) struct StatusFileGuard {
    path: PathBuf,
    lock: std::sync::Arc<std::sync::Mutex<bool>>,
    updater: Option<tokio::task::JoinHandle<()>>,
}

impl StatusFileGuard {
    /// Write `status` to the runtime status directory (`0600`) and return a
    /// guard that deletes it on drop.
    pub(crate) fn write(status: &ClientStatus) -> Option<Self> {
        Self::write_in(&status_dir(), status)
    }

    fn write_in(dir: &Path, status: &ClientStatus) -> Option<Self> {
        if fs::create_dir_all(dir).is_err() {
            return None;
        }
        let path = dir.join(format!("client-{}.json", status.pid));
        write_snapshot(&path, status)?;
        Some(Self {
            path,
            lock: std::sync::Arc::new(std::sync::Mutex::new(true)),
            updater: None,
        })
    }

    pub(crate) fn update_from(&mut self, mut status: ClientStatus, mux: pqpn_transport::TunnelMux) {
        let path = self.path.clone();
        let lock = self.lock.clone();
        self.updater = Some(tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
            loop {
                tick.tick().await;
                let (tx, rx, latency) = mux.telemetry();
                status.tx_bytes = Some(tx);
                status.rx_bytes = Some(rx);
                status.latency_ms = latency;
                status.shares = current_shares(&mux.shares());
                let active = lock.lock().expect("status lock poisoned");
                if !*active {
                    return;
                }
                let _ = write_snapshot(&path, &status);
            }
        }));
    }
}

/// The pushed share list with the time left as of now, without expired rows.
pub(crate) fn current_shares(
    pushed: &pqpn_transport::PushedShares,
) -> Option<Vec<serde_json::Value>> {
    let (json, age) = pushed.latest()?;
    Some(unexpired(serde_json::from_str(&json).ok()?, age.as_secs()))
}

fn unexpired(mut rows: Vec<serde_json::Value>, age: u64) -> Vec<serde_json::Value> {
    const LEFT: &str = "expires_in_secs";
    rows.retain_mut(|row| {
        let left = row.get(LEFT).and_then(serde_json::Value::as_u64);
        match left.and_then(|left| left.checked_sub(age)) {
            Some(left) if left > 0 => {
                row[LEFT] = left.into();
                true
            }
            _ => false,
        }
    });
    rows
}

fn write_snapshot(path: &Path, status: &impl Serialize) -> Option<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let json = serde_json::to_vec_pretty(status).ok()?;
    let mut file = options.open(&tmp).ok()?;
    let result = file.write_all(&json).and_then(|()| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result.ok()
}

impl Drop for StatusFileGuard {
    fn drop(&mut self) {
        if let Some(updater) = self.updater.take() {
            updater.abort();
        }
        let mut active = self.lock.lock().expect("status lock poisoned");
        *active = false;
        let _ = fs::remove_file(&self.path);
        let _ = fs::remove_file(self.path.with_extension("tmp"));
    }
}

pub(crate) fn status_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(dir).join("pqpn");
    }
    std::env::temp_dir().join("pqpn-status")
}

pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn process_alive(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        true
    }
}

fn collect_active(dir: &Path) -> Vec<ClientStatus> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut active = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("client-")
            || !path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let Ok(st) = serde_json::from_slice::<ClientStatus>(&bytes) else {
            continue;
        };
        if !process_alive(st.pid) {
            let _ = fs::remove_file(&path);
            continue;
        }
        active.push(st);
    }
    active.sort_by_key(|s| s.pid);
    active
}

/// PIDs of live `pqpn connect` processes (connected or on-demand idle) that
/// were started from `profile`, a canonical profile path. Sessions started with
/// only flags, or by an older version, record no profile and are not found.
fn sessions_in(dir: &Path, profile: &str) -> Vec<u32> {
    let mut pids: Vec<u32> = collect_active(dir)
        .into_iter()
        .filter(|s| s.profile.as_deref() == Some(profile))
        .map(|s| s.pid)
        .chain(
            collect_idle(dir)
                .into_iter()
                .filter(|s| s.profile.as_deref() == Some(profile))
                .map(|s| s.pid),
        )
        .collect();
    pids.sort_unstable();
    pids.dedup();
    pids
}

pub(crate) fn cli_sessions_for(profile_path: &Path) -> Vec<u32> {
    let canonical = profile_path
        .canonicalize()
        .unwrap_or_else(|_| profile_path.to_path_buf());
    sessions_in(&status_dir(), &canonical.display().to_string())
}

pub(crate) fn active_clients() -> Vec<ClientStatus> {
    collect_active(&status_dir())
}

fn collect_idle(dir: &Path) -> Vec<IdleStatus> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut idle = Vec::new();
    for path in entries.flatten().map(|e| e.path()) {
        let is_idle = path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
            n.starts_with("idle-")
                && std::path::Path::new(n)
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        });
        if !is_idle {
            continue;
        }
        let Some(st) = fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<IdleStatus>(&b).ok())
        else {
            continue;
        };
        if process_alive(st.pid) {
            idle.push(st);
        } else {
            let _ = fs::remove_file(&path);
        }
    }
    idle.sort_by_key(|s| s.pid);
    idle
}

fn reason_text(reason: ReconnectReason) -> &'static str {
    match reason {
        ReconnectReason::PacketBridgeEnded => "packet bridge ended",
        ReconnectReason::GatewayTimeout => "gateway silent (timeout)",
        ReconnectReason::GatewayClosed => "gateway closed tunnel",
        ReconnectReason::TunnelEof => "tunnel stream ended",
        ReconnectReason::TunnelReadFailed => "tunnel read failed",
        ReconnectReason::TunnelWriteFailed => "tunnel write failed",
        ReconnectReason::TunnelFrameFailed => "outgoing tunnel frame failed",
        ReconnectReason::PacketDeviceEof => "packet device ended",
        ReconnectReason::PacketDeviceReadFailed => "packet device read failed",
        ReconnectReason::PacketDeviceWriteFailed => "packet device write failed",
        ReconnectReason::PacketSendFailed => "packet send failed",
        ReconnectReason::Unknown => "unknown",
    }
}

fn format_idle(idle: &[IdleStatus]) -> String {
    let mut out = String::new();
    for st in idle {
        let state = match st.state {
            IdleState::Waiting => "no tunnel open; waiting for the next IPv4 packet",
            IdleState::Connecting => "opening the tunnel",
        };
        let _ = writeln!(
            out,
            "Client PID {}: tun on-demand -> {} on {}: {state} (since Unix {})",
            st.pid, st.server, st.ifname, st.updated_at_unix
        );
        if let (Some(reason), Some(at)) = (st.disconnected_reason, st.disconnected_at_unix) {
            let _ = writeln!(
                out,
                "  Last tunnel ended: {} at Unix {at}",
                reason_text(reason)
            );
        }
        if let Some(time) = st.last_attempt_failed_at_unix {
            let _ = writeln!(out, "  Last failed connect attempt: Unix {time}");
        }
    }
    out
}

/// Active `NetworkManager` PQPN connections; their tunnels run in a root-owned
/// service that publishes no status record, so `pqpn status` lists them by name.
#[cfg(target_os = "linux")]
fn nm_active_connections() -> Vec<String> {
    let mut names: Vec<String> = crate::nm::pqpn_connection_states()
        .into_iter()
        .flatten()
        .filter_map(|(name, active)| active.then_some(name))
        .collect();
    names.sort();
    names
}

#[cfg(not(target_os = "linux"))]
fn nm_active_connections() -> Vec<String> {
    Vec::new()
}

fn print_nm_connections(names: &[String]) {
    println!("NetworkManager-managed connections (device-wide routing):");
    for name in names {
        println!("  {name}");
    }
    println!(
        "Telemetry for these is in the GTK/Qt Overview or `nmcli connection show {}`.",
        names[0]
    );
}

/// Entry point for `pqpn status`.
pub(crate) fn run_status(args: &StatusArgs) -> Result<(), CliError> {
    let active = active_clients();
    let idle = collect_idle(&status_dir());
    if args.conflicts {
        let found = conflicts(&active);
        if args.json {
            println!("{}", serde_json::to_string(&found)?);
        } else {
            for line in &found {
                println!("{line}");
            }
        }
        return Ok(());
    }
    if args.json {
        // Idle on-demand clients carry a `state` key and are listed after connected ones.
        let mut all = serde_json::to_value(&active)?;
        if let Some(list) = all.as_array_mut() {
            for st in &idle {
                list.push(serde_json::to_value(st)?);
            }
        }
        println!("{}", serde_json::to_string_pretty(&all)?);
        return Ok(());
    }
    let nm = nm_active_connections();
    if active.is_empty() && idle.is_empty() {
        if nm.is_empty() {
            println!("No active PQPN client connections.");
        } else {
            print_nm_connections(&nm);
        }
        return Ok(());
    }
    print!("{}", format_status(&active, now_unix()));
    if !nm.is_empty() {
        println!();
        print_nm_connections(&nm);
    }
    let found = conflicts(&active);
    if !found.is_empty() {
        println!("\nSimultaneous connections:");
        for line in &found {
            println!("  {line}");
        }
    }
    if !active.is_empty() && !idle.is_empty() {
        println!();
    }
    print!("{}", format_idle(&idle));
    Ok(())
}

/// How a session is named in conflict messages.
fn who(st: &ClientStatus) -> String {
    let name = st
        .profile
        .as_deref()
        .and_then(|p| Path::new(p).file_stem())
        .map_or_else(|| st.server.clone(), |n| n.to_string_lossy().into_owned());
    format!("{name} (PID {})", st.pid)
}

/// `a` is `b` or a subdomain of it.
fn within_domain(a: &str, b: &str) -> bool {
    let (a, b) = (
        a.trim_matches('.').to_lowercase(),
        b.trim_matches('.').to_lowercase(),
    );
    a == b || a.ends_with(&format!(".{b}"))
}

/// Route and DNS overlaps between device-wide (TUN) sessions that are active
/// at once. Namespace and proxy sessions are isolated and never conflict.
/// Equal routes and DNS scopes are real conflicts (the kernel or resolver
/// picks, not the user); a more specific route inside a broader one is listed
/// as a note because longest-prefix match makes the outcome predictable.
pub(crate) fn conflicts(active: &[ClientStatus]) -> Vec<String> {
    conflicts_involving(active, None)
}

/// Like [`conflicts`], limited to pairs that include the session `pid` when given.
pub(crate) fn conflicts_involving(active: &[ClientStatus], pid: Option<u32>) -> Vec<String> {
    let tuns: Vec<&ClientStatus> = active.iter().filter(|s| s.mode == "tun").collect();
    let mut out = Vec::new();
    for (i, a) in tuns.iter().enumerate() {
        for b in &tuns[i + 1..] {
            if pid.is_some_and(|p| a.pid != p && b.pid != p) {
                continue;
            }
            if a.exit_node && b.exit_node {
                out.push(format!(
                    "CONFLICT: {} and {} are both exit nodes (all internet traffic); only one can carry the default route. Disconnect one.",
                    who(a),
                    who(b)
                ));
            }
            let nets = |s: &ClientStatus| -> Vec<IpNet> {
                s.routes.iter().filter_map(|r| r.parse().ok()).collect()
            };
            for na in nets(a) {
                for nb in nets(b) {
                    if na == nb {
                        out.push(format!(
                            "CONFLICT: {} and {} both route {na}; which one carries it is decided by route order, not by you. Remove it from one profile (`exclude_routes`) or disconnect one.",
                            who(a),
                            who(b)
                        ));
                    } else if na.contains(nb.network()) || nb.contains(na.network()) {
                        let (wide, narrow, wide_owner, narrow_owner) =
                            if na.prefix_len() < nb.prefix_len() {
                                (na, nb, a, b)
                            } else {
                                (nb, na, b, a)
                            };
                        out.push(format!(
                            "note: {narrow} from {} is inside {wide} from {}; the more specific route wins, so {} carries {narrow}.",
                            who(narrow_owner),
                            who(wide_owner),
                            who(narrow_owner)
                        ));
                    }
                }
            }
            let scope = |s: &ClientStatus| -> Option<Vec<String>> {
                s.dns_servers
                    .as_ref()
                    .filter(|d| !d.is_empty())
                    .map(|_| s.dns_domains.clone().unwrap_or_default())
            };
            if let (Some(da), Some(db)) = (scope(a), scope(b)) {
                if da.is_empty() && db.is_empty() {
                    out.push(format!(
                        "CONFLICT: {} and {} both set DNS servers for every name; the system resolver chooses one. Give one profile `dns_domains` (split DNS) or disconnect one.",
                        who(a),
                        who(b)
                    ));
                } else if da.is_empty() || db.is_empty() {
                    let (scoped, owner) = if da.is_empty() { (&db, b) } else { (&da, a) };
                    out.push(format!(
                        "note: {} resolves only {}; all other names use the other session's DNS.",
                        who(owner),
                        scoped.join(", ")
                    ));
                } else {
                    for x in &da {
                        for y in &db {
                            if within_domain(x, y) || within_domain(y, x) {
                                out.push(format!(
                                    "CONFLICT: {} ({x}) and {} ({y}) both resolve overlapping DNS domains; the more specific domain wins, equal ones are chosen by the system resolver.",
                                    who(a),
                                    who(b)
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

/// How DNS is handled for this session, for `pqpn status`.
fn dns_text(st: &ClientStatus) -> String {
    let dns = st.dns_servers.as_ref().filter(|dns| !dns.is_empty());
    match (dns, st.mode.as_str()) {
        (Some(dns), _) => match st.dns_domains.as_ref().filter(|d| !d.is_empty()) {
            Some(domains) => format!("{} (only for {})", dns.join(", "), domains.join(", ")),
            None => dns.join(", "),
        },
        // Names sent to the proxy (SOCKS5h, HTTP CONNECT) are resolved by the gateway.
        (None, "proxy") => "names sent to the proxy are resolved by the gateway; \
            applications that resolve names themselves use their own resolver"
            .to_owned(),
        (None, "tun") => {
            let pushed = st.gateway_dns.as_ref().filter(|d| !d.is_empty());
            pushed.map_or_else(
                || "not managed by `pqpn connect --tun` (the gateway pushed none)".to_owned(),
                |d| {
                    let only = st
                        .dns_domains
                        .as_ref()
                        .filter(|d| !d.is_empty())
                        .map_or(String::new(), |d| format!(" (only for {})", d.join(", ")));
                    format!(
                        "not applied by `pqpn connect --tun`; the gateway pushed {}{only}. \
                         NetworkManager (`pqpn nm`) applies it",
                        d.join(", ")
                    )
                },
            )
        }
        (None, _) => "not managed or unavailable".to_owned(),
    }
}

fn format_status(active: &[ClientStatus], now: u64) -> String {
    let mut out = String::new();
    for (idx, st) in active.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let uptime = now.saturating_sub(st.started_at_unix);
        let _ = writeln!(
            out,
            "Client PID {}: {} -> {} ({})",
            st.pid, st.mode, st.server, st.gateway_fingerprint
        );
        let _ = writeln!(
            out,
            "  Session: {} | Suite: {} | Shards: {} | Uptime: {}s",
            st.session_id, st.suite, st.shards, uptime
        );
        if let Some(reconnect) = &st.last_reconnect {
            let reason = reason_text(reconnect.reason);
            let _ = writeln!(
                out,
                "  Last reconnect: {reason} | Disconnected: {} | Reconnected: {} (Unix seconds)",
                reconnect.disconnected_at_unix, reconnect.reconnected_at_unix
            );
            if let Some(time) = reconnect.last_attempt_failed_at_unix {
                let _ = writeln!(
                    out,
                    "  Last failed reconnect attempt: {time} (Unix seconds)"
                );
            }
        } else if matches!(st.mode.as_str(), "proxy" | "netns") {
            let _ = writeln!(out, "  Last reconnect: unsupported in this mode");
        } else {
            let _ = writeln!(
                out,
                "  Last reconnect: unavailable (automatic reconnect only in on-demand TUN mode)"
            );
        }
        let routing = match st.mode.as_str() {
            "proxy" => "proxy only (applications must use the proxy)",
            "netns" => "isolated command network namespace",
            "tun" => "device-wide routes",
            _ => "unknown",
        };
        let _ = writeln!(out, "  Routing: {routing}");
        let _ = writeln!(
            out,
            "  Latency: {} | Sent: {} | Received: {}",
            st.latency_ms.map_or_else(
                || "not yet measured (first keepalive reply, up to 30 s after connecting)"
                    .to_owned(),
                |v| format!("{v} ms")
            ),
            st.tx_bytes
                .map_or_else(|| "unavailable".to_owned(), |v| format!("{v} bytes")),
            st.rx_bytes
                .map_or_else(|| "unavailable".to_owned(), |v| format!("{v} bytes")),
        );
        let dns = dns_text(st);
        let _ = writeln!(out, "  DNS: {dns}");
        if let Some(v4) = &st.assigned_ipv4 {
            // Proxy mode creates no interface; naming one would mislead.
            let iface = if st.mode == "proxy" {
                String::new()
            } else {
                format!("Interface: {} | ", st.ifname)
            };
            let _ = writeln!(
                out,
                "  {iface}IPv4: {v4} | MTU: {} | Exit node: {}",
                st.mtu, st.exit_node
            );
        }
        if !st.routes.is_empty() {
            let _ = writeln!(out, "  Routes: {}", st.routes.join(", "));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tun(
        pid: u32,
        profile: &str,
        routes: &[&str],
        dns: &[&str],
        domains: &[&str],
    ) -> ClientStatus {
        ClientStatus {
            pid,
            server: "gw:443".into(),
            gateway_peer_id: String::new(),
            gateway_fingerprint: String::new(),
            session_id: String::new(),
            suite: String::new(),
            mode: "tun".into(),
            ifname: format!("pqpn{pid}"),
            assigned_ipv4: None,
            assigned_ipv6: None,
            mtu: 1400,
            shards: 1,
            exit_node: false,
            started_at_unix: 0,
            routes: routes.iter().map(|r| (*r).to_owned()).collect(),
            gateway_routes: None,
            local_routes: None,
            exclude_routes: None,
            dns_servers: (!dns.is_empty()).then(|| dns.iter().map(|d| (*d).to_owned()).collect()),
            gateway_dns: None,
            dns_domains: (!domains.is_empty())
                .then(|| domains.iter().map(|d| (*d).to_owned()).collect()),
            latency_ms: None,
            tx_bytes: None,
            rx_bytes: None,
            last_reconnect: None,
            shares: None,
            profile: Some(format!("/cfg/{profile}.toml")),
        }
    }

    #[test]
    fn pushed_shares_age_and_expire() {
        let rows = vec![
            serde_json::json!({"name": "a", "expires_in_secs": 60}),
            serde_json::json!({"name": "b", "expires_in_secs": 20}),
            serde_json::json!({"name": "malformed"}),
        ];
        assert_eq!(
            unexpired(rows, 20),
            vec![serde_json::json!({"name": "a", "expires_in_secs": 40})]
        );
    }

    #[test]
    fn simultaneous_sessions_report_route_and_dns_conflicts() {
        let work = tun(
            1,
            "work",
            &["10.0.0.0/8", "192.168.1.0/24"],
            &["10.0.0.2"],
            &["corp.example"],
        );
        let home = tun(
            2,
            "home",
            &["192.168.1.0/24", "10.1.0.0/16"],
            &["192.168.1.1"],
            &["home.lan", "dev.corp.example"],
        );
        let found = conflicts(&[work.clone(), home.clone()]);
        let text = found.join("\n");
        assert!(
            text.contains("CONFLICT: work (PID 1) and home (PID 2) both route 192.168.1.0/24"),
            "{text}"
        );
        assert!(
            text.contains(
                "note: 10.1.0.0/16 from home (PID 2) is inside 10.0.0.0/8 from work (PID 1)"
            ),
            "{text}"
        );
        assert!(
            text.contains("corp.example")
                && text.contains("dev.corp.example")
                && text.contains("overlapping DNS"),
            "{text}"
        );
        assert!(
            !text.contains("home.lan) and"),
            "disjoint domains are not a conflict"
        );

        // Both unscoped resolvers: a conflict. One scoped: a note.
        let a = tun(1, "a", &[], &["1.1.1.1"], &[]);
        let b = tun(2, "b", &[], &["9.9.9.9"], &[]);
        assert!(
            conflicts(&[a.clone(), b])
                .iter()
                .any(|l| l.contains("every name"))
        );
        let scoped = tun(3, "c", &[], &["10.0.0.2"], &["corp.example"]);
        let r = conflicts(&[a, scoped]);
        assert!(r.len() == 1 && r[0].starts_with("note:"), "{r:?}");

        // Isolated sessions never conflict; one session never conflicts with itself.
        let mut ns = work.clone();
        ns.mode = "netns".into();
        assert_eq!(conflicts(&[ns, home]).len(), 0);
        assert_eq!(conflicts(&[work]).len(), 0);
    }

    #[test]
    fn status_guard_writes_and_cleans_up_file() {
        let dir = std::env::temp_dir().join(format!("pqpn-status-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let st = ClientStatus {
            pid: std::process::id(),
            server: "vpn.example.com:443".to_owned(),
            gateway_peer_id: "aa".repeat(32),
            gateway_fingerprint: "ABCD-EFGH-JKLM".to_owned(),
            session_id: "bb".repeat(16),
            suite: "ML-KEM-768 / ML-DSA-65 / AES-256-GCM".to_owned(),
            mode: "tun".to_owned(),
            ifname: "pqpn0".to_owned(),
            assigned_ipv4: Some("10.100.0.2".to_owned()),
            assigned_ipv6: None,
            mtu: 1400,
            shards: 2,
            exit_node: true,
            started_at_unix: now_unix(),
            routes: vec!["192.168.50.0/24".to_owned()],
            gateway_routes: None,
            local_routes: None,
            exclude_routes: None,
            dns_servers: Some(vec!["10.100.0.1".to_owned()]),
            gateway_dns: None,
            dns_domains: None,
            latency_ms: Some(12),
            tx_bytes: Some(1024),
            rx_bytes: Some(2048),
            last_reconnect: Some(ReconnectInfo {
                reason: ReconnectReason::PacketBridgeEnded,
                disconnected_at_unix: 10,
                reconnected_at_unix: 30,
                last_attempt_failed_at_unix: Some(20),
            }),
            shares: None,
            profile: Some("/cfg/work.toml".into()),
        };
        let guard = StatusFileGuard::write_in(&dir, &st).expect("write status");
        let found = collect_active(&dir);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].server, "vpn.example.com:443");
        assert_eq!(found[0].profile.as_deref(), Some("/cfg/work.toml"));
        let text = format_status(&found, st.started_at_unix);
        assert!(text.contains("device-wide routes"));
        assert!(text.contains("12 ms | Sent: 1024 bytes | Received: 2048 bytes"));
        assert!(text.contains("DNS: 10.100.0.1"));
        assert!(
            text.contains(
                "Last reconnect: packet bridge ended | Disconnected: 10 | Reconnected: 30"
            )
        );
        assert!(text.contains("Last failed reconnect attempt: 20"));
        let json = serde_json::to_value(&found[0]).expect("status JSON");
        assert_eq!(json["last_reconnect"]["reason"], "packet_bridge_ended");
        assert_eq!(json["last_reconnect"]["reconnected_at_unix"], 30);
        drop(guard);
        assert_eq!(collect_active(&dir).len(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reconnect_tracks_only_recovery_after_a_connected_tunnel_closes() {
        let mut tracker = ReconnectTracker::default();
        tracker.attempt_failed(10);
        assert!(tracker.connected(20).is_none());
        tracker.disconnected(ReconnectReason::GatewayTimeout, 30);
        tracker.attempt_failed(40);
        tracker.attempt_failed(50);
        let reconnect = tracker.connected(60).expect("recovery after tunnel closed");
        assert!(matches!(reconnect.reason, ReconnectReason::GatewayTimeout));
        assert_eq!(reconnect.disconnected_at_unix, 30);
        assert_eq!(reconnect.reconnected_at_unix, 60);
        assert_eq!(reconnect.last_attempt_failed_at_unix, Some(50));
        assert!(tracker.connected(70).is_none());
        tracker.disconnected(ReconnectReason::GatewayClosed, 80);
        assert_eq!(
            tracker.connected(90).unwrap().last_attempt_failed_at_unix,
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn idle_status_reports_waiting_and_failures_and_is_removed() {
        let dir = std::env::temp_dir().join(format!("pqpn-idle-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut tracker = ReconnectTracker::default();
        tracker.disconnected(ReconnectReason::GatewayTimeout, 30);
        tracker.attempt_failed(40);
        let (disconnected, failed) = tracker.snapshot();
        let st = IdleStatus {
            pid: std::process::id(),
            server: "gw:443".to_owned(),
            ifname: "pqpn0".to_owned(),
            state: IdleState::Waiting,
            updated_at_unix: 50,
            disconnected_reason: disconnected.map(|d| d.0),
            disconnected_at_unix: disconnected.map(|d| d.1),
            last_attempt_failed_at_unix: failed,
            profile: None,
        };
        let file = IdleFile::in_dir(&dir, None);
        file.write(&st);
        let found = collect_idle(&dir);
        assert_eq!(found.len(), 1);
        let text = format_idle(&found);
        assert!(text.contains("waiting for the next IPv4 packet"));
        assert!(text.contains("gateway silent (timeout) at Unix 30"));
        assert!(text.contains("Last failed connect attempt: Unix 40"));
        assert_eq!(collect_active(&dir).len(), 0);
        drop(file);
        assert_eq!(collect_idle(&dir).len(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sessions_are_matched_by_profile_for_connected_and_idle_clients() {
        let dir = std::env::temp_dir().join(format!("pqpn-sessions-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let me = std::process::id();
        let idle = IdleFile::in_dir(&dir, Some("/cfg/work.toml".into()));
        idle.write(&IdleStatus {
            pid: me,
            server: "gw:443".into(),
            ifname: "pqpn0".into(),
            state: IdleState::Waiting,
            updated_at_unix: 1,
            disconnected_reason: None,
            disconnected_at_unix: None,
            last_attempt_failed_at_unix: None,
            profile: Some("/cfg/work.toml".into()),
        });
        assert_eq!(sessions_in(&dir, "/cfg/work.toml"), vec![me]);
        assert_eq!(sessions_in(&dir, "/cfg/home.toml").len(), 0);
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn old_reconnect_snapshot_remains_readable() {
        let reconnect: ReconnectInfo = serde_json::from_str(
            r#"{"reason":"packet_bridge_ended","disconnected_at_unix":10,"reconnected_at_unix":20}"#,
        ).expect("old reconnect snapshot");
        assert!(matches!(
            reconnect.reason,
            ReconnectReason::PacketBridgeEnded
        ));
        assert_eq!(reconnect.last_attempt_failed_at_unix, None);
    }

    #[test]
    fn old_snapshots_show_unknown_metrics_and_distinguish_modes() {
        let json = r#"{"pid":1,"server":"gateway","gateway_peer_id":"id","gateway_fingerprint":"fp","session_id":"session","suite":"suite","mode":"proxy","ifname":"tun","assigned_ipv4":null,"assigned_ipv6":null,"mtu":1400,"shards":1,"exit_node":false,"started_at_unix":0,"routes":[]}"#;
        let mut status: ClientStatus = serde_json::from_str(json).expect("old status is readable");
        let text = format_status(&[status.clone()], 0);
        assert!(text.contains("proxy only"));
        assert!(text.contains("Latency: not yet measured"));
        assert!(text.contains("Sent: unavailable | Received: unavailable"));
        assert!(text.contains("DNS: names sent to the proxy are resolved by the gateway"));
        assert!(text.contains("Last reconnect: unsupported in this mode"));
        status.mode = "netns".to_owned();
        let text = format_status(&[status], 0);
        assert!(text.contains("isolated command network namespace"));
        assert!(text.contains("Last reconnect: unsupported in this mode"));
        assert!(text.contains("Latency: not yet measured"));
    }

    #[test]
    fn tun_status_says_pushed_dns_is_not_applied() {
        let mut st = tun(1, "a", &["10.0.0.0/8"], &[], &["corp.test"]);
        st.gateway_dns = Some(vec!["10.100.0.1".to_owned()]);
        let text = format_status(&[st], 0);
        assert!(
            text.contains("DNS: not applied by `pqpn connect --tun`; the gateway pushed 10.100.0.1 (only for corp.test)"),
            "{text}"
        );
    }

    #[test]
    fn exit_nodes_conflict_and_the_filter_limits_pairs_to_one_session() {
        let mut a = tun(1, "a", &["10.0.0.0/8"], &[], &[]);
        let mut b = tun(2, "b", &["172.16.0.0/12"], &[], &[]);
        let c = tun(3, "c", &["10.0.0.0/8"], &[], &[]);
        a.exit_node = true;
        b.exit_node = true;
        let all = [a, b, c];
        assert!(
            conflicts(&all)
                .iter()
                .any(|l| l.contains("both exit nodes"))
        );
        // Session 3 only clashes with session 1 on 10.0.0.0/8.
        let for_c = conflicts_involving(&all, Some(3));
        assert_eq!(
            for_c.iter().filter(|l| l.starts_with("CONFLICT")).count(),
            1,
            "{for_c:?}"
        );
        assert!(!for_c.iter().any(|l| l.contains("exit nodes")));
    }
}
