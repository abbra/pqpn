//! Live client tunnel status reporting (`pqpn status`).

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Args;
use serde::{Deserialize, Serialize};

use crate::config::CliError;

/// Show currently active local PQPN client connections.
#[derive(Debug, Args)]
pub(crate) struct StatusArgs {
    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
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
    #[serde(default)]
    pub(crate) latency_ms: Option<u64>,
    #[serde(default)]
    pub(crate) tx_bytes: Option<u64>,
    #[serde(default)]
    pub(crate) rx_bytes: Option<u64>,
    #[serde(default)]
    pub(crate) last_reconnect: Option<ReconnectInfo>,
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
                let active = lock.lock().expect("status lock poisoned");
                if !*active {
                    return;
                }
                let _ = write_snapshot(&path, &status);
            }
        }));
    }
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

fn status_dir() -> PathBuf {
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

/// Entry point for `pqpn status`.
pub(crate) fn run_status(args: &StatusArgs) -> Result<(), CliError> {
    let active = active_clients();
    let idle = collect_idle(&status_dir());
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
    if active.is_empty() && idle.is_empty() {
        println!("No active PQPN client connections.");
        return Ok(());
    }
    print!("{}", format_status(&active, now_unix()));
    if !active.is_empty() && !idle.is_empty() {
        println!();
    }
    print!("{}", format_idle(&idle));
    Ok(())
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
            st.latency_ms
                .map_or_else(|| "unavailable".to_owned(), |v| format!("{v} ms")),
            st.tx_bytes
                .map_or_else(|| "unavailable".to_owned(), |v| format!("{v} bytes")),
            st.rx_bytes
                .map_or_else(|| "unavailable".to_owned(), |v| format!("{v} bytes")),
        );
        let dns = st.dns_servers.as_ref().filter(|dns| !dns.is_empty());
        let dns = match (dns, st.mode.as_str()) {
            (Some(dns), _) => dns.join(", "),
            // Names sent to the proxy (SOCKS5h, HTTP CONNECT) are resolved by the gateway.
            (None, "proxy") => "names sent to the proxy are resolved by the gateway; \
                applications that resolve names themselves use their own resolver"
                .to_owned(),
            (None, _) => "not managed or unavailable".to_owned(),
        };
        let _ = writeln!(out, "  DNS: {dns}");
        if let Some(v4) = &st.assigned_ipv4 {
            let _ = writeln!(
                out,
                "  Interface: {} | IPv4: {v4} | MTU: {} | Exit node: {}",
                st.ifname, st.mtu, st.exit_node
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
            latency_ms: Some(12),
            tx_bytes: Some(1024),
            rx_bytes: Some(2048),
            last_reconnect: Some(ReconnectInfo {
                reason: ReconnectReason::PacketBridgeEnded,
                disconnected_at_unix: 10,
                reconnected_at_unix: 30,
                last_attempt_failed_at_unix: Some(20),
            }),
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
        assert!(collect_active(&dir).is_empty());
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
        assert!(collect_active(&dir).is_empty());
        drop(file);
        assert!(collect_idle(&dir).is_empty());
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
        assert!(sessions_in(&dir, "/cfg/home.toml").is_empty());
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
        assert!(text.contains("Latency: unavailable | Sent: unavailable | Received: unavailable"));
        assert!(text.contains("DNS: names sent to the proxy are resolved by the gateway"));
        assert!(text.contains("Last reconnect: unsupported in this mode"));
        status.mode = "netns".to_owned();
        let text = format_status(&[status], 0);
        assert!(text.contains("isolated command network namespace"));
        assert!(text.contains("Last reconnect: unsupported in this mode"));
    }
}
