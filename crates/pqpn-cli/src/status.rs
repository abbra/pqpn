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
}

/// Removes the per-process status file when dropped.
pub(crate) struct StatusFileGuard {
    path: PathBuf,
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
        let json = serde_json::to_vec_pretty(status).ok()?;
        fs::write(&path, json).ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        Some(Self { path })
    }
}

impl Drop for StatusFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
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

/// Entry point for `pqpn status`.
pub(crate) fn run_status(args: &StatusArgs) -> Result<(), CliError> {
    let active = collect_active(&status_dir());
    if args.json {
        println!("{}", serde_json::to_string_pretty(&active)?);
        return Ok(());
    }
    if active.is_empty() {
        println!("No active PQPN client connections.");
        return Ok(());
    }
    let now = now_unix();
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
    print!("{out}");
    Ok(())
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
        };
        let guard = StatusFileGuard::write_in(&dir, &st).expect("write status");
        let found = collect_active(&dir);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].server, "vpn.example.com:443");
        drop(guard);
        assert!(collect_active(&dir).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
