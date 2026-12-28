//! Read-only discovery of saved client profiles.

use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use crate::config::{self, CliError, ClientFile};

fn saved_profiles(dir: &Path) -> Result<Vec<(String, String)>, CliError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("cannot list profiles in {}: {err}", dir.display()).into()),
    };
    let mut profiles = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| format!("cannot read profile directory: {err}"))?;
        let path = entry.path();
        if path.extension().is_none_or(|ext| ext != "toml") || !path.is_file() {
            continue;
        }
        let Some(name) = path.file_stem().and_then(|name| name.to_str()) else {
            continue;
        };
        // A directory may also contain server.toml and other TOML files.
        if let Ok(ClientFile {
            server: Some(server),
            ..
        }) = config::load::<ClientFile>(&path)
        {
            profiles.push((name.to_owned(), server));
        }
    }
    profiles.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    Ok(profiles)
}

#[cfg(target_os = "linux")]
#[derive(Debug, clap::Args)]
pub(crate) struct ProfileArg {
    /// Saved profile name (as shown by `pqpn list`).
    pub(crate) profile: String,
}

#[cfg(target_os = "linux")]
#[derive(Debug, clap::Args)]
pub(crate) struct UpArg {
    #[command(flatten)]
    pub(crate) profile: ProfileArg,
    /// Instead of `NetworkManager`, start a background `pqpn connect --proxy`
    /// session (no root; applications use the local SOCKS5/HTTP proxy). Stop it
    /// with `pqpn down`.
    #[arg(long)]
    pub(crate) proxy: bool,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Op {
    Up,
    Down,
    Switch,
}

/// `nmcli` steps (`true` = connect) for `op`, or why it is refused.
///
/// Only `NetworkManager` connections are planned here; `down` additionally stops
/// `pqpn connect` sessions started from the profile file.
#[cfg(target_os = "linux")]
fn plan(
    op: Op,
    profile: &str,
    states: &HashMap<String, bool>,
) -> Result<Vec<(bool, String)>, String> {
    let con = crate::nm::profile_con_name(profile);
    let Some(&active) = states.get(&con) else {
        return Err(format!(
            "no NetworkManager connection `{con}`; create it with `pqpn nm add {profile}` \
             (these commands do not manage `pqpn connect` sessions)"
        ));
    };
    let mut steps = Vec::new();
    if op == Op::Switch {
        let mut others: Vec<_> = states.iter().filter(|(n, a)| **a && **n != con).collect();
        others.sort();
        steps.extend(others.into_iter().map(|(n, _)| (false, n.clone())));
    }
    match (op, active) {
        (Op::Down, true) => steps.push((false, con)),
        (Op::Up | Op::Switch, false) => steps.push((true, con)),
        _ => {}
    }
    Ok(steps)
}

/// SIGTERM each `pqpn connect` session (its own shutdown tears the tunnel down) and wait for
/// it to exit. A recorded pid that is no longer a `pqpn` process (pid reuse) is left alone.
#[cfg(target_os = "linux")]
fn stop_cli_sessions(pids: &[u32]) -> Result<usize, CliError> {
    let mut stopped = 0;
    for &pid in pids {
        let is_pqpn = std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .and_then(|p| {
                p.file_name()
                    .map(|n| n.to_string_lossy().starts_with("pqpn"))
            })
            .unwrap_or(false);
        if !is_pqpn {
            continue;
        }
        // SAFETY: plain kill(2) on a pid just verified to be a pqpn process.
        if unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) } != 0 {
            return Err(format!(
                "cannot stop pqpn session {pid}: {}",
                std::io::Error::last_os_error()
            )
            .into());
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::path::Path::new(&format!("/proc/{pid}")).exists() {
            if std::time::Instant::now() > deadline {
                return Err(format!("pqpn session {pid} did not exit within 10 s").into());
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        println!("Stopped `pqpn connect` session (pid {pid})");
        stopped += 1;
    }
    Ok(stopped)
}

/// Run `pqpn up|down|switch`; stops at the first failing step so a failed
/// disconnect never leaves two tunnels up.
#[cfg(target_os = "linux")]
pub(crate) fn run_lifecycle(op: Op, profile: &str) -> Result<(), CliError> {
    let states = crate::nm::pqpn_connection_states()
        .ok_or("cannot query NetworkManager (is `nmcli` installed and NetworkManager running?)")?;
    let cli = crate::status::cli_sessions_for(&config::client_profile_path(profile));
    if op != Op::Down && !cli.is_empty() {
        return Err(format!(
            "{profile} already has a `pqpn connect` session (pid {}); stop it first to avoid two tunnels",
            cli.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")
        )
        .into());
    }
    let stopped = if op == Op::Down {
        stop_cli_sessions(&cli)?
    } else {
        0
    };
    // A profile that only runs as a CLI session has no NetworkManager connection.
    let steps = match plan(op, profile, &states) {
        Err(_) if stopped > 0 => return Ok(()),
        other => other?,
    };
    if steps.is_empty() && stopped == 0 {
        println!(
            "Nothing to do: {profile} is already {}.",
            if op == Op::Down {
                "disconnected"
            } else {
                "connected"
            }
        );
    }
    for (up, con) in steps {
        let verb = if up { "up" } else { "down" };
        let outcome = std::process::Command::new("nmcli")
            .args(["connection", verb, "id", &con])
            .status()
            .map_err(|e| format!("cannot run nmcli: {e}"))?;
        // nmcli can exit 0 while polkit denied the change, so confirm the new state.
        let reached =
            crate::nm::pqpn_connection_states().is_some_and(|now| now.get(&con) == Some(&up));
        if !outcome.success() || !reached {
            return Err(format!("`nmcli connection {verb} id {con}` failed").into());
        }
        println!("{} {con}", if up { "Connected" } else { "Disconnected" });
    }
    Ok(())
}

/// Start `pqpn connect --proxy` for the profile in its own session and wait until it has
/// published its status record. Refuses a second tunnel (CLI or `NetworkManager`).
#[cfg(target_os = "linux")]
pub(crate) fn start_proxy_session(profile: &str) -> Result<(), CliError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::os::unix::process::CommandExt as _;

    let path = config::client_profile_path(profile);
    if !path.is_file() {
        return Err(format!("no saved profile `{profile}` ({})", path.display()).into());
    }
    let cli = crate::status::cli_sessions_for(&path);
    if !cli.is_empty() {
        return Err(format!(
            "{profile} already has a `pqpn connect` session (pid {})",
            cli[0]
        )
        .into());
    }
    let con = crate::nm::profile_con_name(profile);
    if crate::nm::pqpn_connection_states().is_some_and(|s| s.get(&con) == Some(&true)) {
        return Err(format!(
            "{profile} is active in NetworkManager ({con}); `pqpn down {profile}` first"
        )
        .into());
    }
    let dir = crate::status::status_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let log_path = dir.join(format!("up-{profile}.log"));
    let log = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&log_path)
        .map_err(|e| format!("cannot open {}: {e}", log_path.display()))?;
    let mut child = std::process::Command::new(std::env::current_exe()?)
        .arg("connect")
        .arg("--config")
        .arg(&path)
        .arg("--proxy")
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .process_group(0)
        .spawn()
        .map_err(|e| format!("cannot start pqpn connect: {e}"))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        if let Some(code) = child.try_wait()? {
            return Err(format!("pqpn connect exited ({code}); see {}", log_path.display()).into());
        }
        if !crate::status::cli_sessions_for(&path).is_empty() {
            break;
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            return Err(format!("no connection within 15 s; see {}", log_path.display()).into());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    println!(
        "Started {profile} in the background (pid {}, proxy mode); `pqpn status` shows it, `pqpn down {profile}` stops it. Log: {}",
        child.id(),
        log_path.display()
    );
    Ok(())
}

/// Stop `pqpn connect` sessions of every other saved profile, then start this one in proxy mode.
#[cfg(target_os = "linux")]
pub(crate) fn switch_proxy_session(profile: &str) -> Result<(), CliError> {
    let target = config::client_profile_path(profile)
        .canonicalize()
        .map_err(|e| format!("no saved profile `{profile}`: {e}"))?
        .display()
        .to_string();
    let others: Vec<u32> = crate::status::active_clients()
        .into_iter()
        .filter(|s| s.profile.as_deref().is_some_and(|p| p != target))
        .map(|s| s.pid)
        .collect();
    stop_cli_sessions(&others)?;
    start_proxy_session(profile)
}

/// Manager and state for a profile. Only `NetworkManager` is queried; a CLI
/// session cannot be tied to a profile, so it is never reported here.
fn manager_state(name: &str, nm: Option<&HashMap<String, bool>>, cli: &[u32]) -> String {
    #[cfg(target_os = "linux")]
    let nm_entry = nm.map(|nm| nm.get(&crate::nm::profile_con_name(name)));
    #[cfg(not(target_os = "linux"))]
    let nm_entry: Option<Option<&bool>> = {
        let _ = (name, nm);
        None
    };
    let nm_text = match nm_entry {
        None => "NetworkManager not queried",
        Some(Some(true)) => "NetworkManager: active",
        Some(Some(false)) => "NetworkManager: inactive",
        Some(None) => "no NetworkManager connection",
    };
    if cli.is_empty() {
        return nm_text.to_owned();
    }
    let pids: Vec<String> = cli.iter().map(u32::to_string).collect();
    format!("CLI session (pid {}); {nm_text}", pids.join(", "))
}

/// List client profiles and, on Linux, their `NetworkManager` connection state.
pub(crate) fn run_list() -> Result<(), CliError> {
    let profiles = saved_profiles(&config::config_dir())?;
    if profiles.is_empty() {
        println!("No readable saved client profiles found.");
    } else {
        println!("{:<24} {:<32} MANAGER / STATE", "PROFILE", "GATEWAY");
        #[cfg(target_os = "linux")]
        let nm = crate::nm::pqpn_connection_states();
        #[cfg(not(target_os = "linux"))]
        let nm = None;
        for (name, server) in profiles {
            let cli = crate::status::cli_sessions_for(&config::client_profile_path(&name));
            println!(
                "{name:<24} {server:<32} {}",
                manager_state(&name, nm.as_ref(), &cli)
            );
        }
        #[cfg(target_os = "linux")]
        println!("Use `pqpn status` and `pqpn nm list` to inspect active connections.");
        #[cfg(not(target_os = "linux"))]
        println!("Use `pqpn status` to inspect active connections.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_client_profiles_in_order_without_server_config() {
        let dir = std::env::temp_dir().join(format!(
            "pqpn-profiles-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock after epoch")
                .as_nanos()
        ));
        assert_eq!(
            saved_profiles(&dir)
                .expect("missing directory is empty")
                .len(),
            0
        );
        fs::create_dir(&dir).expect("create test directory");
        fs::write(dir.join("z.toml"), "server = 'z.example:443'\n").expect("write profile");
        fs::write(dir.join("a.toml"), "server = 'a.example:443'\n").expect("write profile");
        fs::write(dir.join("server.toml"), "listen = '127.0.0.1:443'\n")
            .expect("write server config");
        fs::write(dir.join("broken.toml"), "not valid = [").expect("write broken config");
        fs::write(dir.join("notes.txt"), "server = 'ignored'\n").expect("write non-profile");
        assert_eq!(
            saved_profiles(&dir).expect("list profiles"),
            vec![
                ("a".into(), "a.example:443".into()),
                ("z".into(), "z.example:443".into())
            ]
        );
        fs::remove_dir_all(dir).expect("remove test directory");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lifecycle_plan_never_leaves_two_tunnels_or_touches_cli_sessions() {
        let states = HashMap::from([
            ("pqpn-a".to_owned(), true),
            ("pqpn-b".to_owned(), false),
            ("pqpn-c".to_owned(), true),
        ]);
        assert_eq!(
            plan(Op::Up, "b", &states).unwrap(),
            vec![(true, "pqpn-b".into())]
        );
        assert_eq!(plan(Op::Up, "a", &states).unwrap().len(), 0);
        assert_eq!(
            plan(Op::Down, "a", &states).unwrap(),
            vec![(false, "pqpn-a".into())]
        );
        assert_eq!(plan(Op::Down, "b", &states).unwrap().len(), 0);
        assert_eq!(
            plan(Op::Switch, "b", &states).unwrap(),
            vec![
                (false, "pqpn-a".into()),
                (false, "pqpn-c".into()),
                (true, "pqpn-b".into())
            ]
        );
        assert_eq!(
            plan(Op::Switch, "a", &states).unwrap(),
            vec![(false, "pqpn-c".into())]
        );
        assert!(
            plan(Op::Up, "missing", &states)
                .unwrap_err()
                .contains("pqpn nm add missing")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn manager_state_reports_only_what_networkmanager_says() {
        let nm = HashMap::from([("pqpn-on".to_owned(), true), ("pqpn-off".to_owned(), false)]);
        assert_eq!(
            manager_state("on", Some(&nm), &[]),
            "NetworkManager: active"
        );
        assert_eq!(
            manager_state("off", Some(&nm), &[]),
            "NetworkManager: inactive"
        );
        assert_eq!(
            manager_state("none", Some(&nm), &[]),
            "no NetworkManager connection"
        );
        assert_eq!(manager_state("on", None, &[]), "NetworkManager not queried");
        assert_eq!(
            manager_state("on", Some(&nm), &[7, 9]),
            "CLI session (pid 7, 9); NetworkManager: active"
        );
    }
}
