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
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Op {
    Up,
    Down,
    Switch,
}

/// `nmcli` steps (`true` = connect) for `op`, or why it is refused.
///
/// Only `NetworkManager` connections are managed: a CLI session cannot be
/// identified, so these commands never start or stop one.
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
    let steps = plan(op, profile, &states)?;
    if steps.is_empty() {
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
        if !outcome.success() {
            return Err(format!("`nmcli connection {verb} id {con}` failed").into());
        }
        println!("{} {con}", if up { "Connected" } else { "Disconnected" });
    }
    Ok(())
}

/// Manager and state for a profile. Only `NetworkManager` is queried; a CLI
/// session cannot be tied to a profile, so it is never reported here.
fn manager_state(name: &str, nm: Option<&HashMap<String, bool>>, cli: &[u32]) -> String {
    let nm_text = match nm.map(|nm| nm.get(&crate::nm::profile_con_name(name))) {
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
        assert!(
            saved_profiles(&dir)
                .expect("missing directory is empty")
                .is_empty()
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
        assert!(plan(Op::Up, "a", &states).unwrap().is_empty());
        assert_eq!(
            plan(Op::Down, "a", &states).unwrap(),
            vec![(false, "pqpn-a".into())]
        );
        assert!(plan(Op::Down, "b", &states).unwrap().is_empty());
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
