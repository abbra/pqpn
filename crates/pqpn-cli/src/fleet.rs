//! `pqpn manage fleet`: enroll many devices at once without sharing keys.
//!
//! Each device gets its own one-time invite and generates its own identity when
//! it redeems it, so the administrator never holds a device private key. The
//! manifest records invite hashes (not tokens) so progress can be checked later.

use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::CliError;

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Manifest {
    pub(crate) devices: Vec<Member>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Member {
    pub(crate) name: String,
    pub(crate) hash: String,
    pub(crate) expiry_unix: u64,
}

/// Device names become file names, so keep them to a boring alphabet.
pub(crate) fn validate_names(names: &[String]) -> Result<(), CliError> {
    if names.is_empty() {
        return Err("give at least one device name (arguments or --names-file)".into());
    }
    let mut seen = BTreeSet::new();
    for n in names {
        let ok = !n.is_empty()
            && n.len() <= 64
            && !n.starts_with('.')
            && n.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
        if !ok {
            return Err(format!("invalid device name `{n}`: use 1-64 of A-Z a-z 0-9 . _ -").into());
        }
        if !seen.insert(n) {
            return Err(format!("duplicate device name `{n}`").into());
        }
    }
    Ok(())
}

/// Names from the command line plus a file with one name per line (`#` comments).
pub(crate) fn collect_names(args: &[String], file: Option<&Path>) -> Result<Vec<String>, CliError> {
    let mut names = args.to_vec();
    if let Some(path) = file {
        let text =
            fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        names.extend(
            text.lines()
                .map(|l| l.split('#').next().unwrap_or("").trim())
                .filter(|l| !l.is_empty())
                .map(str::to_owned),
        );
    }
    validate_names(&names)?;
    Ok(names)
}

/// Write a 0600 file that must not exist yet (invites are credentials).
pub(crate) fn write_private(path: &Path, text: &str) -> Result<(), CliError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    f.write_all(text.as_bytes())
        .map_err(|e| format!("cannot write {}: {e}", path.display()).into())
}

/// Per-device progress from `invites.list` (pending) and `invites.history`.
pub(crate) fn format_status(
    manifest: &Manifest,
    list: &Value,
    history: &Value,
    now: u64,
) -> String {
    let pending: HashSet<&str> = list
        .get("invites")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|i| i.get("hash").and_then(Value::as_str))
        .collect();
    let events = history
        .get("events")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let mut out = String::new();
    let mut done = 0;
    for m in &manifest.devices {
        // Newest event for this invite decides; events arrive oldest first.
        let newest = events.iter().rfind(|e| {
            // History records only a 16-hex prefix of the invite hash.
            e.get("invite")
                .and_then(Value::as_str)
                .is_some_and(|i| i.len() >= 8 && m.hash.starts_with(i))
        });
        let kind = newest.and_then(|e| e.get("event").and_then(Value::as_str));
        let device = newest
            .and_then(|e| e.get("peer_id").and_then(Value::as_str))
            .map(|p| format!(" device {}", &p[..p.len().min(12)]))
            .unwrap_or_default();
        let state = match kind {
            Some("redeemed" | "approved") => {
                done += 1;
                "enrolled".to_owned()
            }
            Some("pending") => "waiting for approval".to_owned(),
            Some("denied") => "denied".to_owned(),
            Some("revoked") => "invite revoked".to_owned(),
            _ if pending.contains(m.hash.as_str()) => "invite not used yet".to_owned(),
            _ if m.expiry_unix <= now => "invite expired unused".to_owned(),
            _ => "unknown (invite gone, no history)".to_owned(),
        };
        let _ = writeln!(out, "{:<24} {state}{device}", m.name);
    }
    let _ = write!(out, "{done} of {} enrolled", manifest.devices.len());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn names_are_validated_and_deduplicated() {
        let ok =
            |v: &[&str]| validate_names(&v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
        assert!(ok(&["laptop-1", "pi.lan"]).is_ok());
        assert!(ok(&[]).is_err());
        assert!(ok(&["../x"]).is_err());
        assert!(ok(&["a b"]).is_err());
        assert!(ok(&["a", "a"]).is_err());
    }

    #[test]
    fn status_distinguishes_each_state() {
        let m = |name: &str, hash: &str| Member {
            name: name.into(),
            hash: hash.into(),
            expiry_unix: 100,
        };
        let manifest = Manifest {
            devices: vec![
                m("a", "10000000000000000000"),
                m("b", "20000000000000000000"),
                m("c", "30000000000000000000"),
                m("d", "40000000000000000000"),
                m("e", "50000000000000000000"),
            ],
        };
        let list = json!({"invites": [{"hash": "20000000000000000000"}]});
        let history = json!({"events": [
            {"event": "minted", "invite": "1000000000000000"},
            {"event": "redeemed", "invite": "1000000000000000", "peer_id": "abcdef0123456789"},
            {"event": "pending", "invite": "3000000000000000", "peer_id": "ff"},
            {"event": "revoked", "invite": "4000000000000000"},
        ]});
        let text = format_status(&manifest, &list, &history, 200);
        assert!(
            text.contains("a                        enrolled device abcdef012345"),
            "{text}"
        );
        assert!(text.contains("invite not used yet"));
        assert!(text.contains("waiting for approval"));
        assert!(text.contains("invite revoked"));
        assert!(text.contains("invite expired unused"));
        assert!(text.ends_with("1 of 5 enrolled"));
    }
}
