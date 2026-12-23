//! Persistent "last seen" times for gateway devices (the device directory).
//!
//! The directory joins authorized identities (labels, owners) with live
//! sessions at query time; only the last-seen time must survive a restart.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use pqpn_crypto::PeerId;

/// Last-seen time (Unix seconds) per peer, optionally persisted to a file of
/// `<peer_id> <unix_secs>` lines.
#[derive(Debug, Default)]
pub struct DeviceDirectory {
    last_seen: RwLock<HashMap<PeerId, u64>>,
    /// Bytes `(received, sent)` of sessions that have ended, since gateway start.
    usage: RwLock<HashMap<PeerId, (u64, u64)>>,
    path: Option<PathBuf>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl DeviceDirectory {
    /// Load `path` (a missing file is empty); later [`touch`](Self::touch)
    /// calls rewrite it. Unparseable lines are skipped.
    pub(crate) fn load(path: Option<PathBuf>) -> Self {
        let mut map = HashMap::new();
        if let Some(text) = path.as_ref().and_then(|p| std::fs::read_to_string(p).ok()) {
            for line in text.lines() {
                if let Some((id, secs)) = line.split_once(' ')
                    && let (Ok(id), Ok(secs)) = (id.parse::<PeerId>(), secs.trim().parse::<u64>())
                {
                    map.insert(id, secs);
                }
            }
        }
        Self {
            last_seen: RwLock::new(map),
            usage: RwLock::default(),
            path,
        }
    }

    /// Record that `peer` was active now and persist the table.
    pub(crate) fn touch(&self, peer: PeerId) {
        let snapshot = {
            let Ok(mut map) = self.last_seen.write() else {
                return;
            };
            map.insert(peer, now_secs());
            if self.path.is_none() {
                return;
            }
            map.clone()
        };
        if let Some(path) = &self.path {
            // shortcut: rewrites the whole file on every connect/disconnect, move to an
            // append-only log if a gateway has tens of thousands of devices.
            let mut text = String::new();
            for (id, secs) in &snapshot {
                let _ = writeln!(text, "{id} {secs}");
            }
            let tmp = path.with_extension("tmp");
            if let Err(err) = std::fs::write(&tmp, text).and_then(|()| std::fs::rename(&tmp, path))
            {
                tracing::warn!(path = %path.display(), %err, "cannot persist device directory");
            }
        }
    }

    /// Add a finished session's traffic to `peer`'s total.
    pub(crate) fn add_usage(&self, peer: PeerId, rx: u64, tx: u64) {
        if let Ok(mut m) = self.usage.write() {
            let e = m.entry(peer).or_default();
            e.0 = e.0.saturating_add(rx);
            e.1 = e.1.saturating_add(tx);
        }
    }

    /// Traffic of `peer`'s ended sessions (received, sent).
    pub(crate) fn usage_of(&self, peer: PeerId) -> (u64, u64) {
        self.usage
            .read()
            .ok()
            .and_then(|m| m.get(&peer).copied())
            .unwrap_or_default()
    }

    /// Unix seconds when `peer` was last connected or disconnected.
    pub(crate) fn last_seen(&self, peer: PeerId) -> Option<u64> {
        self.last_seen.read().ok()?.get(&peer).copied()
    }

    /// Every peer with a recorded time.
    pub(crate) fn known(&self) -> Vec<PeerId> {
        self.last_seen
            .read()
            .map(|m| m.keys().copied().collect())
            .unwrap_or_default()
    }
}

/// Private DNS names the gateway resolves for `TcpOpen` targets.
#[derive(Debug, Clone, Default)]
pub struct NameConfig {
    /// Suffix under which device names resolve (`laptop.<suffix>`).
    pub suffix: Option<String>,
    /// Service aliases (`db.<suffix>` -> host), taking precedence over device names.
    pub aliases: HashMap<String, String>,
}

/// Lowercase DNS label for a device name: other characters become `-`.
pub(crate) fn dns_label(name: &str) -> String {
    let mapped: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    mapped.trim_matches('-').to_owned()
}

/// Outcome of resolving a private device name.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DeviceName {
    Address(String),
    Offline,
    Ambiguous,
    Unknown,
}

/// Pick the device called `label` among `(name, online address)` candidates.
pub(crate) fn pick_device(label: &str, devices: &[(String, Option<String>)]) -> DeviceName {
    let mut hits = devices.iter().filter(|(name, _)| dns_label(name) == label);
    match (hits.next(), hits.next()) {
        (None, _) => DeviceName::Unknown,
        (Some(_), Some(_)) => DeviceName::Ambiguous,
        (Some((_, Some(addr))), None) => DeviceName::Address(addr.clone()),
        (Some((_, None)), None) => DeviceName::Offline,
    }
}

impl NameConfig {
    /// The label of `host` when it is `<label>.<suffix>`.
    pub(crate) fn private_label(&self, host: &str) -> Option<String> {
        let suffix = self.suffix.as_deref()?.trim_matches('.').to_lowercase();
        let host = host.trim_end_matches('.').to_lowercase();
        let label = host.strip_suffix(&suffix)?.strip_suffix('.')?;
        (!label.is_empty() && !label.contains('.')).then(|| label.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_names_resolve_per_label_rules() {
        let names = NameConfig {
            suffix: Some("pqpn.internal".into()),
            aliases: HashMap::new(),
        };
        assert_eq!(
            names.private_label("Laptop.PQPN.internal."),
            Some("laptop".into())
        );
        assert_eq!(names.private_label("a.b.pqpn.internal"), None);
        assert_eq!(names.private_label("example.com"), None);
        assert_eq!(names.private_label("pqpn.internal"), None);
        let devices = vec![
            ("Alice Laptop".to_owned(), Some("10.100.0.2".to_owned())),
            ("alice-phone".to_owned(), None),
            ("Dup".to_owned(), Some("10.100.0.3".to_owned())),
            ("dup".to_owned(), Some("10.100.0.4".to_owned())),
        ];
        assert_eq!(
            pick_device("alice-laptop", &devices),
            DeviceName::Address("10.100.0.2".into())
        );
        assert_eq!(pick_device("alice-phone", &devices), DeviceName::Offline);
        assert_eq!(pick_device("dup", &devices), DeviceName::Ambiguous);
        assert_eq!(pick_device("nobody", &devices), DeviceName::Unknown);
    }

    #[test]
    fn last_seen_survives_reload() {
        let dir = std::env::temp_dir().join(format!("pqpn-dir-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("directory");
        let peer = PeerId::from_bytes([7; 32]);
        let d = DeviceDirectory::load(Some(path.clone()));
        assert_eq!(d.last_seen(peer), None);
        d.touch(peer);
        let again = DeviceDirectory::load(Some(path));
        assert!(again.last_seen(peer).is_some_and(|s| s > 0));
        assert_eq!(again.known(), vec![peer]);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
