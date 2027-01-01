//! Devices refused at every admission source (allowlist, client certificate,
//! kuipa): suspended ones until resumed, revoked ones for good.
//!
//! A list may be kept in a file, `<peer id> [unix time] [label]` per line.

use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError, RwLock};

use pqpn_crypto::PeerId;

/// When a device was blocked, and what it was called then.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Blocked {
    pub(crate) unix: u64,
    pub(crate) label: String,
}

#[derive(Debug, Default)]
pub(crate) struct BlockList {
    devices: RwLock<HashMap<PeerId, Blocked>>,
    path: Option<PathBuf>,
    /// Held while the file is written, so that lookups need not wait for the disk.
    saving: Mutex<()>,
}

fn parse(text: &str) -> Result<HashMap<PeerId, Blocked>, String> {
    let mut devices = HashMap::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut words = line.splitn(3, char::is_whitespace);
        let peer = words
            .next()
            .and_then(|w| w.parse().ok())
            .ok_or_else(|| format!("line {} does not start with a peer ID", i + 1))?;
        let unix = words.next().and_then(|w| w.parse().ok()).unwrap_or(0);
        let label = words.next().unwrap_or_default().trim().to_owned();
        devices.insert(peer, Blocked { unix, label });
    }
    Ok(devices)
}

/// Replace `path` so that a crash leaves either the old or the new list.
fn save(path: &Path, devices: &HashMap<PeerId, Blocked>) -> std::io::Result<()> {
    let mut lines: Vec<String> = devices
        .iter()
        .map(|(peer, b)| format!("{peer} {} {}\n", b.unix, b.label))
        .collect();
    lines.sort();
    let tmp = path.with_extension("tmp");
    let mut file = std::fs::File::create(&tmp)?;
    file.write_all(lines.concat().as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&tmp, path)?;
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
    std::fs::File::open(dir.unwrap_or(Path::new(".")))?.sync_all()
}

impl BlockList {
    /// # Errors
    ///
    /// If the file exists but cannot be understood: starting with an empty list
    /// would let blocked devices back in.
    pub(crate) fn load(path: Option<PathBuf>) -> Result<Self, String> {
        let devices = match path.as_ref().map(|p| (p, std::fs::read_to_string(p))) {
            None => HashMap::new(),
            Some((_, Err(e))) if e.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
            Some((p, Err(e))) => return Err(format!("cannot read {}: {e}", p.display())),
            Some((p, Ok(text))) => parse(&text).map_err(|e| format!("{}: {e}", p.display()))?,
        };
        Ok(Self {
            devices: RwLock::new(devices),
            path,
            saving: Mutex::default(),
        })
    }

    pub(crate) fn contains(&self, peer: PeerId) -> bool {
        self.devices
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&peer)
    }

    /// The blocked devices, ordered by peer ID.
    pub(crate) fn list(&self) -> Vec<(String, Blocked)> {
        let mut v: Vec<_> = self
            .devices
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(p, b)| (p.to_string(), b.clone()))
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }

    pub(crate) fn is_persistent(&self) -> bool {
        self.path.is_some()
    }

    /// Returns whether the device was not blocked before.
    pub(crate) fn add(&self, peer: PeerId, label: &str) -> Result<bool, String> {
        let label = label.split_whitespace().collect::<Vec<_>>().join(" ");
        let unix = crate::router::unix_now();
        self.update(|d| {
            let new = !d.contains_key(&peer);
            if new {
                d.insert(peer, Blocked { unix, label });
            }
            new
        })
    }

    /// Returns whether the device was blocked.
    pub(crate) fn remove(&self, peer: PeerId) -> Result<bool, String> {
        self.update(|d| d.remove(&peer).is_some())
    }

    /// The file comes first: a change that a restart would undo is an error and
    /// takes no effect.
    fn update(
        &self,
        change: impl FnOnce(&mut HashMap<PeerId, Blocked>) -> bool,
    ) -> Result<bool, String> {
        let _saving = self.saving.lock().unwrap_or_else(PoisonError::into_inner);
        let mut devices = self
            .devices
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if !change(&mut devices) {
            return Ok(false);
        }
        if let Some(path) = &self.path {
            save(path, &devices).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        }
        *self.devices.write().unwrap_or_else(PoisonError::into_inner) = devices;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_survives_a_restart_or_stops_it() {
        let dir = std::env::temp_dir().join(format!("pqpn-block-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("list");
        let _ = std::fs::remove_file(&path);
        let load = || BlockList::load(Some(path.clone()));
        let a = PeerId::from_bytes([1; 32]);
        let b = PeerId::from_bytes([2; 32]);
        let list = load().unwrap();
        assert!(list.add(a, "old\nlaptop").unwrap() && list.add(b, "").unwrap());
        assert!(!list.add(a, "again").unwrap());
        assert!(list.remove(b).unwrap() && !list.remove(b).unwrap());
        let again = load().unwrap();
        assert!(again.contains(a) && !again.contains(b));
        assert_eq!(again.list()[0].1.label, "old laptop");

        // Only an ID, as written by hand or by older versions.
        std::fs::write(&path, format!("# lost\n{b}\n")).unwrap();
        assert!(load().unwrap().contains(b));
        std::fs::write(&path, "garbage\n").unwrap();
        assert!(load().is_err());
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(load().is_err());

        // Nothing changes if it cannot be stored.
        let unwritable = BlockList::load(Some(dir.join("missing/list"))).unwrap();
        assert!(unwritable.add(a, "").is_err() && !unwritable.contains(a));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
