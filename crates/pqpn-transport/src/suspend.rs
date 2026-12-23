//! Suspended devices: refused at every admission source (allowlist, client
//! certificate, kuipa) until resumed, optionally persisted across restarts.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::RwLock;

use pqpn_crypto::PeerId;

#[derive(Debug, Default)]
pub(crate) struct Suspensions {
    set: RwLock<HashSet<PeerId>>,
    path: Option<PathBuf>,
}

impl Suspensions {
    pub(crate) fn load(path: Option<PathBuf>) -> Self {
        let set = path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|t| {
                t.lines()
                    .filter_map(|l| l.split_whitespace().next()?.parse().ok())
                    .collect()
            })
            .unwrap_or_default();
        Self {
            set: RwLock::new(set),
            path,
        }
    }

    pub(crate) fn contains(&self, peer: PeerId) -> bool {
        self.set.read().is_ok_and(|s| s.contains(&peer))
    }

    pub(crate) fn list(&self) -> Vec<PeerId> {
        let mut v: Vec<_> = self
            .set
            .read()
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default();
        v.sort_by_key(ToString::to_string);
        v
    }

    pub(crate) fn is_persistent(&self) -> bool {
        self.path.is_some()
    }

    /// Returns whether the set changed. A persistence failure is an error so the
    /// caller never reports a suspension that a restart would silently lift.
    pub(crate) fn set(&self, peer: PeerId, suspended: bool) -> Result<bool, String> {
        let mut guard = self.set.write().map_err(|_| "suspension lock poisoned")?;
        let changed = if suspended {
            guard.insert(peer)
        } else {
            guard.remove(&peer)
        };
        if changed && let Some(path) = &self.path {
            let mut ids: Vec<String> = guard.iter().map(ToString::to_string).collect();
            ids.sort();
            let tmp = path.with_extension("tmp");
            let text = ids.iter().fold(String::new(), |mut t, i| {
                t.push_str(i);
                t.push('\n');
                t
            });
            std::fs::write(&tmp, text)
                .and_then(|()| std::fs::rename(&tmp, path))
                .map_err(|e| format!("cannot persist suspensions to {}: {e}", path.display()))?;
        }
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suspensions_survive_a_reload() {
        let path = std::env::temp_dir().join(format!("pqpn-susp-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let a = PeerId::from_bytes([1; 32]);
        let b = PeerId::from_bytes([2; 32]);
        let s = Suspensions::load(Some(path.clone()));
        assert!(s.set(a, true).unwrap() && s.set(b, true).unwrap());
        assert!(!s.set(a, true).unwrap());
        assert!(s.set(b, false).unwrap());
        let again = Suspensions::load(Some(path.clone()));
        assert!(again.contains(a) && !again.contains(b));
        let _ = std::fs::remove_file(path);
    }
}
