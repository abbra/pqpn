//! Registry of services devices have published with `pqpn share`, so the
//! audience can discover them (`shares.list`). The gateway only records and
//! advertises; the owner's forwarder enforces the audience, and nothing here
//! opens a listener. Entries are in memory and end at expiry, withdrawal or a
//! gateway restart. Sessions watch for changes to push the new list to their
//! peer ([`FrameKind::Shares`](pqpn_proto::FrameKind::Shares)).

use std::collections::HashSet;
use std::sync::Mutex;

use pqpn_crypto::PeerId;
use tokio::sync::watch;

/// Most shares one device may have published at once.
pub(crate) const MAX_SHARES_PER_OWNER: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Share {
    pub(crate) owner: PeerId,
    pub(crate) name: String,
    /// The owner's VPN address the forwarder listens on (one of its live sessions').
    pub(crate) address: std::net::Ipv4Addr,
    pub(crate) port: u16,
    pub(crate) audience: HashSet<PeerId>,
    pub(crate) expires_unix: u64,
}

#[derive(Debug, Default)]
pub(crate) struct ShareRegistry {
    shares: Mutex<Vec<Share>>,
    changed: watch::Sender<()>,
}

impl ShareRegistry {
    /// Notified after anything that may change what some peer sees, except expiry,
    /// which the receiver of a list can tell by itself.
    pub(crate) fn subscribe(&self) -> watch::Receiver<()> {
        self.changed.subscribe()
    }

    /// `owner` came online or went offline: its shares appear or disappear.
    pub(crate) fn owner_moved(&self, owner: PeerId) {
        let shares_any = self
            .shares
            .lock()
            .is_ok_and(|all| all.iter().any(|s| s.owner == owner));
        if shares_any {
            self.changed.send_replace(());
        }
    }

    /// Device names shown with the shares were reloaded.
    pub(crate) fn labels_changed(&self) {
        self.changed.send_replace(());
    }

    /// Publish `share`, replacing the owner's share of the same name.
    pub(crate) fn publish(&self, share: Share, now: u64) -> Result<(), String> {
        let mut all = self.shares.lock().map_err(|_| "share registry poisoned")?;
        all.retain(|s| s.expires_unix > now);
        all.retain(|s| !(s.owner == share.owner && s.name == share.name));
        if all.iter().filter(|s| s.owner == share.owner).count() >= MAX_SHARES_PER_OWNER {
            return Err(format!(
                "at most {MAX_SHARES_PER_OWNER} shares per device; withdraw one first"
            ));
        }
        all.push(share);
        drop(all);
        self.changed.send_replace(());
        Ok(())
    }

    /// Remove the owner's share `name`; whether one existed.
    pub(crate) fn withdraw(&self, owner: PeerId, name: &str) -> bool {
        let found = self.shares.lock().is_ok_and(|mut all| {
            let before = all.len();
            all.retain(|s| !(s.owner == owner && s.name == name));
            all.len() != before
        });
        if found {
            self.changed.send_replace(());
        }
        found
    }

    /// Unexpired shares `viewer` may see: its own, those naming it, or all for `see_all`.
    pub(crate) fn visible(&self, viewer: PeerId, see_all: bool, now: u64) -> Vec<Share> {
        let Ok(mut all) = self.shares.lock() else {
            return Vec::new();
        };
        all.retain(|s| s.expires_unix > now);
        let mut out: Vec<Share> = all
            .iter()
            .filter(|s| see_all || s.owner == viewer || s.audience.contains(&viewer))
            .cloned()
            .collect();
        out.sort_by(|a, b| (&a.name, a.owner.to_string()).cmp(&(&b.name, b.owner.to_string())));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn share(owner: u8, name: &str, to: &[u8], exp: u64) -> Share {
        Share {
            owner: PeerId::from_bytes([owner; 32]),
            name: name.into(),
            address: "10.0.0.2".parse().unwrap(),
            port: 8080,
            audience: to.iter().map(|b| PeerId::from_bytes([*b; 32])).collect(),
            expires_unix: exp,
        }
    }

    #[test]
    fn visibility_expiry_and_withdrawal() {
        let r = ShareRegistry::default();
        let p = |b: u8| PeerId::from_bytes([b; 32]);
        r.publish(share(1, "demo", &[2], 100), 0).unwrap();
        assert_eq!(r.visible(p(2), false, 50).len(), 1, "audience sees it");
        assert_eq!(r.visible(p(1), false, 50).len(), 1, "owner sees it");
        assert!(r.visible(p(3), false, 50).is_empty(), "others do not");
        assert_eq!(r.visible(p(3), true, 50).len(), 1, "observers do");
        assert!(r.visible(p(2), false, 100).is_empty(), "expired");
        // Republishing the same name replaces it (new audience).
        r.publish(share(1, "demo", &[3], 100), 0).unwrap();
        assert_eq!(r.visible(p(2), false, 50), vec![]);
        assert_eq!(r.visible(p(3), false, 50).len(), 1);
        assert!(!r.withdraw(p(2), "demo"), "only the owner withdraws");
        assert!(r.withdraw(p(1), "demo"));
        assert_eq!(r.visible(p(1), true, 50), vec![]);
        for i in 0..MAX_SHARES_PER_OWNER {
            r.publish(share(1, &format!("s{i}"), &[], 100), 0).unwrap();
        }
        assert!(r.publish(share(1, "one-too-many", &[], 100), 0).is_err());
    }
}
