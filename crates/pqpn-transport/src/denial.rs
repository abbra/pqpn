//! Which refused destinations to log, and what to say about them.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use pqpn_crypto::PeerId;

use crate::access::Traffic;

/// How long to stay silent about a destination after logging it.
const QUIET: Duration = Duration::from_secs(60);
/// Destinations that one session can have logged in that time.
const MAX_DESTINATIONS: usize = 64;

/// A refused destination that should be logged now.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Denial {
    pub(crate) peer_id: PeerId,
    /// The verified name of who uses the device.
    pub(crate) user: Option<String>,
    /// The rule that decided.
    pub(crate) reason: String,
    /// Refusals of this destination that were not logged since the last time.
    pub(crate) repeated: u32,
}

/// Limits the log to one line per destination and [`QUIET`] period.
#[derive(Debug, Default)]
pub(crate) struct DenialLog(HashMap<(IpAddr, Traffic), (Instant, u32)>);

impl DenialLog {
    /// Count a refusal. Returns the number of earlier ones that were not logged
    /// if this one should be.
    pub(crate) fn note(&mut self, dst: IpAddr, traffic: Traffic, now: Instant) -> Option<u32> {
        let silent = |since: Instant| now.duration_since(since) < QUIET;
        if let Some((since, repeated)) = self.0.get_mut(&(dst, traffic)) {
            if silent(*since) {
                *repeated = repeated.saturating_add(1);
                return None;
            }
            *since = now;
            return Some(std::mem::take(repeated));
        }
        if self.0.len() >= MAX_DESTINATIONS {
            self.0.retain(|_, (since, _)| silent(*since));
            if self.0.len() >= MAX_DESTINATIONS {
                return None;
            }
        }
        self.0.insert((dst, traffic), (now, 0));
        Some(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_destination_is_logged_once_a_minute_and_a_scan_is_cut_off() {
        let start = Instant::now();
        let dst = |n: u8| IpAddr::from([10, 0, 0, n]);
        let mut log = DenialLog::default();
        assert_eq!(log.note(dst(1), Traffic::Tcp(22), start), Some(0));
        for _ in 0..3 {
            assert_eq!(log.note(dst(1), Traffic::Tcp(22), start), None);
        }
        assert_eq!(log.note(dst(1), Traffic::Tcp(23), start), Some(0));
        assert_eq!(log.note(dst(1), Traffic::Tcp(22), start + QUIET), Some(3));

        let mut log = DenialLog::default();
        let logged = (0..=255).filter(|n| log.note(dst(*n), Traffic::Icmp, start).is_some());
        assert_eq!(logged.count(), MAX_DESTINATIONS);
        assert_eq!(log.note(dst(200), Traffic::Icmp, start + QUIET), Some(0));
    }
}
