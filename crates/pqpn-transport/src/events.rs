//! Administrative event log: who changed what on the gateway, kept in memory
//! and optionally in a file. Retention is by count: only the newest `keep`
//! events survive, in memory and (after compaction) on disk.

use std::collections::VecDeque;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Mutex;

/// One administrative action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// Unix seconds.
    pub ts: u64,
    /// Lowercase hex peer ID of the administrator.
    pub actor: String,
    /// RPC method, e.g. `peers.suspend`.
    pub action: String,
    /// Whether the call succeeded.
    pub ok: bool,
    /// The affected peer, session, token digest or invite, if any.
    pub target: String,
    /// Error text of a failed call.
    pub detail: String,
}

#[derive(Debug, Default)]
struct Inner {
    ring: VecDeque<Event>,
    appended: usize,
}

/// Bounded event log, see the module docs.
#[derive(Debug)]
pub struct EventLog {
    keep: usize,
    path: Option<PathBuf>,
    inner: Mutex<Inner>,
}

fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(200)
        .collect()
}

fn line(e: &Event) -> String {
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}\n",
        e.ts,
        e.actor,
        e.action,
        u8::from(e.ok),
        e.target,
        e.detail
    )
}

fn parse(l: &str) -> Option<Event> {
    let mut f = l.splitn(6, '\t');
    Some(Event {
        ts: f.next()?.parse().ok()?,
        actor: f.next()?.to_owned(),
        action: f.next()?.to_owned(),
        ok: f.next()? == "1",
        target: f.next()?.to_owned(),
        detail: f.next()?.to_owned(),
    })
}

impl EventLog {
    /// Open `path` (a missing file is empty), keeping at most `keep` events.
    pub(crate) fn load(path: Option<PathBuf>, keep: usize) -> Self {
        let keep = keep.max(1);
        let mut ring: VecDeque<Event> = path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|t| t.lines().filter_map(parse).collect())
            .unwrap_or_default();
        while ring.len() > keep {
            ring.pop_front();
        }
        let log = Self {
            keep,
            path,
            inner: Mutex::new(Inner { ring, appended: 0 }),
        };
        if let Ok(g) = log.inner.lock() {
            log.compact(&g);
        }
        log
    }

    /// Append an event; persistence failures are logged, never fatal.
    pub(crate) fn record(&self, mut e: Event) {
        e.target = clean(&e.target);
        e.detail = clean(&e.detail);
        let Ok(mut g) = self.inner.lock() else {
            return;
        };
        if let Some(p) = &self.path
            && let Err(err) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
                .and_then(|mut f| f.write_all(line(&e).as_bytes()))
        {
            tracing::warn!(path = %p.display(), %err, "cannot persist admin event");
        }
        g.ring.push_back(e);
        g.appended += 1;
        if g.ring.len() > self.keep {
            g.ring.pop_front();
        }
        // The file grows by appending; rewrite it once it holds twice `keep`.
        if g.appended >= self.keep {
            g.appended = 0;
            self.compact(&g);
        }
    }

    /// The newest `limit` events, newest first.
    pub(crate) fn recent(&self, limit: usize) -> Vec<Event> {
        self.inner
            .lock()
            .map(|g| g.ring.iter().rev().take(limit).cloned().collect())
            .unwrap_or_default()
    }

    fn compact(&self, g: &Inner) {
        let Some(p) = &self.path else {
            return;
        };
        let text: String = g.ring.iter().map(line).collect();
        let tmp = p.with_extension("tmp");
        if let Err(err) = std::fs::write(&tmp, text).and_then(|()| std::fs::rename(&tmp, p)) {
            tracing::warn!(path = %p.display(), %err, "cannot compact admin event log");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(n: u64, detail: &str) -> Event {
        Event {
            ts: n,
            actor: "aa".into(),
            action: "peers.suspend".into(),
            ok: n.is_multiple_of(2),
            target: "bb".into(),
            detail: detail.into(),
        }
    }

    #[test]
    fn keeps_only_the_newest_events_across_restarts() {
        let dir = std::env::temp_dir().join(format!("pqpn-events-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events");
        let log = EventLog::load(Some(path.clone()), 3);
        for n in 1..=7 {
            log.record(ev(n, "line\nbreak\tand tab"));
        }
        let recent = log.recent(10);
        assert_eq!(recent.iter().map(|e| e.ts).collect::<Vec<_>>(), [7, 6, 5]);
        assert_eq!(recent[0].detail, "line break and tab");
        let reopened = EventLog::load(Some(path), 3);
        assert_eq!(reopened.recent(2), recent[..2]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
