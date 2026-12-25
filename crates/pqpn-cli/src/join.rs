//! Invites on the gateway: `pqpn invite` mints one-time tokens and the
//! running gateway redeems them, authorizing the joining device.
//!
//! State lives in `join_dir` (the packaged unit makes `/var/lib/pqpn` the
//! writable place; `/etc/pqpn` is read-only to the daemon):
//!
//! - `tokens`: pending invites, `<sha256 hex> <expiry unix> <label>` per line.
//!   Only hashes are stored, so reading the file does not yield a usable token.
//! - `pending`: with `join_approval`, devices that redeemed an invite and wait
//!   for an administrator, `<peer> <unix> <label> <replaces|->` per line.
//! - `history`: append-only record of invite events (minted, redeemed,
//!   pending, approved, denied, revoked, replaced, device-revoked), capped to the newest lines.
//! - `peers`: devices that joined, in `authorized_peers` format. The gateway
//!   merges it with `allow_peers_file`.
//! - `suspended`, `revoked`: devices the gateway refuses, unless `suspended_file`
//!   and `revoked_file` name other files. The gateway writes them.
//!
//! `pqpn invite` and the gateway both rewrite `tokens`, so both hold an
//! exclusive `flock` on the directory while they do.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use pqpn_client::Invite;
use pqpn_crypto::{IdentityKeyPair, PeerId, kdf};
use pqpn_transport::{
    CreatedInvite, JoinAuthority, JoinEvent, JoinOutcome, JoinRefusal, PendingEnrollment,
    PendingInvite,
};

use crate::config::{self, CliError};

const TOKEN_BYTES: usize = 16;

/// Where joined devices are recorded.
pub fn peers_file(dir: &Path) -> PathBuf {
    dir.join("peers")
}

fn tokens_file(dir: &Path) -> PathBuf {
    dir.join("tokens")
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Exclusive lock on `dir`, released on drop.
fn lock(dir: &Path) -> io::Result<File> {
    let f = File::open(dir)?;
    // SAFETY: `flock` on a descriptor we own for the duration of the call.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(f)
}

struct Pending {
    hash: String,
    expiry: u64,
    label: String,
    /// Hex peer ID of the management caller who minted it; `-` when unknown.
    minter: String,
    /// Hex peer ID of the device the redeemer replaces; `-` for none.
    replaces: String,
    /// Seconds of access the device gets once admitted; `-` for unlimited.
    access: String,
}

fn hash_token(token: &str) -> io::Result<String> {
    kdf::sha256(&[b"pqpn-join/v1", token.as_bytes()])
        .map(hex::encode)
        .map_err(io::Error::other)
}

fn read_tokens(dir: &Path) -> io::Result<Vec<Pending>> {
    let text = match fs::read_to_string(tokens_file(dir)) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    Ok(text
        .lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            Some(Pending {
                hash: f.next()?.to_owned(),
                expiry: f.next()?.parse().ok()?,
                label: f.next().unwrap_or("-").to_owned(),
                minter: f.next().unwrap_or("-").to_owned(),
                replaces: f.next().unwrap_or("-").to_owned(),
                access: f.next().unwrap_or("-").to_owned(),
            })
        })
        .collect())
}

/// Replace `tokens` atomically (callers hold the lock).
fn write_tokens(dir: &Path, tokens: &[Pending]) -> io::Result<()> {
    let tmp = dir.join("tokens.tmp");
    let mut f = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(&tmp)?
    };
    for t in tokens {
        writeln!(
            f,
            "{} {} {} {} {} {}",
            t.hash, t.expiry, t.label, t.minter, t.replaces, t.access
        )?;
    }
    f.sync_all()?;
    fs::rename(tmp, tokens_file(dir))
}

fn access_field(secs: Option<u64>) -> String {
    secs.map_or_else(|| "-".to_owned(), |s| s.to_string())
}

fn clean_label(label: &str) -> String {
    let s: String = label
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || "-_.@".contains(c) {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if s.is_empty() { "-".into() } else { s }
}

fn history_file(dir: &Path) -> PathBuf {
    dir.join("history")
}

fn pending_file(dir: &Path) -> PathBuf {
    dir.join("pending")
}

/// Most history lines kept; older ones are dropped when the file doubles it.
const HISTORY_KEEP: usize = 1000;

struct Event<'a> {
    name: &'a str,
    peer: String,
    invite: String,
    label: String,
    actor: String,
    replaces: String,
}

impl<'a> Event<'a> {
    fn new(name: &'a str) -> Self {
        Self {
            name,
            peer: "-".into(),
            invite: "-".into(),
            label: "-".into(),
            actor: "-".into(),
            replaces: "-".into(),
        }
    }

    fn peer(mut self, v: &impl ToString) -> Self {
        self.peer = v.to_string();
        self
    }

    fn invite(mut self, hash: &str) -> Self {
        self.invite = hash.chars().take(16).collect();
        self
    }

    fn label(mut self, v: &str) -> Self {
        self.label = clean_label(v);
        self
    }

    fn actor(mut self, v: &str) -> Self {
        self.actor = clean_label(v);
        self
    }

    fn replaces(mut self, v: &str) -> Self {
        v.clone_into(&mut self.replaces);
        self
    }
}

/// Append `e` to the history (callers hold the lock).
fn record(dir: &Path, e: &Event<'_>) -> io::Result<()> {
    let path = history_file(dir);
    let line = format!(
        "{} {} {} {} {} {} {}\n",
        now(),
        e.name,
        e.peer,
        e.invite,
        e.label,
        e.actor,
        e.replaces
    );
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)?
        .write_all(line.as_bytes())?;
    // shortcut: whole-file rewrite on trim, fine at admin-event rates; move to a log
    // rotation if invites become high-volume.
    if fs::metadata(&path)?.len() > (HISTORY_KEEP * 2 * 120) as u64 {
        let text = fs::read_to_string(&path)?;
        let lines: Vec<&str> = text.lines().collect();
        if lines.len() > HISTORY_KEEP * 2 {
            let keep = lines[lines.len() - HISTORY_KEEP..].join("\n");
            let tmp = dir.join("history.tmp");
            fs::write(&tmp, format!("{keep}\n"))?;
            fs::rename(tmp, path)?;
        }
    }
    Ok(())
}

fn opt(field: &str) -> Option<String> {
    (field != "-").then(|| field.to_owned())
}

struct Waiting {
    peer: String,
    requested: u64,
    label: String,
    replaces: String,
    access: String,
}

fn read_waiting(dir: &Path) -> io::Result<Vec<Waiting>> {
    let text = match fs::read_to_string(pending_file(dir)) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    Ok(text
        .lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            Some(Waiting {
                peer: f.next()?.to_owned(),
                requested: f.next()?.parse().ok()?,
                label: f.next().unwrap_or("-").to_owned(),
                replaces: f.next().unwrap_or("-").to_owned(),
                access: f.next().unwrap_or("-").to_owned(),
            })
        })
        .collect())
}

fn write_waiting(dir: &Path, waiting: &[Waiting]) -> io::Result<()> {
    let tmp = dir.join("pending.tmp");
    let mut f = File::create(&tmp)?;
    for w in waiting {
        writeln!(
            f,
            "{} {} {} {} {}",
            w.peer, w.requested, w.label, w.replaces, w.access
        )?;
    }
    f.sync_all()?;
    fs::rename(tmp, pending_file(dir))
}

/// Whether the `peers` file has a device line for `peer`.
fn has_joined(dir: &Path, peer: &str) -> io::Result<bool> {
    let text = match fs::read_to_string(peers_file(dir)) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    Ok(text
        .lines()
        .any(|l| l.split_whitespace().next() == Some(peer)))
}

/// Mint a token valid for `ttl_secs`, recording only its hash.
#[cfg(test)]
pub fn issue(dir: &Path, ttl_secs: u64, label: &str) -> Result<String, CliError> {
    issue_kind(dir, ttl_secs, label, "", None)
}

/// Like [`issue`], but the joining device's access ends `access_secs` after it is admitted.
pub fn issue_access(
    dir: &Path,
    ttl_secs: u64,
    label: &str,
    access_secs: Option<u64>,
) -> Result<String, CliError> {
    issue_kind(dir, ttl_secs, label, "", access_secs)
}

fn issue_kind(
    dir: &Path,
    ttl_secs: u64,
    label: &str,
    prefix: &str,
    access_secs: Option<u64>,
) -> Result<String, CliError> {
    fs::create_dir_all(dir)?;
    let mut raw = [0u8; TOKEN_BYTES];
    kdf::fill_random(&mut raw)?;
    let token = format!("{prefix}{}", hex::encode(raw));
    let _lock = lock(dir)?;
    let now = now();
    let mut tokens = read_tokens(dir)?;
    tokens.retain(|t| t.expiry > now);
    tokens.push(Pending {
        hash: hash_token(&token)?,
        expiry: now.saturating_add(ttl_secs),
        label: clean_label(label),
        minter: "-".into(),
        replaces: "-".into(),
        access: access_field(access_secs),
    });
    write_tokens(dir, &tokens)?;
    record(dir, &Event::new("minted").label(label))?;
    Ok(token)
}

/// Gateway-side redemption of invites in a `join_dir`.
#[derive(Debug)]
pub struct JoinStore {
    dir: PathBuf,
    /// The gateway's live allowlist, so a joined device can connect at once.
    live: Option<Arc<RwLock<HashSet<PeerId>>>>,
    /// Hold redeemed invites for an administrator's approval.
    approval: bool,
}

impl JoinStore {
    /// Prepare `dir` (the `peers` file must exist for the reloader).
    pub fn open(
        dir: &Path,
        live: Option<Arc<RwLock<HashSet<PeerId>>>>,
        approval: bool,
    ) -> Result<Self, CliError> {
        fs::create_dir_all(dir)
            .map_err(|e| format!("cannot use join_dir {}: {e}", dir.display()))?;
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(peers_file(dir))
            .map_err(|e| format!("cannot use join_dir {}: {e}", dir.display()))?;
        Ok(Self {
            dir: dir.to_owned(),
            live,
            approval,
        })
    }

    fn read_browser_digests(&self) -> Result<Vec<[u8; 32]>, JoinRefusal> {
        let path = self.dir.join("browser-tokens");
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Err(JoinRefusal::Unavailable),
        };
        text.lines()
            .map(|line| {
                let bytes = hex::decode(line).map_err(|_| JoinRefusal::Unavailable)?;
                bytes.try_into().map_err(|_| JoinRefusal::Unavailable)
            })
            .collect()
    }

    /// Spend `token` (callers hold the lock).
    fn consume(&self, token: &str) -> io::Result<Option<Pending>> {
        let now = now();
        let mut tokens = read_tokens(&self.dir)?;
        let before = tokens.len();
        tokens.retain(|t| t.expiry > now);
        let hash = hash_token(token)?;
        let found = tokens
            .iter()
            .position(|t| t.hash == hash)
            .map(|i| tokens.remove(i));
        if found.is_some() || tokens.len() != before {
            write_tokens(&self.dir, &tokens)?;
        }
        Ok(found)
    }

    /// Authorize `peer`, retiring `replaces` when given (callers hold the lock).
    /// Returns the retired identity.
    fn admit(
        &self,
        peer: PeerId,
        label: &str,
        replaces: &str,
        access: &str,
    ) -> io::Result<Option<PeerId>> {
        let path = peers_file(&self.dir);
        let old: Option<PeerId> = opt(replaces).and_then(|r| r.parse().ok());
        let mut retired = None;
        if let Some(old) = old {
            let text = fs::read_to_string(&path)?;
            let old_hex = old.to_string();
            let mut found = false;
            let mut out = String::new();
            for line in text.lines() {
                if !found && line.split_whitespace().next() == Some(old_hex.as_str()) {
                    found = true;
                    // The new device inherits the old entry: label, principal, options.
                    out.push_str(&line.replacen(&old_hex, &peer.to_string(), 1));
                } else {
                    out.push_str(line);
                }
                out.push('\n');
            }
            if found {
                let tmp = self.dir.join("peers.tmp");
                fs::write(&tmp, out)?;
                fs::rename(tmp, &path)?;
                retired = Some(old);
            }
        }
        if retired.is_none() {
            // The file is hand-editable, so its last line may lack a newline.
            // (The reloader polls, so a join that races its read can be refused
            // once, for up to a couple of seconds.)
            let mut f = OpenOptions::new().read(true).append(true).open(&path)?;
            let len = f.metadata()?.len();
            let mut last = *b"\n";
            if len > 0 {
                f.read_exact_at(&mut last, len - 1)?;
            }
            let sep = if last == *b"\n" { "" } else { "\n" };
            // `expires=` must precede the comment: attributes after `#` are ignored.
            let expires = opt(access)
                .and_then(|a| a.parse::<u64>().ok())
                .map_or_else(String::new, |a| {
                    format!(" expires={}", now().saturating_add(a))
                });
            writeln!(f, "{sep}{peer}{expires}  # joined {label}")?;
        }
        if let Some(live) = &self.live
            && let Ok(mut set) = live.write()
        {
            if let Some(old) = retired {
                set.remove(&old);
            }
            set.insert(peer);
        }
        Ok(retired)
    }

    /// See [`JoinAuthority::forget_device`].
    fn forget(&self, peer: &str, actor: &str) -> io::Result<usize> {
        let _lock = lock(&self.dir)?;
        // First what could still let someone in. An invite for a replacement goes
        // too: without the old entry it would drop that entry's limits.
        let mut tokens = read_tokens(&self.dir)?;
        let before = tokens.len();
        tokens.retain(|t| t.minter != peer && t.replaces != peer);
        let cancelled = before - tokens.len();
        if cancelled > 0 {
            write_tokens(&self.dir, &tokens)?;
        }
        let mut waiting = read_waiting(&self.dir)?;
        let before = waiting.len();
        waiting.retain(|w| w.peer != peer && w.replaces != peer);
        if waiting.len() != before {
            write_waiting(&self.dir, &waiting)?;
        }
        let path = peers_file(&self.dir);
        let text = fs::read_to_string(&path)?;
        let kept: Vec<&str> = text
            .lines()
            .filter(|l| l.split_whitespace().next() != Some(peer))
            .collect();
        if kept.len() != text.lines().count() {
            let tmp = self.dir.join("peers.tmp");
            let mut f = File::create(&tmp)?;
            for line in kept {
                writeln!(f, "{line}")?;
            }
            f.sync_all()?;
            fs::rename(tmp, &path)?;
        }
        record(
            &self.dir,
            &Event::new("device-revoked").peer(&peer).actor(actor),
        )?;
        Ok(cancelled)
    }
}

impl JoinAuthority for JoinStore {
    fn redeem(&self, token: &str, peer: PeerId) -> Result<JoinOutcome, JoinRefusal> {
        let unavailable = |e: io::Error| {
            tracing::error!(error = %e, dir = %self.dir.display(), "invite redemption failed");
            JoinRefusal::Unavailable
        };
        if token.len() > 128 || token.starts_with("browser-") {
            return Err(JoinRefusal::Rejected);
        }
        // The token is spent before the peer is recorded: a failure in
        // between costs the invitee a new invite, never lets a token be
        // used twice.
        let _lock = lock(&self.dir).map_err(unavailable)?;
        let Some(invite) = self.consume(token).map_err(unavailable)? else {
            tracing::warn!(%peer, "rejected an invalid, expired or used invite token");
            return Err(JoinRefusal::Rejected);
        };
        let event = |name| {
            Event::new(name)
                .peer(&peer)
                .invite(&invite.hash)
                .label(&invite.label)
                .replaces(&invite.replaces)
        };
        if self.approval {
            let mut waiting = read_waiting(&self.dir).map_err(unavailable)?;
            waiting.retain(|w| w.peer != peer.to_string());
            waiting.push(Waiting {
                peer: peer.to_string(),
                requested: now(),
                label: invite.label.clone(),
                replaces: invite.replaces.clone(),
                access: invite.access.clone(),
            });
            write_waiting(&self.dir, &waiting).map_err(unavailable)?;
            record(&self.dir, &event("pending")).map_err(unavailable)?;
            tracing::info!(%peer, label = %invite.label, "device waits for approval");
            return Ok(JoinOutcome::Pending);
        }
        let retired = self
            .admit(peer, &invite.label, &invite.replaces, &invite.access)
            .map_err(unavailable)?;
        record(&self.dir, &event("redeemed")).map_err(unavailable)?;
        if let Some(old) = retired {
            record(&self.dir, &event("replaced").replaces(&old.to_string()))
                .map_err(unavailable)?;
        }
        tracing::info!(%peer, label = %invite.label, "device joined with an invite");
        Ok(JoinOutcome::Admitted { retired })
    }

    fn redeem_browser(&self, token: &str, digest: [u8; 32]) -> Result<(), JoinRefusal> {
        if token.len() != 40 || !token.starts_with("browser-") {
            return Err(JoinRefusal::Rejected);
        }
        let unavailable = |e: io::Error| {
            tracing::error!(error = %e, "browser invite redemption failed");
            JoinRefusal::Unavailable
        };
        let _lock = lock(&self.dir).map_err(unavailable)?;
        let Some(invite) = self.consume(token).map_err(unavailable)? else {
            return Err(JoinRefusal::Rejected);
        };
        record(
            &self.dir,
            &Event::new("redeemed")
                .invite(&invite.hash)
                .label(&invite.label),
        )
        .map_err(unavailable)?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("browser-tokens"))
            .map_err(unavailable)?;
        writeln!(f, "{}", hex::encode(digest)).map_err(unavailable)?;
        f.sync_all().map_err(unavailable)?;
        Ok(())
    }

    fn browser_digests(&self) -> Result<Vec<[u8; 32]>, JoinRefusal> {
        let _lock = lock(&self.dir).map_err(|_| JoinRefusal::Unavailable)?;
        self.read_browser_digests()
    }

    fn revoke_browser_digest(&self, digest: [u8; 32]) -> Result<(), JoinRefusal> {
        let _lock = lock(&self.dir).map_err(|_| JoinRefusal::Unavailable)?;
        let mut digests = self.read_browser_digests()?;
        digests.retain(|d| *d != digest);
        let tmp = self.dir.join("browser-tokens.tmp");
        let mut f = File::create(&tmp).map_err(|_| JoinRefusal::Unavailable)?;
        for digest in digests {
            writeln!(f, "{}", hex::encode(digest)).map_err(|_| JoinRefusal::Unavailable)?;
        }
        f.sync_all().map_err(|_| JoinRefusal::Unavailable)?;
        fs::rename(tmp, self.dir.join("browser-tokens")).map_err(|_| JoinRefusal::Unavailable)
    }

    fn list_invites(&self) -> Result<Vec<PendingInvite>, JoinRefusal> {
        let unavailable = |e: io::Error| {
            tracing::error!(error = %e, dir = %self.dir.display(), "invite list failed");
            JoinRefusal::Unavailable
        };
        let _lock = lock(&self.dir).map_err(unavailable)?;
        let now = now();
        let mut tokens = read_tokens(&self.dir).map_err(unavailable)?;
        let before = tokens.len();
        tokens.retain(|t| t.expiry > now);
        if tokens.len() != before {
            write_tokens(&self.dir, &tokens).map_err(unavailable)?;
        }
        Ok(tokens
            .into_iter()
            .map(|t| PendingInvite {
                hash: t.hash,
                expiry_unix: t.expiry,
                label: t.label,
                minter: Some(t.minter).filter(|m| m != "-"),
                replaces: opt(&t.replaces),
                access_secs: opt(&t.access).and_then(|a| a.parse().ok()),
            })
            .collect())
    }

    fn create_invite(
        &self,
        ttl_secs: u64,
        label: &str,
        minter: &str,
        replaces: Option<PeerId>,
        access_secs: Option<u64>,
    ) -> Result<CreatedInvite, JoinRefusal> {
        let unavailable = |e: io::Error| {
            tracing::error!(error = %e, dir = %self.dir.display(), "invite create failed");
            JoinRefusal::Unavailable
        };
        let mut raw = [0u8; TOKEN_BYTES];
        kdf::fill_random(&mut raw).map_err(|_| JoinRefusal::Unavailable)?;
        let token = hex::encode(raw);
        let hash = hash_token(&token).map_err(unavailable)?;
        let clean = clean_label(label);
        let _lock = lock(&self.dir).map_err(unavailable)?;
        let replaces = match replaces {
            Some(old) => {
                if !has_joined(&self.dir, &old.to_string()).map_err(unavailable)? {
                    return Err(JoinRefusal::Rejected);
                }
                old.to_string()
            }
            None => "-".to_owned(),
        };
        let now = now();
        let expiry_unix = now.saturating_add(ttl_secs);
        let mut tokens = read_tokens(&self.dir).map_err(unavailable)?;
        tokens.retain(|t| t.expiry > now);
        tokens.push(Pending {
            hash: hash.clone(),
            expiry: expiry_unix,
            label: clean.clone(),
            minter: clean_label(minter),
            replaces: replaces.clone(),
            access: access_field(access_secs),
        });
        write_tokens(&self.dir, &tokens).map_err(unavailable)?;
        record(
            &self.dir,
            &Event::new("minted")
                .invite(&hash)
                .label(&clean)
                .actor(minter)
                .replaces(&replaces),
        )
        .map_err(unavailable)?;
        Ok(CreatedInvite {
            token,
            hash,
            expiry_unix,
            label: clean,
        })
    }

    fn revoke_invite(&self, hash: &str) -> Result<bool, JoinRefusal> {
        let unavailable = |e: io::Error| {
            tracing::error!(error = %e, dir = %self.dir.display(), "invite revoke failed");
            JoinRefusal::Unavailable
        };
        let _lock = lock(&self.dir).map_err(unavailable)?;
        let now = now();
        let mut tokens = read_tokens(&self.dir).map_err(unavailable)?;
        let before = tokens.len();
        tokens.retain(|t| t.expiry > now);
        let after_prune = tokens.len();
        let label = tokens
            .iter()
            .find(|t| t.hash == hash)
            .map(|t| t.label.clone());
        tokens.retain(|t| t.hash != hash);
        let removed = tokens.len() != after_prune;
        if removed || after_prune != before {
            write_tokens(&self.dir, &tokens).map_err(unavailable)?;
        }
        if let Some(label) = label {
            record(&self.dir, &Event::new("revoked").invite(hash).label(&label))
                .map_err(unavailable)?;
        }
        Ok(removed)
    }

    fn history(&self, limit: usize) -> Result<Vec<JoinEvent>, JoinRefusal> {
        let unavailable = |e: io::Error| {
            tracing::error!(error = %e, dir = %self.dir.display(), "invite history failed");
            JoinRefusal::Unavailable
        };
        let _lock = lock(&self.dir).map_err(unavailable)?;
        let text = match fs::read_to_string(history_file(&self.dir)) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(unavailable(e)),
        };
        let mut events: Vec<JoinEvent> = text
            .lines()
            .filter_map(|line| {
                let mut f = line.split_whitespace();
                Some(JoinEvent {
                    unix: f.next()?.parse().ok()?,
                    event: f.next()?.to_owned(),
                    peer: opt(f.next()?),
                    invite: opt(f.next()?),
                    label: f.next()?.to_owned(),
                    actor: opt(f.next()?),
                    replaces: opt(f.next()?),
                })
            })
            .collect();
        let skip = events.len().saturating_sub(limit);
        events.drain(..skip);
        Ok(events)
    }

    fn pending_enrollments(&self) -> Result<Vec<PendingEnrollment>, JoinRefusal> {
        let unavailable = |e: io::Error| {
            tracing::error!(error = %e, dir = %self.dir.display(), "enrollment list failed");
            JoinRefusal::Unavailable
        };
        let _lock = lock(&self.dir).map_err(unavailable)?;
        Ok(read_waiting(&self.dir)
            .map_err(unavailable)?
            .into_iter()
            .map(|w| PendingEnrollment {
                peer: w.peer,
                requested_unix: w.requested,
                label: w.label,
                replaces: opt(&w.replaces),
            })
            .collect())
    }

    fn approve_enrollment(
        &self,
        peer: PeerId,
        actor: &str,
    ) -> Result<Option<JoinOutcome>, JoinRefusal> {
        let unavailable = |e: io::Error| {
            tracing::error!(error = %e, dir = %self.dir.display(), "enrollment approval failed");
            JoinRefusal::Unavailable
        };
        let _lock = lock(&self.dir).map_err(unavailable)?;
        let mut waiting = read_waiting(&self.dir).map_err(unavailable)?;
        let Some(i) = waiting.iter().position(|w| w.peer == peer.to_string()) else {
            return Ok(None);
        };
        let w = waiting.remove(i);
        let retired = self
            .admit(peer, &w.label, &w.replaces, &w.access)
            .map_err(unavailable)?;
        write_waiting(&self.dir, &waiting).map_err(unavailable)?;
        let event = |name| {
            Event::new(name)
                .peer(&peer)
                .label(&w.label)
                .actor(actor)
                .replaces(&w.replaces)
        };
        record(&self.dir, &event("approved")).map_err(unavailable)?;
        if let Some(old) = retired {
            record(&self.dir, &event("replaced").replaces(&old.to_string()))
                .map_err(unavailable)?;
        }
        Ok(Some(JoinOutcome::Admitted { retired }))
    }

    fn deny_enrollment(&self, peer: PeerId, actor: &str) -> Result<bool, JoinRefusal> {
        let unavailable = |e: io::Error| {
            tracing::error!(error = %e, dir = %self.dir.display(), "enrollment denial failed");
            JoinRefusal::Unavailable
        };
        let _lock = lock(&self.dir).map_err(unavailable)?;
        let mut waiting = read_waiting(&self.dir).map_err(unavailable)?;
        let Some(i) = waiting.iter().position(|w| w.peer == peer.to_string()) else {
            return Ok(false);
        };
        let w = waiting.remove(i);
        write_waiting(&self.dir, &waiting).map_err(unavailable)?;
        record(
            &self.dir,
            &Event::new("denied")
                .peer(&peer)
                .label(&w.label)
                .actor(actor)
                .replaces(&w.replaces),
        )
        .map_err(unavailable)?;
        Ok(true)
    }

    fn forget_device(&self, peer: PeerId, actor: &str) -> Result<usize, JoinRefusal> {
        self.forget(&peer.to_string(), actor).map_err(|e| {
            tracing::error!(error = %e, dir = %self.dir.display(), "cannot forget a revoked device");
            JoinRefusal::Unavailable
        })
    }
}

/// Arguments of `pqpn invite`.
#[derive(Debug, clap::Args)]
pub struct InviteArgs {
    /// Server config (needs `join_dir`).
    #[arg(short, long)]
    config: Option<PathBuf>,
    /// Public `host:port` clients use (default: `listen` from the config).
    #[arg(long)]
    server: Option<String>,
    /// TLS server name if different from the host.
    #[arg(long)]
    sni: Option<String>,
    /// PEM certificate/CA that verifies the gateway, embedded in the invite.
    /// Required for a self-signed certificate (e.g. `cert.pem` from `init server`).
    #[arg(long)]
    ca_cert: Option<PathBuf>,
    /// Pin the CA certificate by its 32-byte SHA-256 digest (`ca_sha256`)
    /// instead of embedding the full PEM (keeps QR codes small for ML-DSA CAs;
    /// automatic when the CA PEM exceeds 1 KiB).
    #[arg(long)]
    ca_pin: bool,
    /// Label recorded next to the device when it joins.
    #[arg(long, default_value = "device")]
    name: String,
    /// Minutes the invite stays valid.
    #[arg(long, default_value_t = 60)]
    ttl: u64,
    /// Create an invite for the browser extension.
    #[arg(long)]
    browser: bool,
    /// End the device's access this long after it joins (e.g. `7d`, `12h`): for
    /// contractors. Not for `--browser`.
    #[arg(long, value_name = "DURATION", conflicts_with = "browser")]
    access_for: Option<String>,
}

/// Mint and print a browser-extension invite.
fn browser_invite(
    args: &InviteArgs,
    dir: &Path,
    server: &str,
    peer_id: PeerId,
) -> Result<(), CliError> {
    if args.sni.is_some() || args.ca_cert.is_some() || args.ca_pin {
        return Err(
            "browser invites require browser-trusted TLS and do not support --sni or --ca-cert"
                .into(),
        );
    }
    if args.ttl == 0 {
        return Err("invite TTL must be positive".into());
    }
    // Validate the address before minting the one-time credential.
    Invite::new(server, peer_id, "validation", None, None)?;
    if server
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        == Some(0)
    {
        return Err("gateway port must be nonzero".into());
    }
    let token = issue_kind(
        dir,
        args.ttl.saturating_mul(60),
        &args.name,
        "browser-",
        None,
    )?;
    println!("pqpn-browser://join?server={server}&token={token}");
    eprintln!(
        "Valid for {} min, single use. Paste the invite into the browser extension Options page.",
        args.ttl
    );
    Ok(())
}

/// `pqpn invite`.
pub fn invite(args: &InviteArgs) -> Result<(), CliError> {
    let cfg_path = match &args.config {
        Some(c) => c.clone(),
        None => config::first_existing(&config::server_config_candidates())
            .ok_or("no server config found; pass --config <server.toml>")?,
    };
    let cfg: config::ServerFile = config::load(&cfg_path)?;
    let dir = cfg.join_dir.ok_or_else(|| {
        format!(
            "{} has no `join_dir`; set it to enable invites",
            cfg_path.display()
        )
    })?;
    let identity = cfg
        .identity
        .ok_or_else(|| format!("{} has no `identity`", cfg_path.display()))?;
    let peer_id = IdentityKeyPair::from_key_bytes(
        &fs::read(&identity).map_err(|e| format!("cannot read {}: {e}", identity.display()))?,
    )?
    .peer_id();
    let server = match (&args.server, &cfg.listen) {
        (Some(s), _) => s.clone(),
        (None, Some(l))
            if !config::host_of(l)
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_unspecified()) =>
        {
            l.clone()
        }
        _ => {
            return Err(
                "pass --server <public host:port>; `listen` is not a reachable address".into(),
            );
        }
    };
    let ca = args
        .ca_cert
        .as_ref()
        .map(|p| fs::read(p).map_err(|e| format!("cannot read {}: {e}", p.display())))
        .transpose()?;
    if args.browser {
        return browser_invite(args, &dir, &server, peer_id);
    }
    let access = args
        .access_for
        .as_deref()
        .map(|a| crate::share::parse_duration(a).map(|d| d.as_secs()))
        .transpose()?;
    let token = issue_access(&dir, args.ttl.saturating_mul(60), &args.name, access)?;
    let invite = match ca {
        Some(pem) if args.ca_pin || pem.len() > 1024 => {
            let hash =
                Invite::ca_der_sha256(&pem).ok_or("cannot parse certificate from --ca-cert")?;
            Invite::with_ca_sha256(&server, peer_id, &token, args.sni.as_deref(), hash)?
        }
        other => Invite::new(&server, peer_id, &token, args.sni.as_deref(), other)?,
    };
    let uri = invite.to_string();

    println!("{uri}");
    if let Ok(mut qr) = Command::new("qrencode")
        .args(["-t", "ansiutf8"])
        .stdin(Stdio::piped())
        .spawn()
    {
        if let Some(mut stdin) = qr.stdin.take() {
            let _ = stdin.write_all(uri.as_bytes());
        }
        let _ = qr.wait();
    }
    eprintln!(
        "Valid for {} min, single use. On the device: run `pqpn join` and paste the link, or scan the code in the Android app.",
        args.ttl
    );
    if args.ca_cert.is_none() {
        eprintln!(
            "note: no --ca-cert, so the device must trust the gateway's TLS certificate \
             through its system roots (a self-signed certificate needs `--ca-cert cert.pem`)."
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(b: &str) -> PeerId {
        b.repeat(32).parse().unwrap()
    }

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pqpn-join-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn a_token_admits_exactly_one_peer_and_only_before_it_expires() {
        let d = dir("once");
        let live = Arc::new(RwLock::new(HashSet::new()));
        let store = JoinStore::open(&d, Some(Arc::clone(&live)), false).unwrap();
        let tok = issue(&d, 600, "pixel 8").unwrap();
        assert!(
            !fs::read_to_string(tokens_file(&d)).unwrap().contains(&tok),
            "only the hash is stored"
        );

        assert_eq!(
            store.redeem("wrong", peer("ab")),
            Err(JoinRefusal::Rejected)
        );
        assert_eq!(live.read().unwrap().len(), 0);
        store.redeem(&tok, peer("ab")).unwrap();
        assert!(live.read().unwrap().contains(&peer("ab")));
        assert_eq!(store.redeem(&tok, peer("cd")), Err(JoinRefusal::Rejected));
        assert_eq!(live.read().unwrap().len(), 1);
        // Recorded in the format the gateway's reloader reads, with the label.
        let entries = config::read_peers_file_entries(&peers_file(&d)).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].peer_id, peer("ab"));
        assert!(
            fs::read_to_string(peers_file(&d))
                .unwrap()
                .contains("joined pixel_8")
        );

        let stale = issue(&d, 0, "late").unwrap();
        assert_eq!(store.redeem(&stale, peer("ef")), Err(JoinRefusal::Rejected));
        assert!(
            read_tokens(&d).unwrap().is_empty(),
            "expired tokens are pruned"
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn browser_invite_is_single_use_under_race_and_isolated_from_devices() {
        let d = dir("browser-race");
        let store = Arc::new(JoinStore::open(&d, None, false).unwrap());
        let token = issue_kind(&d, 600, "browser", "browser-", None).unwrap();
        assert_eq!(store.redeem(&token, peer("aa")), Err(JoinRefusal::Rejected));
        let device = issue(&d, 600, "device").unwrap();
        assert_eq!(
            store.redeem_browser(&device, [7; 32]),
            Err(JoinRefusal::Rejected)
        );

        let barrier = Arc::new(std::sync::Barrier::new(8));
        let threads: Vec<_> = (0..8)
            .map(|i| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                let token = token.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    store.redeem_browser(&token, [i; 32])
                })
            })
            .collect();
        let outcomes: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        assert_eq!(outcomes.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(store.browser_digests().unwrap().len(), 1);
        let reopened = JoinStore::open(&d, None, false).unwrap();
        let digest = reopened.browser_digests().unwrap()[0];
        reopened.revoke_browser_digest(digest).unwrap();
        assert_eq!(reopened.browser_digests().unwrap().len(), 0);

        let expired = issue_kind(&d, 0, "expired", "browser-", None).unwrap();
        assert_eq!(
            store.redeem_browser(&expired, [0; 32]),
            Err(JoinRefusal::Rejected)
        );
        store.redeem(&device, peer("bb")).unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_joined_peer_gets_its_own_line_even_after_a_hand_edit() {
        let d = dir("newline");
        let store = JoinStore::open(&d, None, false).unwrap();
        let first = format!("{}  # added by hand", peer("11"));
        fs::write(peers_file(&d), first).unwrap(); // no trailing newline
        store
            .redeem(&issue(&d, 600, "a").unwrap(), peer("22"))
            .unwrap();
        let entries = config::read_peers_file_entries(&peers_file(&d)).unwrap();
        assert_eq!(entries.len(), 2);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn an_enormous_ttl_does_not_wrap_into_an_expired_token() {
        let d = dir("ttl");
        let store = JoinStore::open(&d, None, false).unwrap();
        let tok = issue(&d, u64::MAX, "forever").unwrap();
        store.redeem(&tok, peer("33")).unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn create_list_and_revoke_invites_round_trips() {
        let d = dir("mgmt");
        let store = JoinStore::open(&d, None, false).unwrap();
        let created = store
            .create_invite(600, "work laptop", &"ab".repeat(32), None, None)
            .unwrap();
        assert_eq!(created.label, "work_laptop");
        assert_eq!(created.hash.len(), 64);

        let listed = store.list_invites().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].hash, created.hash);
        assert_eq!(listed[0].label, "work_laptop");
        assert_eq!(listed[0].minter.as_deref(), Some("ab".repeat(32).as_str()));
        // A locally issued invite has no minter.
        issue(&d, 600, "local").unwrap();
        let local = store.list_invites().unwrap();
        assert_eq!(local.iter().filter(|i| i.minter.is_none()).count(), 1);

        assert!(store.revoke_invite(&created.hash).unwrap());
        assert!(!store.revoke_invite(&created.hash).unwrap());
        assert_eq!(store.list_invites().unwrap().len(), 1);
        let _ = fs::remove_dir_all(&d);
    }

    fn minted(store: &JoinStore, replaces: Option<PeerId>) -> Result<String, JoinRefusal> {
        let c = store.create_invite(600, "phone", &"ab".repeat(32), replaces, None)?;
        Ok(c.token)
    }

    #[test]
    fn replacing_a_device_hands_over_its_entry_and_retires_the_old_identity() {
        let d = dir("replace");
        let live = Arc::new(RwLock::new(HashSet::new()));
        let store = JoinStore::open(&d, Some(Arc::clone(&live)), false).unwrap();
        // A device that did not join through an invite cannot be replaced.
        assert_eq!(minted(&store, Some(peer("11"))), Err(JoinRefusal::Rejected));
        let t = minted(&store, None).unwrap();
        store.redeem(&t, peer("11")).unwrap();
        fs::write(
            peers_file(&d),
            format!(
                "{}  principal=alice # alice phone\n{}\n",
                peer("11"),
                peer("22")
            ),
        )
        .unwrap();

        let t = minted(&store, Some(peer("11"))).unwrap();
        let outcome = store.redeem(&t, peer("33")).unwrap();
        assert_eq!(
            outcome,
            JoinOutcome::Admitted {
                retired: Some(peer("11"))
            }
        );
        let peers = fs::read_to_string(peers_file(&d)).unwrap();
        assert!(!peers.contains(&peer("11").to_string()), "{peers}");
        assert!(peers.contains(&format!("{}  principal=alice # alice phone", peer("33"))));
        assert!(peers.contains(&peer("22").to_string()), "others untouched");
        let live = live.read().unwrap();
        assert!(live.contains(&peer("33")) && !live.contains(&peer("11")));

        let events: Vec<_> = store
            .history(50)
            .unwrap()
            .into_iter()
            .map(|e| e.event)
            .collect();
        assert_eq!(
            events,
            ["minted", "redeemed", "minted", "redeemed", "replaced"]
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_revoked_device_leaves_nothing_behind_that_lets_someone_in() {
        let d = dir("forget");
        let store = JoinStore::open(&d, None, true).unwrap();
        let (gone, other) = (peer("11"), peer("22"));
        let join = |p| {
            let t = minted(&store, None).unwrap();
            store.redeem(&t, p).unwrap();
            store.approve_enrollment(p, "admin").unwrap();
        };
        join(gone);
        join(other);
        let mint = |by: PeerId, replaces| {
            store
                .create_invite(600, "x", &by.to_string(), replaces, None)
                .unwrap()
                .token
        };
        mint(gone, None);
        mint(other, Some(gone));
        let waiting = mint(other, Some(gone));
        store.redeem(&waiting, peer("33")).unwrap();
        let kept = mint(other, None);

        assert_eq!(store.forget_device(gone, "admin").unwrap(), 2);
        let peers = fs::read_to_string(peers_file(&d)).unwrap();
        assert!(!peers.contains(&gone.to_string()) && peers.contains(&other.to_string()));
        assert_eq!(store.list_invites().unwrap().len(), 1);
        assert!(store.pending_enrollments().unwrap().is_empty());
        assert!(store.redeem(&kept, peer("44")).is_ok());
        assert_eq!(store.forget_device(gone, "admin").unwrap(), 0);
        let history = store.history(50).unwrap();
        assert!(history.iter().any(|e| e.event == "device-revoked"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn an_invite_can_limit_how_long_the_joined_device_has_access() {
        let d = dir("access");
        let store = JoinStore::open(&d, None, true).unwrap();
        let d2 = dir("access2");
        let direct = JoinStore::open(&d2, None, false).unwrap();
        let before = now();
        let t = store
            .create_invite(600, "contractor", &"ab".repeat(32), None, Some(3600))
            .unwrap()
            .token;
        assert_eq!(store.list_invites().unwrap()[0].access_secs, Some(3600));
        let open = direct
            .create_invite(600, "forever", &"ab".repeat(32), None, None)
            .unwrap()
            .token;
        // Immediate admission: the deadline is in the gateway's authorized-peers format.
        direct.redeem(&open, peer("66")).unwrap();
        let e = config::read_peers_file_entries(&peers_file(&d2)).unwrap();
        assert_eq!(e[0].policy.expires_at, None);
        // With approval the lifetime starts when the administrator approves.
        store.redeem(&t, peer("77")).unwrap();
        store
            .approve_enrollment(peer("77"), &"ab".repeat(32))
            .unwrap();
        let e = config::read_peers_file_entries(&peers_file(&d)).unwrap();
        let at = e[0].policy.expires_at.expect("deadline recorded");
        assert!((before + 3600..=now() + 3600).contains(&at), "{at}");
    }

    #[test]
    fn a_replacement_device_keeps_the_old_devices_deadline() {
        let d = dir("repl-access");
        let store = JoinStore::open(&d, None, false).unwrap();
        let t = store
            .create_invite(600, "contractor", &"ab".repeat(32), None, Some(3600))
            .unwrap()
            .token;
        store.redeem(&t, peer("11")).unwrap();
        let old = config::read_peers_file_entries(&peers_file(&d)).unwrap()[0]
            .policy
            .expires_at;
        // A longer limit on the replacement invite must not extend the deadline.
        let r = store
            .create_invite(
                600,
                "new laptop",
                &"ab".repeat(32),
                Some(peer("11")),
                Some(86_400),
            )
            .unwrap()
            .token;
        store.redeem(&r, peer("22")).unwrap();
        let e = config::read_peers_file_entries(&peers_file(&d)).unwrap();
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].peer_id, peer("22"));
        assert_eq!(e[0].policy.expires_at, old);
    }

    #[test]
    fn approval_holds_the_device_until_an_administrator_decides() {
        let d = dir("approve");
        let live = Arc::new(RwLock::new(HashSet::new()));
        let store = JoinStore::open(&d, Some(Arc::clone(&live)), true).unwrap();
        let t = minted(&store, None).unwrap();
        assert_eq!(store.redeem(&t, peer("44")).unwrap(), JoinOutcome::Pending);
        assert_eq!(
            store.redeem(&t, peer("44")),
            Err(JoinRefusal::Rejected),
            "the invite is spent"
        );
        assert!(!live.read().unwrap().contains(&peer("44")));
        assert!(
            !fs::read_to_string(peers_file(&d))
                .unwrap()
                .contains(&peer("44").to_string())
        );
        assert_eq!(store.pending_enrollments().unwrap().len(), 1);

        let admin = "ab".repeat(32);
        assert_eq!(store.approve_enrollment(peer("55"), &admin).unwrap(), None);
        assert_eq!(
            store.approve_enrollment(peer("44"), &admin).unwrap(),
            Some(JoinOutcome::Admitted { retired: None })
        );
        assert!(live.read().unwrap().contains(&peer("44")));
        assert_eq!(store.pending_enrollments().unwrap().len(), 0);

        let t = minted(&store, None).unwrap();
        store.redeem(&t, peer("66")).unwrap();
        assert!(store.deny_enrollment(peer("66"), &admin).unwrap());
        assert!(!store.deny_enrollment(peer("66"), &admin).unwrap());
        assert!(!live.read().unwrap().contains(&peer("66")));
        let history = store.history(2).unwrap();
        assert_eq!(history.len(), 2, "limit keeps the newest");
        assert_eq!(history[1].event, "denied");
        assert_eq!(history[1].actor.as_deref(), Some(admin.as_str()));
        let _ = fs::remove_dir_all(&d);
    }
}
