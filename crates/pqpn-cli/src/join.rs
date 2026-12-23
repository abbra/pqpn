//! Invites on the gateway: `pqpn invite` mints one-time tokens and the
//! running gateway redeems them, authorizing the joining device.
//!
//! State lives in `join_dir` (the packaged unit makes `/var/lib/pqpn` the
//! writable place; `/etc/pqpn` is read-only to the daemon):
//!
//! - `tokens`: pending invites, `<sha256 hex> <expiry unix> <label>` per line.
//!   Only hashes are stored, so reading the file does not yield a usable token.
//! - `peers`: devices that joined, in `authorized_peers` format. The gateway
//!   merges it with `allow_peers_file`; delete a line and reload to revoke.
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
use pqpn_transport::{CreatedInvite, JoinAuthority, JoinRefusal, PendingInvite};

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
        writeln!(f, "{} {} {} {}", t.hash, t.expiry, t.label, t.minter)?;
    }
    f.sync_all()?;
    fs::rename(tmp, tokens_file(dir))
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

/// Mint a token valid for `ttl_secs`, recording only its hash.
pub fn issue(dir: &Path, ttl_secs: u64, label: &str) -> Result<String, CliError> {
    issue_kind(dir, ttl_secs, label, "")
}

fn issue_kind(dir: &Path, ttl_secs: u64, label: &str, prefix: &str) -> Result<String, CliError> {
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
    });
    write_tokens(dir, &tokens)?;
    Ok(token)
}

/// Gateway-side redemption of invites in a `join_dir`.
#[derive(Debug)]
pub struct JoinStore {
    dir: PathBuf,
    /// The gateway's live allowlist, so a joined device can connect at once.
    live: Option<Arc<RwLock<HashSet<PeerId>>>>,
}

impl JoinStore {
    /// Prepare `dir` (the `peers` file must exist for the reloader).
    pub fn open(dir: &Path, live: Option<Arc<RwLock<HashSet<PeerId>>>>) -> Result<Self, CliError> {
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

    fn consume(&self, token: &str) -> io::Result<Option<String>> {
        let _lock = lock(&self.dir)?;
        let now = now();
        let mut tokens = read_tokens(&self.dir)?;
        let before = tokens.len();
        tokens.retain(|t| t.expiry > now);
        let hash = hash_token(token)?;
        let found = tokens
            .iter()
            .position(|t| t.hash == hash)
            .map(|i| tokens.remove(i).label);
        if found.is_some() || tokens.len() != before {
            write_tokens(&self.dir, &tokens)?;
        }
        Ok(found)
    }
}

impl JoinAuthority for JoinStore {
    fn redeem(&self, token: &str, peer: PeerId) -> Result<(), JoinRefusal> {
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
        let Some(label) = self.consume(token).map_err(unavailable)? else {
            tracing::warn!(%peer, "rejected an invalid, expired or used invite token");
            return Err(JoinRefusal::Rejected);
        };
        // The file is hand-editable, so its last line may lack a newline.
        // (The reloader polls, so a join that races its read can be refused
        // once, for up to a couple of seconds.)
        let mut f = OpenOptions::new()
            .read(true)
            .append(true)
            .open(peers_file(&self.dir))
            .map_err(unavailable)?;
        let len = f.metadata().map_err(unavailable)?.len();
        let mut last = *b"\n";
        if len > 0 {
            f.read_exact_at(&mut last, len - 1).map_err(unavailable)?;
        }
        let sep = if last == *b"\n" { "" } else { "\n" };
        writeln!(f, "{sep}{peer}  # joined {label}").map_err(unavailable)?;
        if let Some(live) = &self.live
            && let Ok(mut set) = live.write()
        {
            set.insert(peer);
        }
        tracing::info!(%peer, %label, "device joined with an invite");
        Ok(())
    }

    fn redeem_browser(&self, token: &str, digest: [u8; 32]) -> Result<(), JoinRefusal> {
        if token.len() != 40 || !token.starts_with("browser-") {
            return Err(JoinRefusal::Rejected);
        }
        let unavailable = |e: io::Error| {
            tracing::error!(error = %e, "browser invite redemption failed");
            JoinRefusal::Unavailable
        };
        if self.consume(token).map_err(unavailable)?.is_none() {
            return Err(JoinRefusal::Rejected);
        }
        let _lock = lock(&self.dir).map_err(unavailable)?;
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
            })
            .collect())
    }

    fn create_invite(
        &self,
        ttl_secs: u64,
        label: &str,
        minter: &str,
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
        let now = now();
        let expiry_unix = now.saturating_add(ttl_secs);
        let mut tokens = read_tokens(&self.dir).map_err(unavailable)?;
        tokens.retain(|t| t.expiry > now);
        tokens.push(Pending {
            hash: hash.clone(),
            expiry: expiry_unix,
            label: clean.clone(),
            minter: clean_label(minter),
        });
        write_tokens(&self.dir, &tokens).map_err(unavailable)?;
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
        tokens.retain(|t| t.hash != hash);
        let removed = tokens.len() != after_prune;
        if removed || after_prune != before {
            write_tokens(&self.dir, &tokens).map_err(unavailable)?;
        }
        Ok(removed)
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
        Invite::new(&server, peer_id, "validation", None, None)?;
        if server
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok())
            == Some(0)
        {
            return Err("gateway port must be nonzero".into());
        }
        let token = issue_kind(&dir, args.ttl.saturating_mul(60), &args.name, "browser-")?;
        println!("pqpn-browser://join?server={server}&token={token}");
        eprintln!(
            "Valid for {} min, single use. Paste the invite into the browser extension Options page.",
            args.ttl
        );
        return Ok(());
    }
    let token = issue(&dir, args.ttl.saturating_mul(60), &args.name)?;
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
        "Valid for {} min, single use. On the device: `pqpn join '<link>'`, or scan the code in the Android app.",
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
        let store = JoinStore::open(&d, Some(Arc::clone(&live))).unwrap();
        let tok = issue(&d, 600, "pixel 8").unwrap();
        assert!(
            !fs::read_to_string(tokens_file(&d)).unwrap().contains(&tok),
            "only the hash is stored"
        );

        assert_eq!(
            store.redeem("wrong", peer("ab")),
            Err(JoinRefusal::Rejected)
        );
        assert!(live.read().unwrap().is_empty());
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
        let store = Arc::new(JoinStore::open(&d, None).unwrap());
        let token = issue_kind(&d, 600, "browser", "browser-").unwrap();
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
        let reopened = JoinStore::open(&d, None).unwrap();
        let digest = reopened.browser_digests().unwrap()[0];
        reopened.revoke_browser_digest(digest).unwrap();
        assert!(reopened.browser_digests().unwrap().is_empty());

        let expired = issue_kind(&d, 0, "expired", "browser-").unwrap();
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
        let store = JoinStore::open(&d, None).unwrap();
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
        let store = JoinStore::open(&d, None).unwrap();
        let tok = issue(&d, u64::MAX, "forever").unwrap();
        store.redeem(&tok, peer("33")).unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn create_list_and_revoke_invites_round_trips() {
        let d = dir("mgmt");
        let store = JoinStore::open(&d, None).unwrap();
        let created = store
            .create_invite(600, "work laptop", &"ab".repeat(32))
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
}
