//! Standalone peer-to-peer file drop broker (`pqpn send` / `pqpn receive`) for [`crate::Gateway`].
//!
//! Receiving devices open a persistent outbound control stream targeting
//! [`FILE_DROP_HOST_TARGET`] (`@pqpn-file-host`) and exchange newline-delimited
//! JSON-RPC (`pqpn-file-drop-ctrl/v1`). Senders discover online receivers and
//! request rendezvous splices via `filedrop.list` and `filedrop.start` on
//! `@pqpn-mgmt`.
//!
//! For each transfer session, the gateway mints two distinct, single-use,
//! `PeerId`+`SessionId`-bound 32-byte tokens with a 30-second TTL:
//! - Receiver opens `@pqpn-file-splice/<receiver_token>`
//! - Sender opens `@pqpn-file-connect/<sender_token>`
//!
//! Once both halves arrive, the gateway splices `TcpData` frames in memory.
//! End-to-end post-quantum encryption (`pqpn/v1` nested inside the spliced
//! stream) runs directly between Sender and Receiver, so file names and
//! contents remain opaque to the gateway while the gateway retains full ACL
//! enforcement, audit logging, and instant teardown on revocation.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pqpn_crypto::PeerId;
use pqpn_proto::{FrameKind, OpenFailure, SessionId};
use tokio::sync::{mpsc, oneshot};

use crate::events::{Event, EventLog};
use crate::gateway::{OutFrame, SharedServerSession, StreamMap};
use crate::screenshare::{
    CallerPrivilege, JsonVal, SpliceEndpoint, StreamCleanupGuard, close_orphan_endpoints,
    encode_err, encode_ok, parse_json_value, pump_spliced_endpoints, push_kv_opt_str, push_kv_str,
    push_kv_u64, random_hex, send_frame_on, send_tcp_bytes, unix_now,
};

/// Virtual `TcpOpen` target for a file-drop receiver control stream.
pub const FILE_DROP_HOST_TARGET: &str = "@pqpn-file-host";

/// Virtual `TcpOpen` prefix for a receiver opening its half of a pending file-drop splice.
pub const FILE_DROP_SPLICE_PREFIX: &str = "@pqpn-file-splice/";

/// Virtual `TcpOpen` prefix for a sender opening its half of a pending file-drop splice.
pub const FILE_DROP_CONNECT_PREFIX: &str = "@pqpn-file-connect/";

/// Default maximum single-file byte size enforced for standalone file drops (1 GiB).
pub const DEFAULT_FILE_DROP_MAX_BYTES: u64 = 1024 * 1024 * 1024;

/// Default maximum concurrent standalone file-drop splices per peer.
pub const DEFAULT_FILE_DROP_MAX_CONCURRENT: usize = 4;

/// Default hard cap on a single standalone file-drop splice (1 hour).
pub const DEFAULT_FILE_DROP_MAX_SESSION_SECS: u64 = 3600;

/// Maximum duration accepted for `max_session_secs` (30 days).
const MAX_ALLOWED_SESSION_SECS: u64 = 30 * 86_400;

const MAX_CTRL_LINE: usize = 16 * 1024;
const MAX_CTRL_BUF: usize = MAX_CTRL_LINE * 4;
const MIN_PEER_PREFIX_LEN: usize = 8;
const SPLICE_TOKEN_TTL: Duration = Duration::from_secs(30);
const RECEIVER_RPC_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_PENDING_SPLICES_TOTAL: usize = 256;

/// Named file-drop target resource under `[access.file_transfer]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileDropResource {
    /// Target device labels, peer-ID hex strings, `"*"`, or `"group:<name>"`.
    pub hosts: Vec<String>,
    /// Target device access group names.
    pub host_groups: Vec<String>,
    /// Optional per-resource max single-file size ceiling in bytes.
    pub max_file_bytes: Option<u64>,
}

impl FileDropResource {
    /// Whether this resource matches the receiver device described by the arguments.
    ///
    /// Fails closed (`false`) when both `hosts` and `host_groups` are empty.
    #[must_use]
    pub fn matches_receiver(
        &self,
        peer_id: PeerId,
        label: Option<&str>,
        peer_groups: &[String],
    ) -> bool {
        if self.hosts.is_empty() && self.host_groups.is_empty() {
            return false;
        }
        let peer_hex = peer_id.to_string();
        for raw_pat in &self.hosts {
            let pat = raw_pat.trim();
            if pat.is_empty() {
                continue;
            }
            if pat == "*" || pat.eq_ignore_ascii_case(&peer_hex) {
                return true;
            }
            if let Some(grp) = pat.strip_prefix("group:")
                && peer_groups.iter().any(|g| g.eq_ignore_ascii_case(grp))
            {
                return true;
            }
            if let Some(lbl) = label
                && pat.eq_ignore_ascii_case(lbl)
            {
                return true;
            }
        }
        for grp in &self.host_groups {
            if peer_groups
                .iter()
                .any(|g| g.eq_ignore_ascii_case(grp.trim()))
            {
                return true;
            }
        }
        false
    }
}

/// Gateway-side policy and configuration for standalone P2P file drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDropConfig {
    /// Master enable switch (default `false` — fail-closed until explicitly enabled).
    pub enabled: bool,
    /// Allow any authenticated peer to listen on `@pqpn-file-host` when `enabled` is true
    /// (default `false` — fail-closed unless explicitly opted in or matched by
    /// `receiver_peers` / `receiver_groups`).
    pub allow_any_receiver: bool,
    /// Allow transfers between different device owners even without `[access.file_transfer]` rules.
    pub allow_cross_owner: bool,
    /// Explicit allowlist of peer IDs permitted to register as receivers.
    pub receiver_peers: HashSet<PeerId>,
    /// Access groups permitted to register as receivers.
    pub receiver_groups: Vec<String>,
    /// Maximum single-file size in bytes advertised to endpoints.
    pub max_file_bytes: u64,
    /// Maximum concurrent standalone file-drop sessions per receiver peer.
    pub max_concurrent_transfers_per_peer: usize,
    /// Hard duration ceiling in seconds for a single file-drop splice.
    pub max_session_secs: u64,
    /// Named `[access.file_transfer]` resources.
    pub resources: BTreeMap<String, FileDropResource>,
    /// Group -> resource names grants from `[access.file_transfer]`.
    pub group_grants: BTreeMap<String, Vec<String>>,
}

impl Default for FileDropConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_any_receiver: false,
            allow_cross_owner: false,
            receiver_peers: HashSet::new(),
            receiver_groups: Vec::new(),
            max_file_bytes: DEFAULT_FILE_DROP_MAX_BYTES,
            max_concurrent_transfers_per_peer: DEFAULT_FILE_DROP_MAX_CONCURRENT,
            max_session_secs: DEFAULT_FILE_DROP_MAX_SESSION_SECS,
            resources: BTreeMap::new(),
            group_grants: BTreeMap::new(),
        }
    }
}

/// Authorization decision for a standalone file-drop transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileDropVerdict {
    /// Allowed with effective max file size ceiling and audit reason.
    Allowed {
        /// Effective maximum single-file byte limit.
        max_file_bytes: u64,
        /// Human-readable rule that granted access.
        reason: String,
    },
    /// Denied with a human-readable reason.
    Denied(String),
}

impl FileDropVerdict {
    /// Whether the verdict permits the transfer.
    #[must_use]
    pub const fn allowed(&self) -> bool {
        matches!(self, Self::Allowed { .. })
    }
}

/// Query inputs for [`FileDropConfig::check_access`].
#[derive(Debug, Clone, Copy)]
pub struct FileDropAccessQuery<'a> {
    /// Sender's ML-DSA peer ID.
    pub sender_peer_id: PeerId,
    /// Optional sender owner principal.
    pub sender_owner: Option<&'a str>,
    /// Access groups matched for the sender.
    pub sender_groups: &'a [String],
    /// Whether the sender holds gateway administrator privilege.
    pub sender_is_admin: bool,
    /// Whether `[access]` defaults to allow when no explicit rules exist.
    pub access_default_allow: bool,
    /// Target receiver's ML-DSA peer ID.
    pub receiver_peer_id: PeerId,
    /// Optional target receiver display label.
    pub receiver_label: Option<&'a str>,
    /// Optional target receiver owner principal.
    pub receiver_owner: Option<&'a str>,
    /// Access groups matched for the target receiver.
    pub receiver_groups: &'a [String],
}

impl FileDropConfig {
    /// Whether `peer_id` may register as a file-drop receiver on `@pqpn-file-host`.
    #[must_use]
    pub fn can_register_receiver(&self, peer_id: PeerId, peer_groups: &[String]) -> bool {
        if !self.enabled {
            return false;
        }
        if self.allow_any_receiver || self.receiver_peers.contains(&peer_id) {
            return true;
        }
        self.receiver_groups
            .iter()
            .any(|rg| peer_groups.iter().any(|pg| pg.eq_ignore_ascii_case(rg)))
    }

    /// Evaluate whether the sender described by `query` may initiate a P2P file
    /// drop to the target receiver.
    #[must_use]
    pub fn check_access(&self, query: &FileDropAccessQuery<'_>) -> FileDropVerdict {
        if !self.enabled {
            return FileDropVerdict::Denied("standalone file transfer is disabled".to_owned());
        }
        let has_rules = !self.resources.is_empty() || !self.group_grants.is_empty();
        if has_rules {
            for group in query.sender_groups {
                let Some(res_names) = self
                    .group_grants
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(group))
                    .map(|(_, v)| v)
                else {
                    continue;
                };
                for res_name in res_names {
                    let Some(res) = self.resources.get(res_name) else {
                        continue;
                    };
                    if res.matches_receiver(
                        query.receiver_peer_id,
                        query.receiver_label,
                        query.receiver_groups,
                    ) {
                        let limit = res
                            .max_file_bytes
                            .map_or(self.max_file_bytes, |m| m.min(self.max_file_bytes));
                        return FileDropVerdict::Allowed {
                            max_file_bytes: limit,
                            reason: format!("group {group} may use file_transfer:{res_name}"),
                        };
                    }
                }
            }
            return if query.sender_groups.is_empty() {
                FileDropVerdict::Denied("in no access group with a file_transfer grant".to_owned())
            } else {
                FileDropVerdict::Denied(format!(
                    "not allowed by file_transfer rules for group {}",
                    query.sender_groups.join(", ")
                ))
            };
        }

        if !query.access_default_allow {
            return FileDropVerdict::Denied(
                "access.default is deny and no [access.file_transfer] rule grants this target"
                    .to_owned(),
            );
        }

        let same_owner = query.sender_peer_id == query.receiver_peer_id
            || (query.sender_owner.is_some() && query.sender_owner == query.receiver_owner);
        if query.sender_is_admin || same_owner || self.allow_cross_owner {
            FileDropVerdict::Allowed {
                max_file_bytes: self.max_file_bytes,
                reason: if query.sender_is_admin {
                    "gateway administrator".to_owned()
                } else if same_owner {
                    "caller owns target device".to_owned()
                } else {
                    "gateway allows cross-owner file drops".to_owned()
                },
            }
        } else {
            FileDropVerdict::Denied(
                "target device belongs to another owner and no [access.file_transfer] grant covers it"
                    .to_owned(),
            )
        }
    }
}

/// Which half of a file-drop splice is connecting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileDropSpliceRole {
    Receiver,
    Sender,
}

/// Parsed virtual `TcpOpen` target handled by [`FileDropRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileDropTarget<'a> {
    ReceiverControl,
    Splice {
        role: FileDropSpliceRole,
        token: &'a str,
    },
}

impl<'a> FileDropTarget<'a> {
    pub(crate) fn parse(target: &'a str) -> Option<Self> {
        if target == FILE_DROP_HOST_TARGET {
            return Some(Self::ReceiverControl);
        }
        if let Some(tok) = target.strip_prefix(FILE_DROP_SPLICE_PREFIX)
            && is_hex_token(tok)
        {
            return Some(Self::Splice {
                role: FileDropSpliceRole::Receiver,
                token: tok,
            });
        }
        if let Some(tok) = target.strip_prefix(FILE_DROP_CONNECT_PREFIX)
            && is_hex_token(tok)
        {
            return Some(Self::Splice {
                role: FileDropSpliceRole::Sender,
                token: tok,
            });
        }
        None
    }
}

fn is_hex_token(tok: &str) -> bool {
    tok.len() == 64 && tok.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Authenticated caller context passed from `@pqpn-mgmt` into [`FileDropRegistry`].
#[derive(Debug, Clone)]
pub(crate) struct FileDropCallerContext {
    pub(crate) peer_id: PeerId,
    pub(crate) session_id: SessionId,
    pub(crate) label: Option<String>,
    pub(crate) owner: Option<String>,
    pub(crate) groups: Vec<String>,
    pub(crate) privilege: CallerPrivilege,
    pub(crate) access_default_allow: bool,
}

/// Parameters for registering a receiver's `@pqpn-file-host` stream.
pub(crate) struct ReceiverStreamInit {
    pub(crate) peer_id: PeerId,
    pub(crate) session_id: SessionId,
    pub(crate) label: Option<String>,
    pub(crate) owner: Option<String>,
    pub(crate) groups: Vec<String>,
    pub(crate) stream_id: u32,
    pub(crate) rx: mpsc::Receiver<Vec<u8>>,
    pub(crate) session: SharedServerSession,
    pub(crate) out_tx: mpsc::Sender<OutFrame>,
    pub(crate) tcp_streams: StreamMap,
    pub(crate) guard: StreamCleanupGuard,
    pub(crate) events: Arc<EventLog>,
}

/// Public snapshot of an online receiver returned by `filedrop.list`.
#[derive(Debug, Clone)]
pub(crate) struct VisibleFileReceiver {
    pub(crate) name: String,
    pub(crate) peer_id: PeerId,
    pub(crate) owner: Option<String>,
    pub(crate) max_file_bytes: u64,
    pub(crate) active_transfers: usize,
}

impl VisibleFileReceiver {
    pub(crate) fn push_json(&self, out: &mut String) {
        out.push('{');
        push_kv_str(out, "name", &self.name, true);
        push_kv_str(out, "peer_id", &self.peer_id.to_string(), false);
        push_kv_opt_str(out, "owner", self.owner.as_deref(), false);
        push_kv_u64(out, "max_file_bytes", self.max_file_bytes, false);
        push_kv_u64(out, "active_transfers", self.active_transfers as u64, false);
        out.push('}');
    }
}

/// Result returned to the sender from `filedrop.start`.
#[derive(Debug, Clone)]
pub(crate) struct FileDropStarted {
    pub(crate) transfer_session_id: String,
    pub(crate) receiver_peer_id: PeerId,
    pub(crate) receiver_name: String,
    pub(crate) connect_token: String,
    pub(crate) max_file_bytes: u64,
    pub(crate) expires_unix: u64,
}

impl FileDropStarted {
    pub(crate) fn push_json(&self, out: &mut String) {
        out.push('{');
        push_kv_str(out, "transfer_session_id", &self.transfer_session_id, true);
        push_kv_str(
            out,
            "receiver_peer_id",
            &self.receiver_peer_id.to_string(),
            false,
        );
        push_kv_str(out, "receiver_name", &self.receiver_name, false);
        push_kv_str(out, "connect_token", &self.connect_token, false);
        push_kv_u64(out, "max_file_bytes", self.max_file_bytes, false);
        push_kv_u64(out, "expires_unix", self.expires_unix, false);
        out.push('}');
    }
}

struct RegisteredReceiver {
    peer_id: PeerId,
    session_id: SessionId,
    conn_id: u64,
    label: Option<String>,
    owner: Option<String>,
    groups: Vec<String>,
    max_file_bytes: u64,
    cmd_tx: mpsc::Sender<String>,
    close_tx: Option<oneshot::Sender<()>>,
}

impl RegisteredReceiver {
    fn display_name(&self) -> String {
        self.label
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.peer_id.short_fingerprint())
    }
}

/// Typestate lifecycle phase of one `@pqpn-file-host` control connection.
///
/// Only after `receiver.register` arrives does the stream transition to
/// `Registered`, preventing unregistered peers from appearing in `filedrop.list`
/// or forging `drop.ready`/`drop.failed` acknowledgments.
#[derive(Clone, Copy)]
enum ReceiverCtrlPhase {
    AwaitingRegister,
    Registered { conn_id: u64 },
}

enum DropRendezvous {
    WaitingForBoth,
    ReceiverArrived(SpliceEndpoint),
    SenderArrived(SpliceEndpoint),
}

impl DropRendezvous {
    fn into_orphans(self, out: &mut Vec<SpliceEndpoint>) {
        match self {
            Self::WaitingForBoth => {}
            Self::ReceiverArrived(ep) | Self::SenderArrived(ep) => out.push(ep),
        }
    }
}

struct PendingDropAck {
    receiver_peer_id: PeerId,
    receiver_conn_id: u64,
    tx: oneshot::Sender<Result<(), String>>,
}

struct PendingDropSplice {
    transfer_session_id: String,
    receiver_peer_id: PeerId,
    receiver_session_id: SessionId,
    sender_peer_id: PeerId,
    sender_session_id: SessionId,
    receiver_token: String,
    sender_token: String,
    expires_at: Instant,
    expires_unix: u64,
    rendezvous: DropRendezvous,
}

struct ActiveDropSplice {
    receiver_peer_id: PeerId,
    sender_peer_id: PeerId,
    abort_tx: Option<oneshot::Sender<()>>,
}

struct PreparedTransferSplice {
    transfer_session_id: String,
    receiver_token: String,
    sender_token: String,
    expires_unix: u64,
    cmd_tx: mpsc::Sender<String>,
    receiver_peer_id: PeerId,
    receiver_name: String,
    max_file_bytes: u64,
    ack_rx: oneshot::Receiver<Result<(), String>>,
    splice_id: u64,
}

/// Disarmable RAII guard ensuring pending splice slots and tokens are cleaned up
/// if `start_transfer` is cancelled (dropped) while awaiting receiver response.
struct PendingSpliceGuard<'a> {
    reg: &'a FileDropRegistry,
    transfer_session_id: String,
    splice_id: u64,
    armed: bool,
}

impl<'a> PendingSpliceGuard<'a> {
    fn new(reg: &'a FileDropRegistry, transfer_session_id: String, splice_id: u64) -> Self {
        Self {
            reg,
            transfer_session_id,
            splice_id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingSpliceGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.reg
                .cleanup_pending_splice(&self.transfer_session_id, self.splice_id);
        }
    }
}

#[derive(Default)]
struct RegistryInner {
    next_conn_id: u64,
    next_splice_id: u64,
    receivers: HashMap<PeerId, RegisteredReceiver>,
    pending_acks: HashMap<String, PendingDropAck>,
    pending_splices: HashMap<u64, PendingDropSplice>,
    receiver_tokens: HashMap<String, u64>,
    sender_tokens: HashMap<String, u64>,
    active_splices: HashMap<String, ActiveDropSplice>,
}

/// Gateway-wide standalone P2P file-drop receiver and rendezvous splice broker.
pub(crate) struct FileDropRegistry {
    config: FileDropConfig,
    inner: Mutex<RegistryInner>,
}

impl fmt::Debug for FileDropRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileDropRegistry")
            .field("enabled", &self.config.enabled)
            .finish_non_exhaustive()
    }
}

impl FileDropRegistry {
    pub(crate) fn new(config: FileDropConfig) -> Self {
        Self {
            config,
            inner: Mutex::new(RegistryInner::default()),
        }
    }

    pub(crate) const fn config(&self) -> &FileDropConfig {
        &self.config
    }

    /// Spawn the `@pqpn-file-host` NDJSON control loop for one authenticated receiver.
    pub(crate) fn spawn_receiver_stream(self: &Arc<Self>, init: ReceiverStreamInit) {
        let reg = Arc::clone(self);
        tokio::spawn(async move {
            run_receiver_control_stream(reg, init).await;
        });
    }

    /// List online receivers authorized for `caller`, in deterministic order.
    pub(crate) fn list_visible(&self, caller: &FileDropCallerContext) -> Vec<VisibleFileReceiver> {
        let Ok(inner) = self.inner.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for recv in inner.receivers.values() {
            let verdict = self.config.check_access(&FileDropAccessQuery {
                sender_peer_id: caller.peer_id,
                sender_owner: caller.owner.as_deref(),
                sender_groups: &caller.groups,
                sender_is_admin: caller.privilege == CallerPrivilege::Admin,
                access_default_allow: caller.access_default_allow,
                receiver_peer_id: recv.peer_id,
                receiver_label: recv.label.as_deref(),
                receiver_owner: recv.owner.as_deref(),
                receiver_groups: &recv.groups,
            });
            let FileDropVerdict::Allowed { max_file_bytes, .. } = verdict else {
                continue;
            };
            let active_transfers = inner
                .active_splices
                .values()
                .filter(|a| a.receiver_peer_id == recv.peer_id)
                .count();
            out.push(VisibleFileReceiver {
                name: recv.display_name(),
                peer_id: recv.peer_id,
                owner: recv.owner.clone(),
                max_file_bytes: max_file_bytes.min(recv.max_file_bytes),
                active_transfers,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.peer_id.cmp(&b.peer_id)));
        out
    }

    /// Authorize and initiate a P2P file drop splice to `target_selector`.
    pub(crate) async fn start_transfer(
        &self,
        caller: FileDropCallerContext,
        target_selector: &str,
        events: &EventLog,
    ) -> Result<FileDropStarted, String> {
        if !self.config.enabled {
            return Err("standalone file transfer is disabled on this gateway".to_owned());
        }

        let prep = self.prepare_transfer_splice(&caller, target_selector)?;
        let mut guard =
            PendingSpliceGuard::new(self, prep.transfer_session_id.clone(), prep.splice_id);

        let mut msg = String::from("{\"method\":\"drop.incoming\",\"params\":{");
        push_kv_str(
            &mut msg,
            "transfer_session_id",
            &prep.transfer_session_id,
            true,
        );
        push_kv_str(
            &mut msg,
            "sender_peer_id",
            &caller.peer_id.to_string(),
            false,
        );
        push_kv_opt_str(&mut msg, "sender_label", caller.label.as_deref(), false);
        push_kv_opt_str(&mut msg, "sender_owner", caller.owner.as_deref(), false);
        push_kv_str(&mut msg, "splice_token", &prep.receiver_token, false);
        push_kv_u64(&mut msg, "max_file_bytes", prep.max_file_bytes, false);
        msg.push_str("}}\n");

        match tokio::time::timeout(RECEIVER_RPC_TIMEOUT, prep.cmd_tx.send(msg)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Err("target receiver disconnected".to_owned()),
            Err(_) => return Err("target receiver control channel timed out".to_owned()),
        }

        let ack = tokio::time::timeout(RECEIVER_RPC_TIMEOUT, prep.ack_rx).await;
        match ack {
            Ok(Ok(Ok(()))) => {
                guard.disarm();
                events.record(Event {
                    ts: unix_now(),
                    action: "filedrop.start".to_owned(),
                    actor: caller.peer_id.to_string(),
                    target: prep.receiver_peer_id.to_string(),
                    ok: true,
                    detail: format!(
                        "session={} receiver={}",
                        prep.transfer_session_id, prep.receiver_name
                    ),
                });
                Ok(FileDropStarted {
                    transfer_session_id: prep.transfer_session_id,
                    receiver_peer_id: prep.receiver_peer_id,
                    receiver_name: prep.receiver_name,
                    connect_token: prep.sender_token,
                    max_file_bytes: prep.max_file_bytes,
                    expires_unix: prep.expires_unix,
                })
            }
            Ok(Ok(Err(reason))) => Err(format!("receiver declined file transfer: {reason}")),
            Ok(Err(_)) => Err("receiver disconnected before accepting transfer".to_owned()),
            Err(_) => Err("receiver timed out responding to file transfer request".to_owned()),
        }
    }

    fn prepare_transfer_splice(
        &self,
        caller: &FileDropCallerContext,
        target_selector: &str,
    ) -> Result<PreparedTransferSplice, String> {
        let transfer_session_id = format!("ft-{}", random_hex::<12>()?);
        let receiver_token = random_hex::<32>()?;
        let sender_token = random_hex::<32>()?;
        let clamped_secs = self
            .config
            .max_session_secs
            .clamp(60, MAX_ALLOWED_SESSION_SECS);
        let expires_unix = unix_now().saturating_add(clamped_secs);

        let mut orphans = Vec::new();
        let result = (|| {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| "file-drop registry unavailable".to_owned())?;
            purge_expired_splices_locked(&mut inner, &mut orphans);

            let (recv, max_file_bytes) =
                find_authorized_receiver_locked(&self.config, &inner, caller, target_selector)?;

            let active_for_recv = inner
                .active_splices
                .values()
                .filter(|a| a.receiver_peer_id == recv.peer_id)
                .count()
                + inner
                    .pending_splices
                    .values()
                    .filter(|p| p.receiver_peer_id == recv.peer_id)
                    .count();
            if active_for_recv >= self.config.max_concurrent_transfers_per_peer {
                return Err("target device has too many concurrent file transfers".to_owned());
            }
            if inner.pending_splices.len() >= MAX_PENDING_SPLICES_TOTAL {
                return Err("gateway file transfer rendezvous queue is busy".to_owned());
            }

            let cmd_tx = recv.cmd_tx.clone();
            let receiver_peer_id = recv.peer_id;
            let receiver_session_id = recv.session_id;
            let receiver_conn_id = recv.conn_id;
            let receiver_name = recv.display_name();

            inner.next_splice_id = inner.next_splice_id.wrapping_add(1).max(1);
            let splice_id = inner.next_splice_id;
            inner
                .receiver_tokens
                .insert(receiver_token.clone(), splice_id);
            inner.sender_tokens.insert(sender_token.clone(), splice_id);
            inner.pending_splices.insert(
                splice_id,
                PendingDropSplice {
                    transfer_session_id: transfer_session_id.clone(),
                    receiver_peer_id,
                    receiver_session_id,
                    sender_peer_id: caller.peer_id,
                    sender_session_id: caller.session_id,
                    receiver_token: receiver_token.clone(),
                    sender_token: sender_token.clone(),
                    expires_at: Instant::now() + SPLICE_TOKEN_TTL,
                    expires_unix,
                    rendezvous: DropRendezvous::WaitingForBoth,
                },
            );

            let (ack_tx, ack_rx) = oneshot::channel();
            inner.pending_acks.insert(
                transfer_session_id.clone(),
                PendingDropAck {
                    receiver_peer_id,
                    receiver_conn_id,
                    tx: ack_tx,
                },
            );

            Ok(PreparedTransferSplice {
                transfer_session_id,
                receiver_token,
                sender_token,
                expires_unix,
                cmd_tx,
                receiver_peer_id,
                receiver_name,
                max_file_bytes,
                ack_rx,
                splice_id,
            })
        })();
        close_orphan_endpoints(orphans);
        result
    }

    /// Attach one half of a pending file-drop splice, verifying token + `PeerId` + `SessionId`.
    pub(crate) fn attach_splice_endpoint(
        self: &Arc<Self>,
        role: FileDropSpliceRole,
        token: &str,
        peer_id: PeerId,
        session_id: SessionId,
        ep: SpliceEndpoint,
    ) -> Result<(), OpenFailure> {
        let mut orphans = Vec::new();
        let matched = {
            let Ok(mut inner) = self.inner.lock() else {
                return Err(OpenFailure::Busy);
            };
            purge_expired_splices_locked(&mut inner, &mut orphans);
            match_splice_locked(
                &mut inner,
                role,
                token,
                peer_id,
                session_id,
                ep,
                &mut orphans,
            )
        };
        close_orphan_endpoints(orphans);

        if let Some((pending, receiver_ep, sender_ep, abort_rx)) = matched? {
            let tsid = pending.transfer_session_id;
            let reg = Arc::clone(self);
            let max_secs = self
                .config
                .max_session_secs
                .clamp(60, MAX_ALLOWED_SESSION_SECS);
            tokio::spawn(async move {
                pump_spliced_endpoints(
                    receiver_ep,
                    sender_ep,
                    abort_rx,
                    pending.expires_unix,
                    max_secs,
                )
                .await;
                if let Ok(mut inner) = reg.inner.lock() {
                    inner.active_splices.remove(&tsid);
                }
            });
        }
        Ok(())
    }

    /// Admin kick of one active file-drop transfer session.
    pub(crate) fn kick_transfer(
        &self,
        transfer_session_id: &str,
        actor: PeerId,
        events: &EventLog,
    ) -> Result<(), String> {
        let abort_tx = {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| "file-drop registry unavailable".to_owned())?;
            inner
                .active_splices
                .remove(transfer_session_id)
                .and_then(|mut a| a.abort_tx.take())
        };
        if let Some(tx) = abort_tx {
            let _ = tx.send(());
            events.record(Event {
                ts: unix_now(),
                action: "filedrop.kick".to_owned(),
                actor: actor.to_string(),
                target: transfer_session_id.to_owned(),
                ok: true,
                detail: "kicked by admin".to_owned(),
            });
            Ok(())
        } else {
            Err(format!(
                "unknown active file transfer `{transfer_session_id}`"
            ))
        }
    }

    /// Clean up pending splices, tokens, and waiters tied to one disconnected tunnel `session_id`
    /// without disrupting other concurrent sessions of the same peer.
    pub(crate) fn cleanup_session_pending(&self, session_id: SessionId) {
        let mut orphans = Vec::new();
        {
            let Ok(mut inner) = self.inner.lock() else {
                return;
            };
            let drop_ids: Vec<u64> = inner
                .pending_splices
                .iter()
                .filter(|(_, p)| {
                    p.receiver_session_id == session_id || p.sender_session_id == session_id
                })
                .map(|(&id, _)| id)
                .collect();
            for id in drop_ids {
                remove_pending_splice_locked(&mut inner, id, &mut orphans);
            }
        }
        close_orphan_endpoints(orphans);
    }

    /// Immediately tear down all pending/active file drops and receiver registrations for `peer_id`.
    pub(crate) fn terminate_peer_transfers(&self, peer_id: PeerId) -> usize {
        let mut orphans = Vec::new();
        let mut aborts = Vec::new();
        let mut close_ctrl = None;
        {
            let Ok(mut inner) = self.inner.lock() else {
                return 0;
            };
            if let Some(mut recv) = inner.receivers.remove(&peer_id) {
                close_ctrl = recv.close_tx.take();
            }
            let drop_ids: Vec<u64> = inner
                .pending_splices
                .iter()
                .filter(|(_, p)| p.receiver_peer_id == peer_id || p.sender_peer_id == peer_id)
                .map(|(&id, _)| id)
                .collect();
            for id in drop_ids {
                remove_pending_splice_locked(&mut inner, id, &mut orphans);
            }
            let active_ids: Vec<String> = inner
                .active_splices
                .iter()
                .filter(|(_, a)| a.receiver_peer_id == peer_id || a.sender_peer_id == peer_id)
                .map(|(k, _)| k.clone())
                .collect();
            for key in active_ids {
                if let Some(mut a) = inner.active_splices.remove(&key)
                    && let Some(tx) = a.abort_tx.take()
                {
                    aborts.push(tx);
                }
            }
        }
        let count = aborts.len();
        if let Some(tx) = close_ctrl {
            let _ = tx.send(());
        }
        for tx in aborts {
            let _ = tx.send(());
        }
        close_orphan_endpoints(orphans);
        count
    }

    fn cleanup_pending_splice(&self, transfer_session_id: &str, splice_id: u64) {
        let mut orphans = Vec::new();
        {
            let Ok(mut inner) = self.inner.lock() else {
                return;
            };
            inner.pending_acks.remove(transfer_session_id);
            remove_pending_splice_locked(&mut inner, splice_id, &mut orphans);
        }
        close_orphan_endpoints(orphans);
    }
}

type MatchedDropSplice = (
    PendingDropSplice,
    SpliceEndpoint,
    SpliceEndpoint,
    oneshot::Receiver<()>,
);

fn match_splice_locked(
    inner: &mut RegistryInner,
    role: FileDropSpliceRole,
    token: &str,
    peer_id: PeerId,
    session_id: SessionId,
    ep: SpliceEndpoint,
    orphans: &mut Vec<SpliceEndpoint>,
) -> Result<Option<MatchedDropSplice>, OpenFailure> {
    let splice_id = match role {
        FileDropSpliceRole::Receiver => inner.receiver_tokens.remove(token),
        FileDropSpliceRole::Sender => inner.sender_tokens.remove(token),
    }
    .ok_or(OpenFailure::Denied)?;

    let valid_owner = inner.pending_splices.get(&splice_id).is_some_and(|p| {
        let (exp_peer, exp_sess) = match role {
            FileDropSpliceRole::Receiver => (p.receiver_peer_id, p.receiver_session_id),
            FileDropSpliceRole::Sender => (p.sender_peer_id, p.sender_session_id),
        };
        peer_id == exp_peer && session_id == exp_sess
    });
    if !valid_owner {
        remove_pending_splice_locked(inner, splice_id, orphans);
        return Err(OpenFailure::Denied);
    }

    let prev = {
        let pending = inner
            .pending_splices
            .get_mut(&splice_id)
            .ok_or(OpenFailure::Denied)?;
        std::mem::replace(&mut pending.rendezvous, DropRendezvous::WaitingForBoth)
    };

    match (role, prev) {
        (FileDropSpliceRole::Receiver, DropRendezvous::WaitingForBoth) => {
            if let Some(pending) = inner.pending_splices.get_mut(&splice_id) {
                pending.rendezvous = DropRendezvous::ReceiverArrived(ep);
            }
            Ok(None)
        }
        (FileDropSpliceRole::Sender, DropRendezvous::WaitingForBoth) => {
            if let Some(pending) = inner.pending_splices.get_mut(&splice_id) {
                pending.rendezvous = DropRendezvous::SenderArrived(ep);
            }
            Ok(None)
        }
        (FileDropSpliceRole::Receiver, DropRendezvous::SenderArrived(sender_ep)) => {
            activate_matched_drop_locked(inner, splice_id, ep, sender_ep, orphans)
        }
        (FileDropSpliceRole::Sender, DropRendezvous::ReceiverArrived(receiver_ep)) => {
            activate_matched_drop_locked(inner, splice_id, receiver_ep, ep, orphans)
        }
        (_, other) => {
            other.into_orphans(orphans);
            remove_pending_splice_locked(inner, splice_id, orphans);
            Err(OpenFailure::Denied)
        }
    }
}

fn activate_matched_drop_locked(
    inner: &mut RegistryInner,
    splice_id: u64,
    receiver_ep: SpliceEndpoint,
    sender_ep: SpliceEndpoint,
    orphans: &mut Vec<SpliceEndpoint>,
) -> Result<Option<MatchedDropSplice>, OpenFailure> {
    let Some(removed) = inner.pending_splices.remove(&splice_id) else {
        orphans.push(receiver_ep);
        orphans.push(sender_ep);
        return Err(OpenFailure::Denied);
    };
    let (abort_tx, abort_rx) = oneshot::channel();
    inner.active_splices.insert(
        removed.transfer_session_id.clone(),
        ActiveDropSplice {
            receiver_peer_id: removed.receiver_peer_id,
            sender_peer_id: removed.sender_peer_id,
            abort_tx: Some(abort_tx),
        },
    );
    Ok(Some((removed, receiver_ep, sender_ep, abort_rx)))
}

fn remove_pending_splice_locked(
    inner: &mut RegistryInner,
    splice_id: u64,
    orphans: &mut Vec<SpliceEndpoint>,
) {
    if let Some(p) = inner.pending_splices.remove(&splice_id) {
        inner.receiver_tokens.remove(&p.receiver_token);
        inner.sender_tokens.remove(&p.sender_token);
        inner.pending_acks.remove(&p.transfer_session_id);
        p.rendezvous.into_orphans(orphans);
    }
}

fn find_authorized_receiver_locked<'a>(
    config: &FileDropConfig,
    inner: &'a RegistryInner,
    caller: &FileDropCallerContext,
    selector: &str,
) -> Result<(&'a RegisteredReceiver, u64), String> {
    let wanted = selector.trim();
    if wanted.is_empty() {
        return Err("target device name or peer ID is empty".to_owned());
    }
    let wanted_lower = wanted.to_ascii_lowercase();
    let allow_prefix = wanted_lower.len() >= MIN_PEER_PREFIX_LEN
        && wanted_lower.bytes().all(|b| b.is_ascii_hexdigit());

    let mut exact = Vec::new();
    let mut prefix = Vec::new();
    for r in inner.receivers.values() {
        let verdict = config.check_access(&FileDropAccessQuery {
            sender_peer_id: caller.peer_id,
            sender_owner: caller.owner.as_deref(),
            sender_groups: &caller.groups,
            sender_is_admin: caller.privilege == CallerPrivilege::Admin,
            access_default_allow: caller.access_default_allow,
            receiver_peer_id: r.peer_id,
            receiver_label: r.label.as_deref(),
            receiver_owner: r.owner.as_deref(),
            receiver_groups: &r.groups,
        });
        let FileDropVerdict::Allowed { max_file_bytes, .. } = verdict else {
            continue;
        };
        let eff_max = max_file_bytes.min(r.max_file_bytes);
        let peer_hex = r.peer_id.to_string();
        if r.label
            .as_deref()
            .is_some_and(|l| l.eq_ignore_ascii_case(wanted))
            || peer_hex.eq_ignore_ascii_case(wanted)
        {
            exact.push((r, eff_max));
        } else if allow_prefix && peer_hex.starts_with(&wanted_lower) {
            prefix.push((r, eff_max));
        }
    }

    let matches = if exact.is_empty() { prefix } else { exact };
    match matches.as_slice() {
        [(only, max_bytes)] => Ok((*only, *max_bytes)),
        [] => Err(format!(
            "no authorized online file-transfer receiver matches `{wanted}` (is `pqpn receive` running?)"
        )),
        many => Err(format!(
            "`{wanted}` matches {} authorized receivers; specify the full peer ID",
            many.len()
        )),
    }
}

fn purge_expired_splices_locked(inner: &mut RegistryInner, orphans: &mut Vec<SpliceEndpoint>) {
    let now = Instant::now();
    let expired: Vec<u64> = inner
        .pending_splices
        .iter()
        .filter(|(_, p)| p.expires_at <= now)
        .map(|(&id, _)| id)
        .collect();
    for id in expired {
        remove_pending_splice_locked(inner, id, orphans);
    }
}

struct ReceiverRegistrationSpec {
    peer_id: PeerId,
    session_id: SessionId,
    label: Option<String>,
    owner: Option<String>,
    groups: Vec<String>,
    max_file_bytes: u64,
    cmd_tx: mpsc::Sender<String>,
    close_tx: oneshot::Sender<()>,
}

fn register_receiver_locked(
    reg: &FileDropRegistry,
    spec: ReceiverRegistrationSpec,
    events: &EventLog,
) -> Option<u64> {
    let mut orphans = Vec::new();
    let (conn_id, old_close) = {
        let Ok(mut inner) = reg.inner.lock() else {
            return None;
        };
        inner.next_conn_id = inner.next_conn_id.wrapping_add(1).max(1);
        let id = inner.next_conn_id;
        let old = inner.receivers.insert(
            spec.peer_id,
            RegisteredReceiver {
                peer_id: spec.peer_id,
                session_id: spec.session_id,
                conn_id: id,
                label: spec.label.clone(),
                owner: spec.owner,
                groups: spec.groups,
                max_file_bytes: spec.max_file_bytes.min(reg.config.max_file_bytes),
                cmd_tx: spec.cmd_tx,
                close_tx: Some(spec.close_tx),
            },
        );
        let mut old_close = None;
        if let Some(mut prev) = old {
            old_close = prev.close_tx.take();
            let old_ids: Vec<u64> = inner
                .pending_splices
                .iter()
                .filter(|(_, p)| {
                    p.receiver_peer_id == spec.peer_id && p.receiver_session_id == prev.session_id
                })
                .map(|(&sid, _)| sid)
                .collect();
            for sid in old_ids {
                remove_pending_splice_locked(&mut inner, sid, &mut orphans);
            }
        }
        (id, old_close)
    };
    if let Some(tx) = old_close {
        let _ = tx.send(());
    }
    close_orphan_endpoints(orphans);
    events.record(Event {
        ts: unix_now(),
        action: "filedrop.receiver_online".to_owned(),
        actor: spec.peer_id.to_string(),
        target: spec
            .label
            .unwrap_or_else(|| spec.peer_id.short_fingerprint()),
        ok: true,
        detail: "registered on @pqpn-file-host".to_owned(),
    });
    Some(conn_id)
}

async fn run_receiver_control_stream(reg: Arc<FileDropRegistry>, init: ReceiverStreamInit) {
    let ReceiverStreamInit {
        peer_id,
        session_id,
        label,
        owner,
        groups,
        stream_id,
        mut rx,
        session,
        out_tx,
        tcp_streams,
        guard: _guard,
        events,
    } = init;

    send_frame_on(
        &session,
        FrameKind::TcpOpenOk,
        stream_id,
        Vec::new(),
        &out_tx,
    )
    .await;

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<String>(32);
    let (close_tx, mut close_rx) = oneshot::channel::<()>();
    let mut pending_reg = Some((cmd_tx, close_tx));
    let mut phase = ReceiverCtrlPhase::AwaitingRegister;

    let mut line_buf = Vec::<u8>::new();
    'ctrl: loop {
        tokio::select! {
            _ = &mut close_rx => break 'ctrl,
            out_cmd = cmd_rx.recv() => {
                let Some(line) = out_cmd else { break 'ctrl };
                if !send_tcp_bytes(&session, stream_id, line.into_bytes(), &out_tx).await {
                    break 'ctrl;
                }
            }
            chunk = rx.recv() => {
                let Some(bytes) = chunk else { break 'ctrl };
                if line_buf.len() + bytes.len() > MAX_CTRL_BUF {
                    break 'ctrl;
                }
                line_buf.extend_from_slice(&bytes);
                while let Some(pos) = line_buf.iter().position(|&b| b == b'\n') {
                    if pos > MAX_CTRL_LINE {
                        break 'ctrl;
                    }
                    let line: Vec<u8> = line_buf.drain(..=pos).collect();
                    let Ok(text) = std::str::from_utf8(&line) else {
                        continue;
                    };
                    let reply = handle_receiver_ctrl_line(
                        &reg,
                        &mut phase,
                        &mut pending_reg,
                        ReceiverMeta {
                            peer_id,
                            session_id,
                            label: label.as_deref(),
                            owner: owner.as_deref(),
                            groups: &groups,
                            events: &events,
                        },
                        text.trim(),
                    );
                    if let Some(mut reply) = reply {
                        reply.push('\n');
                        if !send_tcp_bytes(&session, stream_id, reply.into_bytes(), &out_tx).await {
                            break 'ctrl;
                        }
                    }
                }
                if line_buf.len() > MAX_CTRL_LINE {
                    break 'ctrl;
                }
            }
        }
    }

    cleanup_disconnected_receiver(&reg, &phase, peer_id, session_id);
    send_frame_on(
        &session,
        FrameKind::TcpClose,
        stream_id,
        Vec::new(),
        &out_tx,
    )
    .await;
    let _ = tcp_streams.lock().await.remove(&stream_id);
}

fn cleanup_disconnected_receiver(
    reg: &FileDropRegistry,
    phase: &ReceiverCtrlPhase,
    peer_id: PeerId,
    session_id: SessionId,
) {
    let ReceiverCtrlPhase::Registered { conn_id } = *phase else {
        return;
    };
    let mut orphans = Vec::new();
    if let Ok(mut inner) = reg.inner.lock() {
        if inner
            .receivers
            .get(&peer_id)
            .is_some_and(|r| r.conn_id == conn_id)
        {
            inner.receivers.remove(&peer_id);
        }
        let drop_ids: Vec<u64> = inner
            .pending_splices
            .iter()
            .filter(|(_, p)| p.receiver_peer_id == peer_id && p.receiver_session_id == session_id)
            .map(|(&id, _)| id)
            .collect();
        for id in drop_ids {
            remove_pending_splice_locked(&mut inner, id, &mut orphans);
        }
    }
    close_orphan_endpoints(orphans);
}

#[derive(Clone, Copy)]
struct ReceiverMeta<'a> {
    peer_id: PeerId,
    session_id: SessionId,
    label: Option<&'a str>,
    owner: Option<&'a str>,
    groups: &'a [String],
    events: &'a EventLog,
}

fn handle_receiver_ctrl_line(
    reg: &FileDropRegistry,
    phase: &mut ReceiverCtrlPhase,
    pending_reg: &mut Option<(mpsc::Sender<String>, oneshot::Sender<()>)>,
    meta: ReceiverMeta<'_>,
    line: &str,
) -> Option<String> {
    if line.is_empty() {
        return None;
    }
    let Ok(JsonVal::Obj(obj)) = parse_json_value(line) else {
        return Some(encode_err(0, "invalid JSON"));
    };
    let id = obj.get("id").and_then(JsonVal::as_u64).unwrap_or(0);
    let method = obj
        .get("method")
        .and_then(JsonVal::as_str)
        .unwrap_or_default();
    let params = match obj.get("params") {
        Some(JsonVal::Obj(m)) => Some(m),
        _ => None,
    };

    match method {
        "receiver.register" => {
            let max_bytes = params
                .and_then(|p| p.get("max_file_bytes"))
                .and_then(JsonVal::as_u64)
                .filter(|&n| n > 0)
                .unwrap_or(reg.config.max_file_bytes);
            match *phase {
                ReceiverCtrlPhase::AwaitingRegister => {
                    let Some((cmd_tx, close_tx)) = pending_reg.take() else {
                        return Some(encode_err(id, "receiver already registered"));
                    };
                    let Some(conn_id) = register_receiver_locked(
                        reg,
                        ReceiverRegistrationSpec {
                            peer_id: meta.peer_id,
                            session_id: meta.session_id,
                            label: meta.label.map(ToOwned::to_owned),
                            owner: meta.owner.map(ToOwned::to_owned),
                            groups: meta.groups.to_vec(),
                            max_file_bytes: max_bytes,
                            cmd_tx,
                            close_tx,
                        },
                        meta.events,
                    ) else {
                        return Some(encode_err(id, "file-drop registry unavailable"));
                    };
                    *phase = ReceiverCtrlPhase::Registered { conn_id };
                    Some(encode_ok(id, "{}"))
                }
                ReceiverCtrlPhase::Registered { conn_id } => {
                    if let Ok(mut inner) = reg.inner.lock()
                        && let Some(recv) = inner.receivers.get_mut(&meta.peer_id)
                        && recv.conn_id == conn_id
                    {
                        recv.max_file_bytes = max_bytes.min(reg.config.max_file_bytes);
                    }
                    Some(encode_ok(id, "{}"))
                }
            }
        }
        "drop.ready" => resolve_pending_drop_ack(reg, *phase, meta.peer_id, id, params, Ok(())),
        "drop.failed" => {
            let reason = params
                .and_then(|p| p.get("error"))
                .and_then(JsonVal::as_str)
                .unwrap_or("rejected by receiver")
                .to_owned();
            resolve_pending_drop_ack(reg, *phase, meta.peer_id, id, params, Err(reason))
        }
        _ => Some(encode_err(id, "unknown file-drop control method")),
    }
}

fn resolve_pending_drop_ack(
    reg: &FileDropRegistry,
    phase: ReceiverCtrlPhase,
    peer_id: PeerId,
    id: u64,
    params: Option<&HashMap<String, JsonVal>>,
    outcome: Result<(), String>,
) -> Option<String> {
    let ReceiverCtrlPhase::Registered { conn_id } = phase else {
        return Some(encode_err(id, "receiver not registered"));
    };
    if let Some(tsid) = params
        .and_then(|p| p.get("transfer_session_id"))
        .and_then(JsonVal::as_str)
        && let Ok(mut inner) = reg.inner.lock()
        && inner
            .pending_acks
            .get(tsid)
            .is_some_and(|a| a.receiver_peer_id == peer_id && a.receiver_conn_id == conn_id)
        && let Some(ack) = inner.pending_acks.remove(tsid)
    {
        let _ = ack.tx.send(outcome);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(byte: u8) -> PeerId {
        PeerId::from_bytes([byte; 32])
    }

    #[test]
    fn file_drop_acl_defaults_to_disabled_and_isolates_owners() {
        let mut cfg = FileDropConfig::default();
        assert!(!cfg.allow_any_receiver);
        assert!(!cfg.can_register_receiver(peer(1), &[]));

        let q = FileDropAccessQuery {
            sender_peer_id: peer(1),
            sender_owner: Some("alice@IPA.TEST"),
            sender_groups: &[],
            sender_is_admin: false,
            access_default_allow: true,
            receiver_peer_id: peer(2),
            receiver_label: Some("alice-laptop"),
            receiver_owner: Some("alice@IPA.TEST"),
            receiver_groups: &[],
        };
        assert!(!cfg.check_access(&q).allowed());

        cfg.enabled = true;
        // Still fail-closed for receiver registration without allow_any_receiver or allowlist.
        assert!(!cfg.can_register_receiver(peer(2), &[]));
        cfg.receiver_peers.insert(peer(2));
        assert!(cfg.can_register_receiver(peer(2), &[]));
        assert!(!cfg.can_register_receiver(peer(3), &[]));

        assert!(cfg.check_access(&q).allowed());

        // Empty FileDropResource fails closed.
        assert!(!FileDropResource::default().matches_receiver(peer(2), Some("alice-laptop"), &[]));

        // Cross-owner denied by default.
        let cross = FileDropAccessQuery {
            receiver_owner: Some("bob@IPA.TEST"),
            ..q
        };
        assert!(!cfg.check_access(&cross).allowed());

        // Documented "group:<name>" syntax works in hosts.
        cfg.resources.insert(
            "team-drop".to_owned(),
            FileDropResource {
                hosts: vec!["group:workstations".to_owned()],
                host_groups: Vec::new(),
                max_file_bytes: Some(50 * 1024 * 1024),
            },
        );
        cfg.group_grants
            .insert("eng".to_owned(), vec!["team-drop".to_owned()]);
        let granted = FileDropAccessQuery {
            sender_groups: &["eng".to_owned()],
            receiver_owner: Some("bob@IPA.TEST"),
            receiver_groups: &["workstations".to_owned()],
            ..q
        };
        assert_eq!(
            cfg.check_access(&granted),
            FileDropVerdict::Allowed {
                max_file_bytes: 50 * 1024 * 1024,
                reason: "group eng may use file_transfer:team-drop".to_owned(),
            }
        );
    }

    #[test]
    fn file_drop_target_parser_validates_hex_tokens() {
        assert_eq!(
            FileDropTarget::parse(FILE_DROP_HOST_TARGET),
            Some(FileDropTarget::ReceiverControl)
        );
        let tok = "a".repeat(64);
        assert_eq!(
            FileDropTarget::parse(&format!("{FILE_DROP_SPLICE_PREFIX}{tok}")),
            Some(FileDropTarget::Splice {
                role: FileDropSpliceRole::Receiver,
                token: &tok,
            })
        );
        assert_eq!(
            FileDropTarget::parse(&format!("{FILE_DROP_CONNECT_PREFIX}{tok}")),
            Some(FileDropTarget::Splice {
                role: FileDropSpliceRole::Sender,
                token: &tok,
            })
        );
        assert_eq!(
            FileDropTarget::parse(&format!("{FILE_DROP_CONNECT_PREFIX}short")),
            None
        );
    }

    /// A "laptop" receiver's control stream, with its channel ends held open.
    struct TestReceiver<'a> {
        reg: &'a FileDropRegistry,
        phase: ReceiverCtrlPhase,
        pending: Option<(mpsc::Sender<String>, oneshot::Sender<()>)>,
        meta: ReceiverMeta<'a>,
        _ctrl_rx: mpsc::Receiver<String>,
        _close_rx: oneshot::Receiver<()>,
    }

    impl<'a> TestReceiver<'a> {
        fn new(
            reg: &'a FileDropRegistry,
            events: &'a EventLog,
            peer_id: PeerId,
            owner: &'a str,
        ) -> Self {
            let (ctrl_tx, ctrl_rx) = mpsc::channel(4);
            let (close_tx, close_rx) = oneshot::channel();
            Self {
                reg,
                phase: ReceiverCtrlPhase::AwaitingRegister,
                pending: Some((ctrl_tx, close_tx)),
                meta: ReceiverMeta {
                    peer_id,
                    session_id: SessionId::from_bytes([peer_id.as_bytes()[0]; 16]),
                    label: Some("laptop"),
                    owner: Some(owner),
                    groups: &[],
                    events,
                },
                _ctrl_rx: ctrl_rx,
                _close_rx: close_rx,
            }
        }

        fn ctrl(&mut self, line: &str) -> Option<String> {
            handle_receiver_ctrl_line(
                self.reg,
                &mut self.phase,
                &mut self.pending,
                self.meta,
                line,
            )
        }

        fn register(&mut self) {
            let reply = self.ctrl(
                r#"{"id":1,"method":"receiver.register","params":{"max_file_bytes":1048576}}"#,
            );
            assert!(reply.unwrap().contains("\"ok\":true"));
        }

        fn ready(&mut self, transfer_session_id: impl std::fmt::Display) -> Option<String> {
            self.ctrl(&format!(
                r#"{{"id":2,"method":"drop.ready","params":{{"transfer_session_id":"{transfer_session_id}"}}}}"#
            ))
        }
    }

    fn open_registry() -> FileDropRegistry {
        FileDropRegistry::new(FileDropConfig {
            enabled: true,
            allow_any_receiver: true,
            ..FileDropConfig::default()
        })
    }

    fn alice_phone() -> FileDropCallerContext {
        FileDropCallerContext {
            peer_id: peer(11),
            session_id: SessionId::from_bytes([3; 16]),
            label: Some("alice-phone".to_owned()),
            owner: Some("alice@IPA.TEST".to_owned()),
            groups: Vec::new(),
            privilege: CallerPrivilege::Standard,
            access_default_allow: true,
        }
    }

    #[test]
    fn unauthorized_receivers_are_hidden_from_lookup_and_wrong_owner_ack_is_ignored() {
        let reg = open_registry();
        let events = EventLog::load(None, 32);

        // Alice and Bob each register a "laptop".
        let mut alice = TestReceiver::new(&reg, &events, peer(10), "alice@IPA.TEST");
        // Unregistered drop.ready is rejected.
        assert!(alice.ready("ft-1").unwrap().contains("not registered"));
        alice.register();
        let mut bob = TestReceiver::new(&reg, &events, peer(20), "bob@IPA.TEST");
        bob.register();

        // Alice calling prepare_transfer_splice("laptop") sees ONLY her own "laptop" (no Bob collision).
        let alice_caller = alice_phone();
        let mut prep = reg
            .prepare_transfer_splice(&alice_caller, "laptop")
            .unwrap();
        assert_eq!(prep.receiver_peer_id, peer(10));

        // 1-char hex prefix cannot enumerate receivers.
        assert!(reg.prepare_transfer_splice(&alice_caller, "0").is_err());

        // Bob cannot spoof drop.ready for Alice's pending transfer.
        let _ = bob.ready(&prep.transfer_session_id);
        assert!(prep.ack_rx.try_recv().is_err());

        // Alice's registered receiver resolves it cleanly.
        let _ = alice.ready(&prep.transfer_session_id);
        assert!(matches!(prep.ack_rx.try_recv(), Ok(Ok(()))));

        // cleanup_session_pending removes pending splices for disconnected session.
        reg.cleanup_session_pending(SessionId::from_bytes([3; 16]));
        assert!(reg.inner.lock().unwrap().pending_splices.is_empty());
    }

    // PendingSpliceGuard RAII drop removes pending splice + both tokens + pending_ack (H14/M12).
    #[test]
    fn dropping_the_splice_guard_removes_the_splice_its_tokens_and_ack() {
        let reg = open_registry();
        let events = EventLog::load(None, 32);
        let mut alice = TestReceiver::new(&reg, &events, peer(10), "alice@IPA.TEST");
        alice.register();
        let prep = reg
            .prepare_transfer_splice(&alice_phone(), "laptop")
            .unwrap();
        {
            let _guard = PendingSpliceGuard::new(&reg, prep.transfer_session_id, prep.splice_id);
            assert_eq!(reg.inner.lock().unwrap().pending_splices.len(), 1);
            assert_eq!(reg.inner.lock().unwrap().sender_tokens.len(), 1);
            assert_eq!(reg.inner.lock().unwrap().receiver_tokens.len(), 1);
        }
        let inner = reg.inner.lock().unwrap();
        assert!(inner.pending_splices.is_empty());
        assert!(inner.sender_tokens.is_empty());
        assert!(inner.receiver_tokens.is_empty());
        assert!(inner.pending_acks.is_empty());
    }
}
