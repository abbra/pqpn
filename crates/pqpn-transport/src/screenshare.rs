//! Interactive remote graphics broker (`pqpn screenshare`) for [`crate::Gateway`].
//!
//! Authorized screenshare hosts open a persistent outbound control stream
//! targeting [`SCREENSHARE_HOST_TARGET`] (`@pqpn-screenshare-host`) and exchange
//! newline-delimited JSON-RPC (`pqpn-screenshare-ctrl/v1`). Viewers discover
//! hosts and start/attach/stop sessions via `screenshare.*` methods on
//! `@pqpn-mgmt`.
//!
//! For each session attach, the gateway mints two distinct, single-use,
//! `PeerId`-bound 32-byte tokens with a 30-second TTL:
//! - Host opens `@pqpn-screenshare-splice/<host_token>`
//! - Viewer opens `@pqpn-screenshare-connect/<viewer_token>`
//!
//! Once both halves arrive, the gateway verifies both tokens and `PeerId`s,
//! sends `TcpOpenOk` to both sides, and splices `TcpData` frames in memory.
//! End-to-end post-quantum encryption (`pqpn/v1` nested inside the spliced
//! stream) is performed directly between Viewer and Host, so screen contents
//! and input remain opaque to the gateway while the gateway retains full
//! policy enforcement, audit logging, and instant teardown on revocation.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt::{self, Write as _};
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pqpn_crypto::{PeerId, kdf};
use pqpn_proto::{FrameKind, OpenFailure, PlainFrame, SessionId};
use tokio::sync::{mpsc, oneshot};

use crate::events::{Event, EventLog};
use crate::gateway::{OutFrame, SharedServerSession, StreamMap};

/// Virtual `TcpOpen` target for an authorized screenshare host control stream.
pub const SCREENSHARE_HOST_TARGET: &str = "@pqpn-screenshare-host";

/// Virtual `TcpOpen` prefix for a host opening its half of a pending splice.
pub const SCREENSHARE_SPLICE_PREFIX: &str = "@pqpn-screenshare-splice/";

/// Virtual `TcpOpen` prefix for a viewer opening its half of a pending splice.
pub const SCREENSHARE_CONNECT_PREFIX: &str = "@pqpn-screenshare-connect/";

/// Maximum newline-delimited control line size on `@pqpn-screenshare-host` (16 KiB).
const MAX_CTRL_LINE: usize = 16 * 1024;

/// How long a single-use splice token pair remains valid waiting for both halves.
const SPLICE_TOKEN_TTL: Duration = Duration::from_secs(30);

/// Maximum wait for a host to answer `session.create` or `session.attach`.
const HOST_RPC_TIMEOUT: Duration = Duration::from_secs(20);

/// Maximum profiles one host may advertise.
const MAX_PROFILES_PER_HOST: usize = 32;

/// Maximum pending rendezvous splices tracked across the entire gateway.
const MAX_PENDING_SPLICES_TOTAL: usize = 256;

/// Maximum concurrent read-only shadow viewers per session.
const MAX_SHADOW_VIEWERS_PER_SESSION: usize = 16;

/// Default hard cap on a single screenshare session (8 hours).
pub const DEFAULT_MAX_SESSION_SECS: u64 = 8 * 3600;

/// Default idle timeout for detached persistent sessions (30 minutes).
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 1800;

/// Clipboard direction allowed for a screenshare session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClipboardPolicy {
    /// Clipboard synchronization disabled in both directions (safest default).
    #[default]
    Disabled,
    /// Viewer may paste into the remote host, but host cannot copy to viewer.
    ToHost,
    /// Host may copy to viewer, but viewer cannot paste into the remote host.
    FromHost,
    /// Full bidirectional clipboard synchronization.
    Bidirectional,
}

impl ClipboardPolicy {
    /// Wire/config lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::ToHost => "to-host",
            Self::FromHost => "from-host",
            Self::Bidirectional => "bidirectional",
        }
    }

    /// Return the strictest policy permitted by both `self` and `other`.
    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        match (self, other) {
            (Self::Bidirectional, x) | (x, Self::Bidirectional) => x,
            (Self::ToHost, Self::ToHost) => Self::ToHost,
            (Self::FromHost, Self::FromHost) => Self::FromHost,
            _ => Self::Disabled,
        }
    }
}

impl fmt::Display for ClipboardPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing an invalid [`ClipboardPolicy`] string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseClipboardPolicyError(String);

impl fmt::Display for ParseClipboardPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid clipboard policy `{}` (expected disabled, to-host, from-host, or bidirectional)",
            self.0
        )
    }
}

impl std::error::Error for ParseClipboardPolicyError {}

impl FromStr for ClipboardPolicy {
    type Err = ParseClipboardPolicyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "disabled" | "none" | "off" => Ok(Self::Disabled),
            "to-host" | "to_host" => Ok(Self::ToHost),
            "from-host" | "from_host" => Ok(Self::FromHost),
            "bidirectional" | "both" => Ok(Self::Bidirectional),
            _ => Err(ParseClipboardPolicyError(s.to_owned())),
        }
    }
}

/// File transfer direction allowed for a screenshare session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FileTransferPolicy {
    /// File transfer disabled in both directions (safest default).
    #[default]
    Disabled,
    /// Viewer may upload files to the remote host, but host cannot send files to viewer.
    ToHost,
    /// Host may send files to the viewer, but viewer cannot upload files to the remote host.
    FromHost,
    /// Bidirectional file transfer between viewer and remote host.
    Bidirectional,
}

impl FileTransferPolicy {
    /// Wire/config lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::ToHost => "to-host",
            Self::FromHost => "from-host",
            Self::Bidirectional => "bidirectional",
        }
    }

    /// Return the strictest policy permitted by both `self` and `other`.
    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        match (self, other) {
            (Self::Bidirectional, x) | (x, Self::Bidirectional) => x,
            (Self::ToHost, Self::ToHost) => Self::ToHost,
            (Self::FromHost, Self::FromHost) => Self::FromHost,
            _ => Self::Disabled,
        }
    }

    /// Whether viewer → host uploads are permitted.
    #[must_use]
    pub const fn allows_to_host(self) -> bool {
        matches!(self, Self::ToHost | Self::Bidirectional)
    }

    /// Whether host → viewer downloads are permitted.
    #[must_use]
    pub const fn allows_from_host(self) -> bool {
        matches!(self, Self::FromHost | Self::Bidirectional)
    }
}

impl fmt::Display for FileTransferPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing an invalid [`FileTransferPolicy`] string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseFileTransferPolicyError(String);

impl fmt::Display for ParseFileTransferPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid file_transfer policy `{}` (expected disabled, to-host, from-host, or bidirectional)",
            self.0
        )
    }
}

impl std::error::Error for ParseFileTransferPolicyError {}

impl FromStr for FileTransferPolicy {
    type Err = ParseFileTransferPolicyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "disabled" | "none" | "off" => Ok(Self::Disabled),
            "to-host" | "to_host" => Ok(Self::ToHost),
            "from-host" | "from_host" => Ok(Self::FromHost),
            "bidirectional" | "both" => Ok(Self::Bidirectional),
            _ => Err(ParseFileTransferPolicyError(s.to_owned())),
        }
    }
}

/// Effective capability bounds for a screenshare session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScreenshareCaps {
    /// Restrict the viewer to read-only observation (no pointer/keyboard input).
    pub view_only: bool,
    /// Allowed clipboard sync direction.
    pub clipboard: ClipboardPolicy,
    /// Whether audio redirection is allowed.
    pub audio: bool,
    /// Allowed file transfer direction (default [`FileTransferPolicy::Disabled`]).
    pub file_transfer: FileTransferPolicy,
    /// Hard maximum duration in seconds for one session.
    pub max_session_secs: u64,
}

impl Default for ScreenshareCaps {
    fn default() -> Self {
        Self {
            view_only: false,
            clipboard: ClipboardPolicy::Disabled,
            audio: false,
            file_transfer: FileTransferPolicy::Disabled,
            max_session_secs: DEFAULT_MAX_SESSION_SECS,
        }
    }
}

impl ScreenshareCaps {
    /// Compute the strictest intersection of two capability sets.
    ///
    /// Read-only (`view_only = true`) sessions never allow viewer-to-host file
    /// uploads (`ToHost` is stripped).
    #[must_use]
    pub fn intersect(self, other: Self) -> Self {
        let max_secs = match (self.max_session_secs, other.max_session_secs) {
            (0, x) | (x, 0) => x,
            (a, b) => a.min(b),
        };
        let view_only = self.view_only || other.view_only;
        let mut file_transfer = self.file_transfer.intersect(other.file_transfer);
        if view_only {
            file_transfer = file_transfer.intersect(FileTransferPolicy::FromHost);
        }
        Self {
            view_only,
            clipboard: self.clipboard.intersect(other.clipboard),
            audio: self.audio && other.audio,
            file_transfer,
            max_session_secs: max_secs,
        }
    }

    fn push_json(&self, out: &mut String) {
        out.push('{');
        push_kv_bool(out, "view_only", self.view_only, true);
        push_kv_str(out, "clipboard", self.clipboard.as_str(), false);
        push_kv_bool(out, "audio", self.audio, false);
        push_kv_str(out, "file_transfer", self.file_transfer.as_str(), false);
        push_kv_u64(out, "max_session_secs", self.max_session_secs, false);
        out.push('}');
    }
}

/// One named `[access.screenshare]` resource defining which hosts, profiles,
/// and capabilities a granted group may use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenshareResource {
    /// Resource name (the key under `[access.screenshare]`).
    pub name: String,
    /// Host selectors: host label, peer ID prefix, `"*"`, or `"group:<name>"`.
    pub hosts: Vec<String>,
    /// Allowed profile patterns: exact name (e.g. `"desktop"`) or prefix glob
    /// (`"app:*"`, `"*"`). Empty matches any profile offered by the host.
    pub profiles: Vec<String>,
    /// Capability ceiling imposed by this resource.
    pub caps: ScreenshareCaps,
}

impl ScreenshareResource {
    /// Whether this resource covers a host with `(peer_id, label, groups)`.
    #[must_use]
    pub fn matches_host(
        &self,
        peer_id: PeerId,
        label: Option<&str>,
        host_groups: &[String],
    ) -> bool {
        let peer_hex = peer_id.to_string();
        self.hosts.iter().any(|sel| {
            let sel = sel.trim();
            if sel == "*" {
                return true;
            }
            if let Some(group) = sel.strip_prefix("group:") {
                return host_groups.iter().any(|g| g.eq_ignore_ascii_case(group));
            }
            if let Some(lbl) = label
                && lbl.eq_ignore_ascii_case(sel)
            {
                return true;
            }
            sel.len() >= 8 && peer_hex.starts_with(&sel.to_ascii_lowercase())
        })
    }

    /// Whether this resource covers `profile`.
    #[must_use]
    pub fn matches_profile(&self, profile: &str) -> bool {
        if self.profiles.is_empty() {
            return true;
        }
        self.profiles.iter().any(|pat| {
            if pat == "*" {
                true
            } else if let Some(prefix) = pat.strip_suffix('*') {
                profile.starts_with(prefix)
            } else {
                profile == pat
            }
        })
    }
}

/// Gateway configuration for `[screenshare]` and `[access.screenshare]`.
#[derive(Debug, Clone)]
pub struct ScreenshareConfig {
    /// Master switch; disabled (fail-closed) by default.
    pub enabled: bool,
    /// Global limit on concurrent active + detached sessions.
    pub max_sessions_total: usize,
    /// Default cap on concurrent sessions per host.
    pub max_sessions_per_host: usize,
    /// Cap on concurrent sessions per viewer peer.
    pub max_sessions_per_user: usize,
    /// Default idle timeout for detached persistent sessions.
    pub default_idle_timeout_secs: u64,
    /// Explicit peer IDs authorized to register on `@pqpn-screenshare-host`.
    pub host_peers: HashSet<PeerId>,
    /// `[access.groups]` group names whose members may register as hosts.
    pub host_groups: Vec<String>,
    /// 16-byte `kuipa` `SealId`s whose fresh `200 OK` unlock authorizes a peer
    /// to register as a screenshare host.
    pub host_seals: HashSet<[u8; 16]>,
    /// Lab/test switch allowing any authenticated peer to register as a host.
    pub allow_any_host: bool,
    /// Allow authorized secondary viewers to attach in read-only shadow mode
    /// (`view_only = true`, `clipboard = disabled`) alongside an active owner.
    pub allow_shadowing: bool,
    /// Default file transfer policy ceiling for admin / same-owner sessions when
    /// no explicit `[access.screenshare]` resource rules are configured
    /// (default: `FileTransferPolicy::Disabled`).
    pub default_file_transfer: FileTransferPolicy,
    /// Named `[access.screenshare]` resources.
    pub resources: BTreeMap<String, ScreenshareResource>,
    /// Access group name -> granted `[access.screenshare]` resource names.
    pub group_grants: BTreeMap<String, Vec<String>>,
}

impl Default for ScreenshareConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_sessions_total: 64,
            max_sessions_per_host: 16,
            max_sessions_per_user: 4,
            default_idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_SECS,
            host_peers: HashSet::new(),
            host_groups: Vec::new(),
            host_seals: HashSet::new(),
            allow_any_host: false,
            allow_shadowing: false,
            default_file_transfer: FileTransferPolicy::Disabled,
            resources: BTreeMap::new(),
            group_grants: BTreeMap::new(),
        }
    }
}

/// Decision of [`ScreenshareConfig::check_access`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScreenshareVerdict {
    /// Permitted with the resulting capability ceiling and reason text.
    Allowed {
        /// Effective capabilities permitted by gateway policy.
        caps: ScreenshareCaps,
        /// Human-readable rule that permitted access.
        reason: String,
    },
    /// Denied with a human-readable explanation.
    Denied(String),
}

impl ScreenshareVerdict {
    /// Whether the request is allowed.
    #[must_use]
    pub const fn allowed(&self) -> bool {
        matches!(self, Self::Allowed { .. })
    }
}

/// Inputs to [`ScreenshareConfig::check_access`].
#[derive(Debug, Clone, Copy)]
pub struct ScreenshareAccessQuery<'a> {
    /// Viewer's authenticated ML-DSA peer ID.
    pub viewer_peer_id: PeerId,
    /// Optional viewer owner principal.
    pub viewer_owner: Option<&'a str>,
    /// Access groups matched for the viewer.
    pub viewer_groups: &'a [String],
    /// Whether the viewer holds the gateway administrator role.
    pub viewer_is_admin: bool,
    /// Whether `[access]` defaults to allow when no screenshare rules exist.
    pub access_default_allow: bool,
    /// Target host's ML-DSA peer ID.
    pub host_peer_id: PeerId,
    /// Optional target host display label.
    pub host_label: Option<&'a str>,
    /// Optional target host owner principal.
    pub host_owner: Option<&'a str>,
    /// Access groups matched for the target host.
    pub host_groups: &'a [String],
    /// Optional profile name being requested.
    pub profile: Option<&'a str>,
}

impl ScreenshareConfig {
    /// Whether `peer_id` may register as a screenshare host on `@pqpn-screenshare-host`.
    #[must_use]
    pub fn can_register_host(
        &self,
        peer_id: PeerId,
        peer_groups: &[String],
        unlocked_seals: &[[u8; 16]],
    ) -> bool {
        if !self.enabled {
            return false;
        }
        if self.allow_any_host || self.host_peers.contains(&peer_id) {
            return true;
        }
        if self
            .host_groups
            .iter()
            .any(|hg| peer_groups.iter().any(|pg| pg.eq_ignore_ascii_case(hg)))
        {
            return true;
        }
        unlocked_seals.iter().any(|s| self.host_seals.contains(s))
    }

    /// Evaluate whether the viewer described by `query` may reach the target
    /// screenshare host/profile.
    ///
    /// When `[access.screenshare]` defines resources or grants, access is
    /// fail-closed and requires an explicit grant. When no screenshare access
    /// rules exist and `access_default_allow` is true, a user may reach their
    /// own hosts (matching owner principal, or same peer) and admins may reach
    /// any registered host.
    #[must_use]
    pub fn check_access(&self, query: &ScreenshareAccessQuery<'_>) -> ScreenshareVerdict {
        if !self.enabled {
            return ScreenshareVerdict::Denied("screenshare service is disabled".to_owned());
        }
        let has_rules = !self.resources.is_empty() || !self.group_grants.is_empty();
        if has_rules {
            let mut best: Option<(ScreenshareCaps, String)> = None;
            for group in query.viewer_groups {
                let res_names = self
                    .group_grants
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(group))
                    .map(|(_, v)| v);
                let Some(res_names) = res_names else {
                    continue;
                };
                for res_name in res_names {
                    let Some(res) = self.resources.get(res_name) else {
                        continue;
                    };
                    if !res.matches_host(query.host_peer_id, query.host_label, query.host_groups) {
                        continue;
                    }
                    if let Some(prof) = query.profile
                        && !res.matches_profile(prof)
                    {
                        continue;
                    }
                    best = Some((
                        res.caps,
                        format!("group {group} may use screenshare:{res_name}"),
                    ));
                    break;
                }
                if best.is_some() {
                    break;
                }
            }
            return match best {
                Some((caps, reason)) => ScreenshareVerdict::Allowed { caps, reason },
                None if query.viewer_groups.is_empty() => ScreenshareVerdict::Denied(
                    "in no access group with a screenshare grant".to_owned(),
                ),
                None => ScreenshareVerdict::Denied(format!(
                    "not allowed by screenshare rules for group {}",
                    query.viewer_groups.join(", ")
                )),
            };
        }
        // No explicit `[access.screenshare]` rules: allow own devices (or any
        // host for admins) when `[access]` default is allow.
        if !query.access_default_allow {
            return ScreenshareVerdict::Denied(
                "access.default is deny and no [access.screenshare] rule grants this host"
                    .to_owned(),
            );
        }
        let same_owner = query.viewer_peer_id == query.host_peer_id
            || (query.viewer_owner.is_some() && query.viewer_owner == query.host_owner);
        if query.viewer_is_admin || same_owner {
            ScreenshareVerdict::Allowed {
                caps: ScreenshareCaps {
                    clipboard: ClipboardPolicy::Bidirectional,
                    audio: true,
                    file_transfer: self.default_file_transfer,
                    ..ScreenshareCaps::default()
                },
                reason: if query.viewer_is_admin {
                    "gateway administrator".to_owned()
                } else {
                    "caller owns this screenshare host".to_owned()
                },
            }
        } else {
            ScreenshareVerdict::Denied(
                "host belongs to another owner and no [access.screenshare] grant covers it"
                    .to_owned(),
            )
        }
    }
}

/// One profile advertised by a registered screenshare host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostProfile {
    pub(crate) name: String,
    pub(crate) mode: String,
    pub(crate) backend: String,
    pub(crate) persistent: bool,
}

impl HostProfile {
    fn push_json(&self, out: &mut String) {
        out.push('{');
        push_kv_str(out, "name", &self.name, true);
        push_kv_str(out, "mode", &self.mode, false);
        push_kv_str(out, "backend", &self.backend, false);
        push_kv_bool(out, "persistent", self.persistent, false);
        out.push('}');
    }
}

#[derive(Debug, Clone)]
pub(crate) struct RegisteredHost {
    pub(crate) peer_id: PeerId,
    pub(crate) host_session_id: SessionId,
    pub(crate) host_stream_id: u32,
    pub(crate) label: Option<String>,
    pub(crate) owner: Option<String>,
    pub(crate) groups: Vec<String>,
    pub(crate) os: String,
    pub(crate) arch: String,
    pub(crate) max_sessions: usize,
    pub(crate) backends: Vec<String>,
    pub(crate) host_kem_pk: Option<String>,
    pub(crate) profiles: Vec<HostProfile>,
    pub(crate) connected_unix: u64,
    ctrl_tx: mpsc::Sender<String>,
}

/// Validated screenshare session identifier (1..=64 ASCII `[A-Za-z0-9_-]`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ScreenshareSessionId(String);

impl ScreenshareSessionId {
    pub(crate) fn parse(raw: &str) -> Result<Self, &'static str> {
        if raw.is_empty() || raw.len() > 64 {
            return Err("invalid session_id length");
        }
        if !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err("invalid session_id characters");
        }
        Ok(Self(raw.to_owned()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ScreenshareSessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Which half of a rendezvous splice stream is connecting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpliceRole {
    Host,
    Viewer,
}

/// Parsed virtual `TcpOpen` target belonging to the screenshare broker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScreenshareTarget<'a> {
    HostControl,
    Splice { role: SpliceRole, token: &'a str },
}

impl<'a> ScreenshareTarget<'a> {
    pub(crate) fn parse(target: &'a str) -> Option<Self> {
        if target == SCREENSHARE_HOST_TARGET {
            Some(Self::HostControl)
        } else if let Some(token) = target.strip_prefix(SCREENSHARE_SPLICE_PREFIX) {
            Some(Self::Splice {
                role: SpliceRole::Host,
                token,
            })
        } else {
            target
                .strip_prefix(SCREENSHARE_CONNECT_PREFIX)
                .map(|token| Self::Splice {
                    role: SpliceRole::Viewer,
                    token,
                })
        }
    }
}

/// Caller privilege tier mapped from `@pqpn-mgmt`'s sealed `MgmtRole`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallerPrivilege {
    Standard,
    Observer,
    Admin,
}

impl CallerPrivilege {
    pub(crate) const fn see_all(self) -> bool {
        matches!(self, Self::Observer | Self::Admin)
    }

    pub(crate) const fn is_admin(self) -> bool {
        matches!(self, Self::Admin)
    }
}

/// Viewer-requested input preference (may only narrow policy, never escalate).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum InputPreference {
    #[default]
    PolicyDefault,
    ViewOnly,
}

/// Authenticated caller context for screenshare management RPCs.
#[derive(Debug, Clone)]
pub(crate) struct ViewerContext {
    pub(crate) peer_id: PeerId,
    pub(crate) session_id: SessionId,
    pub(crate) label: Option<String>,
    pub(crate) owner: Option<String>,
    pub(crate) groups: Vec<String>,
    pub(crate) principals: Vec<String>,
    pub(crate) privilege: CallerPrivilege,
    pub(crate) access_default_allow: bool,
}

impl ViewerContext {
    fn access_query<'a>(
        &'a self,
        host: &'a RegisteredHost,
        profile: Option<&'a str>,
    ) -> ScreenshareAccessQuery<'a> {
        ScreenshareAccessQuery {
            viewer_peer_id: self.peer_id,
            viewer_owner: self.owner.as_deref(),
            viewer_groups: &self.groups,
            viewer_is_admin: self.privilege.is_admin(),
            access_default_allow: self.access_default_allow,
            host_peer_id: host.peer_id,
            host_label: host.label.as_deref(),
            host_owner: host.owner.as_deref(),
            host_groups: &host.groups,
            profile,
        }
    }
}

/// Authorization and audit classification for stopping a screenshare session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StopKind {
    UserStop { privilege: CallerPrivilege },
    AdminKick,
}

impl StopKind {
    const fn is_admin(self) -> bool {
        match self {
            Self::UserStop { privilege } => privilege.is_admin(),
            Self::AdminKick => true,
        }
    }

    const fn reason(self) -> &'static str {
        match self {
            Self::UserStop { .. } => "user_stop",
            Self::AdminKick => "admin_kick",
        }
    }

    const fn event_action(self) -> &'static str {
        match self {
            Self::UserStop { .. } => "screenshare.stop",
            Self::AdminKick => "screenshare.kick",
        }
    }
}

/// Whether a splice carries the session owner or a read-only shadow viewer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpliceKind {
    Owner,
    Shadow,
}

/// Summary status of a screenshare session for snapshots and JSON output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionStatus {
    Starting,
    Splicing,
    Active,
    Detached,
    Stopped,
}

impl SessionStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Splicing => "splicing",
            Self::Active => "active",
            Self::Detached => "detached",
            Self::Stopped => "stopped",
        }
    }
}

struct PrimarySplice {
    splice_id: u64,
    abort: oneshot::Sender<()>,
}

struct ShadowSplice {
    splice_id: u64,
    viewer_peer_id: PeerId,
    abort: oneshot::Sender<()>,
}

/// Lifecycle phase of a screenshare session with phase-owned resources.
///
/// Invariants enforced by construction:
/// - `Active` always holds a live `PrimarySplice`.
/// - `Detached` always holds a `since` timestamp and never holds any splice
///   (neither primary nor shadow).
/// - `Stopped` holds no splices.
enum SessionPhase {
    Starting,
    Splicing {
        shadows: Vec<ShadowSplice>,
    },
    Active {
        primary: PrimarySplice,
        shadows: Vec<ShadowSplice>,
    },
    Detached {
        since: u64,
    },
    Stopped,
}

impl SessionPhase {
    const fn status(&self) -> SessionStatus {
        match self {
            Self::Starting => SessionStatus::Starting,
            Self::Splicing { .. } => SessionStatus::Splicing,
            Self::Active { .. } => SessionStatus::Active,
            Self::Detached { .. } => SessionStatus::Detached,
            Self::Stopped => SessionStatus::Stopped,
        }
    }

    const fn is_live(&self) -> bool {
        !matches!(self, Self::Stopped)
    }

    fn shadow_count(&self) -> usize {
        match self {
            Self::Splicing { shadows } | Self::Active { shadows, .. } => shadows.len(),
            Self::Starting | Self::Detached { .. } | Self::Stopped => 0,
        }
    }

    fn abort_all(self) {
        match self {
            Self::Splicing { shadows } => {
                for s in shadows {
                    let _ = s.abort.send(());
                }
            }
            Self::Active { primary, shadows } => {
                let _ = primary.abort.send(());
                for s in shadows {
                    let _ = s.abort.send(());
                }
            }
            Self::Starting | Self::Detached { .. } | Self::Stopped => {}
        }
    }
}

pub(crate) struct ScreenshareSession {
    pub(crate) session_id: ScreenshareSessionId,
    pub(crate) host_peer_id: PeerId,
    pub(crate) host_label: Option<String>,
    pub(crate) viewer_peer_id: PeerId,
    pub(crate) viewer_label: Option<String>,
    pub(crate) profile: String,
    pub(crate) backend: String,
    pub(crate) persistent: bool,
    pub(crate) capabilities: ScreenshareCaps,
    phase: SessionPhase,
    pub(crate) created_unix: u64,
    pub(crate) expires_unix: u64,
}

impl ScreenshareSession {
    fn status(&self) -> SessionStatus {
        self.phase.status()
    }

    fn is_live(&self) -> bool {
        self.phase.is_live()
    }

    fn stop(&mut self) {
        std::mem::replace(&mut self.phase, SessionPhase::Stopped).abort_all();
    }

    fn detach(&mut self, since: u64) {
        std::mem::replace(&mut self.phase, SessionPhase::Detached { since }).abort_all();
    }

    fn begin_owner_splice(&mut self) {
        let prev = std::mem::replace(&mut self.phase, SessionPhase::Starting);
        let shadows = match prev {
            SessionPhase::Active { primary, shadows } => {
                let _ = primary.abort.send(());
                shadows
            }
            SessionPhase::Splicing { shadows } => shadows,
            SessionPhase::Starting | SessionPhase::Detached { .. } | SessionPhase::Stopped => {
                Vec::new()
            }
        };
        self.phase = SessionPhase::Splicing { shadows };
    }

    fn activate_owner_splice(&mut self, primary: PrimarySplice) {
        let prev = std::mem::replace(&mut self.phase, SessionPhase::Starting);
        let shadows = match prev {
            SessionPhase::Active {
                primary: old,
                shadows,
            } => {
                let _ = old.abort.send(());
                shadows
            }
            SessionPhase::Splicing { shadows } => shadows,
            SessionPhase::Starting | SessionPhase::Detached { .. } | SessionPhase::Stopped => {
                Vec::new()
            }
        };
        self.phase = SessionPhase::Active { primary, shadows };
    }

    fn drop_shadows_for_peer(&mut self, peer_id: PeerId) {
        let shadows = match &mut self.phase {
            SessionPhase::Active { shadows, .. } | SessionPhase::Splicing { shadows } => shadows,
            SessionPhase::Starting | SessionPhase::Detached { .. } | SessionPhase::Stopped => {
                return;
            }
        };
        let mut kept = Vec::with_capacity(shadows.len());
        for s in shadows.drain(..) {
            if s.viewer_peer_id == peer_id {
                let _ = s.abort.send(());
            } else {
                kept.push(s);
            }
        }
        *shadows = kept;
    }

    fn remove_shadow(&mut self, splice_id: u64) {
        if let SessionPhase::Active { shadows, .. } | SessionPhase::Splicing { shadows } =
            &mut self.phase
        {
            shadows.retain(|s| s.splice_id != splice_id);
        }
    }

    fn on_primary_closed(&mut self, splice_id: u64, now: u64) {
        let matches = matches!(
            &self.phase,
            SessionPhase::Active { primary, .. } if primary.splice_id == splice_id
        );
        if !matches {
            return;
        }
        if self.persistent {
            self.detach(now);
        } else {
            self.stop();
        }
    }
}

/// Snapshot of a host safe to return outside the registry lock.
#[derive(Debug, Clone)]
pub(crate) struct HostSnapshot {
    pub(crate) peer_id: PeerId,
    pub(crate) label: Option<String>,
    pub(crate) owner: Option<String>,
    pub(crate) os: String,
    pub(crate) arch: String,
    pub(crate) max_sessions: usize,
    pub(crate) active_sessions: usize,
    pub(crate) backends: Vec<String>,
    pub(crate) profiles: Vec<HostProfile>,
    pub(crate) connected_unix: u64,
}

impl HostSnapshot {
    pub(crate) fn push_json(&self, out: &mut String) {
        out.push('{');
        push_kv_str(out, "peer_id", &self.peer_id.to_string(), true);
        push_kv_opt_str(out, "name", self.label.as_deref(), false);
        push_kv_opt_str(out, "owner", self.owner.as_deref(), false);
        push_kv_str(out, "os", &self.os, false);
        push_kv_str(out, "arch", &self.arch, false);
        push_kv_u64(out, "max_sessions", self.max_sessions as u64, false);
        push_kv_u64(out, "active_sessions", self.active_sessions as u64, false);
        push_kv_u64(out, "connected_unix", self.connected_unix, false);
        out.push_str(",\"backends\":[");
        for (i, b) in self.backends.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(out, b);
        }
        out.push_str("],\"profiles\":[");
        for (i, p) in self.profiles.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            p.push_json(out);
        }
        out.push_str("]}");
    }
}

/// Snapshot of a session safe to serialize outside the registry lock.
#[derive(Debug, Clone)]
pub(crate) struct SessionSnapshot {
    pub(crate) session_id: ScreenshareSessionId,
    pub(crate) host_peer_id: PeerId,
    pub(crate) host_label: Option<String>,
    pub(crate) viewer_peer_id: PeerId,
    pub(crate) viewer_label: Option<String>,
    pub(crate) profile: String,
    pub(crate) backend: String,
    pub(crate) persistent: bool,
    pub(crate) capabilities: ScreenshareCaps,
    pub(crate) status: SessionStatus,
    pub(crate) created_unix: u64,
    pub(crate) expires_unix: u64,
    pub(crate) shadow_viewers: usize,
}

impl SessionSnapshot {
    pub(crate) fn push_json(&self, out: &mut String) {
        out.push('{');
        push_kv_str(out, "session_id", self.session_id.as_str(), true);
        push_kv_str(out, "host_peer_id", &self.host_peer_id.to_string(), false);
        push_kv_opt_str(out, "host_name", self.host_label.as_deref(), false);
        push_kv_str(
            out,
            "viewer_peer_id",
            &self.viewer_peer_id.to_string(),
            false,
        );
        push_kv_opt_str(out, "viewer_name", self.viewer_label.as_deref(), false);
        push_kv_str(out, "profile", &self.profile, false);
        push_kv_str(out, "backend", &self.backend, false);
        push_kv_bool(out, "persistent", self.persistent, false);
        push_kv_str(out, "state", self.status.as_str(), false);
        push_kv_u64(out, "created_unix", self.created_unix, false);
        push_kv_u64(out, "expires_unix", self.expires_unix, false);
        push_kv_u64(out, "shadow_viewers", self.shadow_viewers as u64, false);
        out.push_str(",\"capabilities\":");
        self.capabilities.push_json(out);
        out.push('}');
    }
}

/// One half of a brokered splice stream.
pub(crate) struct SpliceEndpoint {
    pub(crate) stream_id: u32,
    pub(crate) rx: mpsc::Receiver<Vec<u8>>,
    pub(crate) session: SharedServerSession,
    pub(crate) out_tx: mpsc::Sender<OutFrame>,
    pub(crate) tcp_streams: StreamMap,
    _guard: StreamCleanupGuard,
}

impl SpliceEndpoint {
    pub(crate) fn new(
        stream_id: u32,
        rx: mpsc::Receiver<Vec<u8>>,
        session: SharedServerSession,
        out_tx: mpsc::Sender<OutFrame>,
        tcp_streams: StreamMap,
        guard: StreamCleanupGuard,
    ) -> Self {
        Self {
            stream_id,
            rx,
            session,
            out_tx,
            tcp_streams,
            _guard: guard,
        }
    }
}

enum SpliceRendezvous {
    WaitingForBoth,
    HostArrived(SpliceEndpoint),
    ViewerArrived(SpliceEndpoint),
}

impl SpliceRendezvous {
    fn into_orphans(self, orphans: &mut Vec<SpliceEndpoint>) {
        match self {
            Self::WaitingForBoth => {}
            Self::HostArrived(ep) | Self::ViewerArrived(ep) => orphans.push(ep),
        }
    }
}

struct PendingSplice {
    session_id: ScreenshareSessionId,
    host_peer_id: PeerId,
    host_session_id: SessionId,
    viewer_peer_id: PeerId,
    viewer_session_id: SessionId,
    host_token: String,
    viewer_token: String,
    expires_at: Instant,
    kind: SpliceKind,
    rendezvous: SpliceRendezvous,
}

struct PendingSpliceSpec {
    session_id: ScreenshareSessionId,
    host_peer_id: PeerId,
    host_session_id: SessionId,
    viewer_peer_id: PeerId,
    viewer_session_id: SessionId,
    host_token: String,
    viewer_token: String,
    kind: SpliceKind,
}

/// Waiter for a host's `session.ready` or `session.failed` reply.
type HostAckTx = oneshot::Sender<Result<HostReadyInfo, String>>;

/// Metadata returned by a host once its session backend is ready.
#[derive(Debug, Clone)]
pub(crate) struct HostReadyInfo {
    pub(crate) backend: String,
    pub(crate) persistent: bool,
}

#[derive(Default)]
struct RegistryInner {
    hosts: HashMap<PeerId, RegisteredHost>,
    sessions: HashMap<ScreenshareSessionId, ScreenshareSession>,
    /// Keyed by `session_id` -> FIFO queue of `(splice_id, ack_tx)` awaiting host reply.
    pending_acks: HashMap<ScreenshareSessionId, VecDeque<(u64, HostAckTx)>>,
    /// Keyed by `splice_id` -> pending splice slot; tokens index into this map.
    splices: HashMap<u64, PendingSplice>,
    host_tokens: HashMap<String, u64>,
    viewer_tokens: HashMap<String, u64>,
    next_splice_id: u64,
}

/// Gateway-wide screenshare host, session, and rendezvous splice broker.
pub(crate) struct ScreenshareRegistry {
    config: ScreenshareConfig,
    inner: Mutex<RegistryInner>,
}

impl fmt::Debug for ScreenshareRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScreenshareRegistry")
            .field("enabled", &self.config.enabled)
            .finish_non_exhaustive()
    }
}

/// Viewer-requested audio preference (may only narrow policy, never escalate).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum AudioPreference {
    /// Follow gateway + host policy.
    #[default]
    PolicyDefault,
    /// Explicitly mute audio even if policy allows it.
    Muted,
}

/// Parameters for starting a new screenshare session via [`ScreenshareRegistry::start_session`].
pub(crate) struct StartSessionReq {
    pub(crate) viewer: ViewerContext,
    pub(crate) host_selector: String,
    pub(crate) profile: String,
    pub(crate) geometry: Option<String>,
    pub(crate) dpi: Option<u32>,
    pub(crate) input: InputPreference,
    pub(crate) audio: AudioPreference,
}

/// How a viewer attaches to an existing screenshare session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttachMode {
    /// Reattach the session owner to a detached session.
    Reattach { input: InputPreference },
    /// Replace the session owner's currently active viewer splice.
    Takeover { input: InputPreference },
    /// Attach an authorized secondary viewer in read-only shadow mode.
    Shadow,
}

impl AttachMode {
    const fn splice_kind(self) -> SpliceKind {
        match self {
            Self::Shadow => SpliceKind::Shadow,
            Self::Reattach { .. } | Self::Takeover { .. } => SpliceKind::Owner,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Shadow => "shadow",
            Self::Takeover { .. } => "takeover",
            Self::Reattach { .. } => "reattach",
        }
    }
}

/// Parameters for attaching to (or shadowing) an existing screenshare session
/// via [`ScreenshareRegistry::attach_session`].
pub(crate) struct AttachSessionReq {
    pub(crate) session_id: ScreenshareSessionId,
    pub(crate) viewer: ViewerContext,
    pub(crate) mode: AttachMode,
}

/// Result returned to the viewer from `screenshare.start` or `screenshare.attach`.
#[derive(Debug, Clone)]
pub(crate) struct StartedSession {
    pub(crate) session_id: ScreenshareSessionId,
    pub(crate) host_peer_id: PeerId,
    pub(crate) host_label: Option<String>,
    pub(crate) host_kem_pk: Option<String>,
    pub(crate) profile: String,
    pub(crate) backend: String,
    pub(crate) connect_target: String,
    pub(crate) expires_unix: u64,
    pub(crate) capabilities: ScreenshareCaps,
}

impl StartedSession {
    pub(crate) fn push_json(&self, out: &mut String) {
        out.push('{');
        push_kv_str(out, "session_id", self.session_id.as_str(), true);
        push_kv_str(out, "host_peer_id", &self.host_peer_id.to_string(), false);
        push_kv_opt_str(out, "host_name", self.host_label.as_deref(), false);
        push_kv_opt_str(out, "host_kem_pk", self.host_kem_pk.as_deref(), false);
        push_kv_str(out, "profile", &self.profile, false);
        push_kv_str(out, "backend", &self.backend, false);
        push_kv_str(out, "connect_target", &self.connect_target, false);
        push_kv_u64(out, "expires_unix", self.expires_unix, false);
        out.push_str(",\"capabilities\":");
        self.capabilities.push_json(out);
        out.push('}');
    }
}

impl ScreenshareRegistry {
    /// Create a new registry with `config`.
    #[must_use]
    pub(crate) fn new(config: ScreenshareConfig) -> Self {
        Self {
            config,
            inner: Mutex::new(RegistryInner::default()),
        }
    }

    /// Access the configured `[screenshare]` policy.
    #[must_use]
    pub(crate) fn config(&self) -> &ScreenshareConfig {
        &self.config
    }

    /// Snapshot hosts and sessions visible to the caller.
    pub(crate) fn list_visible(
        &self,
        viewer: &ViewerContext,
    ) -> (Vec<HostSnapshot>, Vec<SessionSnapshot>) {
        let see_all = viewer.privilege.see_all();
        let mut orphans = Vec::new();
        {
            let Ok(mut inner) = self.inner.lock() else {
                return (Vec::new(), Vec::new());
            };
            Self::purge_expired_locked(
                &mut inner,
                self.config.default_idle_timeout_secs,
                &mut orphans,
            );
            let mut counts: HashMap<PeerId, usize> = HashMap::new();
            for s in inner.sessions.values() {
                if s.is_live() {
                    *counts.entry(s.host_peer_id).or_default() += 1;
                }
            }
            let mut hosts: Vec<HostSnapshot> = inner
                .hosts
                .values()
                .filter(|h| {
                    see_all
                        || self
                            .config
                            .check_access(&viewer.access_query(h, None))
                            .allowed()
                })
                .map(|h| HostSnapshot {
                    peer_id: h.peer_id,
                    label: h.label.clone(),
                    owner: h.owner.clone(),
                    os: h.os.clone(),
                    arch: h.arch.clone(),
                    max_sessions: h.max_sessions,
                    active_sessions: counts.get(&h.peer_id).copied().unwrap_or(0),
                    backends: h.backends.clone(),
                    profiles: h.profiles.clone(),
                    connected_unix: h.connected_unix,
                })
                .collect();
            hosts.sort_by(|a, b| a.label.cmp(&b.label).then(a.peer_id.cmp(&b.peer_id)));

            let mut sessions: Vec<SessionSnapshot> = inner
                .sessions
                .values()
                .filter(|s| s.is_live())
                .filter(|s| {
                    see_all
                        || s.viewer_peer_id == viewer.peer_id
                        || (self.config.allow_shadowing
                            && s.status() == SessionStatus::Active
                            && inner.hosts.get(&s.host_peer_id).is_some_and(|h| {
                                self.config
                                    .check_access(&viewer.access_query(h, Some(&s.profile)))
                                    .allowed()
                            }))
                })
                .map(Self::snapshot_session)
                .collect();
            sessions.sort_by_key(|a| a.created_unix);
            drop(inner);
            close_orphan_endpoints(orphans);
            (hosts, sessions)
        }
    }

    fn authorize_start_locked(
        &self,
        inner: &RegistryInner,
        req: &StartSessionReq,
        events: &EventLog,
    ) -> Result<(PeerId, ScreenshareCaps, HostProfile), String> {
        let live_total = inner.sessions.values().filter(|s| s.is_live()).count();
        if live_total >= self.config.max_sessions_total {
            return Err("gateway screenshare session limit reached".to_owned());
        }
        let live_user = inner
            .sessions
            .values()
            .filter(|s| s.is_live() && s.viewer_peer_id == req.viewer.peer_id)
            .count();
        if live_user >= self.config.max_sessions_per_user {
            return Err("per-user screenshare session limit reached".to_owned());
        }

        let host = Self::find_host_locked(&inner.hosts, &req.host_selector)?;
        let verdict = self
            .config
            .check_access(&req.viewer.access_query(host, Some(&req.profile)));
        let policy_caps = match verdict {
            ScreenshareVerdict::Allowed { caps, .. } => caps,
            ScreenshareVerdict::Denied(reason) => {
                events.record(Event {
                    ts: unix_now(),
                    actor: req.viewer.peer_id.to_string(),
                    action: "screenshare.start".to_owned(),
                    ok: false,
                    target: req.host_selector.clone(),
                    detail: reason.clone(),
                });
                return Err(format!("denied: {reason}"));
            }
        };

        let host_live = inner
            .sessions
            .values()
            .filter(|s| s.is_live() && s.host_peer_id == host.peer_id)
            .count();
        let host_cap = host.max_sessions.min(self.config.max_sessions_per_host);
        if host_live >= host_cap {
            return Err("host screenshare session limit reached".to_owned());
        }

        let profile_info = host
            .profiles
            .iter()
            .find(|p| p.name == req.profile)
            .ok_or_else(|| format!("host does not offer profile `{}`", req.profile))?
            .clone();
        Ok((host.peer_id, policy_caps, profile_info))
    }

    fn prepare_start_session(
        &self,
        req: &StartSessionReq,
        session_id: &ScreenshareSessionId,
        host_token: &str,
        viewer_token: &str,
        ack_tx: HostAckTx,
        events: &EventLog,
    ) -> Result<PreparedStart, String> {
        let mut orphans = Vec::new();
        let res = {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| "screenshare registry poisoned")?;
            Self::purge_expired_locked(
                &mut inner,
                self.config.default_idle_timeout_secs,
                &mut orphans,
            );
            if inner.splices.len() >= MAX_PENDING_SPLICES_TOTAL {
                return Err("too many pending screenshare splices".to_owned());
            }

            let (host_peer_id, policy_caps, profile_info) =
                self.authorize_start_locked(&inner, req, events)?;
            let host = inner
                .hosts
                .get(&host_peer_id)
                .ok_or_else(|| "screenshare host is offline".to_owned())?;

            let mut caps = policy_caps;
            if req.input == InputPreference::ViewOnly {
                caps.view_only = true;
            }
            if req.audio == AudioPreference::Muted {
                caps.audio = false;
            }
            let now = unix_now();
            let max_secs = if caps.max_session_secs == 0 {
                DEFAULT_MAX_SESSION_SECS
            } else {
                caps.max_session_secs
            };
            let expires_unix = now.saturating_add(max_secs);
            let host_session_id = host.host_session_id;
            let host_label = host.label.clone();
            let host_kem_pk = host.host_kem_pk.clone();
            let host_ctrl = host.ctrl_tx.clone();

            inner.sessions.insert(
                session_id.clone(),
                ScreenshareSession {
                    session_id: session_id.clone(),
                    host_peer_id,
                    host_label: host_label.clone(),
                    viewer_peer_id: req.viewer.peer_id,
                    viewer_label: req.viewer.label.clone(),
                    profile: req.profile.clone(),
                    backend: profile_info.backend.clone(),
                    persistent: profile_info.persistent,
                    capabilities: caps,
                    phase: SessionPhase::Starting,
                    created_unix: now,
                    expires_unix,
                },
            );
            let splice_id = Self::insert_splice_locked(
                &mut inner,
                PendingSpliceSpec {
                    session_id: session_id.clone(),
                    host_peer_id,
                    host_session_id,
                    viewer_peer_id: req.viewer.peer_id,
                    viewer_session_id: req.viewer.session_id,
                    host_token: host_token.to_owned(),
                    viewer_token: viewer_token.to_owned(),
                    kind: SpliceKind::Owner,
                },
            );
            inner
                .pending_acks
                .entry(session_id.clone())
                .or_default()
                .push_back((splice_id, ack_tx));

            let create_msg = format_session_create_msg(
                session_id,
                req,
                &profile_info.backend,
                caps,
                max_secs,
                host_token,
            );
            Ok(PreparedStart {
                host_peer_id,
                host_label,
                host_kem_pk,
                host_ctrl,
                caps,
                expires_unix,
                create_msg,
            })
        };
        close_orphan_endpoints(orphans);
        res
    }

    /// Start a new screenshare session on an authorized online host.
    pub(crate) async fn start_session(
        &self,
        req: StartSessionReq,
        events: &EventLog,
    ) -> Result<StartedSession, String> {
        if !self.config.enabled {
            return Err("screenshare service is disabled".to_owned());
        }
        let session_id = ScreenshareSessionId(random_hex::<16>()?);
        let host_token = random_hex::<32>()?;
        let viewer_token = random_hex::<32>()?;
        let (ack_tx, ack_rx) = oneshot::channel();

        let PreparedStart {
            host_peer_id,
            host_label,
            host_kem_pk,
            host_ctrl,
            caps,
            expires_unix,
            create_msg,
        } = self.prepare_start_session(
            &req,
            &session_id,
            &host_token,
            &viewer_token,
            ack_tx,
            events,
        )?;

        if host_ctrl.send(create_msg).await.is_err() {
            self.cleanup_failed_start(&session_id);
            return Err("screenshare host disconnected".to_owned());
        }

        let ready = match tokio::time::timeout(HOST_RPC_TIMEOUT, ack_rx).await {
            Ok(Ok(Ok(info))) => info,
            Ok(Ok(Err(err))) => {
                self.cleanup_failed_start(&session_id);
                events.record(Event {
                    ts: unix_now(),
                    actor: req.viewer.peer_id.to_string(),
                    action: "screenshare.start".to_owned(),
                    ok: false,
                    target: host_label.unwrap_or_else(|| host_peer_id.to_string()),
                    detail: err.clone(),
                });
                return Err(err);
            }
            Ok(Err(_)) | Err(_) => {
                self.cleanup_failed_start(&session_id);
                return Err("screenshare host timed out starting session".to_owned());
            }
        };

        let ok = self.inner.lock().is_ok_and(|mut inner| {
            if let Some(sess) = inner.sessions.get_mut(&session_id)
                && sess.status() == SessionStatus::Starting
            {
                sess.begin_owner_splice();
                sess.backend.clone_from(&ready.backend);
                sess.persistent = ready.persistent;
                true
            } else {
                false
            }
        });
        if !ok {
            self.cleanup_failed_start(&session_id);
            return Err("session was terminated before startup completed".to_owned());
        }

        events.record(Event {
            ts: unix_now(),
            actor: req.viewer.peer_id.to_string(),
            action: "screenshare.start".to_owned(),
            ok: true,
            target: session_id.to_string(),
            detail: format!(
                "host={} profile={}",
                host_label.as_deref().unwrap_or(""),
                req.profile
            ),
        });

        Ok(StartedSession {
            session_id,
            host_peer_id,
            host_label,
            host_kem_pk,
            profile: req.profile,
            backend: ready.backend,
            connect_target: format!("{SCREENSHARE_CONNECT_PREFIX}{viewer_token}"),
            expires_unix,
            capabilities: caps,
        })
    }

    /// Reattach to a detached session, take over the caller's own active
    /// session (`takeover = true`), or attach as a concurrent read-only shadow
    /// observer (`shadow = true`, when `allow_shadowing` is enabled).
    pub(crate) async fn attach_session(
        &self,
        req: AttachSessionReq,
        events: &EventLog,
    ) -> Result<StartedSession, String> {
        if !self.config.enabled {
            return Err("screenshare service is disabled".to_owned());
        }
        let host_token = random_hex::<32>()?;
        let viewer_token = random_hex::<32>()?;
        let (ack_tx, ack_rx) = oneshot::channel();
        let PreparedAttach {
            started,
            host_ctrl,
            attach_msg,
            splice_id,
            prev_status,
        } = self.prepare_attach(&req, &host_token, &viewer_token, ack_tx)?;
        if host_ctrl.send(attach_msg).await.is_err() {
            self.cleanup_failed_attach(&req.session_id, splice_id, req.mode, prev_status);
            return Err("screenshare host disconnected".to_owned());
        }
        match tokio::time::timeout(HOST_RPC_TIMEOUT, ack_rx).await {
            Ok(Ok(Ok(_))) => {}
            Ok(Ok(Err(err))) => {
                self.cleanup_failed_attach(&req.session_id, splice_id, req.mode, prev_status);
                return Err(err);
            }
            Ok(Err(_)) | Err(_) => {
                self.cleanup_failed_attach(&req.session_id, splice_id, req.mode, prev_status);
                return Err("screenshare host timed out attaching session".to_owned());
            }
        }
        events.record(Event {
            ts: unix_now(),
            actor: req.viewer.peer_id.to_string(),
            action: "screenshare.attach".to_owned(),
            ok: true,
            target: req.session_id.to_string(),
            detail: req.mode.label().to_owned(),
        });
        Ok(started)
    }

    fn authorize_shadow_attach(
        &self,
        req: &AttachSessionReq,
        sess: &ScreenshareSession,
        host: &RegisteredHost,
    ) -> Result<ScreenshareCaps, String> {
        if !self.config.allow_shadowing {
            return Err("multi-viewer shadowing is disabled on this gateway".to_owned());
        }
        let SessionPhase::Active { shadows, .. } = &sess.phase else {
            return Err("cannot shadow: session is not active".to_owned());
        };
        if shadows.len() >= MAX_SHADOW_VIEWERS_PER_SESSION {
            return Err("shadow viewer limit reached for this session".to_owned());
        }
        let has_rules = !self.config.resources.is_empty() || !self.config.group_grants.is_empty();
        if (has_rules
            || (!req.viewer.privilege.is_admin() && sess.viewer_peer_id != req.viewer.peer_id))
            && let ScreenshareVerdict::Denied(reason) = self
                .config
                .check_access(&req.viewer.access_query(host, Some(&sess.profile)))
        {
            return Err(format!("denied: {reason}"));
        }
        Ok(ScreenshareCaps {
            view_only: true,
            clipboard: ClipboardPolicy::Disabled,
            audio: false,
            file_transfer: FileTransferPolicy::Disabled,
            max_session_secs: sess.capabilities.max_session_secs,
        })
    }

    fn authorize_owner_attach(
        &self,
        req: &AttachSessionReq,
        sess: &ScreenshareSession,
        host: &RegisteredHost,
        input: InputPreference,
    ) -> Result<ScreenshareCaps, String> {
        if sess.viewer_peer_id != req.viewer.peer_id {
            return Err(
                "forbidden: only the session owner may attach (use shadow=true for view-only observation)"
                    .to_owned(),
            );
        }
        let policy_caps = match self
            .config
            .check_access(&req.viewer.access_query(host, Some(&sess.profile)))
        {
            ScreenshareVerdict::Allowed { caps, .. } => caps,
            ScreenshareVerdict::Denied(reason) => return Err(format!("denied: {reason}")),
        };
        if matches!(req.mode, AttachMode::Reattach { .. })
            && sess.status() != SessionStatus::Detached
        {
            return Err(
                "session already attached (pass takeover=true to replace the active viewer)"
                    .to_owned(),
            );
        }
        if matches!(req.mode, AttachMode::Takeover { .. })
            && sess.status() == SessionStatus::Starting
        {
            return Err("session is still starting".to_owned());
        }
        let mut c = sess.capabilities.intersect(policy_caps);
        if input == InputPreference::ViewOnly {
            c.view_only = true;
        }
        Ok(c)
    }

    fn prepare_attach(
        &self,
        req: &AttachSessionReq,
        host_token: &str,
        viewer_token: &str,
        ack_tx: HostAckTx,
    ) -> Result<PreparedAttach, String> {
        let mut orphans = Vec::new();
        let res = {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| "screenshare registry poisoned")?;
            Self::purge_expired_locked(
                &mut inner,
                self.config.default_idle_timeout_secs,
                &mut orphans,
            );
            if inner.splices.len() >= MAX_PENDING_SPLICES_TOTAL {
                return Err("too many pending screenshare splices".to_owned());
            }

            let sess = inner
                .sessions
                .get(&req.session_id)
                .ok_or_else(|| format!("no screenshare session `{}`", req.session_id))?;
            if !sess.is_live() {
                return Err("session has ended".to_owned());
            }
            let host_info = inner
                .hosts
                .get(&sess.host_peer_id)
                .ok_or_else(|| "screenshare host is offline".to_owned())?;
            let caps = match req.mode {
                AttachMode::Shadow => self.authorize_shadow_attach(req, sess, host_info)?,
                AttachMode::Reattach { input } | AttachMode::Takeover { input } => {
                    self.authorize_owner_attach(req, sess, host_info, input)?
                }
            };
            let (host_peer_id, host_label, profile, backend, expires_unix, prev_status) = (
                sess.host_peer_id,
                sess.host_label.clone(),
                sess.profile.clone(),
                sess.backend.clone(),
                sess.expires_unix,
                sess.status(),
            );
            let (host_session_id, host_kem_pk, host_ctrl) = (
                host_info.host_session_id,
                host_info.host_kem_pk.clone(),
                host_info.ctrl_tx.clone(),
            );

            if req.mode.splice_kind() == SpliceKind::Owner {
                Self::remove_splices_for_session_filtered(
                    &mut inner,
                    &req.session_id,
                    SpliceKind::Owner,
                    &mut orphans,
                );
                if let Some(sess) = inner.sessions.get_mut(&req.session_id) {
                    sess.begin_owner_splice();
                }
            }

            let splice_id = Self::insert_splice_locked(
                &mut inner,
                PendingSpliceSpec {
                    session_id: req.session_id.clone(),
                    host_peer_id,
                    host_session_id,
                    viewer_peer_id: req.viewer.peer_id,
                    viewer_session_id: req.viewer.session_id,
                    host_token: host_token.to_owned(),
                    viewer_token: viewer_token.to_owned(),
                    kind: req.mode.splice_kind(),
                },
            );
            inner
                .pending_acks
                .entry(req.session_id.clone())
                .or_default()
                .push_back((splice_id, ack_tx));

            Ok(PreparedAttach {
                started: StartedSession {
                    session_id: req.session_id.clone(),
                    host_peer_id,
                    host_label,
                    host_kem_pk,
                    profile,
                    backend,
                    connect_target: format!("{SCREENSHARE_CONNECT_PREFIX}{viewer_token}"),
                    expires_unix,
                    capabilities: caps,
                },
                host_ctrl,
                attach_msg: format_session_attach_msg(req, caps, host_token),
                splice_id,
                prev_status,
            })
        };
        close_orphan_endpoints(orphans);
        res
    }

    fn cleanup_failed_attach(
        &self,
        session_id: &ScreenshareSessionId,
        splice_id: u64,
        mode: AttachMode,
        prev_status: SessionStatus,
    ) {
        let mut orphans = Vec::new();
        if let Ok(mut inner) = self.inner.lock() {
            if let Some(slot) = inner.splices.remove(&splice_id) {
                inner.host_tokens.remove(&slot.host_token);
                inner.viewer_tokens.remove(&slot.viewer_token);
                slot.rendezvous.into_orphans(&mut orphans);
            }
            if let Some(queue) = inner.pending_acks.get_mut(session_id) {
                queue.retain(|(id, _)| *id != splice_id);
                if queue.is_empty() {
                    inner.pending_acks.remove(session_id);
                }
            }
            if mode.splice_kind() == SpliceKind::Owner
                && let Some(sess) = inner.sessions.get_mut(session_id)
                && sess.status() == SessionStatus::Splicing
            {
                if prev_status == SessionStatus::Detached || sess.persistent {
                    sess.detach(unix_now());
                } else {
                    sess.stop();
                }
            }
        }
        close_orphan_endpoints(orphans);
    }

    /// Stop or kick a screenshare session, immediately aborting its active
    /// splice and notifying the host.
    pub(crate) async fn stop_session(
        &self,
        session_id: &ScreenshareSessionId,
        actor: PeerId,
        kind: StopKind,
        events: &EventLog,
    ) -> Result<bool, String> {
        let mut orphans = Vec::new();
        let reason = kind.reason();
        let host_notify = {
            let Ok(mut inner) = self.inner.lock() else {
                return Err("screenshare registry poisoned".to_owned());
            };
            let Some(sess) = inner.sessions.get_mut(session_id) else {
                return Ok(false);
            };
            if !kind.is_admin() && sess.viewer_peer_id != actor {
                return Err("forbidden: only the session owner or an admin may stop it".to_owned());
            }
            sess.stop();
            let host_peer_id = sess.host_peer_id;
            Self::fail_pending_acks_locked(
                &mut inner,
                session_id,
                &format!("session terminated: {reason}"),
            );
            Self::remove_splices_for_session_locked(&mut inner, session_id, &mut orphans);
            inner.hosts.get(&host_peer_id).map(|h| h.ctrl_tx.clone())
        };
        close_orphan_endpoints(orphans);

        if let Some(ctrl) = host_notify {
            let mut msg = String::from(r#"{"method":"session.terminate","params":{"#);
            push_kv_str(&mut msg, "session_id", session_id.as_str(), true);
            push_kv_str(&mut msg, "reason", reason, false);
            msg.push_str("}}\n");
            let _ = ctrl.send(msg).await;
        }

        events.record(Event {
            ts: unix_now(),
            actor: actor.to_string(),
            action: kind.event_action().to_owned(),
            ok: true,
            target: session_id.to_string(),
            detail: reason.to_owned(),
        });
        Ok(true)
    }

    /// Immediately terminate every screenshare session owned by or hosted on
    /// `peer_id` (called on `peers.suspend`, `peers.revoke`, `sessions.kick`).
    pub(crate) async fn terminate_peer_sessions(&self, peer_id: PeerId, reason: &str) -> usize {
        let mut to_notify: Vec<(ScreenshareSessionId, mpsc::Sender<String>)> = Vec::new();
        let mut orphans = Vec::new();
        {
            let Ok(mut inner) = self.inner.lock() else {
                return 0;
            };
            let affected: Vec<ScreenshareSessionId> = inner
                .sessions
                .iter()
                .filter(|(_, s)| {
                    s.is_live() && (s.viewer_peer_id == peer_id || s.host_peer_id == peer_id)
                })
                .map(|(id, _)| id.clone())
                .collect();
            for sid in &affected {
                if let Some(sess) = inner.sessions.get_mut(sid) {
                    sess.stop();
                    let host_peer = sess.host_peer_id;
                    if let Some(host) = inner.hosts.get(&host_peer) {
                        to_notify.push((sid.clone(), host.ctrl_tx.clone()));
                    }
                }
                Self::fail_pending_acks_locked(
                    &mut inner,
                    sid,
                    &format!("session terminated: {reason}"),
                );
                Self::remove_splices_for_session_locked(&mut inner, sid, &mut orphans);
            }
            // Purge any pending splices (including pending shadow attaches) where
            // this revoked peer is either viewer or host.
            let peer_splice_ids: Vec<u64> = inner
                .splices
                .iter()
                .filter(|(_, s)| s.viewer_peer_id == peer_id || s.host_peer_id == peer_id)
                .map(|(id, _)| *id)
                .collect();
            for id in peer_splice_ids {
                if let Some(slot) = inner.splices.remove(&id) {
                    inner.host_tokens.remove(&slot.host_token);
                    inner.viewer_tokens.remove(&slot.viewer_token);
                    slot.rendezvous.into_orphans(&mut orphans);
                }
            }
            // Also immediately drop any read-only shadow splices held by this revoked peer.
            for sess in inner.sessions.values_mut() {
                sess.drop_shadows_for_peer(peer_id);
            }
            if inner.hosts.remove(&peer_id).is_some() {
                tracing::info!(%peer_id, %reason, "unregistered revoked screenshare host");
            }
        }
        close_orphan_endpoints(orphans);
        let count = to_notify.len();
        for (sid, ctrl) in to_notify {
            let mut msg = String::from(r#"{"method":"session.terminate","params":{"#);
            push_kv_str(&mut msg, "session_id", sid.as_str(), true);
            push_kv_str(&mut msg, "reason", reason, false);
            msg.push_str("}}\n");
            let _ = ctrl.send(msg).await;
        }
        count
    }

    fn activate_matched_splice_locked(
        inner: &mut RegistryInner,
        splice_id: u64,
        role: SpliceRole,
        slot: PendingSplice,
        host_ep: SpliceEndpoint,
        viewer_ep: SpliceEndpoint,
        orphans: &mut Vec<SpliceEndpoint>,
    ) -> Result<ActiveSplice, OpenFailure> {
        let reject = |h: SpliceEndpoint, v: SpliceEndpoint, orphans: &mut Vec<SpliceEndpoint>| {
            // Only the already-parked peer needs an async TcpClose; the
            // newly arriving caller receives Err(OpenFailure::Denied).
            match role {
                SpliceRole::Host => orphans.push(v),
                SpliceRole::Viewer => orphans.push(h),
            }
            OpenFailure::Denied
        };
        let now_unix = unix_now();
        let Some(sess) = inner.sessions.get_mut(&slot.session_id) else {
            return Err(reject(host_ep, viewer_ep, orphans));
        };
        if !sess.is_live() || sess.expires_unix <= now_unix {
            return Err(reject(host_ep, viewer_ep, orphans));
        }
        let (abort_tx, abort_rx) = oneshot::channel();
        match slot.kind {
            SpliceKind::Shadow => {
                let SessionPhase::Active { shadows, .. } = &mut sess.phase else {
                    return Err(reject(host_ep, viewer_ep, orphans));
                };
                shadows.push(ShadowSplice {
                    splice_id,
                    viewer_peer_id: slot.viewer_peer_id,
                    abort: abort_tx,
                });
            }
            SpliceKind::Owner => {
                sess.activate_owner_splice(PrimarySplice {
                    splice_id,
                    abort: abort_tx,
                });
            }
        }
        let expires_unix = sess.expires_unix;
        Ok(ActiveSplice {
            session_id: slot.session_id,
            splice_id,
            kind: slot.kind,
            host_ep,
            viewer_ep,
            abort_rx,
            expires_unix,
        })
    }

    /// Attach a host or viewer half to a pending rendezvous splice.
    ///
    /// Returns `Ok(())` if the token matched both the authenticated `peer_id`
    /// and the exact outer `pqpn/v1` `outer_session_id` (either parked waiting
    /// for its peer or immediately spliced), or `Err(OpenFailure::Denied)` if
    /// invalid, expired, or bound to another peer or outer connection.
    pub(crate) fn attach_splice_endpoint(
        self: &Arc<Self>,
        role: SpliceRole,
        token: &str,
        peer_id: PeerId,
        outer_session_id: SessionId,
        ep: SpliceEndpoint,
    ) -> Result<(), OpenFailure> {
        let mut orphans = Vec::new();
        let outcome: Result<Option<ActiveSplice>, OpenFailure> = (|| {
            let Ok(mut inner) = self.inner.lock() else {
                return Err(OpenFailure::Busy);
            };
            Self::purge_expired_locked(
                &mut inner,
                self.config.default_idle_timeout_secs,
                &mut orphans,
            );
            let splice_id = match role {
                SpliceRole::Host => inner.host_tokens.remove(token),
                SpliceRole::Viewer => inner.viewer_tokens.remove(token),
            };
            let Some(splice_id) = splice_id else {
                return Err(OpenFailure::Denied);
            };
            let Some(slot) = inner.splices.get(&splice_id) else {
                return Err(OpenFailure::Denied);
            };
            let (expected_peer, expected_session) = match role {
                SpliceRole::Host => (slot.host_peer_id, slot.host_session_id),
                SpliceRole::Viewer => (slot.viewer_peer_id, slot.viewer_session_id),
            };
            if expected_peer != peer_id
                || expected_session != outer_session_id
                || slot.expires_at <= Instant::now()
            {
                if let Some(r) = inner.splices.remove(&splice_id) {
                    inner.host_tokens.remove(&r.host_token);
                    inner.viewer_tokens.remove(&r.viewer_token);
                    r.rendezvous.into_orphans(&mut orphans);
                }
                return Err(OpenFailure::Denied);
            }
            let Some(mut slot) = inner.splices.remove(&splice_id) else {
                return Err(OpenFailure::Denied);
            };
            let rendezvous =
                std::mem::replace(&mut slot.rendezvous, SpliceRendezvous::WaitingForBoth);
            let pair = match (role, rendezvous) {
                (SpliceRole::Host, SpliceRendezvous::WaitingForBoth) => {
                    slot.rendezvous = SpliceRendezvous::HostArrived(ep);
                    inner.splices.insert(splice_id, slot);
                    return Ok(None);
                }
                (SpliceRole::Viewer, SpliceRendezvous::WaitingForBoth) => {
                    slot.rendezvous = SpliceRendezvous::ViewerArrived(ep);
                    inner.splices.insert(splice_id, slot);
                    return Ok(None);
                }
                (SpliceRole::Host, SpliceRendezvous::ViewerArrived(viewer_ep)) => (ep, viewer_ep),
                (SpliceRole::Viewer, SpliceRendezvous::HostArrived(host_ep)) => (host_ep, ep),
                (SpliceRole::Host, SpliceRendezvous::HostArrived(existing))
                | (SpliceRole::Viewer, SpliceRendezvous::ViewerArrived(existing)) => {
                    orphans.push(existing);
                    return Err(OpenFailure::Denied);
                }
            };
            let (host_ep, viewer_ep) = pair;
            Self::activate_matched_splice_locked(
                &mut inner,
                splice_id,
                role,
                slot,
                host_ep,
                viewer_ep,
                &mut orphans,
            )
            .map(Some)
        })();

        close_orphan_endpoints(orphans);
        let matched = outcome?;
        if let Some(splice) = matched {
            let reg = Arc::clone(self);
            tokio::spawn(async move {
                run_splice(reg, splice).await;
            });
        }
        Ok(())
    }

    async fn drain_host_ctrl_lines(
        self: &Arc<Self>,
        buf: &mut Vec<u8>,
        meta: &HostPeerMeta<'_>,
        ctrl_tx: &mpsc::Sender<String>,
        registration: &mut Option<HostRegistrationGuard>,
        events: &EventLog,
        io: &HostStreamIo<'_>,
    ) -> bool {
        while let Some(nl) = buf.iter().position(|&b| b == b'\n') {
            if nl > MAX_CTRL_LINE {
                let _ = send_tcp_bytes(
                    io.session,
                    io.stream_id,
                    b"{\"id\":0,\"ok\":false,\"error\":\"control line exceeds limit\"}\n".to_vec(),
                    io.out_tx,
                )
                .await;
                return false;
            }
            let line: Vec<u8> = buf.drain(..=nl).collect();
            let trimmed = line.strip_suffix(b"\n").unwrap_or(&line);
            let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
            if trimmed.is_empty() {
                continue;
            }
            if let Some(mut text) =
                self.handle_host_line(trimmed, meta, ctrl_tx, registration, events)
            {
                text.push('\n');
                if !send_tcp_bytes(io.session, io.stream_id, text.into_bytes(), io.out_tx).await {
                    return false;
                }
            }
        }
        if buf.len() > MAX_CTRL_LINE {
            let _ = send_tcp_bytes(
                io.session,
                io.stream_id,
                b"{\"id\":0,\"ok\":false,\"error\":\"control line exceeds limit\"}\n".to_vec(),
                io.out_tx,
            )
            .await;
            return false;
        }
        true
    }

    /// Spawn the persistent `@pqpn-screenshare-host` JSON-RPC control loop for
    /// an already-authorized host peer.
    pub(crate) fn spawn_host_stream(self: &Arc<Self>, init: HostStreamInit) {
        let HostStreamInit {
            peer_id,
            host_session_id,
            label,
            owner,
            groups,
            stream_id,
            mut rx,
            session,
            out_tx,
            tcp_streams,
            guard,
            events,
        } = init;
        let reg = Arc::clone(self);
        tokio::spawn(async move {
            let _guard = guard;
            let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<String>(64);
            send_frame_on(
                &session,
                FrameKind::TcpOpenOk,
                stream_id,
                Vec::new(),
                &out_tx,
            )
            .await;

            let meta = HostPeerMeta {
                peer_id,
                host_session_id,
                host_stream_id: stream_id,
                label: label.as_deref(),
                owner: owner.as_deref(),
                groups: &groups,
            };
            let io = HostStreamIo {
                session: &session,
                stream_id,
                out_tx: &out_tx,
            };
            let mut buf: Vec<u8> = Vec::new();
            // RAII guard ensures `unregister_host` runs even if this task is
            // aborted/cancelled before exiting the select loop.
            let mut registration: Option<HostRegistrationGuard> = None;
            loop {
                tokio::select! {
                    Some(outbound) = ctrl_rx.recv() => {
                        if !send_tcp_bytes(&session, stream_id, outbound.into_bytes(), &out_tx).await {
                            break;
                        }
                    }
                    incoming = rx.recv() => {
                        let Some(chunk) = incoming else { break };
                        buf.extend_from_slice(&chunk);
                        if !reg.drain_host_ctrl_lines(
                            &mut buf, &meta, &ctrl_tx, &mut registration, &events, &io,
                        ).await {
                            break;
                        }
                    }
                }
            }
            drop(registration);
            send_frame_on(
                &session,
                FrameKind::TcpClose,
                stream_id,
                Vec::new(),
                &out_tx,
            )
            .await;
            let _ = tcp_streams.lock().await.remove(&stream_id);
        });
    }

    fn handle_host_register(
        self: &Arc<Self>,
        reg_msg: HostRegisterParams,
        meta: &HostPeerMeta<'_>,
        ctrl_tx: &mpsc::Sender<String>,
        registration: &mut Option<HostRegistrationGuard>,
        events: &EventLog,
    ) -> String {
        if reg_msg.profiles.len() > MAX_PROFILES_PER_HOST {
            return encode_err(reg_msg.id, "too many profiles");
        }
        let max_sessions = reg_msg
            .max_sessions
            .unwrap_or(self.config.max_sessions_per_host)
            .clamp(1, self.config.max_sessions_per_host.max(1));
        let backends = if reg_msg.backends.is_empty() {
            vec!["rdp".to_owned()]
        } else {
            reg_msg.backends
        };
        let host = RegisteredHost {
            peer_id: meta.peer_id,
            host_session_id: meta.host_session_id,
            host_stream_id: meta.host_stream_id,
            label: meta.label.map(ToOwned::to_owned),
            owner: meta.owner.map(ToOwned::to_owned),
            groups: meta.groups.to_vec(),
            os: reg_msg.os.unwrap_or_else(|| "linux".to_owned()),
            arch: reg_msg.arch.unwrap_or_else(|| "x86_64".to_owned()),
            max_sessions,
            backends,
            host_kem_pk: reg_msg.host_kem_pk,
            profiles: reg_msg.profiles,
            connected_unix: unix_now(),
            ctrl_tx: ctrl_tx.clone(),
        };
        if let Ok(mut inner) = self.inner.lock() {
            inner.hosts.insert(meta.peer_id, host);
        }
        if registration.is_none() {
            *registration = Some(HostRegistrationGuard {
                registry: Arc::clone(self),
                peer_id: meta.peer_id,
                host_session_id: meta.host_session_id,
                host_stream_id: meta.host_stream_id,
            });
        }
        events.record(Event {
            ts: unix_now(),
            actor: meta.peer_id.to_string(),
            action: "host.register".to_owned(),
            ok: true,
            target: meta.label.unwrap_or("").to_owned(),
            detail: format!("max_sessions={max_sessions}"),
        });
        let mut res = String::from("{");
        push_kv_str(&mut res, "peer_id", &meta.peer_id.to_string(), true);
        push_kv_opt_str(&mut res, "name", meta.label, false);
        res.push('}');
        encode_ok(reg_msg.id, &res)
    }

    fn handle_host_line(
        self: &Arc<Self>,
        line: &[u8],
        meta: &HostPeerMeta<'_>,
        ctrl_tx: &mpsc::Sender<String>,
        registration: &mut Option<HostRegistrationGuard>,
        events: &EventLog,
    ) -> Option<String> {
        let Ok(text) = std::str::from_utf8(line) else {
            return Some(r#"{"id":0,"ok":false,"error":"invalid utf-8"}"#.to_owned());
        };
        let Ok(msg) = parse_host_msg(text) else {
            return Some(r#"{"id":0,"ok":false,"error":"malformed json"}"#.to_owned());
        };
        let peer_id = meta.peer_id;
        match msg {
            HostControlMsg::Register(reg_msg) => {
                Some(self.handle_host_register(reg_msg, meta, ctrl_tx, registration, events))
            }
            HostControlMsg::SessionReady {
                session_id,
                backend,
                persistent,
            } => {
                if registration.is_some()
                    && let Ok(mut inner) = self.inner.lock()
                    && inner
                        .sessions
                        .get(&session_id)
                        .is_some_and(|s| s.host_peer_id == peer_id && s.is_live())
                    && let Some(ack) = Self::pop_pending_ack_locked(&mut inner, &session_id)
                {
                    let _ = ack.send(Ok(HostReadyInfo {
                        backend,
                        persistent,
                    }));
                }
                None
            }
            HostControlMsg::SessionFailed { session_id, error } => {
                if registration.is_some()
                    && let Ok(mut inner) = self.inner.lock()
                    && inner
                        .sessions
                        .get(&session_id)
                        .is_some_and(|s| s.host_peer_id == peer_id)
                    && let Some(ack) = Self::pop_pending_ack_locked(&mut inner, &session_id)
                {
                    let _ = ack.send(Err(error));
                }
                None
            }
            HostControlMsg::SessionState { session_id, state } => {
                let mut orphans = Vec::new();
                if registration.is_some()
                    && let Ok(mut inner) = self.inner.lock()
                    && let Some(sess) = inner.sessions.get_mut(&session_id)
                    && sess.host_peer_id == peer_id
                    && sess.is_live()
                {
                    match state {
                        ReportedSessionState::Detached => {
                            sess.detach(unix_now());
                        }
                        ReportedSessionState::Stopped => {
                            sess.stop();
                            Self::fail_pending_acks_locked(
                                &mut inner,
                                &session_id,
                                "session stopped by host",
                            );
                            Self::remove_splices_for_session_locked(
                                &mut inner,
                                &session_id,
                                &mut orphans,
                            );
                        }
                        // `SessionPhase::Active` requires an active primary
                        // splice owned by the gateway; a host report cannot
                        // fabricate `Active` without one.
                        ReportedSessionState::Active | ReportedSessionState::Other => {}
                    }
                }
                close_orphan_endpoints(orphans);
                None
            }
            HostControlMsg::SessionEnded { session_id } => {
                let mut orphans = Vec::new();
                if registration.is_some()
                    && let Ok(mut inner) = self.inner.lock()
                    && let Some(sess) = inner.sessions.get_mut(&session_id)
                    && sess.host_peer_id == peer_id
                {
                    sess.stop();
                    Self::fail_pending_acks_locked(
                        &mut inner,
                        &session_id,
                        "session ended by host",
                    );
                    Self::remove_splices_for_session_locked(&mut inner, &session_id, &mut orphans);
                }
                close_orphan_endpoints(orphans);
                None
            }
            HostControlMsg::Unknown { id, method } => {
                Some(encode_err(id, &format!("unknown host method: {method}")))
            }
        }
    }

    fn unregister_host(&self, peer_id: PeerId, host_session_id: SessionId, host_stream_id: u32) {
        let mut orphans = Vec::new();
        {
            let Ok(mut inner) = self.inner.lock() else {
                return;
            };
            if inner.hosts.get(&peer_id).is_some_and(|h| {
                h.host_session_id != host_session_id || h.host_stream_id != host_stream_id
            }) {
                return;
            }
            inner.hosts.remove(&peer_id);
            let sids: Vec<ScreenshareSessionId> = inner
                .sessions
                .iter()
                .filter(|(_, s)| s.host_peer_id == peer_id && s.is_live())
                .map(|(id, _)| id.clone())
                .collect();
            for sid in sids {
                if let Some(sess) = inner.sessions.get_mut(&sid) {
                    sess.stop();
                }
                Self::fail_pending_acks_locked(&mut inner, &sid, "screenshare host disconnected");
                Self::remove_splices_for_session_locked(&mut inner, &sid, &mut orphans);
            }
        }
        close_orphan_endpoints(orphans);
    }

    fn on_splice_closed(
        &self,
        session_id: &ScreenshareSessionId,
        kind: SpliceKind,
        splice_id: u64,
    ) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        if let Some(sess) = inner.sessions.get_mut(session_id) {
            match kind {
                SpliceKind::Shadow => sess.remove_shadow(splice_id),
                SpliceKind::Owner => sess.on_primary_closed(splice_id, unix_now()),
            }
        }
    }

    fn cleanup_failed_start(&self, session_id: &ScreenshareSessionId) {
        let mut orphans = Vec::new();
        if let Ok(mut inner) = self.inner.lock() {
            inner.sessions.remove(session_id);
            inner.pending_acks.remove(session_id);
            Self::remove_splices_for_session_locked(&mut inner, session_id, &mut orphans);
        }
        close_orphan_endpoints(orphans);
    }

    fn pop_pending_ack_locked(
        inner: &mut RegistryInner,
        session_id: &ScreenshareSessionId,
    ) -> Option<HostAckTx> {
        let queue = inner.pending_acks.get_mut(session_id)?;
        let (_, tx) = queue.pop_front()?;
        if queue.is_empty() {
            inner.pending_acks.remove(session_id);
        }
        Some(tx)
    }

    fn fail_pending_acks_locked(
        inner: &mut RegistryInner,
        session_id: &ScreenshareSessionId,
        reason: &str,
    ) {
        if let Some(queue) = inner.pending_acks.remove(session_id) {
            for (_, ack) in queue {
                let _ = ack.send(Err(reason.to_owned()));
            }
        }
    }

    fn find_host_locked<'a>(
        hosts: &'a HashMap<PeerId, RegisteredHost>,
        selector: &str,
    ) -> Result<&'a RegisteredHost, String> {
        let needle = selector.trim().to_ascii_lowercase();
        let mut by_label: Vec<&RegisteredHost> = hosts
            .values()
            .filter(|h| {
                h.label
                    .as_deref()
                    .is_some_and(|l| l.to_ascii_lowercase() == needle)
            })
            .collect();
        if by_label.is_empty() {
            by_label = hosts
                .values()
                .filter(|h| h.peer_id.to_string().starts_with(&needle))
                .collect();
        }
        match by_label.as_slice() {
            [] => Err(format!("no online screenshare host `{selector}`")),
            [one] => Ok(one),
            _ => Err(format!(
                "`{selector}` matches multiple screenshare hosts; use a longer peer-ID prefix"
            )),
        }
    }

    fn insert_splice_locked(inner: &mut RegistryInner, spec: PendingSpliceSpec) -> u64 {
        inner.next_splice_id = inner.next_splice_id.wrapping_add(1);
        let id = inner.next_splice_id;
        inner.host_tokens.insert(spec.host_token.clone(), id);
        inner.viewer_tokens.insert(spec.viewer_token.clone(), id);
        inner.splices.insert(
            id,
            PendingSplice {
                session_id: spec.session_id,
                host_peer_id: spec.host_peer_id,
                host_session_id: spec.host_session_id,
                viewer_peer_id: spec.viewer_peer_id,
                viewer_session_id: spec.viewer_session_id,
                host_token: spec.host_token,
                viewer_token: spec.viewer_token,
                expires_at: Instant::now() + SPLICE_TOKEN_TTL,
                kind: spec.kind,
                rendezvous: SpliceRendezvous::WaitingForBoth,
            },
        );
        id
    }

    fn remove_splices_for_session_locked(
        inner: &mut RegistryInner,
        session_id: &ScreenshareSessionId,
        orphans: &mut Vec<SpliceEndpoint>,
    ) {
        let ids: Vec<u64> = inner
            .splices
            .iter()
            .filter(|(_, s)| &s.session_id == session_id)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if let Some(slot) = inner.splices.remove(&id) {
                inner.host_tokens.remove(&slot.host_token);
                inner.viewer_tokens.remove(&slot.viewer_token);
                slot.rendezvous.into_orphans(orphans);
            }
        }
    }

    fn remove_splices_for_session_filtered(
        inner: &mut RegistryInner,
        session_id: &ScreenshareSessionId,
        kind: SpliceKind,
        orphans: &mut Vec<SpliceEndpoint>,
    ) {
        let ids: Vec<u64> = inner
            .splices
            .iter()
            .filter(|(_, s)| &s.session_id == session_id && s.kind == kind)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if let Some(slot) = inner.splices.remove(&id) {
                inner.host_tokens.remove(&slot.host_token);
                inner.viewer_tokens.remove(&slot.viewer_token);
                slot.rendezvous.into_orphans(orphans);
            }
        }
    }

    fn purge_expired_locked(
        inner: &mut RegistryInner,
        idle_timeout_secs: u64,
        orphans: &mut Vec<SpliceEndpoint>,
    ) {
        let now_inst = Instant::now();
        let expired_splices: Vec<u64> = inner
            .splices
            .iter()
            .filter(|(_, s)| s.expires_at <= now_inst)
            .map(|(id, _)| *id)
            .collect();
        for id in expired_splices {
            if let Some(slot) = inner.splices.remove(&id) {
                inner.host_tokens.remove(&slot.host_token);
                inner.viewer_tokens.remove(&slot.viewer_token);
                slot.rendezvous.into_orphans(orphans);
            }
        }
        let now_unix = unix_now();
        for sess in inner.sessions.values_mut() {
            let idle_expired = idle_timeout_secs > 0
                && matches!(
                    sess.phase,
                    SessionPhase::Detached { since }
                        if since.saturating_add(idle_timeout_secs) <= now_unix
                );
            if sess.is_live() && (sess.expires_unix <= now_unix || idle_expired) {
                sess.stop();
            }
        }
        // Keep stopped sessions out of memory once pruned.
        inner.sessions.retain(|_, s| s.is_live());
    }

    fn snapshot_session(s: &ScreenshareSession) -> SessionSnapshot {
        SessionSnapshot {
            session_id: s.session_id.clone(),
            host_peer_id: s.host_peer_id,
            host_label: s.host_label.clone(),
            viewer_peer_id: s.viewer_peer_id,
            viewer_label: s.viewer_label.clone(),
            profile: s.profile.clone(),
            backend: s.backend.clone(),
            persistent: s.persistent,
            capabilities: s.capabilities,
            status: s.status(),
            created_unix: s.created_unix,
            expires_unix: s.expires_unix,
            shadow_viewers: s.phase.shadow_count(),
        }
    }
}

fn format_session_attach_msg(
    req: &AttachSessionReq,
    caps: ScreenshareCaps,
    host_token: &str,
) -> String {
    let mut msg = String::from(r#"{"method":"session.attach","params":{"#);
    push_kv_str(&mut msg, "session_id", req.session_id.as_str(), true);
    push_kv_str(
        &mut msg,
        "viewer_peer_id",
        &req.viewer.peer_id.to_string(),
        false,
    );
    push_kv_opt_str(&mut msg, "viewer_label", req.viewer.label.as_deref(), false);
    msg.push_str(",\"viewer_principals\":[");
    for (i, p) in req.viewer.principals.iter().enumerate() {
        if i > 0 {
            msg.push(',');
        }
        push_json_str(&mut msg, p);
    }
    msg.push(']');
    msg.push_str(",\"capabilities\":");
    caps.push_json(&mut msg);
    push_kv_bool(
        &mut msg,
        "takeover",
        matches!(req.mode, AttachMode::Takeover { .. }),
        false,
    );
    push_kv_bool(&mut msg, "shadow", req.mode == AttachMode::Shadow, false);
    push_kv_str(&mut msg, "splice_token", host_token, false);
    msg.push_str("}}\n");
    msg
}

/// RAII lease for one screenshare stream slot in a tunnel session's budget and
/// stream map.
pub(crate) struct StreamCleanupGuard {
    stream_id: u32,
    tcp_streams: StreamMap,
    budget: Arc<AtomicUsize>,
}

impl StreamCleanupGuard {
    pub(crate) fn try_acquire(
        stream_id: u32,
        tcp_streams: StreamMap,
        budget: Arc<AtomicUsize>,
        limit: usize,
    ) -> Option<Self> {
        if budget.fetch_add(1, Ordering::AcqRel) >= limit {
            budget.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(Self {
            stream_id,
            tcp_streams,
            budget,
        })
    }
}

impl Drop for StreamCleanupGuard {
    fn drop(&mut self) {
        self.budget.fetch_sub(1, Ordering::AcqRel);
        if let Ok(mut map) = self.tcp_streams.try_lock() {
            let _ = map.remove(&self.stream_id);
        }
    }
}

/// RAII guard unregistering a screenshare host stream even on task cancellation.
struct HostRegistrationGuard {
    registry: Arc<ScreenshareRegistry>,
    peer_id: PeerId,
    host_session_id: SessionId,
    host_stream_id: u32,
}

impl Drop for HostRegistrationGuard {
    fn drop(&mut self) {
        self.registry
            .unregister_host(self.peer_id, self.host_session_id, self.host_stream_id);
    }
}

/// Initialization bundle for [`ScreenshareRegistry::spawn_host_stream`].
pub(crate) struct HostStreamInit {
    pub(crate) peer_id: PeerId,
    pub(crate) host_session_id: SessionId,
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

struct HostPeerMeta<'a> {
    peer_id: PeerId,
    host_session_id: SessionId,
    host_stream_id: u32,
    label: Option<&'a str>,
    owner: Option<&'a str>,
    groups: &'a [String],
}

struct HostStreamIo<'a> {
    session: &'a SharedServerSession,
    stream_id: u32,
    out_tx: &'a mpsc::Sender<OutFrame>,
}

pub(crate) fn close_orphan_endpoints(orphans: Vec<SpliceEndpoint>) {
    if orphans.is_empty() {
        return;
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            for ep in orphans {
                send_frame_on(
                    &ep.session,
                    FrameKind::TcpClose,
                    ep.stream_id,
                    Vec::new(),
                    &ep.out_tx,
                )
                .await;
                let _ = ep.tcp_streams.lock().await.remove(&ep.stream_id);
                drop(ep);
            }
        });
    }
}

struct PreparedStart {
    host_peer_id: PeerId,
    host_label: Option<String>,
    host_kem_pk: Option<String>,
    host_ctrl: mpsc::Sender<String>,
    caps: ScreenshareCaps,
    expires_unix: u64,
    create_msg: String,
}

struct PreparedAttach {
    started: StartedSession,
    host_ctrl: mpsc::Sender<String>,
    attach_msg: String,
    splice_id: u64,
    prev_status: SessionStatus,
}

struct ActiveSplice {
    session_id: ScreenshareSessionId,
    splice_id: u64,
    kind: SpliceKind,
    host_ep: SpliceEndpoint,
    viewer_ep: SpliceEndpoint,
    abort_rx: oneshot::Receiver<()>,
    expires_unix: u64,
}

fn format_session_create_msg(
    session_id: &ScreenshareSessionId,
    req: &StartSessionReq,
    backend: &str,
    caps: ScreenshareCaps,
    max_secs: u64,
    host_token: &str,
) -> String {
    let mut msg = String::from(r#"{"method":"session.create","params":{"#);
    push_kv_str(&mut msg, "session_id", session_id.as_str(), true);
    push_kv_str(
        &mut msg,
        "viewer_peer_id",
        &req.viewer.peer_id.to_string(),
        false,
    );
    push_kv_opt_str(&mut msg, "viewer_label", req.viewer.label.as_deref(), false);
    msg.push_str(",\"viewer_principals\":[");
    for (i, p) in req.viewer.principals.iter().enumerate() {
        if i > 0 {
            msg.push(',');
        }
        push_json_str(&mut msg, p);
    }
    msg.push(']');
    push_kv_str(&mut msg, "profile", &req.profile, false);
    push_kv_str(&mut msg, "backend", backend, false);
    push_kv_opt_str(&mut msg, "geometry", req.geometry.as_deref(), false);
    if let Some(dpi) = req.dpi {
        push_kv_u64(&mut msg, "dpi", u64::from(dpi), false);
    }
    msg.push_str(",\"capabilities\":");
    caps.push_json(&mut msg);
    push_kv_u64(&mut msg, "max_secs", max_secs, false);
    push_kv_str(&mut msg, "splice_token", host_token, false);
    msg.push_str("}}\n");
    msg
}

pub(crate) async fn pump_spliced_endpoints(
    mut a: SpliceEndpoint,
    mut b: SpliceEndpoint,
    mut abort_rx: oneshot::Receiver<()>,
    expires_unix: u64,
    fallback_max_secs: u64,
) {
    let remaining = expires_unix.saturating_sub(unix_now());
    if remaining == 0 {
        send_frame_on(
            &a.session,
            FrameKind::TcpClose,
            a.stream_id,
            Vec::new(),
            &a.out_tx,
        )
        .await;
        send_frame_on(
            &b.session,
            FrameKind::TcpClose,
            b.stream_id,
            Vec::new(),
            &b.out_tx,
        )
        .await;
        let _ = a.tcp_streams.lock().await.remove(&a.stream_id);
        let _ = b.tcp_streams.lock().await.remove(&b.stream_id);
        return;
    }

    send_frame_on(
        &a.session,
        FrameKind::TcpOpenOk,
        a.stream_id,
        Vec::new(),
        &a.out_tx,
    )
    .await;
    send_frame_on(
        &b.session,
        FrameKind::TcpOpenOk,
        b.stream_id,
        Vec::new(),
        &b.out_tx,
    )
    .await;

    let deadline = Instant::now()
        .checked_add(Duration::from_secs(remaining))
        .or_else(|| Instant::now().checked_add(Duration::from_secs(fallback_max_secs)))
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(DEFAULT_MAX_SESSION_SECS));
    let sleep = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline));
    tokio::pin!(sleep);

    loop {
        tokio::select! {
            _ = &mut abort_rx => break,
            () = &mut sleep => break,
            from_a = a.rx.recv() => {
                let Some(data) = from_a else { break };
                if !send_tcp_bytes(&b.session, b.stream_id, data, &b.out_tx).await {
                    break;
                }
            }
            from_b = b.rx.recv() => {
                let Some(data) = from_b else { break };
                if !send_tcp_bytes(&a.session, a.stream_id, data, &a.out_tx).await {
                    break;
                }
            }
        }
    }

    send_frame_on(
        &a.session,
        FrameKind::TcpClose,
        a.stream_id,
        Vec::new(),
        &a.out_tx,
    )
    .await;
    send_frame_on(
        &b.session,
        FrameKind::TcpClose,
        b.stream_id,
        Vec::new(),
        &b.out_tx,
    )
    .await;
    let _ = a.tcp_streams.lock().await.remove(&a.stream_id);
    let _ = b.tcp_streams.lock().await.remove(&b.stream_id);
}

async fn run_splice(reg: Arc<ScreenshareRegistry>, splice: ActiveSplice) {
    let ActiveSplice {
        session_id,
        splice_id,
        kind,
        host_ep,
        viewer_ep,
        abort_rx,
        expires_unix,
    } = splice;
    pump_spliced_endpoints(
        host_ep,
        viewer_ep,
        abort_rx,
        expires_unix,
        DEFAULT_MAX_SESSION_SECS,
    )
    .await;
    reg.on_splice_closed(&session_id, kind, splice_id);
}

pub(crate) async fn send_tcp_bytes(
    session: &SharedServerSession,
    stream_id: u32,
    payload: Vec<u8>,
    out_tx: &mpsc::Sender<OutFrame>,
) -> bool {
    for chunk in payload.chunks(pqpn_proto::MAX_FRAME_PAYLOAD) {
        if !send_frame_on(
            session,
            FrameKind::TcpData,
            stream_id,
            chunk.to_vec(),
            out_tx,
        )
        .await
        {
            return false;
        }
    }
    true
}

pub(crate) async fn send_frame_on(
    session: &SharedServerSession,
    kind: FrameKind,
    stream_id: u32,
    payload: Vec<u8>,
    out_tx: &mpsc::Sender<OutFrame>,
) -> bool {
    let Ok(wire) = ({
        let guard = session.read().await;
        guard
            .seal_frame(&PlainFrame {
                kind,
                stream_id,
                payload,
            })
            .and_then(|m| m.to_bytes())
    }) else {
        return false;
    };
    out_tx.send(OutFrame::Wire(wire)).await.is_ok()
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(crate) fn random_hex<const N: usize>() -> Result<String, String> {
    let mut bytes = [0u8; N];
    kdf::fill_random(&mut bytes).map_err(|_| "random generator failed".to_owned())?;
    let mut out = String::with_capacity(N * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

// ── Minimal zero-dependency JSON helpers (matching mgmt.rs) ─────────────────

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub(crate) fn push_kv_str(out: &mut String, key: &str, val: &str, first: bool) {
    if !first {
        out.push(',');
    }
    push_json_str(out, key);
    out.push(':');
    push_json_str(out, val);
}

pub(crate) fn push_kv_opt_str(out: &mut String, key: &str, val: Option<&str>, first: bool) {
    if !first {
        out.push(',');
    }
    push_json_str(out, key);
    out.push(':');
    match val {
        Some(v) => push_json_str(out, v),
        None => out.push_str("null"),
    }
}

pub(crate) fn push_kv_u64(out: &mut String, key: &str, val: u64, first: bool) {
    if !first {
        out.push(',');
    }
    push_json_str(out, key);
    let _ = write!(out, ":{val}");
}

pub(crate) fn push_kv_bool(out: &mut String, key: &str, val: bool, first: bool) {
    if !first {
        out.push(',');
    }
    push_json_str(out, key);
    let _ = write!(out, ":{val}");
}

pub(crate) fn encode_ok(id: u64, result_json: &str) -> String {
    format!("{{\"id\":{id},\"ok\":true,\"result\":{result_json}}}")
}

pub(crate) fn encode_err(id: u64, msg: &str) -> String {
    let mut out = format!("{{\"id\":{id},\"ok\":false,\"error\":");
    push_json_str(&mut out, msg);
    out.push('}');
    out
}

/// Parameters of an inbound `host.register` control message.
#[derive(Debug, Default)]
struct HostRegisterParams {
    id: u64,
    os: Option<String>,
    arch: Option<String>,
    max_sessions: Option<usize>,
    backends: Vec<String>,
    host_kem_pk: Option<String>,
    profiles: Vec<HostProfile>,
}

/// Session state value reported by a host in `session.state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReportedSessionState {
    Detached,
    Active,
    Stopped,
    Other,
}

/// Typed inbound host control message from `@pqpn-screenshare-host`.
#[derive(Debug)]
enum HostControlMsg {
    Register(HostRegisterParams),
    SessionReady {
        session_id: ScreenshareSessionId,
        backend: String,
        persistent: bool,
    },
    SessionFailed {
        session_id: ScreenshareSessionId,
        error: String,
    },
    SessionState {
        session_id: ScreenshareSessionId,
        state: ReportedSessionState,
    },
    SessionEnded {
        session_id: ScreenshareSessionId,
    },
    Unknown {
        id: u64,
        method: String,
    },
}

/// Tiny recursive-descent JSON value for parsing trusted-size host control lines.
#[derive(Debug)]
pub(crate) enum JsonVal {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(HashMap<String, JsonVal>),
}

impl JsonVal {
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Num(n) => Some(*n),
            Self::Str(s) => s.parse().ok(),
            _ => None,
        }
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

pub(crate) fn parse_json_value(text: &str) -> Result<JsonVal, ()> {
    let mut p = JsonParser::new(text);
    let val = p.parse_val(0)?;
    p.ws();
    if p.i == p.b.len() { Ok(val) } else { Err(()) }
}

struct JsonParser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> JsonParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            b: s.as_bytes(),
            i: 0,
        }
    }

    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\r' | b'\n') {
            self.i += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.ws();
        self.b.get(self.i).copied()
    }

    fn parse_val(&mut self, depth: u8) -> Result<JsonVal, ()> {
        if depth > 8 {
            return Err(());
        }
        match self.peek().ok_or(())? {
            b'{' => self.parse_obj(depth + 1),
            b'[' => self.parse_arr(depth + 1),
            b'"' => self.parse_str().map(JsonVal::Str),
            b't' => self.expect_lit(b"true").map(|()| JsonVal::Bool(true)),
            b'f' => self.expect_lit(b"false").map(|()| JsonVal::Bool(false)),
            b'n' => self.expect_lit(b"null").map(|()| JsonVal::Null),
            b'0'..=b'9' => self.parse_u64().map(JsonVal::Num),
            _ => Err(()),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), ()> {
        self.ws();
        if self.b.get(self.i..self.i + lit.len()) == Some(lit) {
            self.i += lit.len();
            Ok(())
        } else {
            Err(())
        }
    }

    fn parse_u64(&mut self) -> Result<u64, ()> {
        self.ws();
        let start = self.i;
        while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
            self.i += 1;
        }
        std::str::from_utf8(&self.b[start..self.i])
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or(())
    }

    fn parse_str(&mut self) -> Result<String, ()> {
        self.ws();
        if self.b.get(self.i) != Some(&b'"') {
            return Err(());
        }
        self.i += 1;
        let mut out = String::new();
        while self.i < self.b.len() {
            let ch = self.b[self.i];
            self.i += 1;
            match ch {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self.b.get(self.i).ok_or(())?;
                    self.i += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self.b.get(self.i..self.i + 4).ok_or(())?;
                            self.i += 4;
                            let code =
                                u32::from_str_radix(std::str::from_utf8(hex).map_err(|_| ())?, 16)
                                    .map_err(|_| ())?;
                            out.push(char::from_u32(code).ok_or(())?);
                        }
                        _ => return Err(()),
                    }
                }
                c if c < 0x20 => return Err(()),
                c => {
                    // Preserve UTF-8 multi-byte sequences cleanly.
                    let start = self.i - 1;
                    if c.is_ascii() {
                        out.push(c as char);
                    } else {
                        while self.i < self.b.len() && (self.b[self.i] & 0xC0) == 0x80 {
                            self.i += 1;
                        }
                        let s = std::str::from_utf8(&self.b[start..self.i]).map_err(|_| ())?;
                        out.push_str(s);
                    }
                }
            }
        }
        Err(())
    }

    fn parse_arr(&mut self, depth: u8) -> Result<JsonVal, ()> {
        self.i += 1; // '['
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_val(depth)?);
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_obj(&mut self, depth: u8) -> Result<JsonVal, ()> {
        self.i += 1; // '{'
        let mut map = HashMap::new();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            let k = self.parse_str()?;
            if self.peek() != Some(b':') {
                return Err(());
            }
            self.i += 1;
            let v = self.parse_val(depth)?;
            map.insert(k, v);
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err(()),
            }
        }
    }
}

fn parse_host_register_params(
    id: u64,
    params: Option<&HashMap<String, JsonVal>>,
) -> HostRegisterParams {
    let mut reg = HostRegisterParams {
        id,
        ..HostRegisterParams::default()
    };
    let Some(params) = params else {
        return reg;
    };
    reg.os = params
        .get("os")
        .and_then(JsonVal::as_str)
        .map(ToOwned::to_owned);
    reg.arch = params
        .get("arch")
        .and_then(JsonVal::as_str)
        .map(ToOwned::to_owned);
    reg.max_sessions = params
        .get("max_sessions")
        .and_then(JsonVal::as_u64)
        .and_then(|n| usize::try_from(n).ok());
    reg.host_kem_pk = params
        .get("host_kem_pk")
        .and_then(JsonVal::as_str)
        .map(ToOwned::to_owned);
    if let Some(JsonVal::Arr(arr)) = params.get("backends") {
        reg.backends = arr
            .iter()
            .filter_map(JsonVal::as_str)
            .map(ToOwned::to_owned)
            .collect();
    }
    if let Some(JsonVal::Arr(arr)) = params.get("profiles") {
        for item in arr {
            if let JsonVal::Obj(o) = item
                && let Some(name) = o.get("name").and_then(JsonVal::as_str)
            {
                reg.profiles.push(HostProfile {
                    name: name.to_owned(),
                    mode: o
                        .get("mode")
                        .and_then(JsonVal::as_str)
                        .unwrap_or("container")
                        .to_owned(),
                    backend: o
                        .get("backend")
                        .and_then(JsonVal::as_str)
                        .unwrap_or("rdp")
                        .to_owned(),
                    persistent: o
                        .get("persistent")
                        .and_then(JsonVal::as_bool)
                        .unwrap_or(false),
                });
            }
        }
    }
    reg
}

fn parse_host_msg(text: &str) -> Result<HostControlMsg, ()> {
    let mut p = JsonParser::new(text);
    let JsonVal::Obj(root) = p.parse_val(0)? else {
        return Err(());
    };
    let id = root.get("id").and_then(JsonVal::as_u64).unwrap_or(0);
    let method = root.get("method").and_then(JsonVal::as_str).ok_or(())?;
    let params = match root.get("params") {
        Some(JsonVal::Obj(o)) => Some(o),
        _ => None,
    };
    let parse_sid = |p: Option<&HashMap<String, JsonVal>>| -> Result<ScreenshareSessionId, ()> {
        let raw = p
            .and_then(|map| map.get("session_id"))
            .and_then(JsonVal::as_str)
            .ok_or(())?;
        ScreenshareSessionId::parse(raw).map_err(|_| ())
    };

    match method {
        "host.register" => Ok(HostControlMsg::Register(parse_host_register_params(
            id, params,
        ))),
        "session.ready" => {
            let session_id = parse_sid(params)?;
            let backend = params
                .and_then(|p| p.get("backend"))
                .and_then(JsonVal::as_str)
                .unwrap_or("rdp")
                .to_owned();
            let persistent = params
                .and_then(|p| p.get("persistent"))
                .and_then(JsonVal::as_bool)
                .unwrap_or(false);
            Ok(HostControlMsg::SessionReady {
                session_id,
                backend,
                persistent,
            })
        }
        "session.failed" => {
            let session_id = parse_sid(params)?;
            let error = params
                .and_then(|p| p.get("error"))
                .and_then(JsonVal::as_str)
                .unwrap_or("host failed to start session")
                .to_owned();
            Ok(HostControlMsg::SessionFailed { session_id, error })
        }
        "session.state" => {
            let session_id = parse_sid(params)?;
            let state = match params
                .and_then(|p| p.get("state"))
                .and_then(JsonVal::as_str)
            {
                Some("detached") => ReportedSessionState::Detached,
                Some("running" | "active") => ReportedSessionState::Active,
                Some("stopped") => ReportedSessionState::Stopped,
                _ => ReportedSessionState::Other,
            };
            Ok(HostControlMsg::SessionState { session_id, state })
        }
        "session.ended" => {
            let session_id = parse_sid(params)?;
            Ok(HostControlMsg::SessionEnded { session_id })
        }
        other => Ok(HostControlMsg::Unknown {
            id,
            method: other.to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_and_clipboard_intersection_takes_strictest() {
        assert_eq!(
            ClipboardPolicy::Bidirectional.intersect(ClipboardPolicy::ToHost),
            ClipboardPolicy::ToHost
        );
        assert_eq!(
            ClipboardPolicy::ToHost.intersect(ClipboardPolicy::FromHost),
            ClipboardPolicy::Disabled
        );
        let permissive = ScreenshareCaps {
            view_only: false,
            clipboard: ClipboardPolicy::Bidirectional,
            audio: true,
            file_transfer: FileTransferPolicy::Bidirectional,
            max_session_secs: 7200,
        };
        let strict = ScreenshareCaps {
            view_only: true,
            clipboard: ClipboardPolicy::FromHost,
            audio: false,
            file_transfer: FileTransferPolicy::ToHost,
            max_session_secs: 1800,
        };
        let effective = permissive.intersect(strict);
        assert!(effective.view_only);
        assert_eq!(effective.clipboard, ClipboardPolicy::FromHost);
        assert!(!effective.audio);
        // view_only = true must strip viewer-to-host uploads (H3).
        assert_eq!(effective.file_transfer, FileTransferPolicy::Disabled);
        assert_eq!(effective.max_session_secs, 1800);

        let view_only = permissive.intersect(ScreenshareCaps {
            view_only: true,
            file_transfer: FileTransferPolicy::Bidirectional,
            ..strict
        });
        assert_eq!(view_only.file_transfer, FileTransferPolicy::FromHost);

        let interactive = permissive.intersect(ScreenshareCaps {
            view_only: false,
            file_transfer: FileTransferPolicy::ToHost,
            ..strict
        });
        assert_eq!(interactive.file_transfer, FileTransferPolicy::ToHost);

        assert_eq!(
            FileTransferPolicy::ToHost.intersect(FileTransferPolicy::FromHost),
            FileTransferPolicy::Disabled
        );
    }

    #[test]
    fn access_policy_is_fail_closed_and_matches_host_and_profile_globs() {
        let host = PeerId::from_bytes([0x11; 32]);
        let viewer = PeerId::from_bytes([0x22; 32]);
        let mut cfg = ScreenshareConfig {
            enabled: true,
            ..ScreenshareConfig::default()
        };
        cfg.resources.insert(
            "jump".to_owned(),
            ScreenshareResource {
                name: "jump".to_owned(),
                hosts: vec!["gw-sandbox".to_owned()],
                profiles: vec!["app:*".to_owned()],
                caps: ScreenshareCaps {
                    clipboard: ClipboardPolicy::Disabled,
                    max_session_secs: 3600,
                    ..ScreenshareCaps::default()
                },
            },
        );
        cfg.group_grants
            .insert("contractors".to_owned(), vec!["jump".to_owned()]);

        let ok = cfg.check_access(&ScreenshareAccessQuery {
            viewer_peer_id: viewer,
            viewer_owner: None,
            viewer_groups: &["contractors".to_owned()],
            viewer_is_admin: false,
            access_default_allow: true,
            host_peer_id: host,
            host_label: Some("gw-sandbox"),
            host_owner: None,
            host_groups: &[],
            profile: Some("app:firefox"),
        });
        assert!(ok.allowed(), "{ok:?}");

        let wrong_profile = cfg.check_access(&ScreenshareAccessQuery {
            viewer_peer_id: viewer,
            viewer_owner: None,
            viewer_groups: &["contractors".to_owned()],
            viewer_is_admin: false,
            access_default_allow: true,
            host_peer_id: host,
            host_label: Some("gw-sandbox"),
            host_owner: None,
            host_groups: &[],
            profile: Some("desktop"),
        });
        assert!(!wrong_profile.allowed(), "{wrong_profile:?}");

        let wrong_group = cfg.check_access(&ScreenshareAccessQuery {
            viewer_peer_id: viewer,
            viewer_owner: None,
            viewer_groups: &["guests".to_owned()],
            viewer_is_admin: false,
            access_default_allow: true,
            host_peer_id: host,
            host_label: Some("gw-sandbox"),
            host_owner: None,
            host_groups: &[],
            profile: Some("app:firefox"),
        });
        assert!(!wrong_group.allowed(), "{wrong_group:?}");
    }

    #[test]
    fn host_registration_checks_peers_groups_and_seals() {
        let peer = PeerId::from_bytes([0xaa; 32]);
        let seal = [0x42; 16];
        let mut cfg = ScreenshareConfig::default();
        assert!(!cfg.can_register_host(peer, &[], &[seal]), "disabled");
        cfg.enabled = true;
        assert!(!cfg.can_register_host(peer, &[], &[seal]), "fail closed");
        cfg.host_seals.insert(seal);
        assert!(cfg.can_register_host(peer, &[], &[seal]), "seal admits");
        cfg.host_seals.clear();
        cfg.host_groups.push("screenshare-hosts".to_owned());
        assert!(
            cfg.can_register_host(peer, &["screenshare-hosts".to_owned()], &[]),
            "group admits"
        );
    }

    #[test]
    fn host_msg_parser_reads_register_profiles() {
        let raw = r#"{"id":1,"method":"host.register","params":{"os":"linux","arch":"x86_64","max_sessions":4,"backends":["rdp"],"host_kem_pk":"AAAA","profiles":[{"name":"app:firefox","mode":"container","backend":"rdp","persistent":false}]}}"#;
        let HostControlMsg::Register(msg) = parse_host_msg(raw).expect("parse") else {
            panic!("expected Register");
        };
        assert_eq!(msg.id, 1);
        assert_eq!(msg.max_sessions, Some(4));
        assert_eq!(msg.host_kem_pk.as_deref(), Some("AAAA"));
        assert_eq!(msg.profiles.len(), 1);
        assert_eq!(msg.profiles[0].name, "app:firefox");
        assert!(!msg.profiles[0].persistent);
    }

    #[test]
    fn session_id_and_target_validation() {
        assert!(ScreenshareSessionId::parse("abc_123-XYZ").is_ok());
        assert!(ScreenshareSessionId::parse("").is_err());
        assert!(ScreenshareSessionId::parse("../escape").is_err());
        assert!(ScreenshareSessionId::parse(&"a".repeat(65)).is_err());

        assert_eq!(
            ScreenshareTarget::parse(SCREENSHARE_HOST_TARGET),
            Some(ScreenshareTarget::HostControl)
        );
        assert_eq!(
            ScreenshareTarget::parse("@pqpn-screenshare-splice/tok1"),
            Some(ScreenshareTarget::Splice {
                role: SpliceRole::Host,
                token: "tok1",
            })
        );
        assert_eq!(
            ScreenshareTarget::parse("@pqpn-screenshare-connect/tok2"),
            Some(ScreenshareTarget::Splice {
                role: SpliceRole::Viewer,
                token: "tok2",
            })
        );
        assert_eq!(ScreenshareTarget::parse("127.0.0.1:3389"), None);
    }

    #[test]
    fn session_phase_invariants_abort_splices_on_detach_and_failed_takeover() {
        let host = PeerId::from_bytes([0x11; 32]);
        let viewer = PeerId::from_bytes([0x22; 32]);
        let shadow_peer = PeerId::from_bytes([0x33; 32]);
        let sid = ScreenshareSessionId::parse("sess1").expect("valid sid");
        let (primary_tx, mut primary_rx) = oneshot::channel();
        let (shadow_tx, mut shadow_rx) = oneshot::channel();

        let mut sess = ScreenshareSession {
            session_id: sid.clone(),
            host_peer_id: host,
            host_label: None,
            viewer_peer_id: viewer,
            viewer_label: None,
            profile: "desktop".to_owned(),
            backend: "ironrdp".to_owned(),
            persistent: true,
            capabilities: ScreenshareCaps::default(),
            phase: SessionPhase::Active {
                primary: PrimarySplice {
                    splice_id: 1,
                    abort: primary_tx,
                },
                shadows: vec![ShadowSplice {
                    splice_id: 2,
                    viewer_peer_id: shadow_peer,
                    abort: shadow_tx,
                }],
            },
            created_unix: 100,
            expires_unix: 9999,
        };

        // Detach must abort BOTH primary and shadow splices.
        sess.detach(200);
        assert_eq!(sess.status(), SessionStatus::Detached);
        assert_eq!(sess.phase.shadow_count(), 0);
        assert!(primary_rx.try_recv().is_ok(), "primary splice aborted");
        assert!(shadow_rx.try_recv().is_ok(), "shadow splice aborted");

        // Re-activate with a shadow, start a takeover (`begin_owner_splice`),
        // then fail the takeover via `cleanup_failed_attach`: Detached must
        // abort remaining shadow splices too.
        let (p2_tx, mut p2_rx) = oneshot::channel();
        let (s2_tx, mut s2_rx) = oneshot::channel();
        sess.activate_owner_splice(PrimarySplice {
            splice_id: 3,
            abort: p2_tx,
        });
        if let SessionPhase::Active { shadows, .. } = &mut sess.phase {
            shadows.push(ShadowSplice {
                splice_id: 4,
                viewer_peer_id: shadow_peer,
                abort: s2_tx,
            });
        }
        sess.begin_owner_splice();
        assert!(p2_rx.try_recv().is_ok(), "old primary aborted on takeover");
        assert_eq!(sess.status(), SessionStatus::Splicing);
        assert_eq!(sess.phase.shadow_count(), 1);

        let reg = Arc::new(ScreenshareRegistry::new(ScreenshareConfig {
            enabled: true,
            ..ScreenshareConfig::default()
        }));
        reg.inner.lock().unwrap().sessions.insert(sid.clone(), sess);
        reg.cleanup_failed_attach(
            &sid,
            99,
            AttachMode::Takeover {
                input: InputPreference::PolicyDefault,
            },
            SessionStatus::Active,
        );
        assert!(
            s2_rx.try_recv().is_ok(),
            "shadow aborted when takeover fell back to Detached"
        );
        let guard = reg.inner.lock().unwrap();
        let s = guard.sessions.get(&sid).unwrap();
        assert_eq!(s.status(), SessionStatus::Detached);
        assert_eq!(s.phase.shadow_count(), 0);
    }

    #[test]
    fn host_state_active_cannot_fabricate_spliceless_active() {
        let host = PeerId::from_bytes([0x11; 32]);
        let viewer = PeerId::from_bytes([0x22; 32]);
        let sid = ScreenshareSessionId::parse("sess2").expect("valid sid");
        let reg = Arc::new(ScreenshareRegistry::new(ScreenshareConfig {
            enabled: true,
            ..ScreenshareConfig::default()
        }));
        reg.inner.lock().unwrap().sessions.insert(
            sid.clone(),
            ScreenshareSession {
                session_id: sid.clone(),
                host_peer_id: host,
                host_label: None,
                viewer_peer_id: viewer,
                viewer_label: None,
                profile: "desktop".to_owned(),
                backend: "ironrdp".to_owned(),
                persistent: true,
                capabilities: ScreenshareCaps::default(),
                phase: SessionPhase::Detached { since: 100 },
                created_unix: 50,
                expires_unix: 9999,
            },
        );

        let (ctrl_tx, _ctrl_rx) = mpsc::channel(4);
        let events = EventLog::load(None, 16);
        let mut registration = Some(HostRegistrationGuard {
            registry: Arc::clone(&reg),
            peer_id: host,
            host_session_id: SessionId::from_bytes([1; 16]),
            host_stream_id: 7,
        });
        let meta = HostPeerMeta {
            peer_id: host,
            host_session_id: SessionId::from_bytes([1; 16]),
            host_stream_id: 7,
            label: Some("h"),
            owner: None,
            groups: &[],
        };
        let line =
            br#"{"method":"session.state","params":{"session_id":"sess2","state":"active"}}"#;
        reg.handle_host_line(line, &meta, &ctrl_tx, &mut registration, &events);
        {
            let guard = reg.inner.lock().unwrap();
            assert_eq!(
                guard.sessions.get(&sid).unwrap().status(),
                SessionStatus::Detached
            );
        }
        // Dropping `registration` unregisters the host and stops its sessions.
        drop(registration);
        let guard = reg.inner.lock().unwrap();
        assert_eq!(
            guard.sessions.get(&sid).unwrap().status(),
            SessionStatus::Stopped
        );
    }
}
