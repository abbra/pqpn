//! In-band gateway management & observability protocol (`pqpn-mgmt/v1`).
//!
//! Authorized peers open a virtual `TcpOpen` stream targeting [`MGMT_TARGET`]
//! (`"@pqpn-mgmt"`) inside an authenticated `pqpn/v1` session and exchange
//! newline-delimited JSON-RPC messages (`{"id":1,"method":"...","params":{}}`).
//!
//! Every authenticated peer may call `whoami` and `directory.list`; peers
//! without a role below see only their own devices (same `principal=` owner).
//!
//! Authorization is fail-closed with two independent gates:
//! - `observer_peers` / `allow_any_observer`: read-only observability
//!   (`gateway.info`, `gateway.stats`, `sessions.list`, `peers.list`,
//!   `router.status`, `browser_tokens.list`, `invites.list`, `invites.history`,
//!   `enrollments.list`).
//! - `member_peers`: may only mint short-lived one-time device invites
//!   (`invites.create`, TTL capped at 24 hours) to connect another device.
//! - `admin_peers` / `allow_any_admin`: full read/write administration
//!   (automatically includes all observability methods, plus `sessions.kick`,
//!   `peers.add`, `peers.remove`, `browser_tokens.create`,
//!   `browser_tokens.revoke`, `invites.create`, `invites.revoke`,
//!   `enrollments.approve`, `enrollments.deny`).

use std::collections::{HashMap, HashSet};
use std::fmt::{self, Write as _};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pqpn_crypto::PeerId;
use pqpn_proto::{FrameKind, IpNet, PlainFrame, SessionId};
use tokio::sync::mpsc;

use crate::browser_proxy::{BrowserProxyState, hash_browser_proxy_token};
use crate::gateway::{
    GatewayCounters, OutFrame, PeerAllowlist, SessionTable, SharedServerSession, StreamMap,
};
use crate::join::{JoinAuthority, JoinOutcome, JoinRefusal};
use crate::router::L3Router;

/// Virtual `TcpOpen` destination intercepted by [`crate::Gateway`] for management.
pub const MGMT_TARGET: &str = "@pqpn-mgmt";

const MAX_REQUEST_LINE: usize = 16 * 1024;

/// Longest lifetime of a minted browser token (1 year).
const MAX_TOKEN_TTL_SECS: u64 = 365 * 24 * 3600;

/// Longest lifetime of a published share (30 days, as `pqpn share` allows).
const MAX_SHARE_SECS: u64 = 30 * 86_400;

/// Longest invite lifetime a [`Member`] may request.
pub const MEMBER_MAX_INVITE_TTL_SECS: u64 = 24 * 3600;

mod private {
    pub trait Sealed {}
}

/// Sealed typestate trait for management roles. Each role is a distinct type;
/// capability traits (`ObserverRole`, `AdminRole`, `InviterRole`) unlock
/// handlers only in the states where they are valid, so a mutation handler
/// cannot be called from a `Peer` or `Observer` stream at compile time.
pub(crate) trait MgmtRole: private::Sealed + fmt::Debug + Send + Sync + Copy {
    /// Static lowercase role identifier (`"observer"` or `"admin"`).
    const NAME: &'static str;
    /// Whether the role sees the whole device directory.
    const SEE_ALL: bool;
    /// Privilege tier exposed to downstream policy checks (e.g. screenshare).
    const PRIVILEGE: crate::screenshare::CallerPrivilege;
}

/// Helper trait that pins the `Send` guarantee on the dispatch future.
/// `async fn` in a trait does not imply `Send` on the returned future, so
/// the stream task (spawned with `tokio::spawn`) dispatches through this
/// trait instead of through [`MgmtRole`] directly. Each role boxes the
/// future with an explicit `Send` bound, which propagates the guarantee
/// through the call without a `manual_async_fn` suppression.
pub(crate) trait SendDispatch: MgmtRole {
    fn dispatch_send<'a>(
        req: &'a RpcRequest,
        ctx: &'a MgmtContext,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>>;
}

impl SendDispatch for Peer {
    fn dispatch_send<'a>(
        req: &'a RpcRequest,
        ctx: &'a MgmtContext,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
        Box::pin(dispatch_peer(req, ctx))
    }
}

impl SendDispatch for Observer {
    fn dispatch_send<'a>(
        req: &'a RpcRequest,
        ctx: &'a MgmtContext,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
        Box::pin(dispatch_observer(req, ctx))
    }
}

impl SendDispatch for Member {
    fn dispatch_send<'a>(
        req: &'a RpcRequest,
        ctx: &'a MgmtContext,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
        Box::pin(dispatch_member(req, ctx))
    }
}

impl SendDispatch for Admin {
    fn dispatch_send<'a>(
        req: &'a RpcRequest,
        ctx: &'a MgmtContext,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
        Box::pin(dispatch_admin(req, ctx))
    }
}

/// Capability trait for roles permitted to mint invites.
pub(crate) trait InviterRole: MgmtRole {}

/// Any other authenticated peer: `whoami` and `directory.list`, limited
/// to the caller's own devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer;

impl private::Sealed for Peer {}

/// Read-only observability (`gateway.info`, `gateway.stats`,
/// `sessions.list`, `peers.list`, `router.status`,
/// `browser_tokens.list`, `invites.list`, and the whole device directory).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Observer;

impl private::Sealed for Observer {}

/// May only mint short-lived one-time device invites (`invites.create`,
/// TTL capped at [`MEMBER_MAX_INVITE_TTL_SECS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member;

impl private::Sealed for Member {}

impl InviterRole for Member {}

/// Full observability plus live mutations (`sessions.kick`, `peers.add`,
/// `peers.remove`, `browser_tokens.create`, `browser_tokens.revoke`,
/// `invites.create`, `invites.revoke`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admin;

impl private::Sealed for Admin {}

impl InviterRole for Admin {}

/// Access control configuration for [`MGMT_TARGET`] streams.
#[derive(Debug, Clone, Default)]
pub struct MgmtConfig {
    /// Peers granted full read/write administration (automatically includes
    /// read-only observability).
    pub admin_peers: HashSet<PeerId>,
    /// Peers granted read-only observability.
    pub observer_peers: HashSet<PeerId>,
    /// Peers that may only mint short-lived one-time invites for their own
    /// other devices (`invites.create`).
    pub member_peers: HashSet<PeerId>,
    /// Allow any authenticated peer to act as admin (lab/demo only).
    pub allow_any_admin: bool,
    /// Allow any authenticated peer to act as read-only observer (lab/demo only).
    pub allow_any_observer: bool,
}

impl MgmtConfig {
    /// Whether `peer_id` is granted admin, observer, or member status.
    #[must_use]
    pub fn is_admin(&self, peer_id: PeerId) -> bool {
        self.allow_any_admin || self.admin_peers.contains(&peer_id)
    }

    /// Whether `peer_id` is granted observer status.
    #[must_use]
    pub fn is_observer(&self, peer_id: PeerId) -> bool {
        self.allow_any_observer || self.observer_peers.contains(&peer_id)
    }

    /// Whether `peer_id` is granted member status.
    #[must_use]
    pub fn is_member(&self, peer_id: PeerId) -> bool {
        self.member_peers.contains(&peer_id)
    }

    /// Whether `peer_id` sees the whole device directory.
    #[must_use]
    pub fn sees_all(&self, peer_id: PeerId) -> bool {
        self.is_admin(peer_id) || self.is_observer(peer_id)
    }
}

pub(crate) struct MgmtContext {
    /// The authenticated peer making the calls.
    pub(crate) caller: PeerId,
    /// Primary session ID of the caller (for reading live access groups/principals).
    pub(crate) caller_session: SessionId,
    pub(crate) gateway_peer_id: PeerId,
    pub(crate) started_at: Instant,
    pub(crate) mtu: u16,
    pub(crate) pushed_routes: Vec<IpNet>,
    pub(crate) dns_servers: Vec<IpAddr>,
    pub(crate) dead_peer_timeout: Duration,
    pub(crate) proxy_protocol: bool,
    pub(crate) proxy_protocol_from: Vec<IpNet>,
    pub(crate) kuipa_relay_enabled: bool,
    pub(crate) join: Option<Arc<dyn JoinAuthority>>,
    pub(crate) allowlist: Arc<PeerAllowlist>,
    pub(crate) unverifiable_peers: Arc<std::sync::RwLock<HashSet<PeerId>>>,
    pub(crate) suspended: Arc<crate::blocklist::BlockList>,
    pub(crate) revoked: Arc<crate::blocklist::BlockList>,
    pub(crate) shares: Arc<crate::shares::ShareRegistry>,
    pub(crate) screenshare: Arc<crate::screenshare::ScreenshareRegistry>,
    pub(crate) file_drop: Arc<crate::file_drop::FileDropRegistry>,
    pub(crate) direct: Arc<crate::direct::DirectPathBroker>,
    pub(crate) events: Arc<crate::events::EventLog>,
    pub(crate) tls_not_after: Arc<std::sync::atomic::AtomicU64>,
    pub(crate) client_cert_enabled: bool,
    pub(crate) peer_routes: Arc<std::sync::RwLock<HashMap<PeerId, Vec<IpNet>>>>,
    pub(crate) peer_labels: Arc<std::sync::RwLock<HashMap<PeerId, String>>>,
    pub(crate) peer_owners: Arc<std::sync::RwLock<HashMap<PeerId, String>>>,
    pub(crate) directory: Arc<crate::directory::DeviceDirectory>,
    pub(crate) dns: Arc<crate::dns::DnsResolver>,
    pub(crate) peers_generation: tokio::sync::watch::Sender<u64>,
    pub(crate) sessions: Arc<SessionTable>,
    pub(crate) router: Arc<L3Router>,
    pub(crate) browser_proxy: Option<Arc<BrowserProxyState>>,
    pub(crate) counters: Arc<GatewayCounters>,
}

pub(crate) struct MgmtStreamParams<R: SendDispatch> {
    pub(crate) stream_id: u32,
    pub(crate) role: R,
    pub(crate) rx: mpsc::Receiver<Vec<u8>>,
    pub(crate) session: SharedServerSession,
    pub(crate) out_tx: mpsc::Sender<OutFrame>,
    pub(crate) tcp_streams: StreamMap,
    pub(crate) tcp_budget: Arc<AtomicUsize>,
    pub(crate) ctx: MgmtContext,
}

struct BudgetGuard {
    stream_id: u32,
    tcp_streams: StreamMap,
    tcp_budget: Arc<AtomicUsize>,
}

impl Drop for BudgetGuard {
    fn drop(&mut self) {
        self.tcp_budget.fetch_sub(1, Ordering::AcqRel);
        if let Ok(mut map) = self.tcp_streams.try_lock() {
            let _ = map.remove(&self.stream_id);
        }
    }
}

pub(crate) fn spawn_mgmt_stream<R: SendDispatch + 'static>(params: MgmtStreamParams<R>) {
    tokio::spawn(async move {
        let MgmtStreamParams {
            stream_id,
            role,
            mut rx,
            session,
            out_tx,
            tcp_streams,
            tcp_budget,
            ctx,
        } = params;
        let _guard = BudgetGuard {
            stream_id,
            tcp_streams: Arc::clone(&tcp_streams),
            tcp_budget,
        };
        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = rx.recv().await {
            buf.extend_from_slice(&chunk);
            while let Some(nl) = buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = buf.drain(..=nl).collect();
                let trimmed = line.strip_suffix(b"\n").unwrap_or(&line);
                let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
                if trimmed.is_empty() {
                    continue;
                }
                let mut reply = handle_request_line(trimmed, role, &ctx).await;
                reply.push('\n');
                if !send_tcp_data(&session, stream_id, reply.into_bytes(), &out_tx).await {
                    return;
                }
            }
            if buf.len() > MAX_REQUEST_LINE {
                let mut reply = encode_err(0, "request line exceeds maximum length");
                reply.push('\n');
                let _ = send_tcp_data(&session, stream_id, reply.into_bytes(), &out_tx).await;
                break;
            }
        }
        send_tcp_close(&session, stream_id, &out_tx).await;
    });
}

async fn send_tcp_data(
    session: &SharedServerSession,
    stream_id: u32,
    payload: Vec<u8>,
    out_tx: &mpsc::Sender<OutFrame>,
) -> bool {
    // One frame carries at most MAX_FRAME_PAYLOAD bytes; larger replies are split.
    for chunk in payload.chunks(pqpn_proto::MAX_FRAME_PAYLOAD) {
        let Ok(wire) = ({
            let guard = session.read().await;
            guard
                .seal_frame(&PlainFrame {
                    kind: FrameKind::TcpData,
                    stream_id,
                    payload: chunk.to_vec(),
                })
                .and_then(|m| m.to_bytes())
        }) else {
            return false;
        };
        if out_tx.send(OutFrame::Wire(wire)).await.is_err() {
            return false;
        }
    }
    true
}

async fn send_tcp_close(
    session: &SharedServerSession,
    stream_id: u32,
    out_tx: &mpsc::Sender<OutFrame>,
) {
    let Ok(wire) = ({
        let guard = session.read().await;
        guard
            .seal_frame(&PlainFrame {
                kind: FrameKind::TcpClose,
                stream_id,
                payload: Vec::new(),
            })
            .and_then(|m| m.to_bytes())
    }) else {
        return;
    };
    let _ = out_tx.send(OutFrame::Wire(wire)).await;
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RpcRequest {
    id: u64,
    method: String,
    params: HashMap<String, String>,
}

async fn handle_request_line<R: SendDispatch>(line: &[u8], _role: R, ctx: &MgmtContext) -> String {
    let Ok(text) = std::str::from_utf8(line) else {
        return encode_err(0, "request must be valid UTF-8");
    };
    let req = match parse_request(text) {
        Ok(r) => r,
        Err(msg) => return encode_err(0, msg),
    };
    let id = req.id;
    let result = R::dispatch_send(&req, ctx).await;
    // Forbidden attempts are not recorded: they changed nothing.
    if is_admin_action(&req.method) && !matches!(&result, Err(e) if e.starts_with("forbidden")) {
        let target = ["peer_id", "session_id", "digest", "hash", "label"]
            .iter()
            .find_map(|k| req.params.get(*k))
            .cloned()
            .unwrap_or_default();
        ctx.events.record(crate::events::Event {
            ts: unix_now_secs(),
            actor: ctx.caller.to_string(),
            action: req.method.clone(),
            ok: result.is_ok(),
            target,
            detail: result.as_ref().err().cloned().unwrap_or_default(),
        });
    }
    match result {
        Ok(result_json) => encode_ok(id, &result_json),
        Err(err_msg) => encode_err(id, &err_msg),
    }
}

fn is_admin_action(method: &str) -> bool {
    matches!(
        method,
        "sessions.kick"
            | "peers.add"
            | "peers.remove"
            | "peers.suspend"
            | "peers.resume"
            | "peers.revoke"
            | "browser_tokens.create"
            | "browser_tokens.revoke"
            | "invites.create"
            | "invites.revoke"
            | "enrollments.approve"
            | "enrollments.deny"
    )
}

impl MgmtRole for Peer {
    const NAME: &'static str = "peer";
    const SEE_ALL: bool = false;
    const PRIVILEGE: crate::screenshare::CallerPrivilege =
        crate::screenshare::CallerPrivilege::Standard;
}

impl MgmtRole for Observer {
    const NAME: &'static str = "observer";
    const SEE_ALL: bool = true;
    const PRIVILEGE: crate::screenshare::CallerPrivilege =
        crate::screenshare::CallerPrivilege::Observer;
}

impl MgmtRole for Member {
    const NAME: &'static str = "member";
    const SEE_ALL: bool = false;
    const PRIVILEGE: crate::screenshare::CallerPrivilege =
        crate::screenshare::CallerPrivilege::Standard;
}

impl MgmtRole for Admin {
    const NAME: &'static str = "admin";
    const SEE_ALL: bool = true;
    const PRIVILEGE: crate::screenshare::CallerPrivilege =
        crate::screenshare::CallerPrivilege::Admin;
}

async fn dispatch_peer(req: &RpcRequest, ctx: &MgmtContext) -> Result<String, String> {
    match req.method.as_str() {
        "whoami" => Ok(handle_whoami(Peer, ctx).await),
        "perf.payload" => handle_perf_payload(&req.params),
        "directory.list" => Ok(handle_directory_list(Peer, ctx).await),
        "shares.publish" => handle_shares_publish(Peer, &req.params, ctx).await,
        "shares.withdraw" => handle_shares_withdraw(&req.params, ctx),
        "shares.list" => Ok(handle_shares_list(Peer, ctx).await),
        "screenshare.list" => Ok(handle_screenshare_list(Peer, ctx)),
        "screenshare.start" => handle_screenshare_start(Peer, &req.params, ctx).await,
        "screenshare.attach" => handle_screenshare_attach(Peer, &req.params, ctx).await,
        "screenshare.stop" => handle_screenshare_stop(Peer, &req.params, ctx).await,
        "filedrop.list" => Ok(handle_filedrop_list(Peer, ctx)),
        "filedrop.start" => handle_filedrop_start(Peer, &req.params, ctx).await,
        "dns.resolve" => handle_dns_resolve(Peer, &req.params, ctx).await,
        _ => Err(format!(
            "forbidden: {} role may not call {}",
            Peer::NAME,
            req.method
        )),
    }
}

/// Dispatch for a role that observes but cannot mutate. Includes `invites.create`
/// only for `Member`, which is handled by `dispatch_member`.
async fn dispatch_observer(req: &RpcRequest, ctx: &MgmtContext) -> Result<String, String> {
    match req.method.as_str() {
        "whoami" => Ok(handle_whoami(Observer, ctx).await),
        "perf.payload" => handle_perf_payload(&req.params),
        "directory.list" => Ok(handle_directory_list(Observer, ctx).await),
        "shares.publish" => handle_shares_publish(Observer, &req.params, ctx).await,
        "shares.withdraw" => handle_shares_withdraw(&req.params, ctx),
        "shares.list" => Ok(handle_shares_list(Observer, ctx).await),
        "screenshare.list" => Ok(handle_screenshare_list(Observer, ctx)),
        "screenshare.start" => handle_screenshare_start(Observer, &req.params, ctx).await,
        "screenshare.attach" => handle_screenshare_attach(Observer, &req.params, ctx).await,
        "screenshare.stop" => handle_screenshare_stop(Observer, &req.params, ctx).await,
        "filedrop.list" => Ok(handle_filedrop_list(Observer, ctx)),
        "filedrop.start" => handle_filedrop_start(Observer, &req.params, ctx).await,
        "dns.resolve" => handle_dns_resolve(Observer, &req.params, ctx).await,
        "gateway.info" => Ok(handle_gateway_info(Observer, ctx).await),
        "gateway.stats" => Ok(handle_gateway_stats(ctx).await),
        "sessions.list" => Ok(handle_sessions_list(ctx).await),
        "direct.list" => Ok(handle_direct_list(ctx)),
        "peers.list" => Ok(handle_peers_list(ctx)),
        "router.status" => Ok(handle_router_status(ctx)),
        "routes.list" => Ok(handle_routes_list(ctx).await),
        "usage.list" => Ok(handle_usage_list(ctx).await),
        "events.list" => handle_events_list(&req.params, ctx),
        "browser_tokens.list" => Ok(handle_browser_tokens_list(ctx)),
        "invites.list" => handle_invites_list(ctx).await,
        "invites.history" => handle_invites_history(&req.params, ctx).await,
        "enrollments.list" => handle_enrollments_list(ctx).await,
        _ => Err(format!(
            "forbidden: {} role may not call {}",
            Observer::NAME,
            req.method
        )),
    }
}

/// Dispatch for `Member`: peer methods plus `gateway.info` and `invites.create`.
async fn dispatch_member(req: &RpcRequest, ctx: &MgmtContext) -> Result<String, String> {
    match req.method.as_str() {
        "whoami" => Ok(handle_whoami(Member, ctx).await),
        "perf.payload" => handle_perf_payload(&req.params),
        "directory.list" => Ok(handle_directory_list(Member, ctx).await),
        "shares.publish" => handle_shares_publish(Member, &req.params, ctx).await,
        "shares.withdraw" => handle_shares_withdraw(&req.params, ctx),
        "shares.list" => Ok(handle_shares_list(Member, ctx).await),
        "screenshare.list" => Ok(handle_screenshare_list(Member, ctx)),
        "screenshare.start" => handle_screenshare_start(Member, &req.params, ctx).await,
        "screenshare.attach" => handle_screenshare_attach(Member, &req.params, ctx).await,
        "screenshare.stop" => handle_screenshare_stop(Member, &req.params, ctx).await,
        "filedrop.list" => Ok(handle_filedrop_list(Member, ctx)),
        "filedrop.start" => handle_filedrop_start(Member, &req.params, ctx).await,
        "dns.resolve" => handle_dns_resolve(Member, &req.params, ctx).await,
        "gateway.info" => Ok(handle_gateway_info(Member, ctx).await),
        "invites.create" => handle_invites_create::<Member>(&req.params, ctx).await,
        _ => Err(format!(
            "forbidden: {} role may not call {}",
            Member::NAME,
            req.method
        )),
    }
}

/// Dispatch for `Admin`: all methods, including mutations.
async fn dispatch_admin(req: &RpcRequest, ctx: &MgmtContext) -> Result<String, String> {
    match req.method.as_str() {
        "whoami" => Ok(handle_whoami(Admin, ctx).await),
        "perf.payload" => handle_perf_payload(&req.params),
        "directory.list" => Ok(handle_directory_list(Admin, ctx).await),
        "shares.publish" => handle_shares_publish(Admin, &req.params, ctx).await,
        "shares.withdraw" => handle_shares_withdraw(&req.params, ctx),
        "shares.list" => Ok(handle_shares_list(Admin, ctx).await),
        "screenshare.list" => Ok(handle_screenshare_list(Admin, ctx)),
        "screenshare.start" => handle_screenshare_start(Admin, &req.params, ctx).await,
        "screenshare.attach" => handle_screenshare_attach(Admin, &req.params, ctx).await,
        "screenshare.stop" => handle_screenshare_stop(Admin, &req.params, ctx).await,
        "screenshare.kick" => handle_screenshare_kick(&req.params, ctx).await,
        "filedrop.list" => Ok(handle_filedrop_list(Admin, ctx)),
        "filedrop.start" => handle_filedrop_start(Admin, &req.params, ctx).await,
        "filedrop.kick" => handle_filedrop_kick(&req.params, ctx),
        "dns.resolve" => handle_dns_resolve(Admin, &req.params, ctx).await,
        "gateway.info" => Ok(handle_gateway_info(Admin, ctx).await),
        "gateway.stats" => Ok(handle_gateway_stats(ctx).await),
        "sessions.list" => Ok(handle_sessions_list(ctx).await),
        "direct.list" => Ok(handle_direct_list(ctx)),
        "peers.list" => Ok(handle_peers_list(ctx)),
        "router.status" => Ok(handle_router_status(ctx)),
        "routes.list" => Ok(handle_routes_list(ctx).await),
        "usage.list" => Ok(handle_usage_list(ctx).await),
        "events.list" => handle_events_list(&req.params, ctx),
        "browser_tokens.list" => Ok(handle_browser_tokens_list(ctx)),
        "invites.list" => handle_invites_list(ctx).await,
        "invites.history" => handle_invites_history(&req.params, ctx).await,
        "enrollments.list" => handle_enrollments_list(ctx).await,
        "enrollments.approve" => handle_enrollment_approve(&req.params, ctx).await,
        "enrollments.deny" => handle_enrollment_deny(&req.params, ctx).await,
        "sessions.kick" => handle_sessions_kick(&req.params, ctx).await,
        "peers.add" => handle_peers_add(&req.params, ctx),
        "peers.remove" => handle_peers_remove(&req.params, ctx).await,
        "peers.suspend" | "peers.resume" => {
            handle_peers_suspend(&req.params, ctx, req.method == "peers.suspend").await
        }
        "peers.revoke" => handle_peers_revoke(&req.params, ctx).await,
        "browser_tokens.create" => handle_browser_tokens_create(&req.params, ctx),
        "browser_tokens.revoke" => handle_browser_tokens_revoke(&req.params, ctx),
        "invites.create" => handle_invites_create::<Admin>(&req.params, ctx).await,
        "invites.revoke" => handle_invites_revoke(&req.params, ctx).await,
        _ => Err(format!("unknown method: {}", req.method)),
    }
}

struct DeviceEntry {
    peer_id: PeerId,
    label: Option<String>,
    owner: Option<String>,
    online: bool,
    assigned_ipv4: Option<String>,
    assigned_ipv6: Option<String>,
    connected_secs: Option<u64>,
    last_seen: Option<u64>,
    /// Whether the caller's access policy lets it reach this device's address; only for other online devices.
    reachable: Option<bool>,
    /// Unix time when this device's time-limited access ends, if it has such a limit.
    access_expires: Option<u64>,
}

impl DeviceEntry {
    fn push_json(&self, out: &mut String) {
        out.push('{');
        push_kv_str(out, "peer_id", &self.peer_id.to_string(), true);
        push_kv_opt_str(out, "name", self.label.as_deref(), false);
        push_kv_opt_str(out, "owner", self.owner.as_deref(), false);
        push_kv_bool(out, "online", self.online, false);
        push_kv_opt_str(out, "assigned_ipv4", self.assigned_ipv4.as_deref(), false);
        push_kv_opt_str(out, "assigned_ipv6", self.assigned_ipv6.as_deref(), false);
        if let Some(secs) = self.connected_secs {
            push_kv_u64(out, "connected_secs", secs, false);
        }
        if let Some(secs) = self.last_seen {
            push_kv_u64(out, "last_seen", secs, false);
        }
        if let Some(r) = self.reachable {
            push_kv_bool(out, "reachable", r, false);
        }
        if let Some(t) = self.access_expires {
            push_kv_u64(out, "access_expires", t, false);
        }
        out.push('}');
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Devices `caller_role` may see: everything for observers and admins, else
/// the caller's own devices (same owner principal, or the caller itself).
async fn visible_devices<R: MgmtRole>(_role: R, ctx: &MgmtContext) -> Vec<DeviceEntry> {
    let mut ids: HashSet<PeerId> = ctx.directory.known().into_iter().collect();
    match ctx.allowlist.as_ref() {
        PeerAllowlist::AllowAny => {}
        PeerAllowlist::AllowSet(set) => ids.extend(set.iter().copied()),
        PeerAllowlist::Dynamic(lock) => {
            if let Ok(set) = lock.read() {
                ids.extend(set.iter().copied());
            }
        }
    }
    let mut live: HashMap<PeerId, (String, Option<String>, u64)> = HashMap::new();
    let mut sessions = ctx.sessions.snapshot().await;
    // A device's VPN is usually its oldest session; `pqpn manage` opens others beside it.
    sessions.sort_by_key(|(_, info)| info.connected_at);
    for (_, info) in sessions {
        ids.insert(info.peer_id);
        live.entry(info.peer_id).or_insert((
            info.assigned_ipv4.to_string(),
            info.assigned_ipv6.map(|ip| ip.to_string()),
            info.connected_at.elapsed().as_secs(),
        ));
    }
    ids.insert(ctx.caller);
    let labels = ctx.peer_labels.read().ok();
    let owners = ctx.peer_owners.read().ok();
    let owner_of = |id: &PeerId| owners.as_ref().and_then(|m| m.get(id)).cloned();
    let caller_owner = owner_of(&ctx.caller);
    let see_all = R::SEE_ALL;
    let now = unix_now();
    let mut out: Vec<DeviceEntry> = ids
        .into_iter()
        .filter(|id| {
            see_all || *id == ctx.caller || caller_owner.is_some() && owner_of(id) == caller_owner
        })
        .map(|id| {
            let session = live.get(&id);
            DeviceEntry {
                peer_id: id,
                label: labels.as_ref().and_then(|m| m.get(&id)).cloned(),
                owner: owner_of(&id),
                online: session.is_some(),
                assigned_ipv4: session.map(|s| s.0.clone()),
                assigned_ipv6: session.and_then(|s| s.1.clone()),
                connected_secs: session.map(|s| s.2),
                last_seen: if session.is_some() {
                    Some(now)
                } else {
                    ctx.directory.last_seen(id)
                },
                reachable: session
                    .filter(|_| id != ctx.caller)
                    .and_then(|s| s.0.parse().ok())
                    .map(|ip: std::net::IpAddr| ctx.router.peer_reaches(ctx.caller, ip)),
                access_expires: ctx.router.peer_expiry(id),
            }
        })
        .collect();
    out.sort_by_key(|d| d.peer_id.to_string());
    out
}

async fn handle_directory_list<R: MgmtRole>(role: R, ctx: &MgmtContext) -> String {
    let mut out = String::from("[");
    for (idx, dev) in visible_devices(role, ctx).await.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        dev.push_json(&mut out);
    }
    out.push(']');
    out
}

async fn handle_dns_resolve<R: MgmtRole>(
    _role: R,
    params: &HashMap<String, String>,
    ctx: &MgmtContext,
) -> Result<String, String> {
    use crate::dns::Decision;
    let name = params
        .get("name")
        .map(|n| n.trim().trim_end_matches('.').to_lowercase())
        .filter(|n| !n.is_empty() && n.len() <= 253)
        .ok_or_else(|| "missing or invalid param: name".to_owned())?;
    let see_all = R::SEE_ALL;
    let mut out = String::from("{");
    push_kv_str(&mut out, "name", &name, true);
    match ctx.dns.decide(ctx.caller, see_all, &name).await {
        Decision::Local {
            handler,
            detail,
            rcode,
            addrs,
        } => {
            let addrs: Vec<String> = addrs.iter().map(ToString::to_string).collect();
            push_kv_str(&mut out, "handler", handler, false);
            push_kv_str(&mut out, "detail", &detail, false);
            push_kv_u64(&mut out, "rcode", u64::from(rcode), false);
            push_kv_str_array(&mut out, "addresses", &addrs, false);
        }
        Decision::Forward {
            handler,
            detail,
            resolvers,
        } => {
            let resolvers: Vec<String> = resolvers.iter().map(ToString::to_string).collect();
            push_kv_str(&mut out, "handler", handler, false);
            push_kv_str(&mut out, "detail", &detail, false);
            push_kv_str_array(&mut out, "resolvers", &resolvers, false);
        }
    }
    out.push('}');
    Ok(out)
}

/// `shares.publish`: advertise a forwarder on the caller's VPN `address`.
/// `to` is a comma-separated list of device names or peer-ID prefixes the
/// caller can see; each must match exactly one device.
async fn handle_shares_publish<R: MgmtRole>(
    role: R,
    params: &HashMap<String, String>,
    ctx: &MgmtContext,
) -> Result<String, String> {
    let name = params
        .get("name")
        .map(|n| n.trim().to_owned())
        .filter(|n| {
            (1..=64).contains(&n.len())
                && n.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        })
        .ok_or("name must be 1-64 characters of letters, digits, '-', '_' or '.'")?;
    let port = params
        .get("port")
        .and_then(|p| p.parse::<u16>().ok())
        .filter(|p| *p != 0)
        .ok_or("missing or invalid param: port")?;
    let address: std::net::Ipv4Addr = params
        .get("address")
        .and_then(|a| a.parse().ok())
        .ok_or("missing or invalid param: address")?;
    let secs = params
        .get("expires_secs")
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| (1..=MAX_SHARE_SECS).contains(v))
        .ok_or_else(|| format!("expires_secs must be 1..={MAX_SHARE_SECS}"))?;
    let devices = visible_devices(role, ctx).await;
    let mut audience = HashSet::new();
    for item in params
        .get("to")
        .map_or("", String::as_str)
        .split(',')
        .map(|t| t.trim().to_lowercase())
        .filter(|t| !t.is_empty())
    {
        let by = |f: &dyn Fn(&DeviceEntry) -> String| {
            devices
                .iter()
                .filter(|d| f(d) == item)
                .map(|d| d.peer_id)
                .collect::<Vec<_>>()
        };
        let mut hits = by(&|d| d.label.clone().unwrap_or_default().to_lowercase());
        if hits.is_empty() {
            hits = devices
                .iter()
                .filter(|d| d.peer_id.to_string().starts_with(&item))
                .map(|d| d.peer_id)
                .collect();
        }
        match hits.as_slice() {
            [id] => {
                audience.insert(*id);
            }
            [] => return Err(format!("no device `{item}` (or you may not see it)")),
            _ => return Err(format!("`{item}` matches several devices")),
        }
    }
    if audience.is_empty() {
        return Err("param `to` must name at least one device".to_owned());
    }
    // Only an address this device holds on the gateway may be advertised.
    if !ctx
        .sessions
        .snapshot()
        .await
        .iter()
        .any(|(_, i)| i.peer_id == ctx.caller && i.assigned_ipv4 == address)
    {
        return Err(format!("{address} is not a VPN address of this device"));
    }
    let now = unix_now();
    ctx.shares.publish(
        crate::shares::Share {
            owner: ctx.caller,
            name,
            address,
            port,
            audience,
            expires_unix: now + secs,
        },
        now,
    )?;
    Ok("{\"published\":true}".to_owned())
}

fn handle_shares_withdraw(
    params: &HashMap<String, String>,
    ctx: &MgmtContext,
) -> Result<String, String> {
    let name = params.get("name").ok_or("missing param: name")?;
    Ok(format!(
        "{{\"withdrawn\":{}}}",
        ctx.shares.withdraw(ctx.caller, name)
    ))
}

/// `shares.list`: shares the caller may use.
async fn handle_shares_list<R: MgmtRole>(_role: R, ctx: &MgmtContext) -> String {
    let rows = visible_shares(
        ctx.caller,
        R::SEE_ALL,
        &ctx.shares,
        &ctx.sessions,
        &ctx.peer_labels,
    )
    .await;
    shares_json(&rows, usize::MAX)
}

/// Shares `viewer` may use, each with its owner's name. A share whose owner no
/// longer holds the advertised address (it is offline) is left out.
pub(crate) async fn visible_shares(
    viewer: PeerId,
    see_all: bool,
    shares: &crate::shares::ShareRegistry,
    sessions: &SessionTable,
    peer_labels: &std::sync::RwLock<HashMap<PeerId, String>>,
) -> Vec<(crate::shares::Share, Option<String>)> {
    let visible = shares.visible(viewer, see_all, unix_now());
    if visible.is_empty() {
        return Vec::new(); // the usual case; spares the copy of the session table
    }
    let live: HashSet<(PeerId, std::net::Ipv4Addr)> = sessions
        .snapshot()
        .await
        .into_iter()
        .map(|(_, info)| (info.peer_id, info.assigned_ipv4))
        .collect();
    let labels = peer_labels.read().ok();
    visible
        .into_iter()
        .filter(|share| live.contains(&(share.owner, share.address)))
        .map(|share| {
            let label = labels.as_ref().and_then(|m| m.get(&share.owner)).cloned();
            (share, label)
        })
        .collect()
}

/// JSON array of `rows`, without those that would make it longer than `max` bytes.
pub(crate) fn shares_json(rows: &[(crate::shares::Share, Option<String>)], max: usize) -> String {
    let now = unix_now();
    let mut out = String::from("[");
    for (share, owner) in rows {
        let mut row = String::from(if out.len() == 1 { "{" } else { ",{" });
        push_kv_str(&mut row, "name", &share.name, true);
        push_kv_str(&mut row, "owner_peer_id", &share.owner.to_string(), false);
        push_kv_opt_str(&mut row, "owner", owner.as_deref(), false);
        push_kv_str(&mut row, "address", &share.address.to_string(), false);
        push_kv_u64(&mut row, "port", u64::from(share.port), false);
        let left = share.expires_unix.saturating_sub(now);
        push_kv_u64(&mut row, "expires_in_secs", left, false);
        row.push('}');
        if out.len() + row.len() >= max {
            tracing::debug!(rows = rows.len(), "share list cut to fit one frame");
            break;
        }
        out.push_str(&row);
    }
    out.push(']');
    out
}

/// Filler for `pqpn doctor client --perf` throughput tests: `bytes` (default
/// 256 KiB, at most 512 KiB) of text in one reply. Every role may ask; one
/// reply is bounded by the cap and by the caller's own session.
fn handle_perf_payload(params: &HashMap<String, String>) -> Result<String, String> {
    const MAX: usize = 512 * 1024;
    let n = match params.get("bytes") {
        None => 256 * 1024,
        Some(v) => v
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=MAX).contains(n))
            .ok_or_else(|| format!("bytes must be 1..={MAX}"))?,
    };
    Ok(format!("{{\"bytes\":{n},\"data\":\"{}\"}}", "x".repeat(n)))
}

async fn handle_whoami<R: MgmtRole>(role: R, ctx: &MgmtContext) -> String {
    let me = visible_devices::<R>(role, ctx)
        .await
        .into_iter()
        .find(|d| d.peer_id == ctx.caller);
    let mut out = String::from("{");
    push_kv_str(&mut out, "role", R::NAME, true);
    push_kv_str(
        &mut out,
        "gateway_peer_id",
        &ctx.gateway_peer_id.to_string(),
        false,
    );
    out.push_str(",\"device\":");
    match me {
        Some(dev) => dev.push_json(&mut out),
        None => out.push_str("null"),
    }
    out.push('}');
    out
}

async fn handle_gateway_info<R: MgmtRole>(_role: R, ctx: &MgmtContext) -> String {
    let active_sessions = ctx.sessions.len().await;
    let uptime_secs = ctx.started_at.elapsed().as_secs();
    let subnet = ctx.router.subnet().to_string();
    let ipv6_subnet = ctx.router.ipv6_prefix().map(|n| n.to_string());
    let routes: Vec<String> = ctx.pushed_routes.iter().map(ToString::to_string).collect();
    let dns: Vec<String> = ctx.dns_servers.iter().map(ToString::to_string).collect();
    let mut out = String::from("{");
    push_kv_str(&mut out, "peer_id", &ctx.gateway_peer_id.to_string(), true);
    push_kv_str(&mut out, "role", R::NAME, false);
    push_kv_str(&mut out, "version", env!("CARGO_PKG_VERSION"), false);
    push_kv_u64(&mut out, "uptime_secs", uptime_secs, false);
    push_kv_u64(&mut out, "mtu", u64::from(ctx.mtu), false);
    push_kv_str(&mut out, "subnet", &subnet, false);
    push_kv_opt_str(&mut out, "ipv6_subnet", ipv6_subnet.as_deref(), false);
    push_kv_str_array(&mut out, "pushed_routes", &routes, false);
    push_kv_str_array(&mut out, "dns_servers", &dns, false);
    push_kv_u64(
        &mut out,
        "dead_peer_timeout_secs",
        ctx.dead_peer_timeout.as_secs(),
        false,
    );
    push_kv_bool(&mut out, "proxy_protocol", ctx.proxy_protocol, false);
    let from: Vec<String> = ctx
        .proxy_protocol_from
        .iter()
        .map(ToString::to_string)
        .collect();
    push_kv_str_array(&mut out, "proxy_protocol_from", &from, false);
    push_kv_bool(
        &mut out,
        "browser_proxy_enabled",
        ctx.browser_proxy.is_some(),
        false,
    );
    push_kv_bool(
        &mut out,
        "kuipa_relay_enabled",
        ctx.kuipa_relay_enabled,
        false,
    );
    push_kv_bool(&mut out, "join_enabled", ctx.join.is_some(), false);
    let tls = ctx.tls_not_after.load(Ordering::Relaxed);
    if tls != 0 {
        push_kv_u64(&mut out, "tls_not_after", tls, false);
    }
    push_kv_u64(&mut out, "active_sessions", active_sessions as u64, false);
    out.push('}');
    out
}

async fn handle_gateway_stats(ctx: &MgmtContext) -> String {
    let entries = ctx.sessions.snapshot().await;
    let active_sessions = entries.len() as u64;
    let active_tcp_streams: u64 = entries
        .iter()
        .map(|(_, info)| info.tcp_budget.load(Ordering::Relaxed) as u64)
        .sum();
    let uptime_secs = ctx.started_at.elapsed().as_secs();
    let active_leases = ctx.router.active_lease_count() as u64;
    let pool_capacity = ctx.router.pool_capacity();

    let mut out = String::from("{");
    push_kv_u64(&mut out, "uptime_secs", uptime_secs, true);
    push_kv_u64(&mut out, "active_sessions", active_sessions, false);
    push_kv_u64(&mut out, "active_tcp_streams", active_tcp_streams, false);
    push_kv_u64(&mut out, "active_leases", active_leases, false);
    push_kv_u64(&mut out, "pool_capacity", pool_capacity, false);
    push_kv_u64(&mut out, "rx_bytes", ctx.counters.rx_bytes(), false);
    push_kv_u64(&mut out, "tx_bytes", ctx.counters.tx_bytes(), false);
    push_kv_u64(&mut out, "rx_packets", ctx.counters.rx_packets(), false);
    push_kv_u64(&mut out, "tx_packets", ctx.counters.tx_packets(), false);
    push_kv_u64(
        &mut out,
        "dropped_packets",
        ctx.counters.dropped_packets(),
        false,
    );
    push_kv_u64(
        &mut out,
        "handshakes_ok",
        ctx.counters.handshakes_ok.load(Ordering::Relaxed),
        false,
    );
    push_kv_u64(
        &mut out,
        "handshakes_failed",
        ctx.counters.handshakes_failed.load(Ordering::Relaxed),
        false,
    );
    push_kv_u64(
        &mut out,
        "rekeys",
        ctx.counters.rekeys.load(Ordering::Relaxed),
        false,
    );
    out.push('}');
    out
}

fn handle_direct_list(ctx: &MgmtContext) -> String {
    let mut grants = ctx.direct.list_grants();
    grants.sort_by_key(|g| g.grant_id);
    let mut out = String::from("[");
    for (idx, g) in grants.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"grant_id\":\"{}\",\"peer_a\":\"{}\",\"peer_b\":\"{}\",\"policy_epoch\":{},\"tx_bytes_a\":{},\"rx_bytes_a\":{},\"policy_drops_a\":{},\"tx_bytes_b\":{},\"rx_bytes_b\":{},\"policy_drops_b\":{}}}",
            g.grant_id,
            g.peer_a,
            g.peer_b,
            g.policy_epoch,
            g.counters_a.tx_bytes,
            g.counters_a.rx_bytes,
            g.counters_a.policy_drops,
            g.counters_b.tx_bytes,
            g.counters_b.rx_bytes,
            g.counters_b.policy_drops,
        );
    }
    out.push(']');
    out
}

async fn handle_sessions_list(ctx: &MgmtContext) -> String {
    let entries = ctx.sessions.snapshot().await;
    let labels = ctx.peer_labels.read().ok();
    let mut out = String::from("[");
    for (idx, (sid, info)) in entries.into_iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        push_kv_str(&mut out, "session_id", &encode_hex(sid.as_bytes()), true);
        push_kv_str(&mut out, "peer_id", &info.peer_id.to_string(), false);
        let label = labels
            .as_ref()
            .and_then(|map| map.get(&info.peer_id))
            .map(String::as_str);
        push_kv_opt_str(&mut out, "label", label, false);
        push_kv_str(
            &mut out,
            "assigned_ipv4",
            &info.assigned_ipv4.to_string(),
            false,
        );
        let v6 = info.assigned_ipv6.map(|ip| ip.to_string());
        push_kv_opt_str(&mut out, "assigned_ipv6", v6.as_deref(), false);
        push_kv_u64(&mut out, "epoch", u64::from(info.epoch), false);
        push_kv_u64(
            &mut out,
            "connected_secs",
            info.connected_at.elapsed().as_secs(),
            false,
        );
        push_kv_u64(&mut out, "rx_bytes", info.counters.rx_bytes(), false);
        push_kv_u64(&mut out, "tx_bytes", info.counters.tx_bytes(), false);
        push_kv_u64(&mut out, "rx_packets", info.counters.rx_packets(), false);
        push_kv_u64(&mut out, "tx_packets", info.counters.tx_packets(), false);
        push_kv_u64(
            &mut out,
            "active_tcp_streams",
            info.tcp_budget.load(Ordering::Relaxed) as u64,
            false,
        );
        push_kv_u64(
            &mut out,
            "rekeys",
            info.counters.rekeys.load(Ordering::Relaxed),
            false,
        );
        out.push('}');
    }
    out.push(']');
    out
}

fn handle_peers_list(ctx: &MgmtContext) -> String {
    let (mode, mut peers): (&str, Vec<String>) = match ctx.allowlist.as_ref() {
        PeerAllowlist::AllowAny => ("allow_any", Vec::new()),
        PeerAllowlist::AllowSet(set) => (
            "static",
            set.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ),
        PeerAllowlist::Dynamic(lock) => {
            let list = lock
                .read()
                .map(|set| set.iter().map(ToString::to_string).collect::<Vec<_>>())
                .unwrap_or_default();
            ("dynamic", list)
        }
    };
    peers.sort();
    let mut unverifiable: Vec<String> = ctx
        .unverifiable_peers
        .read()
        .map(|set| set.iter().map(ToString::to_string).collect())
        .unwrap_or_default();
    unverifiable.sort();
    let mut routes: Vec<(String, Vec<String>)> = ctx
        .peer_routes
        .read()
        .map(|map| {
            map.iter()
                .map(|(k, v)| (k.to_string(), v.iter().map(ToString::to_string).collect()))
                .collect()
        })
        .unwrap_or_default();
    routes.sort_by(|a, b| a.0.cmp(&b.0));

    let mut labels: Vec<(String, String)> = ctx
        .peer_labels
        .read()
        .map(|map| {
            map.iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect()
        })
        .unwrap_or_default();
    labels.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = String::from("{");
    push_kv_str(&mut out, "mode", mode, true);
    push_kv_str_array(&mut out, "peers", &peers, false);
    push_kv_str_array(&mut out, "unverifiable_peers", &unverifiable, false);
    let suspended: Vec<String> = ctx
        .suspended
        .list()
        .into_iter()
        .map(|(peer, _)| peer)
        .collect();
    push_kv_str_array(&mut out, "suspended_peers", &suspended, false);
    out.push_str(",\"revoked_peers\":[");
    for (idx, (peer, b)) in ctx.revoked.list().iter().enumerate() {
        out.push_str(if idx > 0 { ",{" } else { "{" });
        push_kv_str(&mut out, "peer_id", peer, true);
        push_kv_u64(&mut out, "revoked_unix", b.unix, false);
        push_kv_str(&mut out, "label", &b.label, false);
        out.push('}');
    }
    out.push(']');
    out.push_str(",\"peer_routes\":{");
    for (idx, (peer, nets)) in routes.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(&mut out, peer);
        out.push(':');
        push_str_array(&mut out, nets);
    }
    out.push_str("},\"peer_labels\":{");
    for (idx, (peer, label)) in labels.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(&mut out, peer);
        out.push(':');
        push_json_str(&mut out, label);
    }
    out.push_str("},\"peer_expiry\":{");
    let mut first = true;
    for peer in &peers {
        let Some(t) = peer.parse().ok().and_then(|id| ctx.router.peer_expiry(id)) else {
            continue;
        };
        if !first {
            out.push(',');
        }
        first = false;
        push_json_str(&mut out, peer);
        out.push(':');
        out.push_str(&t.to_string());
    }
    out.push_str("}}");
    out
}

fn handle_router_status(ctx: &MgmtContext) -> String {
    let active_leases = ctx.router.active_lease_count();
    let pool_capacity = ctx.router.pool_capacity();
    let subnet = ctx.router.subnet().to_string();
    let ipv6_subnet = ctx.router.ipv6_prefix().map(|n| n.to_string());
    let routes: Vec<String> = ctx.pushed_routes.iter().map(ToString::to_string).collect();
    let mut out = String::from("{");
    push_kv_str(&mut out, "subnet", &subnet, true);
    push_kv_opt_str(&mut out, "ipv6_subnet", ipv6_subnet.as_deref(), false);
    push_kv_u64(&mut out, "active_leases", active_leases as u64, false);
    push_kv_u64(&mut out, "pool_capacity", pool_capacity, false);
    push_kv_str_array(&mut out, "pushed_routes", &routes, false);
    out.push('}');
    out
}

/// Who owns which prefix: the gateway (its subnet and pushed routes) or a
/// device that routes a subnet behind itself.
async fn handle_routes_list(ctx: &MgmtContext) -> String {
    let online: HashSet<PeerId> = ctx
        .sessions
        .snapshot()
        .await
        .into_iter()
        .map(|(_, i)| i.peer_id)
        .collect();
    let labels = ctx.peer_labels.read().ok();
    let mut rows: Vec<(String, Option<PeerId>)> = vec![(ctx.router.subnet().to_string(), None)];
    rows.extend(ctx.pushed_routes.iter().map(|r| (r.to_string(), None)));
    if let Ok(map) = ctx.peer_routes.read() {
        for (peer, nets) in map.iter() {
            rows.extend(nets.iter().map(|n| (n.to_string(), Some(*peer))));
        }
    }
    rows.sort();
    let mut out = String::from("[");
    for (idx, (prefix, owner)) in rows.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        push_kv_str(&mut out, "prefix", prefix, true);
        match owner {
            None => push_kv_str(&mut out, "owner", "gateway", false),
            Some(p) => {
                push_kv_str(&mut out, "owner", &p.to_string(), false);
                let label = labels.as_ref().and_then(|m| m.get(p)).map(String::as_str);
                push_kv_opt_str(&mut out, "label", label, false);
                push_kv_bool(&mut out, "online", online.contains(p), false);
            }
        }
        out.push('}');
    }
    out.push(']');
    out
}

/// Traffic per device since the gateway started: ended sessions plus live ones.
async fn handle_usage_list(ctx: &MgmtContext) -> String {
    let mut live: HashMap<PeerId, (u64, u64, u64)> = HashMap::new();
    for (_, info) in ctx.sessions.snapshot().await {
        let e = live.entry(info.peer_id).or_default();
        e.0 += info.counters.rx_bytes();
        e.1 += info.counters.tx_bytes();
        e.2 += 1;
    }
    let mut peers: HashSet<PeerId> = ctx.directory.known().into_iter().collect();
    peers.extend(live.keys().copied());
    let mut rows: Vec<(PeerId, u64, u64, u64)> = peers
        .into_iter()
        .map(|p| {
            let (rx, tx) = ctx.directory.usage_of(p);
            let (lrx, ltx, n) = live.get(&p).copied().unwrap_or_default();
            (p, rx + lrx, tx + ltx, n)
        })
        .collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r.1 + r.2));
    let labels = ctx.peer_labels.read().ok();
    let mut out = String::from("[");
    for (idx, (p, rx, tx, n)) in rows.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        push_kv_str(&mut out, "peer_id", &p.to_string(), true);
        let label = labels.as_ref().and_then(|m| m.get(p)).map(String::as_str);
        push_kv_opt_str(&mut out, "label", label, false);
        push_kv_bool(&mut out, "online", *n > 0, false);
        push_kv_u64(&mut out, "rx_bytes", *rx, false);
        push_kv_u64(&mut out, "tx_bytes", *tx, false);
        if let Some(t) = ctx.directory.last_seen(*p) {
            push_kv_u64(&mut out, "last_seen", t, false);
        }
        out.push('}');
    }
    out.push(']');
    out
}

fn handle_events_list(
    params: &HashMap<String, String>,
    ctx: &MgmtContext,
) -> Result<String, String> {
    let limit = match params.get("limit") {
        None => 50,
        Some(v) => v
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=500).contains(n))
            .ok_or("limit must be 1-500")?,
    };
    let mut out = String::from("[");
    for (idx, e) in ctx.events.recent(limit).iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        push_kv_u64(&mut out, "ts", e.ts, true);
        push_kv_str(&mut out, "actor", &e.actor, false);
        push_kv_str(&mut out, "action", &e.action, false);
        push_kv_bool(&mut out, "ok", e.ok, false);
        push_kv_str(&mut out, "target", &e.target, false);
        push_kv_str(&mut out, "detail", &e.detail, false);
        out.push('}');
    }
    out.push(']');
    Ok(out)
}

fn handle_browser_tokens_list(ctx: &MgmtContext) -> String {
    let digests: Vec<[u8; 32]> = ctx
        .browser_proxy
        .as_ref()
        .map(|bp| bp.list_digests())
        .unwrap_or_default();
    let hex: Vec<String> = digests.iter().map(|d| encode_hex(d)).collect();
    let now = unix_now_secs();
    let mut out = String::from("{");
    push_kv_bool(&mut out, "enabled", ctx.browser_proxy.is_some(), true);
    push_kv_u64(&mut out, "count", digests.len() as u64, false);
    push_kv_str_array(&mut out, "digests", &hex, false);
    out.push_str(",\"tokens\":[");
    for (idx, digest) in digests.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let meta = ctx
            .browser_proxy
            .as_ref()
            .map(|bp| bp.meta_of(digest))
            .unwrap_or_default();
        out.push('{');
        push_kv_str(&mut out, "digest", &hex[idx], true);
        push_kv_opt_str(&mut out, "label", meta.label.as_deref(), false);
        let groups = ctx
            .browser_proxy
            .as_ref()
            .map(|bp| bp.groups_of(digest))
            .unwrap_or_default();
        push_kv_str_array(&mut out, "groups", &groups, false);
        if let Some(t) = meta.expires_at {
            push_kv_u64(&mut out, "expires_at", t, false);
        }
        push_kv_bool(
            &mut out,
            "expired",
            meta.expires_at.is_some_and(|t| t <= now),
            false,
        );
        if let Some(t) = meta.last_used {
            push_kv_u64(&mut out, "last_used", t, false);
        }
        out.push('}');
    }
    out.push_str("]}");
    out
}

async fn handle_sessions_kick(
    params: &HashMap<String, String>,
    ctx: &MgmtContext,
) -> Result<String, String> {
    let (kicked, peer) = if let Some(sid_hex) = params.get("session_id") {
        let bytes =
            decode_hex_array::<16>(sid_hex).map_err(|e| format!("invalid session_id: {e}"))?;
        let sid = SessionId::from_bytes(bytes);
        let peer = ctx
            .sessions
            .snapshot()
            .await
            .into_iter()
            .find(|(s, _)| *s == sid)
            .map(|(_, i)| i.peer_id);
        (usize::from(ctx.sessions.kick_session(sid).await), peer)
    } else if let Some(peer_hex) = params.get("peer_id") {
        let peer_id: PeerId = peer_hex
            .parse()
            .map_err(|e| format!("invalid peer_id: {e}"))?;
        (ctx.sessions.kick_peer(peer_id).await, Some(peer_id))
    } else {
        return Err("missing required param: session_id or peer_id".to_owned());
    };
    if let Some(peer) = peer {
        let _ = ctx
            .screenshare
            .terminate_peer_sessions(peer, "session_kicked")
            .await;
        let _ = ctx.file_drop.terminate_peer_transfers(peer);
    }
    let mut out = String::from("{");
    push_kv_u64(&mut out, "kicked", kicked as u64, true);
    if let Some(peer) = peer {
        push_admission(&mut out, ctx, peer);
    }
    out.push('}');
    Ok(out)
}

fn screenshare_viewer_context<R: MgmtRole>(ctx: &MgmtContext) -> crate::screenshare::ViewerContext {
    let label = ctx
        .peer_labels
        .read()
        .ok()
        .and_then(|m| m.get(&ctx.caller).cloned());
    let owner = ctx
        .peer_owners
        .read()
        .ok()
        .and_then(|m| m.get(&ctx.caller).cloned());
    let groups = ctx.router.session_groups(ctx.caller_session);
    let mut principals = ctx.router.session_principals(ctx.caller_session);
    if principals.is_empty()
        && let Some(owner_str) = &owner
    {
        principals.push(owner_str.clone());
    }
    crate::screenshare::ViewerContext {
        peer_id: ctx.caller,
        session_id: ctx.caller_session,
        label,
        owner,
        groups,
        principals,
        privilege: R::PRIVILEGE,
        access_default_allow: ctx.router.access_rules().default_allow,
    }
}

fn handle_screenshare_list<R: MgmtRole>(_role: R, ctx: &MgmtContext) -> String {
    let viewer = screenshare_viewer_context::<R>(ctx);
    let (hosts, sessions) = ctx.screenshare.list_visible(&viewer);
    let mut out = String::from("{\"enabled\":");
    let _ = write!(out, "{}", ctx.screenshare.config().enabled);
    out.push_str(",\"hosts\":[");
    for (i, h) in hosts.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        h.push_json(&mut out);
    }
    out.push_str("],\"sessions\":[");
    for (i, s) in sessions.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        s.push_json(&mut out);
    }
    out.push_str("]}");
    out
}

async fn handle_screenshare_start<R: MgmtRole>(
    _role: R,
    params: &HashMap<String, String>,
    ctx: &MgmtContext,
) -> Result<String, String> {
    let host_selector = params
        .get("host")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "missing required param: host".to_owned())?
        .clone();
    let profile = params
        .get("profile")
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| "desktop".to_owned());
    let geometry = params
        .get("geometry")
        .filter(|s| !s.trim().is_empty())
        .cloned();
    let dpi = match params.get("dpi") {
        Some(v) => Some(v.parse::<u32>().map_err(|_| "invalid dpi".to_owned())?),
        None => None,
    };
    let input = if params
        .get("view_only")
        .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
    {
        crate::screenshare::InputPreference::ViewOnly
    } else {
        crate::screenshare::InputPreference::PolicyDefault
    };
    let audio = if params
        .get("audio")
        .is_some_and(|v| v.eq_ignore_ascii_case("false") || v == "0")
    {
        crate::screenshare::AudioPreference::Muted
    } else {
        crate::screenshare::AudioPreference::PolicyDefault
    };
    let viewer = screenshare_viewer_context::<R>(ctx);
    let started = ctx
        .screenshare
        .start_session(
            crate::screenshare::StartSessionReq {
                viewer,
                host_selector,
                profile,
                geometry,
                dpi,
                input,
                audio,
            },
            &ctx.events,
        )
        .await?;
    let mut out = String::new();
    started.push_json(&mut out);
    Ok(out)
}

async fn handle_screenshare_attach<R: MgmtRole>(
    _role: R,
    params: &HashMap<String, String>,
    ctx: &MgmtContext,
) -> Result<String, String> {
    let session_id = params
        .get("session_id")
        .ok_or_else(|| "missing required param: session_id".to_owned())
        .and_then(|s| crate::screenshare::ScreenshareSessionId::parse(s).map_err(str::to_owned))?;
    let takeover = params
        .get("takeover")
        .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
    let input = if params
        .get("view_only")
        .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
    {
        crate::screenshare::InputPreference::ViewOnly
    } else {
        crate::screenshare::InputPreference::PolicyDefault
    };
    let shadow = params
        .get("shadow")
        .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
    if shadow && takeover {
        return Err("cannot combine shadow=true and takeover=true".to_owned());
    }
    let mode = if shadow {
        crate::screenshare::AttachMode::Shadow
    } else if takeover {
        crate::screenshare::AttachMode::Takeover { input }
    } else {
        crate::screenshare::AttachMode::Reattach { input }
    };
    let viewer = screenshare_viewer_context::<R>(ctx);
    let started = ctx
        .screenshare
        .attach_session(
            crate::screenshare::AttachSessionReq {
                session_id,
                viewer,
                mode,
            },
            &ctx.events,
        )
        .await?;
    let mut out = String::new();
    started.push_json(&mut out);
    Ok(out)
}

async fn handle_screenshare_stop<R: MgmtRole>(
    _role: R,
    params: &HashMap<String, String>,
    ctx: &MgmtContext,
) -> Result<String, String> {
    let session_id = params
        .get("session_id")
        .ok_or_else(|| "missing required param: session_id".to_owned())
        .and_then(|s| crate::screenshare::ScreenshareSessionId::parse(s).map_err(str::to_owned))?;
    let stopped = ctx
        .screenshare
        .stop_session(
            &session_id,
            ctx.caller,
            crate::screenshare::StopKind::UserStop {
                privilege: R::PRIVILEGE,
            },
            &ctx.events,
        )
        .await?;
    let mut out = String::from("{");
    push_kv_bool(&mut out, "stopped", stopped, true);
    push_kv_str(&mut out, "session_id", session_id.as_str(), false);
    out.push('}');
    Ok(out)
}

async fn handle_screenshare_kick(
    params: &HashMap<String, String>,
    ctx: &MgmtContext,
) -> Result<String, String> {
    let session_id = params
        .get("session_id")
        .ok_or_else(|| "missing required param: session_id".to_owned())
        .and_then(|s| crate::screenshare::ScreenshareSessionId::parse(s).map_err(str::to_owned))?;
    let stopped = ctx
        .screenshare
        .stop_session(
            &session_id,
            ctx.caller,
            crate::screenshare::StopKind::AdminKick,
            &ctx.events,
        )
        .await?;
    let mut out = String::from("{");
    push_kv_bool(&mut out, "kicked", stopped, true);
    push_kv_str(&mut out, "session_id", session_id.as_str(), false);
    out.push('}');
    Ok(out)
}

fn filedrop_caller_context<R: MgmtRole>(
    ctx: &MgmtContext,
) -> crate::file_drop::FileDropCallerContext {
    let label = ctx
        .peer_labels
        .read()
        .ok()
        .and_then(|m| m.get(&ctx.caller).cloned());
    let owner = ctx
        .peer_owners
        .read()
        .ok()
        .and_then(|m| m.get(&ctx.caller).cloned());
    let groups = ctx.router.session_groups(ctx.caller_session);
    crate::file_drop::FileDropCallerContext {
        peer_id: ctx.caller,
        session_id: ctx.caller_session,
        label,
        owner,
        groups,
        privilege: R::PRIVILEGE,
        access_default_allow: ctx.router.access_rules().default_allow,
    }
}

fn handle_filedrop_list<R: MgmtRole>(_role: R, ctx: &MgmtContext) -> String {
    let caller = filedrop_caller_context::<R>(ctx);
    let receivers = ctx.file_drop.list_visible(&caller);
    let mut out = String::from("{\"enabled\":");
    let _ = write!(out, "{}", ctx.file_drop.config().enabled);
    out.push_str(",\"receivers\":[");
    for (i, r) in receivers.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        r.push_json(&mut out);
    }
    out.push_str("]}");
    out
}

async fn handle_filedrop_start<R: MgmtRole>(
    _role: R,
    params: &HashMap<String, String>,
    ctx: &MgmtContext,
) -> Result<String, String> {
    let target = params
        .get("target")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "missing required param: target".to_owned())?;
    let caller = filedrop_caller_context::<R>(ctx);
    let started = ctx
        .file_drop
        .start_transfer(caller, target, &ctx.events)
        .await?;
    let mut out = String::new();
    started.push_json(&mut out);
    Ok(out)
}

fn handle_filedrop_kick(
    params: &HashMap<String, String>,
    ctx: &MgmtContext,
) -> Result<String, String> {
    let transfer_session_id = params
        .get("transfer_session_id")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "missing required param: transfer_session_id".to_owned())?;
    ctx.file_drop
        .kick_transfer(transfer_session_id, ctx.caller, &ctx.events)?;
    let mut out = String::from("{");
    push_kv_bool(&mut out, "kicked", true, true);
    push_kv_str(&mut out, "transfer_session_id", transfer_session_id, false);
    out.push('}');
    Ok(out)
}

/// Admission state of a peer, centralized so every report agrees on whether
/// the peer may reconnect. Precedence: revoked, suspended, then expired, then
/// allowlist, then unlisted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdmissionState {
    Revoked,
    Suspended,
    Expired,
    Allowlist,
    Unlisted,
}

impl AdmissionState {
    #[must_use]
    fn decide(ctx: &MgmtContext, peer: PeerId) -> Self {
        if ctx.revoked.contains(peer) {
            Self::Revoked
        } else if ctx.suspended.contains(peer) {
            Self::Suspended
        } else if ctx.router.peer_expired(peer) {
            Self::Expired
        } else if pqpn_proto::PeerAuthorizer::is_authorized(ctx.allowlist.as_ref(), peer) {
            Self::Allowlist
        } else {
            Self::Unlisted
        }
    }

    #[must_use]
    const fn name(self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::Suspended => "suspended",
            Self::Expired => "expired",
            Self::Allowlist => "allowlist",
            Self::Unlisted => "unlisted",
        }
    }

    /// Whether the peer may reconnect, given other admission sources.
    #[must_use]
    fn may_reconnect(self, other_sources: bool) -> bool {
        match self {
            Self::Revoked | Self::Suspended | Self::Expired => false,
            Self::Allowlist => true,
            Self::Unlisted => other_sources,
        }
    }
}

/// Append `"admission":{...}`: whether `peer` may reconnect and which source decides.
/// `state` is `revoked` (refused for good), `suspended` (refused everywhere), `expired` (time-limited access
/// ended), `allowlist` (in the live allowlist) or `unlisted`; `other_sources`
/// is true when a client-certificate or kuipa policy could still admit the device.
fn push_admission(out: &mut String, ctx: &MgmtContext, peer: PeerId) {
    let state = AdmissionState::decide(ctx, peer);
    let other = ctx.client_cert_enabled || ctx.kuipa_relay_enabled;
    let _ = write!(
        out,
        ",\"admission\":{{\"state\":\"{}\",\"may_reconnect\":{},\"other_sources\":{}}}",
        state.name(),
        state.may_reconnect(other),
        other
    );
}

const REVOKED: &str = "this device was revoked; it needs a new identity and invite to join again";

fn label_of(ctx: &MgmtContext, peer: PeerId) -> String {
    ctx.peer_labels
        .read()
        .ok()
        .and_then(|l| l.get(&peer).cloned())
        .unwrap_or_default()
}

/// Refuse a device for good, whatever admitted it, and forget it.
async fn handle_peers_revoke(
    params: &HashMap<String, String>,
    ctx: &MgmtContext,
) -> Result<String, String> {
    let peer_id: PeerId = params
        .get("peer_id")
        .ok_or_else(|| "missing required param: peer_id".to_owned())?
        .parse()
        .map_err(|e| format!("invalid peer_id: {e}"))?;
    if peer_id == ctx.caller {
        return Err("refusing to revoke the calling device".to_owned());
    }
    if !ctx.revoked.is_persistent() {
        return Err(
            "this gateway has nowhere to keep revoked devices: set `revoked_file` (or `join_dir`) \
             in server.toml. Until then, suspend the device"
                .to_owned(),
        );
    }
    // From here on the device is refused; the rest only tidies up.
    let changed = ctx.revoked.add(peer_id, &label_of(ctx, peer_id))?;
    if let PeerAllowlist::Dynamic(lock) = ctx.allowlist.as_ref()
        && let Ok(mut peers) = lock.write()
    {
        peers.remove(&peer_id);
    }
    let closed = ctx.sessions.kick_peer(peer_id).await;
    let _ = ctx
        .screenshare
        .terminate_peer_sessions(peer_id, "peer_revoked")
        .await;
    let _ = ctx.file_drop.terminate_peer_transfers(peer_id);
    ctx.peers_generation.send_modify(|g| *g += 1);
    let mut invites = 0;
    if let Some(join) = ctx.join.clone() {
        let actor = ctx.caller.to_string();
        invites = tokio::task::spawn_blocking(move || join.forget_device(peer_id, &actor))
            .await
            .map_err(|_| "task failed".to_owned())
            .and_then(|r| r.map_err(|_| "invite store unavailable".to_owned()))
            .map_err(|e| {
                format!("the device is revoked, but the invites it created may still work: {e}")
            })?;
    }
    let mut out = String::from("{");
    push_kv_bool(&mut out, "revoked", changed, true);
    push_kv_str(&mut out, "peer_id", &peer_id.to_string(), false);
    push_kv_u64(&mut out, "sessions_closed", closed as u64, false);
    push_kv_u64(&mut out, "invites_revoked", invites as u64, false);
    push_admission(&mut out, ctx, peer_id);
    out.push('}');
    Ok(out)
}

async fn handle_peers_suspend(
    params: &HashMap<String, String>,
    ctx: &MgmtContext,
    suspend: bool,
) -> Result<String, String> {
    let peer_id: PeerId = params
        .get("peer_id")
        .ok_or_else(|| "missing required param: peer_id".to_owned())?
        .parse()
        .map_err(|e| format!("invalid peer_id: {e}"))?;
    if suspend && peer_id == ctx.caller {
        return Err("refusing to suspend the calling device".to_owned());
    }
    if ctx.revoked.contains(peer_id) {
        return Err(REVOKED.to_owned());
    }
    let changed = if suspend {
        ctx.suspended.add(peer_id, &label_of(ctx, peer_id))?
    } else {
        ctx.suspended.remove(peer_id)?
    };
    let closed = if suspend {
        let _ = ctx
            .screenshare
            .terminate_peer_sessions(peer_id, "peer_suspended")
            .await;
        let _ = ctx.file_drop.terminate_peer_transfers(peer_id);
        ctx.sessions.kick_peer(peer_id).await
    } else {
        0
    };
    ctx.peers_generation.send_modify(|g| *g += 1);
    let mut out = String::from("{");
    push_kv_bool(
        &mut out,
        if suspend { "suspended" } else { "resumed" },
        changed,
        true,
    );
    push_kv_str(&mut out, "peer_id", &peer_id.to_string(), false);
    push_kv_u64(&mut out, "sessions_closed", closed as u64, false);
    push_kv_bool(&mut out, "persistent", ctx.suspended.is_persistent(), false);
    push_admission(&mut out, ctx, peer_id);
    out.push('}');
    Ok(out)
}

fn handle_peers_add(params: &HashMap<String, String>, ctx: &MgmtContext) -> Result<String, String> {
    let peer_hex = params
        .get("peer_id")
        .ok_or_else(|| "missing required param: peer_id".to_owned())?;
    let peer_id: PeerId = peer_hex
        .parse()
        .map_err(|e| format!("invalid peer_id: {e}"))?;
    let PeerAllowlist::Dynamic(lock) = ctx.allowlist.as_ref() else {
        return Err("gateway allowlist is not dynamic".to_owned());
    };
    if ctx.revoked.contains(peer_id) {
        return Err(REVOKED.to_owned());
    }
    let added = {
        let mut guard = lock
            .write()
            .map_err(|_| "allowlist lock poisoned".to_owned())?;
        guard.insert(peer_id)
    };
    if let Ok(mut unv) = ctx.unverifiable_peers.write() {
        let _ = unv.remove(&peer_id);
    }
    ctx.peers_generation.send_modify(|g| *g += 1);
    let mut out = String::from("{");
    push_kv_bool(&mut out, "added", added, true);
    push_kv_str(&mut out, "peer_id", &peer_id.to_string(), false);
    out.push('}');
    Ok(out)
}

async fn handle_peers_remove(
    params: &HashMap<String, String>,
    ctx: &MgmtContext,
) -> Result<String, String> {
    let peer_hex = params
        .get("peer_id")
        .ok_or_else(|| "missing required param: peer_id".to_owned())?;
    let peer_id: PeerId = peer_hex
        .parse()
        .map_err(|e| format!("invalid peer_id: {e}"))?;
    let PeerAllowlist::Dynamic(lock) = ctx.allowlist.as_ref() else {
        return Err("gateway allowlist is not dynamic".to_owned());
    };
    let removed = {
        let mut guard = lock
            .write()
            .map_err(|_| "allowlist lock poisoned".to_owned())?;
        guard.remove(&peer_id)
    };
    if removed {
        let _ = ctx
            .screenshare
            .terminate_peer_sessions(peer_id, "peer_removed")
            .await;
        let _ = ctx.file_drop.terminate_peer_transfers(peer_id);
    }
    ctx.peers_generation.send_modify(|g| *g += 1);
    let sessions = ctx
        .sessions
        .snapshot()
        .await
        .iter()
        .filter(|(_, i)| i.peer_id == peer_id)
        .count();
    let mut out = String::from("{");
    push_kv_bool(&mut out, "removed", removed, true);
    push_kv_str(&mut out, "peer_id", &peer_id.to_string(), false);
    // Live only: a reload of authorized_peers or the join store re-adds the device.
    push_kv_bool(&mut out, "permanent", false, false);
    push_kv_u64(&mut out, "sessions", sessions as u64, false);
    push_admission(&mut out, ctx, peer_id);
    out.push('}');
    Ok(out)
}

fn handle_browser_tokens_create(
    params: &HashMap<String, String>,
    ctx: &MgmtContext,
) -> Result<String, String> {
    let Some(bp) = ctx.browser_proxy.as_ref() else {
        return Err("browser proxy is not enabled on this gateway".to_owned());
    };
    let raw = pqpn_crypto::kdf::random_secret(32).map_err(|e| format!("rng failure: {e}"))?;
    let token = encode_hex(raw.as_ref());
    let digest = hash_browser_proxy_token(&token).map_err(|e| format!("hash error: {e}"))?;
    let label = params.get("label").filter(|l| !l.is_empty()).cloned();
    if label.as_ref().is_some_and(|l| l.len() > 64) {
        return Err("label too long (max 64 bytes)".to_owned());
    }
    let expires_at = match params.get("ttl_secs") {
        Some(t) => {
            let ttl: u64 = t
                .parse()
                .ok()
                .filter(|v| (1..=MAX_TOKEN_TTL_SECS).contains(v))
                .ok_or_else(|| format!("ttl_secs must be 1-{MAX_TOKEN_TTL_SECS}"))?;
            Some(unix_now_secs() + ttl)
        }
        None => None,
    };
    let groups: Vec<String> = params
        .get("groups")
        .into_iter()
        .flat_map(|list| list.split(','))
        .filter(|g| !g.is_empty())
        .map(str::to_owned)
        .collect();
    let known = &ctx.router.access_rules().groups;
    if let Some(unknown) = groups.iter().find(|g| !known.contains_key(*g)) {
        return Err(format!("unknown group: {unknown}"));
    }
    bp.set_groups(digest, groups);
    bp.add_digest(digest);
    bp.set_meta(digest, label.clone(), expires_at);
    let mut out = String::from("{");
    push_kv_str(&mut out, "token", &token, true);
    push_kv_opt_str(&mut out, "label", label.as_deref(), false);
    if let Some(t) = expires_at {
        push_kv_u64(&mut out, "expires_at", t, false);
    }
    push_kv_str(&mut out, "digest", &encode_hex(&digest), false);
    out.push('}');
    Ok(out)
}

fn handle_browser_tokens_revoke(
    params: &HashMap<String, String>,
    ctx: &MgmtContext,
) -> Result<String, String> {
    let Some(bp) = ctx.browser_proxy.as_ref() else {
        return Err("browser proxy is not enabled on this gateway".to_owned());
    };
    let digest_hex = params
        .get("digest")
        .ok_or_else(|| "missing required param: digest".to_owned())?;
    let digest = decode_hex_array::<32>(digest_hex).map_err(|e| format!("invalid digest: {e}"))?;
    if let Some(join) = &ctx.join {
        join.revoke_browser_digest(digest)
            .map_err(|_| "browser token store unavailable".to_owned())?;
    }
    let revoked = bp.remove_digest(digest);
    let mut out = String::from("{");
    push_kv_bool(&mut out, "revoked", revoked, true);
    push_kv_str(&mut out, "digest", &encode_hex(&digest), false);
    out.push('}');
    Ok(out)
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

const DEFAULT_HISTORY_LIMIT: usize = 50;
const MAX_HISTORY_LIMIT: usize = 500;

async fn handle_invites_list(ctx: &MgmtContext) -> Result<String, String> {
    let Some(join) = ctx.join.as_ref().map(Arc::clone) else {
        return Ok(String::from(r#"{"enabled":false,"count":0,"invites":[]}"#));
    };
    let invites = tokio::task::spawn_blocking(move || join.list_invites())
        .await
        .map_err(|_| "invite listing task failed".to_owned())?
        .map_err(|_| "invite store unavailable".to_owned())?;
    let now = unix_now_secs();
    let mut out = String::from("{");
    push_kv_bool(&mut out, "enabled", true, true);
    push_kv_u64(&mut out, "count", invites.len() as u64, false);
    out.push_str(",\"invites\":[");
    for (idx, inv) in invites.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        push_kv_str(&mut out, "hash", &inv.hash, true);
        push_kv_u64(&mut out, "expiry_unix", inv.expiry_unix, false);
        push_kv_u64(
            &mut out,
            "expires_in_secs",
            inv.expiry_unix.saturating_sub(now),
            false,
        );
        push_kv_str(&mut out, "label", &inv.label, false);
        push_kv_opt_str(&mut out, "created_by", inv.minter.as_deref(), false);
        push_kv_opt_str(&mut out, "replaces", inv.replaces.as_deref(), false);
        if let Some(secs) = inv.access_secs {
            push_kv_u64(&mut out, "access_secs", secs, false);
        }
        out.push('}');
    }
    out.push_str("]}");
    Ok(out)
}

fn join_of(ctx: &MgmtContext) -> Result<Arc<dyn JoinAuthority>, String> {
    ctx.join.as_ref().map(Arc::clone).ok_or_else(|| {
        "invites are not enabled on this gateway (configure join_dir in server.toml)".to_owned()
    })
}

async fn handle_invites_history(
    params: &HashMap<String, String>,
    ctx: &MgmtContext,
) -> Result<String, String> {
    let join = join_of(ctx)?;
    let limit = match params.get("limit") {
        Some(raw) => raw
            .parse::<usize>()
            .ok()
            .filter(|v| (1..=MAX_HISTORY_LIMIT).contains(v))
            .ok_or_else(|| format!("limit must be 1-{MAX_HISTORY_LIMIT}"))?,
        None => DEFAULT_HISTORY_LIMIT,
    };
    let events = tokio::task::spawn_blocking(move || join.history(limit))
        .await
        .map_err(|_| "invite history task failed".to_owned())?
        .map_err(|_| "invite store unavailable".to_owned())?;
    let mut out = String::from("{\"events\":[");
    for (idx, e) in events.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        push_kv_u64(&mut out, "unix", e.unix, true);
        push_kv_str(&mut out, "event", &e.event, false);
        push_kv_opt_str(&mut out, "peer_id", e.peer.as_deref(), false);
        push_kv_opt_str(&mut out, "invite", e.invite.as_deref(), false);
        push_kv_str(&mut out, "label", &e.label, false);
        push_kv_opt_str(&mut out, "actor", e.actor.as_deref(), false);
        push_kv_opt_str(&mut out, "replaces", e.replaces.as_deref(), false);
        out.push('}');
    }
    out.push_str("]}");
    Ok(out)
}

async fn handle_enrollments_list(ctx: &MgmtContext) -> Result<String, String> {
    let join = join_of(ctx)?;
    let pending = tokio::task::spawn_blocking(move || join.pending_enrollments())
        .await
        .map_err(|_| "enrollment listing task failed".to_owned())?
        .map_err(|_| "invite store unavailable".to_owned())?;
    let mut out = String::from("{\"enrollments\":[");
    for (idx, e) in pending.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        push_kv_str(&mut out, "peer_id", &e.peer, true);
        push_kv_u64(&mut out, "requested_unix", e.requested_unix, false);
        push_kv_str(&mut out, "label", &e.label, false);
        push_kv_opt_str(&mut out, "replaces", e.replaces.as_deref(), false);
        out.push('}');
    }
    out.push_str("]}");
    Ok(out)
}

async fn handle_enrollment_approve(
    params: &HashMap<String, String>,
    ctx: &MgmtContext,
) -> Result<String, String> {
    let join = join_of(ctx)?;
    let peer: PeerId = params
        .get("peer_id")
        .ok_or_else(|| "missing required param: peer_id".to_owned())?
        .parse()
        .map_err(|e| format!("invalid peer_id: {e}"))?;
    if ctx.revoked.contains(peer) {
        return Err(REVOKED.to_owned());
    }
    let actor = ctx.caller.to_string();
    let outcome = tokio::task::spawn_blocking(move || join.approve_enrollment(peer, &actor))
        .await
        .map_err(|_| "enrollment task failed".to_owned())?
        .map_err(|_| "invite store unavailable".to_owned())?;
    let retired = match outcome {
        Some(JoinOutcome::Admitted { retired }) => retired,
        Some(JoinOutcome::Pending) | None => {
            return Err("no such device is waiting for approval".to_owned());
        }
    };
    if let Some(old) = retired {
        ctx.sessions.kick_peer(old).await;
        let _ = ctx
            .screenshare
            .terminate_peer_sessions(old, "peer_retired")
            .await;
        let _ = ctx.file_drop.terminate_peer_transfers(old);
    }
    // Let the reloader and live sessions see the new device now.
    ctx.peers_generation.send_modify(|g| *g += 1);
    let mut out = String::from("{");
    push_kv_bool(&mut out, "approved", true, true);
    push_kv_opt_str(
        &mut out,
        "retired",
        retired.map(|p| p.to_string()).as_deref(),
        false,
    );
    push_kv_str(&mut out, "peer_id", &peer.to_string(), false);
    out.push('}');
    Ok(out)
}

async fn handle_enrollment_deny(
    params: &HashMap<String, String>,
    ctx: &MgmtContext,
) -> Result<String, String> {
    let join = join_of(ctx)?;
    let peer: PeerId = params
        .get("peer_id")
        .ok_or_else(|| "missing required param: peer_id".to_owned())?
        .parse()
        .map_err(|e| format!("invalid peer_id: {e}"))?;
    let actor = ctx.caller.to_string();
    let denied = tokio::task::spawn_blocking(move || join.deny_enrollment(peer, &actor))
        .await
        .map_err(|_| "enrollment task failed".to_owned())?
        .map_err(|_| "invite store unavailable".to_owned())?;
    if !denied {
        return Err("no such device is waiting for approval".to_owned());
    }
    let mut out = String::from("{");
    push_kv_bool(&mut out, "denied", true, true);
    push_kv_str(&mut out, "peer_id", &peer.to_string(), false);
    out.push('}');
    Ok(out)
}

/// Longest access lifetime an invite can grant (a year).
const MAX_ACCESS_SECS: u64 = 365 * 86_400;

async fn handle_invites_create<R: InviterRole>(
    params: &HashMap<String, String>,
    ctx: &MgmtContext,
) -> Result<String, String> {
    const DEFAULT_TTL_SECS: u64 = 3600;
    let max_ttl_secs: u64 = if R::NAME == "member" {
        MEMBER_MAX_INVITE_TTL_SECS
    } else {
        30 * 86_400
    };

    let Some(join) = ctx.join.as_ref().map(Arc::clone) else {
        return Err(
            "invites are not enabled on this gateway (configure join_dir in server.toml)"
                .to_owned(),
        );
    };
    let label = params
        .get("label")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map_or_else(|| "device".to_owned(), str::to_owned);
    let ttl_secs = match params.get("ttl_secs") {
        Some(raw) => {
            let v: u64 = raw
                .parse()
                .map_err(|_| format!("invalid ttl_secs `{raw}`"))?;
            if v == 0 || v > max_ttl_secs {
                return Err(format!("ttl_secs must be between 1 and {max_ttl_secs}"));
            }
            v
        }
        None => DEFAULT_TTL_SECS,
    };
    let access_secs = match params.get("access_secs") {
        Some(raw) => Some(
            raw.parse::<u64>()
                .ok()
                .filter(|v| (1..=MAX_ACCESS_SECS).contains(v))
                .ok_or_else(|| format!("access_secs must be between 1 and {MAX_ACCESS_SECS}"))?,
        ),
        None => None,
    };
    let minter = ctx.caller.to_string();
    let replaces: Option<PeerId> = match params.get("replaces") {
        Some(raw) => {
            if R::NAME != "admin" {
                return Err("forbidden: admin role required to replace a device".to_owned());
            }
            Some(
                raw.parse()
                    .map_err(|e| format!("invalid replaces peer id: {e}"))?,
            )
        }
        None => None,
    };
    let created = tokio::task::spawn_blocking(move || {
        join.create_invite(ttl_secs, &label, &minter, replaces, access_secs)
    })
    .await
    .map_err(|_| "invite creation task failed".to_owned())?
    .map_err(|e| match e {
        JoinRefusal::Rejected => {
            "replaces: not a device that joined with an invite; only those can be replaced"
                .to_owned()
        }
        JoinRefusal::Unavailable => "invite store unavailable".to_owned(),
    })?;
    let mut out = String::from("{");
    push_kv_str(&mut out, "token", &created.token, true);
    push_kv_str(&mut out, "hash", &created.hash, false);
    push_kv_u64(&mut out, "expiry_unix", created.expiry_unix, false);
    push_kv_str(&mut out, "label", &created.label, false);
    out.push('}');
    Ok(out)
}

async fn handle_invites_revoke(
    params: &HashMap<String, String>,
    ctx: &MgmtContext,
) -> Result<String, String> {
    let Some(join) = ctx.join.as_ref().map(Arc::clone) else {
        return Err(
            "invites are not enabled on this gateway (configure join_dir in server.toml)"
                .to_owned(),
        );
    };
    let raw_hash = params
        .get("hash")
        .ok_or_else(|| "missing required param: hash".to_owned())?;
    let trimmed = raw_hash
        .trim()
        .strip_prefix("sha256:")
        .or_else(|| raw_hash.trim().strip_prefix("SHA256:"))
        .unwrap_or(raw_hash.trim());
    let hash_bytes =
        decode_hex_array::<32>(trimmed).map_err(|e| format!("invalid invite hash: {e}"))?;
    let norm_hash = encode_hex(&hash_bytes);
    let hash_for_job = norm_hash.clone();
    let revoked = tokio::task::spawn_blocking(move || join.revoke_invite(&hash_for_job))
        .await
        .map_err(|_| "invite revoke task failed".to_owned())?
        .map_err(|_| "invite store unavailable".to_owned())?;
    let mut out = String::from("{");
    push_kv_bool(&mut out, "revoked", revoked, true);
    push_kv_str(&mut out, "hash", &norm_hash, false);
    out.push('}');
    Ok(out)
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency JSON parser and encoder
// ---------------------------------------------------------------------------

struct JsonScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonScanner<'a> {
    const fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, ch: u8) -> Result<(), &'static str> {
        self.skip_ws();
        if self.bytes.get(self.pos).copied() == Some(ch) {
            self.pos += 1;
            Ok(())
        } else {
            Err("unexpected JSON token")
        }
    }

    fn parse_u64(&mut self) -> Result<u64, &'static str> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == start {
            return Err("expected unsigned integer");
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or("invalid integer")
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        self.expect(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = *self.bytes.get(self.pos).ok_or("unterminated escape")?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => return Err("unsupported JSON string escape"),
                }
            } else {
                let ch = std::str::from_utf8(&self.bytes[self.pos - 1..])
                    .ok()
                    .and_then(|s| s.chars().next())
                    .ok_or("invalid UTF-8 in JSON string")?;
                self.pos += ch.len_utf8() - 1;
                out.push(ch);
            }
        }
        Err("unterminated JSON string")
    }

    fn parse_string_map(&mut self) -> Result<HashMap<String, String>, &'static str> {
        self.expect(b'{')?;
        let mut map = HashMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(map);
        }
        loop {
            let k = self.parse_string()?;
            self.expect(b':')?;
            let v = match self.peek() {
                Some(b'"') => self.parse_string()?,
                Some(b'0'..=b'9') => self.parse_u64()?.to_string(),
                _ => return Err("params values must be strings or integers"),
            };
            map.insert(k, v);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(map);
                }
                _ => return Err("expected ',' or '}' in params"),
            }
        }
    }

    fn skip_value(&mut self) -> Result<(), &'static str> {
        match self.peek() {
            Some(b'"') => {
                let _ = self.parse_string()?;
                Ok(())
            }
            Some(b'{') => {
                let _ = self.parse_string_map()?;
                Ok(())
            }
            Some(b'0'..=b'9') => {
                let _ = self.parse_u64()?;
                Ok(())
            }
            _ => Err("unsupported JSON value"),
        }
    }
}

fn parse_request(text: &str) -> Result<RpcRequest, &'static str> {
    let mut sc = JsonScanner::new(text);
    sc.expect(b'{')?;
    let mut id: Option<u64> = None;
    let mut method: Option<String> = None;
    let mut params = HashMap::new();
    if sc.peek() != Some(b'}') {
        loop {
            let key = sc.parse_string()?;
            sc.expect(b':')?;
            match key.as_str() {
                "id" => id = Some(sc.parse_u64()?),
                "method" => method = Some(sc.parse_string()?),
                "params" => {
                    if sc.peek() == Some(b'{') {
                        params = sc.parse_string_map()?;
                    } else {
                        sc.skip_value()?;
                    }
                }
                _ => sc.skip_value()?,
            }
            match sc.peek() {
                Some(b',') => sc.pos += 1,
                Some(b'}') => break,
                _ => return Err("expected ',' or '}' in request"),
            }
        }
    }
    sc.expect(b'}')?;
    sc.skip_ws();
    if sc.pos != sc.bytes.len() {
        return Err("trailing characters after JSON request");
    }
    Ok(RpcRequest {
        id: id.unwrap_or(0),
        method: method.ok_or("missing required 'method' field")?,
        params,
    })
}

fn encode_ok(id: u64, result_json: &str) -> String {
    format!("{{\"id\":{id},\"ok\":true,\"result\":{result_json}}}")
}

fn encode_err(id: u64, msg: &str) -> String {
    let mut out = format!("{{\"id\":{id},\"ok\":false,\"error\":");
    push_json_str(&mut out, msg);
    out.push('}');
    out
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_kv_prefix(out: &mut String, key: &str, first: bool) {
    if !first {
        out.push(',');
    }
    push_json_str(out, key);
    out.push(':');
}

fn push_kv_str(out: &mut String, key: &str, val: &str, first: bool) {
    push_kv_prefix(out, key, first);
    push_json_str(out, val);
}

fn push_kv_opt_str(out: &mut String, key: &str, val: Option<&str>, first: bool) {
    push_kv_prefix(out, key, first);
    match val {
        Some(s) => push_json_str(out, s),
        None => out.push_str("null"),
    }
}

fn push_kv_u64(out: &mut String, key: &str, val: u64, first: bool) {
    push_kv_prefix(out, key, first);
    let _ = write!(out, "{val}");
}

fn push_kv_bool(out: &mut String, key: &str, val: bool, first: bool) {
    push_kv_prefix(out, key, first);
    out.push_str(if val { "true" } else { "false" });
}

fn push_kv_str_array(out: &mut String, key: &str, items: &[String], first: bool) {
    push_kv_prefix(out, key, first);
    push_str_array(out, items);
}

fn push_str_array(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(out, item);
    }
    out.push(']');
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn decode_hex_array<const N: usize>(s: &str) -> Result<[u8; N], &'static str> {
    let trimmed = s.trim();
    if trimmed.len() != N * 2 {
        return Err("wrong hex length");
    }
    let mut out = [0u8; N];
    let (chunks, rem) = trimmed.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return Err("wrong hex length");
    }
    for (idx, chunk) in chunks.iter().enumerate() {
        let hex_str = std::str::from_utf8(chunk).map_err(|_| "non-UTF-8 hex")?;
        out[idx] = u8::from_str_radix(hex_str, 16).map_err(|_| "invalid hex byte")?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_for_respects_admin_superset_and_observer_gate() {
        let admin = PeerId::from_bytes([0xaa; 32]);
        let observer = PeerId::from_bytes([0xbb; 32]);
        let other = PeerId::from_bytes([0xcc; 32]);
        let member = PeerId::from_bytes([0xdd; 32]);
        let cfg = MgmtConfig {
            admin_peers: [admin].into(),
            observer_peers: [observer].into(),
            member_peers: [member, admin].into(),
            allow_any_admin: false,
            allow_any_observer: false,
        };
        assert!(cfg.is_member(member));
        assert!(cfg.is_admin(admin));
        assert!(cfg.is_observer(observer));
        assert!(!cfg.is_admin(other) && !cfg.is_observer(other) && !cfg.is_member(other));
        assert!(cfg.sees_all(admin) && cfg.sees_all(observer) && !cfg.sees_all(member));
    }

    #[test]
    fn parse_request_handles_params_and_rejects_malformed() {
        let req = parse_request(r#"{"id":42,"method":"peers.add","params":{"peer_id":"abcd"}}"#)
            .expect("valid request");
        assert_eq!(req.id, 42);
        assert_eq!(req.method, "peers.add");
        assert_eq!(req.params.get("peer_id").map(String::as_str), Some("abcd"));

        let no_params = parse_request(r#"{"id":1,"method":"gateway.info"}"#).expect("no params");
        assert_eq!(no_params.id, 1);
        assert_eq!(no_params.method, "gateway.info");
        assert!(no_params.params.is_empty());

        assert!(parse_request(r#"{"id":1}"#).is_err());
        assert!(parse_request(r#"{"id":1,"method":"x"} trailing"#).is_err());
    }

    use crate::join::{CreatedInvite, PendingInvite};
    use std::sync::Mutex;

    #[derive(Debug, Default)]
    struct MemJoin {
        items: Mutex<Vec<PendingInvite>>,
    }

    impl JoinAuthority for MemJoin {
        fn redeem(&self, _token: &str, _peer: PeerId) -> Result<JoinOutcome, JoinRefusal> {
            Err(JoinRefusal::Rejected)
        }

        fn list_invites(&self) -> Result<Vec<PendingInvite>, JoinRefusal> {
            Ok(self.items.lock().unwrap().clone())
        }

        fn create_invite(
            &self,
            ttl_secs: u64,
            label: &str,
            minter: &str,
            _replaces: Option<PeerId>,
            _access_secs: Option<u64>,
        ) -> Result<CreatedInvite, JoinRefusal> {
            let hash = "ab".repeat(32);
            let expiry_unix = unix_now_secs().saturating_add(ttl_secs);
            self.items.lock().unwrap().push(PendingInvite {
                hash: hash.clone(),
                expiry_unix,
                label: label.to_owned(),
                minter: Some(minter.to_owned()),
                replaces: None,
                access_secs: None,
            });
            Ok(CreatedInvite {
                token: "deadbeef".repeat(4),
                hash,
                expiry_unix,
                label: label.to_owned(),
            })
        }

        fn revoke_invite(&self, hash: &str) -> Result<bool, JoinRefusal> {
            let mut g = self.items.lock().unwrap();
            let before = g.len();
            g.retain(|i| i.hash != hash);
            Ok(g.len() != before)
        }
    }

    fn test_ctx(
        sessions: Arc<SessionTable>,
        router: Arc<L3Router>,
        counters: Arc<GatewayCounters>,
        join: Option<Arc<dyn JoinAuthority>>,
    ) -> MgmtContext {
        MgmtContext {
            caller: PeerId::from_bytes([0xcc; 32]),
            caller_session: SessionId::from_bytes([0xcc; 16]),
            gateway_peer_id: PeerId::from_bytes([0xaa; 32]),
            started_at: Instant::now(),
            mtu: 1400,
            pushed_routes: Vec::new(),
            dns_servers: Vec::new(),
            dead_peer_timeout: Duration::from_secs(90),
            proxy_protocol: false,
            proxy_protocol_from: Vec::new(),
            kuipa_relay_enabled: false,
            join,
            allowlist: Arc::new(PeerAllowlist::AllowAny),
            unverifiable_peers: Arc::default(),
            suspended: Arc::default(),
            revoked: Arc::default(),
            shares: Arc::default(),
            screenshare: Arc::new(crate::screenshare::ScreenshareRegistry::new(
                crate::screenshare::ScreenshareConfig::default(),
            )),
            file_drop: Arc::new(crate::file_drop::FileDropRegistry::new(
                crate::file_drop::FileDropConfig::default(),
            )),
            direct: Arc::new(crate::direct::DirectPathBroker::new(
                crate::direct::DirectBrokerConfig::default(),
            )),
            events: Arc::new(crate::events::EventLog::load(None, 10)),
            tls_not_after: Arc::default(),
            client_cert_enabled: false,
            peer_routes: Arc::default(),
            peer_labels: Arc::default(),
            peer_owners: Arc::default(),
            directory: Arc::default(),
            dns: Arc::new(crate::dns::DnsResolver::new(
                crate::directory::NameConfig::default(),
                crate::dns::DnsConfig::default(),
                Arc::clone(&sessions),
                Arc::clone(&router),
                Arc::default(),
                Arc::default(),
                1400,
            )),
            peers_generation: tokio::sync::watch::channel(0).0,
            sessions,
            router,
            browser_proxy: None,
            counters,
        }
    }

    #[test]
    fn admission_reports_expired_peers_as_unreconnectable() {
        use crate::router::PeerPolicy;
        use pqpn_proto::{DestinationAcl, IpNet};

        let subnet = IpNet::V4 {
            network: std::net::Ipv4Addr::new(10, 42, 0, 0),
            prefix_len: 24,
        };
        let router = Arc::new(L3Router::new(subnet, DestinationAcl::allow_all()));
        let expired = PeerId::from_bytes([0x11; 32]);
        let live = PeerId::from_bytes([0x22; 32]);
        router.set_peer_policies(HashMap::from([
            (
                expired,
                PeerPolicy {
                    expires_at: Some(unix_now() - 5),
                    ..Default::default()
                },
            ),
            (
                live,
                PeerPolicy {
                    expires_at: Some(unix_now() + 3600),
                    ..Default::default()
                },
            ),
        ]));
        let ctx = test_ctx(
            Arc::new(SessionTable::new()),
            Arc::clone(&router),
            Arc::new(GatewayCounters::default()),
            None,
        );
        let mut out = String::new();
        push_admission(&mut out, &ctx, expired);
        assert!(
            out.contains(r#""state":"expired""#) && out.contains(r#""may_reconnect":false"#),
            "{out}"
        );
        let mut out = String::new();
        push_admission(&mut out, &ctx, live);
        assert!(
            out.contains(r#""state":"allowlist""#) && out.contains(r#""may_reconnect":true"#),
            "{out}"
        );
    }

    #[tokio::test]
    async fn gateway_stats_sessions_and_router_expose_telemetry() {
        use std::net::Ipv4Addr;

        use pqpn_proto::{DestinationAcl, IpNet};

        use crate::gateway::SessionInfo;

        let subnet = IpNet::V4 {
            network: Ipv4Addr::new(10, 42, 0, 0),
            prefix_len: 24,
        };
        let router = Arc::new(L3Router::new(subnet, DestinationAcl::allow_all()));
        let sessions = Arc::new(SessionTable::new());
        let counters = Arc::new(GatewayCounters::default());
        let gs = counters.shard(0);
        gs.rx_bytes.store(1234, Ordering::Relaxed);
        gs.tx_bytes.store(5678, Ordering::Relaxed);
        gs.rx_packets.store(10, Ordering::Relaxed);
        gs.tx_packets.store(20, Ordering::Relaxed);
        gs.dropped_packets.store(2, Ordering::Relaxed);
        counters.handshakes_ok.store(3, Ordering::Relaxed);
        counters.handshakes_failed.store(1, Ordering::Relaxed);
        counters.rekeys.store(4, Ordering::Relaxed);

        let sc = Arc::new(crate::gateway::SessionCounters::default());
        sc.add_rx(5, 100);
        sc.add_tx(6, 200);
        sc.rekeys.store(1, Ordering::Relaxed);
        let tcp_budget = Arc::new(AtomicUsize::new(2));

        sessions
            .insert(
                SessionId::from_bytes([0x11; 16]),
                SessionInfo {
                    peer_id: PeerId::from_bytes([0x22; 32]),
                    epoch: 1,
                    assigned_ipv4: Ipv4Addr::new(10, 42, 0, 2),
                    assigned_ipv6: None,
                    connected_at: Instant::now(),
                    kick: Arc::new(tokio::sync::Notify::new()),
                    counters: sc,
                    tcp_budget,
                },
            )
            .await;

        let ctx = test_ctx(sessions, router, counters, None);

        let stats = handle_gateway_stats(&ctx).await;
        assert!(stats.contains(r#""active_sessions":1"#), "{stats}");
        assert!(stats.contains(r#""active_tcp_streams":2"#), "{stats}");
        assert!(stats.contains(r#""pool_capacity":253"#), "{stats}");
        assert!(stats.contains(r#""rx_bytes":1234"#), "{stats}");
        assert!(stats.contains(r#""tx_bytes":5678"#), "{stats}");
        assert!(stats.contains(r#""dropped_packets":2"#), "{stats}");
        assert!(stats.contains(r#""handshakes_ok":3"#), "{stats}");
        assert!(stats.contains(r#""handshakes_failed":1"#), "{stats}");
        assert!(stats.contains(r#""rekeys":4"#), "{stats}");

        let sess_json = handle_sessions_list(&ctx).await;
        assert!(sess_json.contains(r#""rx_bytes":100"#), "{sess_json}");
        assert!(sess_json.contains(r#""tx_bytes":200"#), "{sess_json}");
        assert!(
            sess_json.contains(r#""active_tcp_streams":2"#),
            "{sess_json}"
        );
        assert!(sess_json.contains(r#""rekeys":1"#), "{sess_json}");

        let router_json = handle_router_status(&ctx);
        assert!(
            router_json.contains(r#""pool_capacity":253"#),
            "{router_json}"
        );
    }

    #[tokio::test]
    async fn invites_rpc_handles_observer_and_admin() {
        let ctx = invite_ctx(true);

        let obs_create = dispatch_observer(
            &RpcRequest {
                id: 1,
                method: "invites.create".to_owned(),
                params: HashMap::new(),
            },
            &ctx,
        )
        .await;
        assert_eq!(
            obs_create.unwrap_err(),
            "forbidden: observer role may not call invites.create"
        );
        let obs_revoke = dispatch_observer(
            &RpcRequest {
                id: 8,
                method: "invites.revoke".to_owned(),
                params: HashMap::from([("hash".to_owned(), "ab".repeat(32))]),
            },
            &ctx,
        )
        .await;
        assert_eq!(
            obs_revoke.unwrap_err(),
            "forbidden: observer role may not call invites.revoke"
        );

        for ttl in ["0", "2592001", "invalid"] {
            let result = dispatch_admin(
                &RpcRequest {
                    id: 9,
                    method: "invites.create".to_owned(),
                    params: HashMap::from([("ttl_secs".to_owned(), ttl.to_owned())]),
                },
                &ctx,
            )
            .await;
            assert!(result.is_err(), "accepted invalid TTL {ttl}");
        }

        let created = dispatch_admin(
            &RpcRequest {
                id: 2,
                method: "invites.create".to_owned(),
                params: HashMap::from([
                    ("label".to_owned(), "laptop".to_owned()),
                    ("ttl_secs".to_owned(), "600".to_owned()),
                ]),
            },
            &ctx,
        )
        .await
        .expect("create");
        assert!(created.contains(r#""label":"laptop""#), "{created}");
        let secret = "deadbeef".repeat(4);
        assert!(created.contains(&secret), "{created}");

        let listed = dispatch_observer(
            &RpcRequest {
                id: 3,
                method: "invites.list".to_owned(),
                params: HashMap::new(),
            },
            &ctx,
        )
        .await
        .expect("list");
        assert!(listed.contains(r#""enabled":true"#), "{listed}");
        assert!(listed.contains(r#""count":1"#), "{listed}");
        assert!(listed.contains(r#""label":"laptop""#), "{listed}");
        assert!(
            !listed.contains(&secret),
            "observer received the invite token"
        );

        let revoked = dispatch_admin(
            &RpcRequest {
                id: 4,
                method: "invites.revoke".to_owned(),
                params: HashMap::from([("hash".to_owned(), format!("sha256:{}", "AB".repeat(32)))]),
            },
            &ctx,
        )
        .await
        .expect("revoke");
        assert!(revoked.contains(r#""revoked":true"#), "{revoked}");
    }

    fn invite_ctx(with_join: bool) -> MgmtContext {
        use pqpn_proto::{DestinationAcl, IpNet};

        let subnet = IpNet::V4 {
            network: std::net::Ipv4Addr::new(10, 42, 0, 0),
            prefix_len: 24,
        };
        let sessions = Arc::new(SessionTable::new());
        let router = Arc::new(L3Router::new(subnet, DestinationAcl::allow_all()));
        let join: Option<Arc<dyn JoinAuthority>> =
            with_join.then(|| Arc::new(MemJoin::default()) as Arc<dyn JoinAuthority>);
        test_ctx(sessions, router, Arc::new(GatewayCounters::default()), join)
    }

    #[tokio::test]
    async fn invites_rpc_limits_members_and_reports_disabled_gateway() {
        let ctx = invite_ctx(true);
        // Members mint short-lived invites and nothing else.
        let member = async |method: &str, params: HashMap<String, String>| {
            dispatch_member(
                &RpcRequest {
                    id: 10,
                    method: method.to_owned(),
                    params,
                },
                &ctx,
            )
            .await
        };
        let ttl = |secs: u64| HashMap::from([("ttl_secs".to_owned(), secs.to_string())]);
        assert!(
            member("invites.create", ttl(MEMBER_MAX_INVITE_TTL_SECS))
                .await
                .is_ok()
        );
        assert!(
            member("invites.create", ttl(MEMBER_MAX_INVITE_TTL_SECS + 1))
                .await
                .is_err()
        );
        for method in [
            "invites.list",
            "invites.revoke",
            "peers.list",
            "peers.add",
            "sessions.kick",
        ] {
            assert!(
                member(method, HashMap::new()).await.is_err(),
                "member reached {method}"
            );
        }

        let disabled_ctx = MgmtContext { join: None, ..ctx };
        let dis_list = dispatch_observer(
            &RpcRequest {
                id: 5,
                method: "invites.list".to_owned(),
                params: HashMap::new(),
            },
            &disabled_ctx,
        )
        .await
        .expect("disabled list");
        assert!(dis_list.contains(r#""enabled":false"#), "{dis_list}");
        assert!(
            dispatch_admin(
                &RpcRequest {
                    id: 6,
                    method: "invites.create".to_owned(),
                    params: HashMap::new(),
                },
                &disabled_ctx
            )
            .await
            .is_err()
        );
        assert!(
            dispatch_admin(
                &RpcRequest {
                    id: 7,
                    method: "invites.revoke".to_owned(),
                    params: HashMap::from([("hash".to_owned(), "ab".repeat(32))]),
                },
                &disabled_ctx
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn filedrop_rpc_enforces_admin_only_kick_and_reports_disabled() {
        let ctx = invite_ctx(false);
        let list = dispatch_peer(
            &RpcRequest {
                id: 1,
                method: "filedrop.list".to_owned(),
                params: HashMap::new(),
            },
            &ctx,
        )
        .await
        .expect("peer may list");
        assert!(list.contains(r#""enabled":false"#), "{list}");

        // filedrop.kick is strictly admin-only across peer, observer, and member roles.
        let kick_req = RpcRequest {
            id: 2,
            method: "filedrop.kick".to_owned(),
            params: HashMap::from([("transfer_session_id".to_owned(), "ft-1".to_owned())]),
        };
        assert!(
            dispatch_peer(&kick_req, &ctx)
                .await
                .unwrap_err()
                .starts_with("forbidden")
        );
        assert!(
            dispatch_observer(&kick_req, &ctx)
                .await
                .unwrap_err()
                .starts_with("forbidden")
        );
        assert!(
            dispatch_member(&kick_req, &ctx)
                .await
                .unwrap_err()
                .starts_with("forbidden")
        );
        // Admin reaches the handler (which reports unknown transfer session rather than forbidden).
        let admin_err = dispatch_admin(&kick_req, &ctx).await.unwrap_err();
        assert!(
            !admin_err.starts_with("forbidden"),
            "admin must reach filedrop.kick: {admin_err}"
        );
    }
}
