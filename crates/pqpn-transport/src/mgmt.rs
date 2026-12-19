//! In-band gateway management & observability protocol (`pqpn-mgmt/v1`).
//!
//! Authorized peers open a virtual `TcpOpen` stream targeting [`MGMT_TARGET`]
//! (`"@pqpn-mgmt"`) inside an authenticated `pqpn/v1` session and exchange
//! newline-delimited JSON-RPC messages (`{"id":1,"method":"...","params":{}}`).
//!
//! Authorization is fail-closed with two independent gates:
//! - `observer_peers` / `allow_any_observer`: read-only observability
//!   (`gateway.info`, `sessions.list`, `peers.list`, `router.status`,
//!   `browser_tokens.list`).
//! - `admin_peers` / `allow_any_admin`: full read/write administration
//!   (automatically includes all observability methods, plus `sessions.kick`,
//!   `peers.add`, `peers.remove`, `browser_tokens.create`,
//!   `browser_tokens.revoke`).

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use pqpn_crypto::PeerId;
use pqpn_proto::{FrameKind, IpNet, PlainFrame, SessionId};
use tokio::sync::mpsc;

use crate::browser_proxy::{BrowserProxyState, hash_browser_proxy_token};
use crate::gateway::{PeerAllowlist, SessionTable, SharedServerSession, StreamMap};
use crate::router::L3Router;

/// Virtual `TcpOpen` destination intercepted by [`crate::Gateway`] for management.
pub const MGMT_TARGET: &str = "@pqpn-mgmt";

const MAX_REQUEST_LINE: usize = 16 * 1024;

/// Role granted to a peer opening [`MGMT_TARGET`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MgmtRole {
    /// Read-only observability (`gateway.info`, `sessions.list`, `peers.list`,
    /// `router.status`, `browser_tokens.list`).
    Observer,
    /// Full observability plus live mutations (`sessions.kick`, `peers.add`,
    /// `peers.remove`, `browser_tokens.create`, `browser_tokens.revoke`).
    Admin,
}

impl MgmtRole {
    /// Static lowercase role identifier (`"observer"` or `"admin"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observer => "observer",
            Self::Admin => "admin",
        }
    }
}

/// Access control configuration for [`MGMT_TARGET`] streams.
#[derive(Debug, Clone, Default)]
pub struct MgmtConfig {
    /// Peers granted full read/write administration (automatically includes
    /// read-only observability).
    pub admin_peers: HashSet<PeerId>,
    /// Peers granted read-only observability.
    pub observer_peers: HashSet<PeerId>,
    /// Allow any authenticated peer to act as admin (lab/demo only).
    pub allow_any_admin: bool,
    /// Allow any authenticated peer to act as read-only observer (lab/demo only).
    pub allow_any_observer: bool,
}

impl MgmtConfig {
    /// Determine the management role for `peer_id`, or `None` if unauthorized.
    #[must_use]
    pub fn role_for(&self, peer_id: PeerId) -> Option<MgmtRole> {
        if self.allow_any_admin || self.admin_peers.contains(&peer_id) {
            Some(MgmtRole::Admin)
        } else if self.allow_any_observer || self.observer_peers.contains(&peer_id) {
            Some(MgmtRole::Observer)
        } else {
            None
        }
    }
}

pub(crate) struct MgmtContext {
    pub(crate) gateway_peer_id: PeerId,
    pub(crate) started_at: Instant,
    pub(crate) mtu: u16,
    pub(crate) pushed_routes: Vec<IpNet>,
    pub(crate) dns_servers: Vec<IpAddr>,
    pub(crate) dead_peer_timeout: Duration,
    pub(crate) proxy_protocol: bool,
    pub(crate) kuipa_relay_enabled: bool,
    pub(crate) join_enabled: bool,
    pub(crate) allowlist: Arc<PeerAllowlist>,
    pub(crate) unverifiable_peers: Arc<std::sync::RwLock<HashSet<PeerId>>>,
    pub(crate) peer_routes: Arc<std::sync::RwLock<HashMap<PeerId, Vec<IpNet>>>>,
    pub(crate) peers_generation: tokio::sync::watch::Sender<u64>,
    pub(crate) sessions: Arc<SessionTable>,
    pub(crate) router: Arc<L3Router>,
    pub(crate) browser_proxy: Option<Arc<BrowserProxyState>>,
}

pub(crate) struct MgmtStreamParams {
    pub(crate) stream_id: u32,
    pub(crate) role: MgmtRole,
    pub(crate) rx: mpsc::Receiver<Vec<u8>>,
    pub(crate) session: SharedServerSession,
    pub(crate) out_tx: mpsc::Sender<Vec<u8>>,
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

pub(crate) fn spawn_mgmt_stream(params: MgmtStreamParams) {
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
    out_tx: &mpsc::Sender<Vec<u8>>,
) -> bool {
    let Ok(wire) = ({
        let mut guard = session.lock().await;
        guard
            .seal_frame(&PlainFrame {
                kind: FrameKind::TcpData,
                stream_id,
                payload,
            })
            .and_then(|m| m.to_bytes())
    }) else {
        return false;
    };
    out_tx.send(wire).await.is_ok()
}

async fn send_tcp_close(
    session: &SharedServerSession,
    stream_id: u32,
    out_tx: &mpsc::Sender<Vec<u8>>,
) {
    let Ok(wire) = ({
        let mut guard = session.lock().await;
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
    let _ = out_tx.send(wire).await;
}

#[derive(Debug, PartialEq, Eq)]
struct RpcRequest {
    id: u64,
    method: String,
    params: HashMap<String, String>,
}

async fn handle_request_line(line: &[u8], role: MgmtRole, ctx: &MgmtContext) -> String {
    let Ok(text) = std::str::from_utf8(line) else {
        return encode_err(0, "request must be valid UTF-8");
    };
    let req = match parse_request(text) {
        Ok(r) => r,
        Err(msg) => return encode_err(0, msg),
    };
    let id = req.id;
    match dispatch_method(&req, role, ctx).await {
        Ok(result_json) => encode_ok(id, &result_json),
        Err(err_msg) => encode_err(id, &err_msg),
    }
}

async fn dispatch_method(
    req: &RpcRequest,
    role: MgmtRole,
    ctx: &MgmtContext,
) -> Result<String, String> {
    match req.method.as_str() {
        "gateway.info" => Ok(handle_gateway_info(role, ctx).await),
        "sessions.list" => Ok(handle_sessions_list(ctx).await),
        "peers.list" => Ok(handle_peers_list(ctx)),
        "router.status" => Ok(handle_router_status(ctx)),
        "browser_tokens.list" => Ok(handle_browser_tokens_list(ctx)),
        "sessions.kick" => {
            require_admin(role)?;
            handle_sessions_kick(&req.params, ctx).await
        }
        "peers.add" => {
            require_admin(role)?;
            handle_peers_add(&req.params, ctx)
        }
        "peers.remove" => {
            require_admin(role)?;
            handle_peers_remove(&req.params, ctx)
        }
        "browser_tokens.create" => {
            require_admin(role)?;
            handle_browser_tokens_create(ctx)
        }
        "browser_tokens.revoke" => {
            require_admin(role)?;
            handle_browser_tokens_revoke(&req.params, ctx)
        }
        _ => Err(format!("unknown method: {}", req.method)),
    }
}

fn require_admin(role: MgmtRole) -> Result<(), String> {
    match role {
        MgmtRole::Admin => Ok(()),
        MgmtRole::Observer => Err("forbidden: admin role required".to_owned()),
    }
}

async fn handle_gateway_info(role: MgmtRole, ctx: &MgmtContext) -> String {
    let active_sessions = ctx.sessions.len().await;
    let uptime_secs = ctx.started_at.elapsed().as_secs();
    let subnet = ctx.router.subnet().to_string();
    let ipv6_subnet = ctx.router.ipv6_prefix().map(|n| n.to_string());
    let routes: Vec<String> = ctx.pushed_routes.iter().map(ToString::to_string).collect();
    let dns: Vec<String> = ctx.dns_servers.iter().map(ToString::to_string).collect();
    let mut out = String::from("{");
    push_kv_str(&mut out, "peer_id", &ctx.gateway_peer_id.to_string(), true);
    push_kv_str(&mut out, "role", role.as_str(), false);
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
    push_kv_bool(&mut out, "join_enabled", ctx.join_enabled, false);
    push_kv_u64(&mut out, "active_sessions", active_sessions as u64, false);
    out.push('}');
    out
}

async fn handle_sessions_list(ctx: &MgmtContext) -> String {
    let entries = ctx.sessions.snapshot().await;
    let mut out = String::from("[");
    for (idx, (sid, info)) in entries.into_iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        push_kv_str(&mut out, "session_id", &encode_hex(sid.as_bytes()), true);
        push_kv_str(&mut out, "peer_id", &info.peer_id.to_string(), false);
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

    let mut out = String::from("{");
    push_kv_str(&mut out, "mode", mode, true);
    push_kv_str_array(&mut out, "peers", &peers, false);
    push_kv_str_array(&mut out, "unverifiable_peers", &unverifiable, false);
    out.push_str(",\"peer_routes\":{");
    for (idx, (peer, nets)) in routes.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(&mut out, peer);
        out.push(':');
        push_str_array(&mut out, nets);
    }
    out.push_str("}}");
    out
}

fn handle_router_status(ctx: &MgmtContext) -> String {
    let active_leases = ctx.router.active_lease_count();
    let subnet = ctx.router.subnet().to_string();
    let ipv6_subnet = ctx.router.ipv6_prefix().map(|n| n.to_string());
    let routes: Vec<String> = ctx.pushed_routes.iter().map(ToString::to_string).collect();
    let mut out = String::from("{");
    push_kv_str(&mut out, "subnet", &subnet, true);
    push_kv_opt_str(&mut out, "ipv6_subnet", ipv6_subnet.as_deref(), false);
    push_kv_u64(&mut out, "active_leases", active_leases as u64, false);
    push_kv_str_array(&mut out, "pushed_routes", &routes, false);
    out.push('}');
    out
}

fn handle_browser_tokens_list(ctx: &MgmtContext) -> String {
    let digests: Vec<String> = ctx
        .browser_proxy
        .as_ref()
        .map(|bp| bp.list_digests().iter().map(|d| encode_hex(d)).collect())
        .unwrap_or_default();
    let mut out = String::from("{");
    push_kv_bool(&mut out, "enabled", ctx.browser_proxy.is_some(), true);
    push_kv_u64(&mut out, "count", digests.len() as u64, false);
    push_kv_str_array(&mut out, "digests", &digests, false);
    out.push('}');
    out
}

async fn handle_sessions_kick(
    params: &HashMap<String, String>,
    ctx: &MgmtContext,
) -> Result<String, String> {
    let kicked = if let Some(sid_hex) = params.get("session_id") {
        let bytes =
            decode_hex_array::<16>(sid_hex).map_err(|e| format!("invalid session_id: {e}"))?;
        let sid = SessionId::from_bytes(bytes);
        usize::from(ctx.sessions.kick_session(sid).await)
    } else if let Some(peer_hex) = params.get("peer_id") {
        let peer_id: PeerId = peer_hex
            .parse()
            .map_err(|e| format!("invalid peer_id: {e}"))?;
        ctx.sessions.kick_peer(peer_id).await
    } else {
        return Err("missing required param: session_id or peer_id".to_owned());
    };
    let mut out = String::from("{");
    push_kv_u64(&mut out, "kicked", kicked as u64, true);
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

fn handle_peers_remove(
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
    ctx.peers_generation.send_modify(|g| *g += 1);
    let mut out = String::from("{");
    push_kv_bool(&mut out, "removed", removed, true);
    push_kv_str(&mut out, "peer_id", &peer_id.to_string(), false);
    out.push('}');
    Ok(out)
}

fn handle_browser_tokens_create(ctx: &MgmtContext) -> Result<String, String> {
    let Some(bp) = ctx.browser_proxy.as_ref() else {
        return Err("browser proxy is not enabled on this gateway".to_owned());
    };
    let raw = pqpn_crypto::kdf::random_secret(32).map_err(|e| format!("rng failure: {e}"))?;
    let token = encode_hex(raw.as_ref());
    let digest = hash_browser_proxy_token(&token).map_err(|e| format!("hash error: {e}"))?;
    bp.add_digest(digest);
    let mut out = String::from("{");
    push_kv_str(&mut out, "token", &token, true);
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
    let revoked = bp.remove_digest(digest);
    let mut out = String::from("{");
    push_kv_bool(&mut out, "revoked", revoked, true);
    push_kv_str(&mut out, "digest", &encode_hex(&digest), false);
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
        let cfg = MgmtConfig {
            admin_peers: [admin].into(),
            observer_peers: [observer].into(),
            allow_any_admin: false,
            allow_any_observer: false,
        };
        assert_eq!(cfg.role_for(admin), Some(MgmtRole::Admin));
        assert_eq!(cfg.role_for(observer), Some(MgmtRole::Observer));
        assert_eq!(cfg.role_for(other), None);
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
}
