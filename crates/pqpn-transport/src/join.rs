//! One-time invite redemption (`POST /pqpn/v1/join`).
//!
//! A new client sends `"{token}\n{peer_id}"`. The gateway hands both to its
//! [`JoinAuthority`], which decides whether the token is valid and, if so,
//! authorizes the peer. The route exists only when the gateway has an
//! authority; otherwise it answers `404` like any unknown path.
//!
//! Tokens carry 128 bits of entropy, so guessing is not the concern; the body
//! cap, the timeout and a small cap on concurrent redemptions (each takes a
//! blocking thread and a file lock) bound what an unauthenticated caller can
//! cost. Over the cap the answer is `503`, not a queue.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use h2::server::SendResponse;
use http::{Request, Response, StatusCode};
use pqpn_crypto::{IdentityKeyPair, IdentityPublicKey, PeerId, SigAlg, kdf};
use pqpn_proto::IpNet;
use tokio::sync::Semaphore;
use tokio::time::timeout;

/// Request path of the join endpoint.
pub const JOIN_PATH: &str = "/pqpn/v1/join";

/// Request path returning the gateway's PEM certificate when invites are enabled.
pub const CA_PEM_PATH: &str = "/pqpn/v1/ca.pem";

/// Token-free endpoint where a gateway proves its identity and states the
/// routing scope it pushes to clients, before the client sends its invite token.
pub const SCOPE_PATH: &str = "/pqpn/v1/join/scope";

/// FIPS 204 context string of the scope signature.
const SCOPE_CONTEXT: &[u8] = b"pqpn join scope v1";
const SCOPE_MAGIC: &str = "pqpn-join-scope-v1";
/// Hex characters of the client's random challenge.
const NONCE_HEX_LEN: usize = 64;
/// Largest accepted scope response.
pub(crate) const MAX_SCOPE_BYTES: usize = 64 * 1024;
/// Most routes or DNS servers a scope response may list.
const MAX_SCOPE_ITEMS: usize = 1024;

/// The routing scope a gateway pushes to its clients, as it states it before joining.
///
/// It describes the gateway's configured routes at that moment; a peer-specific
/// route override or a later reconfiguration can differ, which is why clients
/// also check the routes actually pushed when they connect.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct JoinScope {
    /// Routes the gateway pushes to every client.
    pub routes: Vec<IpNet>,
    /// DNS servers the gateway pushes to every client.
    pub dns_servers: Vec<std::net::IpAddr>,
}

impl JoinScope {
    /// Whether any route covers all IPv4 or all IPv6 addresses.
    #[must_use]
    pub fn has_default_route(&self) -> bool {
        has_default_route(&self.routes)
    }
}

/// Whether any of `routes` is a `/0` prefix.
#[must_use]
pub fn has_default_route(routes: &[IpNet]) -> bool {
    routes.iter().any(|r| match r {
        IpNet::V4 { prefix_len, .. } | IpNet::V6 { prefix_len, .. } => *prefix_len == 0,
    })
}

fn encode_hex(bytes: &[u8]) -> String {
    use fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    s.as_bytes()
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect()
}

/// Gateway side: the signed scope document answering `nonce_hex`.
pub(crate) fn sign_scope(
    identity: &IdentityKeyPair,
    scope: &JoinScope,
    nonce_hex: &str,
) -> Option<String> {
    use fmt::Write as _;
    let public = identity.public();
    let mut doc = format!(
        "{SCOPE_MAGIC}\nalg={}\npublic_key={}\n",
        public.alg().as_str(),
        encode_hex(public.as_bytes())
    );
    for route in &scope.routes {
        let _ = writeln!(doc, "route={route}");
    }
    for dns in &scope.dns_servers {
        let _ = writeln!(doc, "dns={dns}");
    }
    let signature = identity
        .sign_with_context(format!("{nonce_hex}\n{doc}").as_bytes(), SCOPE_CONTEXT)
        .ok()?;
    let _ = writeln!(doc, "signature={}", encode_hex(&signature));
    Some(doc)
}

/// Client side: check that `body` answers `nonce_hex`, was signed by the key
/// whose peer ID is `expected`, and return the scope it states.
pub(crate) fn verify_scope(
    body: &str,
    nonce_hex: &str,
    expected: PeerId,
) -> std::result::Result<JoinScope, &'static str> {
    let (signed, signature) = body.rsplit_once("signature=").ok_or("missing signature")?;
    if !signed.is_empty() && !signed.ends_with('\n') {
        return Err("malformed scope");
    }
    let mut lines = signed.lines();
    if lines.next() != Some(SCOPE_MAGIC) {
        return Err("unknown scope version");
    }
    let alg = match lines.next().and_then(|l| l.strip_prefix("alg=")) {
        Some("ML-DSA-65") => SigAlg::MlDsa65,
        Some("ML-DSA-87") => SigAlg::MlDsa87,
        _ => return Err("unsupported gateway key algorithm"),
    };
    let key = lines
        .next()
        .and_then(|l| l.strip_prefix("public_key="))
        .and_then(decode_hex)
        .ok_or("malformed gateway key")?;
    let key = IdentityPublicKey::from_bytes(alg, &key).map_err(|_| "malformed gateway key")?;
    if key.peer_id() != expected {
        return Err("gateway identity does not match the invite");
    }
    let signature = decode_hex(signature.trim_end()).ok_or("malformed signature")?;
    key.verify_with_context(
        format!("{nonce_hex}\n{signed}").as_bytes(),
        SCOPE_CONTEXT,
        &signature,
    )
    .map_err(|_| "invalid gateway signature")?;

    let mut scope = JoinScope::default();
    for line in lines {
        if scope.routes.len() + scope.dns_servers.len() >= MAX_SCOPE_ITEMS {
            return Err("scope lists too many entries");
        }
        if let Some(route) = line.strip_prefix("route=") {
            scope
                .routes
                .push(route.parse().map_err(|_| "malformed route")?);
        } else if let Some(dns) = line.strip_prefix("dns=") {
            scope
                .dns_servers
                .push(dns.parse().map_err(|_| "malformed DNS server")?);
        } else {
            return Err("unknown scope entry");
        }
    }
    Ok(scope)
}

/// Client side: a fresh random challenge, hex encoded.
pub(crate) fn new_nonce() -> Option<String> {
    let mut nonce = [0u8; NONCE_HEX_LEN / 2];
    kdf::fill_random(&mut nonce).ok()?;
    Some(encode_hex(&nonce))
}

/// Serve one scope request: sign the client's challenge with the gateway identity.
pub(crate) async fn handle_scope(
    identity: Arc<IdentityKeyPair>,
    scope: JoinScope,
    req: Request<h2::RecvStream>,
    mut respond: SendResponse<Bytes>,
) {
    let result = timeout(JOIN_TIMEOUT, async {
        let mut recv = req.into_body();
        let mut body = Vec::new();
        while let Some(chunk) = recv.data().await {
            let chunk = chunk.map_err(|_| StatusCode::BAD_REQUEST)?;
            let _ = recv.flow_control().release_capacity(chunk.len());
            if body.len() + chunk.len() > NONCE_HEX_LEN {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            body.extend_from_slice(&chunk);
        }
        let nonce = String::from_utf8(body)
            .ok()
            .filter(|n| n.len() == NONCE_HEX_LEN && n.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or(StatusCode::BAD_REQUEST)?;
        // Signing is CPU work any unauthenticated caller can request: bound it like redemption.
        let slot = JOIN_SLOTS
            .try_acquire()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            sign_scope(&identity, &scope, &nonce)
        })
        .await
        .ok()
        .flatten()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)
    })
    .await
    .unwrap_or(Err(StatusCode::REQUEST_TIMEOUT));
    match result {
        Ok(doc) => {
            if let Ok(resp) = Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "text/plain")
                .body(())
                && let Ok(mut stream) = respond.send_response(resp, false)
            {
                let _ = stream.send_data(Bytes::from(doc), true);
            }
        }
        Err(status) => {
            if let Ok(resp) = Response::builder().status(status).body(()) {
                let _ = respond.send_response(resp, true);
            }
        }
    }
}

/// Browser invite redemption endpoint; the reusable credential is in the POST body.
pub const BROWSER_JOIN_PATH: &str = "/pqpn/v1/browser/join";

/// Largest accepted request body (token, newline, hex peer ID).
const MAX_JOIN_BODY: usize = 512;
const JOIN_TIMEOUT: Duration = Duration::from_secs(10);
/// Redemptions allowed at once.
const MAX_CONCURRENT_JOINS: usize = 8;
static JOIN_SLOTS: Semaphore = Semaphore::const_new(MAX_CONCURRENT_JOINS);

/// Why a [`JoinAuthority`] refused a join.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinRefusal {
    /// Unknown, expired or already used token. Deliberately not split up, so
    /// a caller learns nothing about which tokens exist.
    Rejected,
    /// The authority could not record the decision (for example disk full).
    Unavailable,
}

/// How a redemption ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinOutcome {
    /// The device is authorized. `retired` is the device it replaced, which
    /// no longer is.
    Admitted {
        /// Identity retired by a replacement invite.
        retired: Option<PeerId>,
    },
    /// The invite is spent, but an administrator must approve the device
    /// before it can connect.
    Pending,
}

/// One line of the invite history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinEvent {
    /// Unix timestamp (seconds).
    pub unix: u64,
    /// `minted`, `redeemed`, `pending`, `approved`, `denied`, `revoked` or `replaced`.
    pub event: String,
    /// Lowercase hex peer ID of the device concerned, when there is one.
    pub peer: Option<String>,
    /// First 16 hex characters of the invite digest, when there is one.
    pub invite: Option<String>,
    /// Device label.
    pub label: String,
    /// Lowercase hex peer ID of the administrator who acted, or `-` style
    /// absence when the action was not by a management caller.
    pub actor: Option<String>,
    /// Lowercase hex peer ID of the device this one replaces or replaced.
    pub replaces: Option<String>,
}

/// A device that redeemed an invite and waits for approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingEnrollment {
    /// Lowercase hex peer ID of the device.
    pub peer: String,
    /// Unix timestamp (seconds) of the redemption.
    pub requested_unix: u64,
    /// Label of the invite it redeemed.
    pub label: String,
    /// Lowercase hex peer ID of the device it will retire when approved.
    pub replaces: Option<String>,
}

/// A pending one-time invite tracked by a [`JoinAuthority`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingInvite {
    /// Lowercase hex SHA-256 digest of the invite token.
    pub hash: String,
    /// Unix timestamp (seconds) when the invite expires.
    pub expiry_unix: u64,
    /// Human-readable device label.
    pub label: String,
    /// Lowercase hex peer ID of the management caller who minted the invite;
    /// `None` for invites minted locally (`pqpn invite`) or before this was recorded.
    pub minter: Option<String>,
    /// Lowercase hex peer ID of the device this invite replaces.
    pub replaces: Option<String>,
    /// Seconds of access the device gets after it joins; `None` for unlimited.
    pub access_secs: Option<u64>,
}

/// A newly minted one-time invite returned by [`JoinAuthority::create_invite`].
#[derive(Clone, PartialEq, Eq)]
pub struct CreatedInvite {
    /// Raw one-time invite token (never stored in plaintext on the gateway).
    pub token: String,
    /// Lowercase hex SHA-256 digest of the invite token.
    pub hash: String,
    /// Unix timestamp (seconds) when the invite expires.
    pub expiry_unix: u64,
    /// Normalized device label.
    pub label: String,
}

impl fmt::Debug for CreatedInvite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedInvite")
            .field("token", &"[REDACTED]")
            .field("hash", &self.hash)
            .field("expiry_unix", &self.expiry_unix)
            .field("label", &self.label)
            .finish()
    }
}

/// Decides whether a token admits a new peer.
pub trait JoinAuthority: Send + Sync + fmt::Debug {
    /// Redeem `token` for `peer`. A successful redemption consumes the token
    /// and authorizes the peer before returning.
    ///
    /// # Errors
    ///
    /// [`JoinRefusal::Rejected`] if the token is not redeemable,
    /// [`JoinRefusal::Unavailable`] if the outcome could not be stored.
    fn redeem(&self, token: &str, peer: PeerId) -> Result<JoinOutcome, JoinRefusal>;

    /// Consume a browser invite and persist the supplied browser-token digest.
    ///
    /// # Errors
    ///
    /// Returns a [`JoinRefusal`] if the invite is invalid or unsupported.
    fn redeem_browser(&self, _token: &str, _digest: [u8; 32]) -> Result<(), JoinRefusal> {
        Err(JoinRefusal::Unavailable)
    }

    /// Return browser-token digests redeemed through this authority.
    ///
    /// # Errors
    ///
    /// Returns a [`JoinRefusal`] if the digests cannot be read.
    fn browser_digests(&self) -> Result<Vec<[u8; 32]>, JoinRefusal> {
        Ok(Vec::new())
    }

    /// Remove a previously redeemed browser-token digest.
    ///
    /// # Errors
    ///
    /// Returns a [`JoinRefusal`] if the digest cannot be removed.
    fn revoke_browser_digest(&self, _digest: [u8; 32]) -> Result<(), JoinRefusal> {
        Ok(())
    }

    /// List all non-expired pending invites.
    ///
    /// # Errors
    ///
    /// [`JoinRefusal::Unavailable`] if listing is unsupported or the store
    /// cannot be read.
    fn list_invites(&self) -> Result<Vec<PendingInvite>, JoinRefusal> {
        Err(JoinRefusal::Unavailable)
    }

    /// Mint a new one-time invite valid for `ttl_secs` with `label`, recording `minter`
    /// (the lowercase hex peer ID of the caller). With `replaces`, the device
    /// redeeming it takes over that device's entry and the old identity is retired.
    ///
    /// # Errors
    ///
    /// [`JoinRefusal::Rejected`] if `replaces` is not a device this authority
    /// manages; [`JoinRefusal::Unavailable`] if creation is unsupported or the
    /// store cannot be updated.
    fn create_invite(
        &self,
        _ttl_secs: u64,
        _label: &str,
        _minter: &str,
        _replaces: Option<PeerId>,
        _access_secs: Option<u64>,
    ) -> Result<CreatedInvite, JoinRefusal> {
        Err(JoinRefusal::Unavailable)
    }

    /// Revoke a pending invite by its lowercase hex SHA-256 `hash`.
    ///
    /// # Errors
    ///
    /// [`JoinRefusal::Unavailable`] if revocation is unsupported or the store
    /// cannot be updated.
    fn revoke_invite(&self, _hash: &str) -> Result<bool, JoinRefusal> {
        Err(JoinRefusal::Unavailable)
    }

    /// The newest `limit` invite events, oldest first.
    ///
    /// # Errors
    ///
    /// [`JoinRefusal::Unavailable`] if history is unsupported or unreadable.
    fn history(&self, _limit: usize) -> Result<Vec<JoinEvent>, JoinRefusal> {
        Err(JoinRefusal::Unavailable)
    }

    /// Devices waiting for approval.
    ///
    /// # Errors
    ///
    /// [`JoinRefusal::Unavailable`] if the store cannot be read.
    fn pending_enrollments(&self) -> Result<Vec<PendingEnrollment>, JoinRefusal> {
        Ok(Vec::new())
    }

    /// Admit a waiting device, recording `actor` (hex peer ID). `None` if it is
    /// not waiting.
    ///
    /// # Errors
    ///
    /// [`JoinRefusal::Unavailable`] if the decision cannot be stored.
    fn approve_enrollment(
        &self,
        _peer: PeerId,
        _actor: &str,
    ) -> Result<Option<JoinOutcome>, JoinRefusal> {
        Err(JoinRefusal::Unavailable)
    }

    /// Turn a waiting device away. `false` if it is not waiting.
    ///
    /// # Errors
    ///
    /// [`JoinRefusal::Unavailable`] if the decision cannot be stored.
    fn deny_enrollment(&self, _peer: PeerId, _actor: &str) -> Result<bool, JoinRefusal> {
        Err(JoinRefusal::Unavailable)
    }

    /// Drop everything stored about a revoked device: its entry, its request to
    /// join, and the pending invites it created or was to be replaced by.
    /// Returns how many invites that cancelled.
    ///
    /// # Errors
    ///
    /// [`JoinRefusal::Unavailable`] if the store cannot be updated.
    fn forget_device(&self, _peer: PeerId, _actor: &str) -> Result<usize, JoinRefusal> {
        Ok(0)
    }
}

fn parse_body(body: &[u8]) -> Option<(&str, PeerId)> {
    let (token, peer) = std::str::from_utf8(body).ok()?.split_once('\n')?;
    Some((token, peer.trim().parse().ok()?))
}

/// Serve one join request.
pub(crate) async fn handle(
    authority: Arc<dyn JoinAuthority>,
    sessions: Arc<crate::gateway::SessionTable>,
    revoked: Arc<crate::blocklist::BlockList>,
    req: Request<h2::RecvStream>,
    mut respond: SendResponse<Bytes>,
) {
    let status = match timeout(JOIN_TIMEOUT, redeem(authority, &sessions, &revoked, req)).await {
        Ok(status) => status,
        Err(_) => StatusCode::REQUEST_TIMEOUT,
    };
    if let Ok(resp) = Response::builder().status(status).body(()) {
        let _ = respond.send_response(resp, true);
    }
}

async fn redeem(
    authority: Arc<dyn JoinAuthority>,
    sessions: &crate::gateway::SessionTable,
    revoked: &crate::blocklist::BlockList,
    req: Request<h2::RecvStream>,
) -> StatusCode {
    let mut recv = req.into_body();
    let mut body = Vec::new();
    while let Some(chunk) = recv.data().await {
        let Ok(chunk) = chunk else {
            return StatusCode::BAD_REQUEST;
        };
        let _ = recv.flow_control().release_capacity(chunk.len());
        body.extend_from_slice(&chunk);
        if body.len() > MAX_JOIN_BODY {
            return StatusCode::PAYLOAD_TOO_LARGE;
        }
    }
    let Some((token, peer)) = parse_body(&body) else {
        return StatusCode::BAD_REQUEST;
    };
    if revoked.contains(peer) {
        // The invite stays valid for a device that may use it.
        tracing::warn!(%peer, "a revoked device tried to join");
        return StatusCode::FORBIDDEN;
    }
    let token = token.to_owned();
    let Ok(slot) = JOIN_SLOTS.try_acquire() else {
        return StatusCode::SERVICE_UNAVAILABLE;
    };
    // The authority touches the disk. The slot moves into the job: a timeout
    // drops this future but not the blocking call.
    let job = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        authority.redeem(&token, peer)
    });
    match job.await {
        Ok(Ok(JoinOutcome::Admitted { retired })) => {
            if let Some(old) = retired {
                sessions.kick_peer(old).await;
            }
            StatusCode::NO_CONTENT
        }
        Ok(Ok(JoinOutcome::Pending)) => StatusCode::ACCEPTED,
        Ok(Err(JoinRefusal::Rejected)) => StatusCode::FORBIDDEN,
        Ok(Err(JoinRefusal::Unavailable)) | Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

/// Redeem a browser invitation, receiving a locally generated reusable credential.
pub(crate) async fn handle_browser(
    authority: Arc<dyn JoinAuthority>,
    proxy: Arc<crate::browser_proxy::BrowserProxyState>,
    req: Request<h2::RecvStream>,
    mut respond: SendResponse<Bytes>,
) {
    let result = timeout(JOIN_TIMEOUT, async {
        let mut recv = req.into_body();
        let mut body = Vec::new();
        while let Some(chunk) = recv.data().await {
            let chunk = chunk.map_err(|_| StatusCode::BAD_REQUEST)?;
            let _ = recv.flow_control().release_capacity(chunk.len());
            if body.len() + chunk.len() > MAX_JOIN_BODY {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            body.extend_from_slice(&chunk);
        }
        let text = std::str::from_utf8(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
        let (invite, token) = text.split_once('\n').ok_or(StatusCode::BAD_REQUEST)?;
        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let digest = crate::browser_proxy::hash_browser_proxy_token(token)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let invite = invite.to_owned();
        let slot = JOIN_SLOTS
            .try_acquire()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            authority.redeem_browser(&invite, digest)?;
            proxy.add_invite_digest(digest);
            Ok::<(), JoinRefusal>(())
        })
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .map_err(|e| match e {
            JoinRefusal::Rejected => StatusCode::FORBIDDEN,
            JoinRefusal::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        })
    })
    .await;
    let status = match result {
        Ok(Ok(())) => StatusCode::NO_CONTENT,
        Ok(Err(status)) => status,
        Err(_) => StatusCode::REQUEST_TIMEOUT,
    };
    if let Ok(resp) = Response::builder()
        .status(status)
        .header(http::header::CACHE_CONTROL, "no-store")
        .body(())
    {
        let _ = respond.send_response(resp, true);
    }
}

/// Client side: body of a join request.
pub(crate) fn request_body(token: &str, peer: PeerId) -> Vec<u8> {
    format!("{token}\n{peer}").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_is_bound_to_identity_and_challenge() {
        let id = IdentityKeyPair::generate(SigAlg::MlDsa65).unwrap();
        let other = IdentityKeyPair::generate(SigAlg::MlDsa65).unwrap();
        let scope = JoinScope {
            routes: vec!["10.0.0.0/8".parse().unwrap(), "0.0.0.0/0".parse().unwrap()],
            dns_servers: vec!["10.0.0.1".parse().unwrap()],
        };
        let nonce = "ab".repeat(32);
        let doc = sign_scope(&id, &scope, &nonce).unwrap();
        let got = verify_scope(&doc, &nonce, id.peer_id()).unwrap();
        assert_eq!(got, scope);
        assert!(got.has_default_route());
        // A different gateway key, a replayed answer and an edited scope all fail.
        assert!(verify_scope(&doc, &nonce, other.peer_id()).is_err());
        assert!(verify_scope(&doc, &"cd".repeat(32), id.peer_id()).is_err());
        let edited = doc.replace("route=0.0.0.0/0\n", "");
        assert!(verify_scope(&edited, &nonce, id.peer_id()).is_err());
        let extra = doc.replace("dns=", "route=192.168.0.0/16\ndns=");
        assert!(verify_scope(&extra, &nonce, id.peer_id()).is_err());
    }

    #[test]
    fn body_round_trips_and_rejects_garbage() {
        let peer: PeerId = "ab".repeat(32).parse().unwrap();
        let body = request_body("t0ken", peer);
        assert_eq!(parse_body(&body), Some(("t0ken", peer)));
        assert_eq!(parse_body(b"no-newline"), None);
        assert_eq!(parse_body(b"tok\nnot-a-peer"), None);
        assert_eq!(parse_body(&[0xff, b'\n']), None);
    }
}
