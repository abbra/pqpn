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
use pqpn_crypto::PeerId;
use tokio::sync::Semaphore;
use tokio::time::timeout;

/// Request path of the join endpoint.
pub const JOIN_PATH: &str = "/pqpn/v1/join";

/// Request path returning the gateway's PEM certificate when invites are enabled.
pub const CA_PEM_PATH: &str = "/pqpn/v1/ca.pem";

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

/// A pending one-time invite tracked by a [`JoinAuthority`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingInvite {
    /// Lowercase hex SHA-256 digest of the invite token.
    pub hash: String,
    /// Unix timestamp (seconds) when the invite expires.
    pub expiry_unix: u64,
    /// Human-readable device label.
    pub label: String,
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
    fn redeem(&self, token: &str, peer: PeerId) -> Result<(), JoinRefusal>;

    /// List all non-expired pending invites.
    ///
    /// # Errors
    ///
    /// [`JoinRefusal::Unavailable`] if listing is unsupported or the store
    /// cannot be read.
    fn list_invites(&self) -> Result<Vec<PendingInvite>, JoinRefusal> {
        Err(JoinRefusal::Unavailable)
    }

    /// Mint a new one-time invite valid for `ttl_secs` with `label`.
    ///
    /// # Errors
    ///
    /// [`JoinRefusal::Unavailable`] if creation is unsupported or the store
    /// cannot be updated.
    fn create_invite(&self, _ttl_secs: u64, _label: &str) -> Result<CreatedInvite, JoinRefusal> {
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
}

fn parse_body(body: &[u8]) -> Option<(&str, PeerId)> {
    let (token, peer) = std::str::from_utf8(body).ok()?.split_once('\n')?;
    Some((token, peer.trim().parse().ok()?))
}

/// Serve one join request.
pub(crate) async fn handle(
    authority: Arc<dyn JoinAuthority>,
    req: Request<h2::RecvStream>,
    mut respond: SendResponse<Bytes>,
) {
    let status = match timeout(JOIN_TIMEOUT, redeem(authority, req)).await {
        Ok(status) => status,
        Err(_) => StatusCode::REQUEST_TIMEOUT,
    };
    if let Ok(resp) = Response::builder().status(status).body(()) {
        let _ = respond.send_response(resp, true);
    }
}

async fn redeem(authority: Arc<dyn JoinAuthority>, req: Request<h2::RecvStream>) -> StatusCode {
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
        Ok(Ok(())) => StatusCode::NO_CONTENT,
        Ok(Err(JoinRefusal::Rejected)) => StatusCode::FORBIDDEN,
        Ok(Err(JoinRefusal::Unavailable)) | Err(_) => StatusCode::SERVICE_UNAVAILABLE,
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
    fn body_round_trips_and_rejects_garbage() {
        let peer: PeerId = "ab".repeat(32).parse().unwrap();
        let body = request_body("t0ken", peer);
        assert_eq!(parse_body(&body), Some(("t0ken", peer)));
        assert_eq!(parse_body(b"no-newline"), None);
        assert_eq!(parse_body(b"tok\nnot-a-peer"), None);
        assert_eq!(parse_body(&[0xff, b'\n']), None);
    }
}
