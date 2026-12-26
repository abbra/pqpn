//! Authenticated HTTPS/2 `CONNECT` proxy and status endpoint for the
//! self-contained PQPN browser extension.
//!
//! When [`BrowserProxyConfig`] is enabled on [`GatewayConfig`], the gateway
//! accepts:
//! - `GET /pqpn/v1/proxy/status` (authenticated with `Authorization: Bearer`
//!   or `Basic`) returning the gateway's [`PeerId`], optional leaf TLS
//!   certificate SHA-256 fingerprint, and `proxy_protocol` flag.
//! - HTTP/2 `CONNECT <host>:<port>` (authenticated with `Proxy-Authorization:
//!   Basic` or `Bearer`), enforcing [`L3Router::global_dest_allowed`] before
//!   dialing and relaying bytes bidirectionally over the HTTP/2 stream.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::future::poll_fn;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::Bytes;
use h2::server::SendResponse;
use http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HeaderMap, HeaderName, PROXY_AUTHENTICATE,
    PROXY_AUTHORIZATION, WWW_AUTHENTICATE,
};
use http::{Request, Response, StatusCode};
use pqpn_crypto::{PeerId, kdf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, lookup_host};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

use crate::access::{Limits, Traffic};
use crate::error::{Error, Result};
use crate::router::L3Router;

/// Health and identity endpoint for browser extension probes.
pub const PROXY_STATUS_PATH: &str = "/pqpn/v1/proxy/status";

/// Default cap on concurrent browser proxy `CONNECT` streams.
pub const DEFAULT_MAX_BROWSER_PROXY_STREAMS: usize = 256;

const CONNECT_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const IO_CHUNK_BYTES: usize = 16 * 1024;
const TOKEN_HASH_DOMAIN: &[u8] = b"pqpn-browser-proxy/v1";

/// Hash a raw browser-proxy bearer token into its stored 32-byte digest.
///
/// # Errors
///
/// Returns [`Error::Crypto`] if OpenSSL SHA-256 fails.
pub fn hash_browser_proxy_token(token: &str) -> Result<[u8; 32]> {
    if token.is_empty() {
        return Err(Error::Protocol("browser proxy token must not be empty"));
    }
    Ok(kdf::sha256(&[TOKEN_HASH_DOMAIN, token.as_bytes()])?)
}

/// Parse either a `"sha256:<64 hex chars>"` digest or a raw token string.
///
/// # Errors
///
/// Returns [`Error::Protocol`] if the entry is empty or has a malformed
/// `sha256:` hex digest, or [`Error::Crypto`] on SHA-256 failure.
pub fn parse_token_or_hash(entry: &str) -> Result<[u8; 32]> {
    let trimmed = entry.trim();
    if let Some(hex_str) = trimmed.strip_prefix("sha256:") {
        return decode_hex_32(hex_str)
            .ok_or(Error::Protocol("invalid sha256: browser proxy token hash"));
    }
    hash_browser_proxy_token(trimmed)
}

/// Compute the SHA-256 fingerprint of a DER-encoded X.509 certificate.
///
/// # Errors
///
/// Returns [`Error::Crypto`] if OpenSSL SHA-256 fails.
pub fn cert_der_sha256(cert_der: &[u8]) -> Result<[u8; 32]> {
    Ok(kdf::sha256(&[cert_der])?)
}

fn decode_hex_32(hex_str: &str) -> Option<[u8; 32]> {
    let bytes = hex_str.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Configuration for the gateway's authenticated HTTPS/2 `CONNECT` proxy.
#[derive(Debug, Clone)]
pub struct BrowserProxyConfig {
    /// Accepted SHA-256 token digests (`sha256("pqpn-browser-proxy/v1" || token)`).
    pub tokens: Arc<RwLock<Vec<[u8; 32]>>>,
    /// Groups of `[access]` that a token is in, by digest.
    pub groups: Arc<RwLock<HashMap<[u8; 32], Vec<String>>>>,
    /// Maximum concurrent `CONNECT` streams across all browser proxy clients.
    pub max_streams: usize,
    /// Optional leaf TLS certificate SHA-256 fingerprint advertised by
    /// `/pqpn/v1/proxy/status` (auto-populated by [`Gateway::serve_https`] when
    /// `None`).
    pub tls_cert_sha256: Option<[u8; 32]>,
}

impl BrowserProxyConfig {
    /// Create a browser proxy configuration from pre-hashed token digests.
    #[must_use]
    pub fn from_hashes(hashes: Vec<[u8; 32]>) -> Self {
        Self {
            tokens: Arc::new(RwLock::new(hashes)),
            groups: Arc::default(),
            max_streams: DEFAULT_MAX_BROWSER_PROXY_STREAMS,
            tls_cert_sha256: None,
        }
    }

    /// Create a browser proxy configuration by hashing raw tokens.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] if any token is empty, or [`Error::Crypto`].
    pub fn from_tokens(tokens: &[&str]) -> Result<Self> {
        let hashes = tokens
            .iter()
            .map(|t| hash_browser_proxy_token(t))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self::from_hashes(hashes))
    }

    /// Put tokens into groups of `[access]`.
    #[must_use]
    pub fn with_groups(mut self, groups: HashMap<[u8; 32], Vec<String>>) -> Self {
        self.groups = Arc::new(RwLock::new(groups));
        self
    }

    /// Replace the accepted token digests in place (e.g. on `SIGHUP`).
    pub fn reload_hashes(&self, hashes: Vec<[u8; 32]>) {
        if let Ok(mut guard) = self.tokens.write() {
            *guard = hashes;
        }
    }

    /// Check whether `token` matches any configured digest in constant time.
    #[must_use]
    pub fn verify_token(&self, token: &str) -> bool {
        let Ok(candidate) = hash_browser_proxy_token(token) else {
            return false;
        };
        let Ok(guard) = self.tokens.read() else {
            return false;
        };
        let mut matched = false;
        for stored in guard.iter() {
            matched |= ct_eq_32(&candidate, stored);
        }
        matched
    }
}

pub(crate) struct BrowserProxyState {
    config: BrowserProxyConfig,
    streams: Arc<Semaphore>,
    tls_cert_sha256: RwLock<Option<[u8; 32]>>,
    invite_tokens: RwLock<Vec<[u8; 32]>>,
    meta: std::sync::Mutex<std::collections::HashMap<[u8; 32], TokenMeta>>,
}

/// Administrative metadata of one browser token; kept in memory only, so it
/// resets when the gateway restarts.
#[derive(Debug, Clone, Default)]
pub(crate) struct TokenMeta {
    pub(crate) label: Option<String>,
    /// Unix seconds after which the token is refused.
    pub(crate) expires_at: Option<u64>,
    /// Unix seconds of the last accepted request.
    pub(crate) last_used: Option<u64>,
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl BrowserProxyState {
    pub(crate) fn new(config: BrowserProxyConfig) -> Self {
        let max_streams = config.max_streams.max(1);
        let cert_hash = config.tls_cert_sha256;
        Self {
            config,
            streams: Arc::new(Semaphore::new(max_streams)),
            tls_cert_sha256: RwLock::new(cert_hash),
            invite_tokens: RwLock::new(Vec::new()),
            meta: std::sync::Mutex::default(),
        }
    }

    pub(crate) fn set_meta(
        &self,
        digest: [u8; 32],
        label: Option<String>,
        expires_at: Option<u64>,
    ) {
        if let Ok(mut m) = self.meta.lock() {
            let e = m.entry(digest).or_default();
            e.label = label;
            e.expires_at = expires_at;
        }
    }

    pub(crate) fn meta_of(&self, digest: &[u8; 32]) -> TokenMeta {
        self.meta
            .lock()
            .ok()
            .and_then(|m| m.get(digest).cloned())
            .unwrap_or_default()
    }

    pub(crate) fn set_tls_cert_sha256_if_unset(&self, digest: [u8; 32]) {
        if let Ok(mut guard) = self.tls_cert_sha256.write()
            && guard.is_none()
        {
            *guard = Some(digest);
        }
    }

    pub(crate) fn reload(&self, hashes: Vec<[u8; 32]>, groups: HashMap<[u8; 32], Vec<String>>) {
        // A token must never be seen without its groups. So they are set before new
        // tokens are accepted, and removed tokens, which may be in use, keep theirs.
        if let Ok(mut guard) = self.config.groups.write() {
            guard.retain(|digest, _| !hashes.contains(digest));
            guard.extend(groups);
        }
        self.config.reload_hashes(hashes);
    }

    pub(crate) fn set_groups(&self, digest: [u8; 32], groups: Vec<String>) {
        if let Ok(mut guard) = self.config.groups.write() {
            guard.insert(digest, groups);
        }
    }

    pub(crate) fn groups_of(&self, digest: &[u8; 32]) -> Vec<String> {
        let groups = self.config.groups.read();
        groups
            .ok()
            .and_then(|g| g.get(digest).cloned())
            .unwrap_or_default()
    }

    /// The stored digest equal to `candidate` (constant-time compare).
    fn matching_digest(&self, candidate: &[u8; 32]) -> Option<[u8; 32]> {
        let mut found = None;
        let lists = [
            self.config.tokens.read().ok().map(|g| g.clone()),
            self.invite_tokens.read().ok().map(|g| g.clone()),
        ];
        for stored in lists.iter().flatten().flatten() {
            if ct_eq_32(candidate, stored) {
                found = Some(*stored);
            }
        }
        found
    }

    pub(crate) fn list_digests(&self) -> Vec<[u8; 32]> {
        let mut digests = self
            .config
            .tokens
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        if let Ok(invites) = self.invite_tokens.read() {
            for digest in invites.iter() {
                if !digests.contains(digest) {
                    digests.push(*digest);
                }
            }
        }
        digests
    }

    pub(crate) fn add_invite_digest(&self, digest: [u8; 32]) {
        if let Ok(mut tokens) = self.invite_tokens.write()
            && !tokens.contains(&digest)
        {
            tokens.push(digest);
        }
    }

    pub(crate) fn add_digest(&self, digest: [u8; 32]) {
        if let Ok(mut guard) = self.config.tokens.write()
            && !guard.contains(&digest)
        {
            guard.push(digest);
        }
    }

    pub(crate) fn remove_digest(&self, digest: [u8; 32]) -> bool {
        let Ok(mut guard) = self.config.tokens.write() else {
            return false;
        };
        let before = guard.len();
        guard.retain(|d| *d != digest);
        let mut removed = guard.len() < before;
        if let Ok(mut invites) = self.invite_tokens.write() {
            let before = invites.len();
            invites.retain(|d| *d != digest);
            removed |= invites.len() < before;
        }
        removed
    }

    /// The digest of the valid token in `headers`.
    fn verify_header(&self, headers: &HeaderMap, name: &HeaderName) -> Option<[u8; 32]> {
        let token = extract_auth_token(headers, name)?;
        let candidate = hash_browser_proxy_token(&token).ok()?;
        let digest = self.matching_digest(&candidate)?;
        let now = now_unix();
        let mut meta = self.meta.lock().ok()?;
        let entry = meta.entry(digest).or_default();
        if entry.expires_at.is_some_and(|t| t <= now) {
            return None;
        }
        entry.last_used = Some(now);
        Some(digest)
    }

    fn tls_cert_sha256(&self) -> Option<[u8; 32]> {
        self.tls_cert_sha256.read().ok().and_then(|g| *g)
    }
}

/// Extract a bearer or basic-auth password/token from `header`.
pub(crate) fn extract_auth_token(headers: &HeaderMap, header: &HeaderName) -> Option<String> {
    let raw = headers.get(header)?.to_str().ok()?.trim();
    let (scheme, rest) = raw.split_once(char::is_whitespace)?;
    let creds = rest.trim();
    if creds.is_empty() {
        return None;
    }
    if scheme.eq_ignore_ascii_case("bearer") {
        return Some(creds.to_owned());
    }
    if scheme.eq_ignore_ascii_case("basic") {
        let decoded = decode_base64(creds)?;
        let text = String::from_utf8(decoded).ok()?;
        let (user, pass) = text.split_once(':')?;
        if !pass.is_empty() {
            return Some(pass.to_owned());
        }
        if !user.is_empty() {
            return Some(user.to_owned());
        }
    }
    None
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (chunk_idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = (chunk_idx + 1) * 4 == bytes.len();
        let pad = if chunk[3] == b'=' {
            if chunk[2] == b'=' { 2 } else { 1 }
        } else {
            0
        };
        if pad > 0 && !is_last {
            return None;
        }
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        let c = if pad == 2 { 0 } else { b64_val(chunk[2])? };
        let d = if pad >= 1 { 0 } else { b64_val(chunk[3])? };
        let triple =
            (u32::from(a) << 18) | (u32::from(b) << 12) | (u32::from(c) << 6) | u32::from(d);
        out.push(((triple >> 16) & 0xff).to_le_bytes()[0]);
        if pad < 2 {
            out.push(((triple >> 8) & 0xff).to_le_bytes()[0]);
        }
        if pad == 0 {
            out.push((triple & 0xff).to_le_bytes()[0]);
        }
    }
    Some(out)
}

const fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub(crate) async fn handle_status(
    state: Arc<BrowserProxyState>,
    gateway_peer_id: PeerId,
    proxy_protocol: bool,
    req: Request<h2::RecvStream>,
    mut respond: SendResponse<Bytes>,
) {
    if state.verify_header(req.headers(), &AUTHORIZATION).is_none() {
        if let Ok(resp) = Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(WWW_AUTHENTICATE, "Bearer realm=\"PQPN\"")
            .header(CACHE_CONTROL, "no-store")
            .body(())
        {
            let _ = respond.send_response(resp, true);
        }
        return;
    }

    let cert_json = match state.tls_cert_sha256() {
        Some(digest) => format!("\"{}\"", encode_hex(&digest)),
        None => String::from("null"),
    };
    let body = format!(
        "{{\"status\":\"ok\",\"gateway_peer_id\":\"{gateway_peer_id}\",\"tls_cert_sha256\":{cert_json},\"proxy_protocol\":{proxy_protocol}}}"
    );
    let Ok(resp) = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .header(CACHE_CONTROL, "no-store")
        .body(())
    else {
        return;
    };
    if let Ok(mut send) = respond.send_response(resp, false) {
        let _ = send_h2_bytes(&mut send, Bytes::from(body), true).await;
    }
}

pub(crate) async fn handle_connect(
    state: Arc<BrowserProxyState>,
    router: Arc<L3Router>,
    req: Request<h2::RecvStream>,
    mut respond: SendResponse<Bytes>,
) {
    let Some(token) = state.verify_header(req.headers(), &PROXY_AUTHORIZATION) else {
        if let Ok(resp) = Response::builder()
            .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
            .header(PROXY_AUTHENTICATE, "Basic realm=\"PQPN\"")
            .body(())
        {
            let _ = respond.send_response(resp, true);
        }
        return;
    };

    let Ok(permit) = Arc::clone(&state.streams).try_acquire_owned() else {
        send_empty(respond, StatusCode::SERVICE_UNAVAILABLE);
        return;
    };

    let Some(authority) = req.uri().authority().map(|a| a.as_str().to_owned()) else {
        send_empty(respond, StatusCode::BAD_REQUEST);
        return;
    };
    if !has_explicit_port(&authority) {
        send_empty(respond, StatusCode::BAD_REQUEST);
        return;
    }

    let limits = router.access_rules().group_limits(state.groups_of(&token));
    let dial = dial_allowed_target(&authority, &router, &limits).await;
    let stream = match dial {
        Ok(s) => s,
        Err(status) => {
            send_empty(respond, status);
            return;
        }
    };

    let Ok(resp) = Response::builder().status(StatusCode::OK).body(()) else {
        return;
    };
    let Ok(send_stream) = respond.send_response(resp, false) else {
        return;
    };
    let recv_stream = req.into_body();
    relay_connect(recv_stream, send_stream, stream, permit).await;
}

fn has_explicit_port(authority: &str) -> bool {
    if let Some(rest) = authority.strip_prefix('[') {
        return rest
            .split_once("]:")
            .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok());
    }
    authority
        .rsplit_once(':')
        .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok())
}

async fn dial_allowed_target(
    authority: &str,
    router: &L3Router,
    limits: &Limits,
) -> std::result::Result<TcpStream, StatusCode> {
    let resolved = timeout(CONNECT_DIAL_TIMEOUT, lookup_host(authority))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let addrs: Vec<_> = resolved.collect();
    if addrs.is_empty() {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let Some(target) = addrs.iter().copied().find(|addr| {
        router.global_dest_allowed(addr.ip(), Some(addr.port()))
            && limits.check(addr.ip(), Traffic::Tcp(addr.port())).allowed()
    }) else {
        let first = addrs[0];
        let traffic = Traffic::Tcp(first.port());
        let reason = if router.global_dest_allowed(first.ip(), Some(first.port())) {
            limits.check(first.ip(), traffic).to_string()
        } else {
            "gateway-wide deny_cidrs".to_owned()
        };
        tracing::warn!(%authority, reason, "browser proxy CONNECT blocked by gateway ACL or access rules");
        return Err(StatusCode::FORBIDDEN);
    };
    let stream = timeout(CONNECT_DIAL_TIMEOUT, TcpStream::connect(target))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn relay_connect(
    mut recv: h2::RecvStream,
    mut send: h2::SendStream<Bytes>,
    tcp: TcpStream,
    _permit: OwnedSemaphorePermit,
) {
    let (mut tcp_rd, mut tcp_wr) = tcp.into_split();

    let client_to_origin = async move {
        while let Some(chunk) = recv.data().await {
            let Ok(chunk) = chunk else {
                break;
            };
            let len = chunk.len();
            if len > 0 {
                let _ = recv.flow_control().release_capacity(len);
                if tcp_wr.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        }
        let _ = tcp_wr.shutdown().await;
    };

    let origin_to_client = async move {
        let mut buf = vec![0u8; IO_CHUNK_BYTES];
        loop {
            match tcp_rd.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = send.send_data(Bytes::new(), true);
                    break;
                }
                Ok(n) => {
                    if send_h2_bytes(&mut send, Bytes::copy_from_slice(&buf[..n]), false)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    };

    tokio::join!(client_to_origin, origin_to_client);
}

async fn send_h2_bytes(
    send: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    end_of_stream: bool,
) -> std::result::Result<(), ()> {
    if data.is_empty() {
        return send.send_data(data, end_of_stream).map_err(|_| ());
    }
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let cap = poll_fn(|cx| send.poll_capacity(cx)).await;
        let Some(Ok(avail)) = cap else {
            return Err(());
        };
        if avail == 0 {
            continue;
        }
        let chunk = data.split_to(avail.min(data.len()));
        let eos = end_of_stream && data.is_empty();
        send.send_data(chunk, eos).map_err(|_| ())?;
    }
    Ok(())
}

fn send_empty(mut respond: SendResponse<Bytes>, status: StatusCode) {
    if let Ok(resp) = Response::builder().status(status).body(()) {
        let _ = respond.send_response(resp, true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_expiry_and_last_used_are_enforced() {
        let state =
            BrowserProxyState::new(BrowserProxyConfig::from_tokens(&["live", "old"]).unwrap());
        let live = hash_browser_proxy_token("live").unwrap();
        let old = hash_browser_proxy_token("old").unwrap();
        state.set_meta(live, Some("laptop".into()), Some(now_unix() + 60));
        state.set_meta(old, None, Some(now_unix() - 1));
        let hdr = |t: &str| {
            let mut h = HeaderMap::new();
            h.insert(AUTHORIZATION, format!("Bearer {t}").parse().unwrap());
            h
        };
        assert!(state.meta_of(&live).last_used.is_none());
        assert!(state.verify_header(&hdr("live"), &AUTHORIZATION).is_some());
        assert!(state.meta_of(&live).last_used.is_some());
        assert!(
            state.verify_header(&hdr("old"), &AUTHORIZATION).is_none(),
            "expired"
        );
        assert!(state.meta_of(&old).last_used.is_none());
        assert!(
            state
                .verify_header(&hdr("unknown"), &AUTHORIZATION)
                .is_none()
        );
    }

    #[test]
    fn parse_token_or_hash_accepts_raw_and_digest() {
        let raw = "secret-token-123";
        let h1 = parse_token_or_hash(raw).expect("raw token");
        let prefixed = format!("sha256:{}", encode_hex(&h1));
        let h2 = parse_token_or_hash(&prefixed).expect("sha256 digest");
        assert_eq!(h1, h2);

        assert!(parse_token_or_hash("").is_err());
        assert!(parse_token_or_hash("sha256:abcd").is_err());
        assert!(parse_token_or_hash(&format!("sha256:{}", "zz".repeat(32))).is_err());
    }

    #[test]
    fn extract_auth_token_handles_bearer_and_basic() {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, "bearer my-secret".parse().unwrap());
        assert_eq!(
            extract_auth_token(&headers, &AUTHORIZATION).as_deref(),
            Some("my-secret")
        );

        // base64("pqpn:tok123") == "cHFwbjp0b2sxMjM="
        headers.insert(
            PROXY_AUTHORIZATION,
            "Basic cHFwbjp0b2sxMjM=".parse().unwrap(),
        );
        assert_eq!(
            extract_auth_token(&headers, &PROXY_AUTHORIZATION).as_deref(),
            Some("tok123")
        );

        // base64("onlyuser:") == "b25seXVzZXI6"
        headers.insert(PROXY_AUTHORIZATION, "basic b25seXVzZXI6".parse().unwrap());
        assert_eq!(
            extract_auth_token(&headers, &PROXY_AUTHORIZATION).as_deref(),
            Some("onlyuser")
        );

        headers.insert(PROXY_AUTHORIZATION, "Basic !!!".parse().unwrap());
        assert_eq!(extract_auth_token(&headers, &PROXY_AUTHORIZATION), None);
    }

    #[test]
    fn verify_token_checks_all_hashes_and_reloads() {
        let cfg = BrowserProxyConfig::from_tokens(&["alpha", "beta"]).expect("config");
        assert!(cfg.verify_token("alpha"));
        assert!(cfg.verify_token("beta"));
        assert!(!cfg.verify_token("gamma"));

        let gamma = hash_browser_proxy_token("gamma").expect("hash");
        cfg.reload_hashes(vec![gamma]);
        assert!(!cfg.verify_token("alpha"));
        assert!(cfg.verify_token("gamma"));
    }
}
