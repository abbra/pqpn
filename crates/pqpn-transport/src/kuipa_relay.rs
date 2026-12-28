//! Pre-authentication `kuipa` recovery relay for [`Gateway`](crate::Gateway).
//!
//! When a roaming PQPN client cannot reach an internal `kuipad` server prior to
//! bringing up the VPN, the gateway (which *can* reach `kuipad`) exposes a
//! strictly allowlisted pre-auth endpoint on the same HTTPS/2 listener:
//!
//! - `POST /pqpn/v1/kuipa/{server}/rec/{kid}` → forwards a validated `IPEQ`
//!   `EscrowRequest` to `{upstream}/ipa/ku/rec/{kid}`.
//! - `GET  /pqpn/v1/kuipa/{server}/adv`       → forwards a public signed
//!   advertisement lookup to `{upstream}/ipa/ku/adv`.
//!
//! Because `kuipa`'s recovery protocol is end-to-end encrypted and
//! authenticated independent of TLS, relaying these endpoints never exposes
//! the client's sealed file, device key, or recovered key share to the gateway.
//!
//! When `kuipad` responds `200 OK` to a recovery request, the relay records
//! `(principal, Instant::now())` on that HTTPS/2 connection so the gateway can
//! optionally enforce **same-connection fresh-unlock binding** during the
//! subsequent `/pqpn/v1/tunnel` handshake.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use pqpn_crypto::{PeerId, VerifiedClientCert};
use pqpn_proto::{
    EscrowRequestMeta, JoinAuthType, JoinRequestMeta, MAX_KUIPA_REQUEST_LEN,
    inspect_escrow_request, inspect_join_request, is_safe_segment,
};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::error::{Error, Result};
use crate::tls::{TlsCertPolicy, http1_client_config};

/// URL prefix for the pre-auth `kuipa` relay on the gateway's HTTPS/2 server.
pub const KUIPA_RELAY_PREFIX: &str = "/pqpn/v1/kuipa/";

/// Maximum response size accepted from an upstream `kuipad` server (256 KiB).
const MAX_UPSTREAM_RESPONSE_LEN: usize = 256 * 1024;
/// Maximum tracked client IP buckets in the per-IP rate limiter.
const MAX_RATE_LIMIT_BUCKETS: usize = 4096;

/// Configuration for the gateway's pre-authentication `kuipa` relay.
#[derive(Debug, Clone)]
pub struct KuipaRelayConfig {
    /// Allowlisted IPA server name → upstream `kuipad` endpoint
    /// (`https://ipa1.corp.example`, `http://127.0.0.1:8080`, or
    /// `unix:/run/kuipad/kuipad.sock`).
    pub servers: HashMap<String, String>,
    /// Optional PEM CA bundle for verifying upstream `https://` `kuipad`
    /// servers. When `None`, upstream certificates are verified against the
    /// system trust store as resolved by OpenSSL.
    pub ca_cert_pem: Option<Vec<u8>>,
    /// Per-client request limit per 60-second sliding window (default `30`).
    /// IPv4 clients are counted per address; IPv6 clients share one limit per
    /// /64 prefix.
    pub max_requests_per_min: u32,
    /// How long a `200 OK` recovery on an HTTPS/2 connection satisfies
    /// fresh-unlock authorization on that same connection (default `60s`).
    pub fresh_unlock_ttl: Duration,
    /// Upstream connect + response timeout (default `15s`).
    pub upstream_timeout: Duration,
    /// Require a fresh `200 OK` `kuipa` unlock on the same HTTPS/2 connection
    /// before admitting a peer to `/pqpn/v1/tunnel`.
    pub require_fresh_unlock: bool,
    /// Optional `PeerId → IPA principal` bindings enforced when a peer has a
    /// binding (or for all peers when `require_fresh_unlock` is `true`).
    pub peer_principals: HashMap<PeerId, String>,
    /// Allow dynamic admission (without a static `authorized_peers` entry) when
    /// a fresh `200 OK` unlock on this connection matches one of these 16-byte
    /// `kuipa` `SealId`s.
    pub allow_seals: Vec<[u8; 16]>,
    /// Allow dynamic admission when a fresh `200 OK` unlock on this connection
    /// has a principal whose `@REALM` matches one of these realms (e.g. `"IPA.TEST"`).
    pub allow_realms: Vec<String>,
    /// Require that a dynamic `kuipa` unlock carry a registered 32-byte
    /// `device_id` in its `IPEQ` request (default `true`).
    pub require_device: bool,
    /// Minimum `IPEQ` wire version accepted for dynamic admission (`1` = device
    /// / ticket, `2` = approval release, `3` = passkey; default `1`).
    pub min_ipeq_version: u8,
    /// Allow dynamic bootstrap admission for unenrolled hosts that complete a
    /// `200 OK` `POST /ipa/ku/join/{kid}` through this connection for one of
    /// these Kerberos realms (e.g. `"IPA.TEST"`). Empty by default (disabled).
    pub allow_enrollment_realms: Vec<String>,
    /// Optional DNS suffix filter for dynamic enrollment admission (e.g.
    /// `".ipa.test"`). Empty allows any FQDN within `allow_enrollment_realms`.
    pub allow_enrollment_suffixes: Vec<String>,
    /// Allowed `IPJQ` authenticator types for dynamic enrollment admission
    /// (default `[Otp, Voucher]`).
    pub allow_enrollment_auth_types: Vec<JoinAuthType>,
}

impl Default for KuipaRelayConfig {
    fn default() -> Self {
        Self {
            servers: HashMap::new(),
            ca_cert_pem: None,
            max_requests_per_min: 30,
            fresh_unlock_ttl: Duration::from_secs(60),
            upstream_timeout: Duration::from_secs(15),
            require_fresh_unlock: false,
            peer_principals: HashMap::new(),
            allow_seals: Vec::new(),
            allow_realms: Vec::new(),
            require_device: true,
            min_ipeq_version: 1,
            allow_enrollment_realms: Vec::new(),
            allow_enrollment_suffixes: Vec::new(),
            allow_enrollment_auth_types: vec![JoinAuthType::Otp, JoinAuthType::Voucher],
        }
    }
}

/// Verified metadata from a `200 OK` `kuipa` recovery on an HTTPS/2 connection.
#[derive(Debug, Clone)]
pub(crate) struct UnlockedRecord {
    pub(crate) principal: String,
    pub(crate) seal_id: [u8; 16],
    pub(crate) device_id: Option<[u8; 32]>,
    pub(crate) version: u8,
    pub(crate) at: Instant,
}

/// Verified metadata from a `200 OK` `kuipa` host join on an HTTPS/2 connection.
#[derive(Debug, Clone)]
pub(crate) struct EnrolledRecord {
    pub(crate) realm: String,
    pub(crate) fqdn: String,
    pub(crate) auth_type: JoinAuthType,
    pub(crate) at: Instant,
}

/// Per-HTTPS/2-connection record of principals that recently completed a
/// `200 OK` `kuipa` recovery or host enrollment through this connection.
#[derive(Debug, Default)]
pub(crate) struct UnlockedPrincipals {
    entries: Mutex<Vec<UnlockedRecord>>,
    enrollments: Mutex<Vec<EnrolledRecord>>,
}

impl UnlockedPrincipals {
    pub(crate) fn record(&self, meta: EscrowRequestMeta) {
        if let Ok(mut list) = self.entries.lock() {
            list.retain(|r| !(r.principal == meta.principal && r.seal_id == meta.seal_id));
            list.push(UnlockedRecord {
                principal: meta.principal,
                seal_id: meta.seal_id,
                device_id: meta.device_id,
                version: meta.version,
                at: Instant::now(),
            });
        }
    }

    pub(crate) fn record_enrollment(&self, meta: JoinRequestMeta) {
        if let Ok(mut list) = self.enrollments.lock() {
            list.retain(|r| !(r.realm == meta.realm && r.fqdn == meta.fqdn));
            list.push(EnrolledRecord {
                realm: meta.realm,
                fqdn: meta.fqdn,
                auth_type: meta.auth_type,
                at: Instant::now(),
            });
        }
    }

    pub(crate) fn is_fresh(&self, principal: &str, ttl: Duration) -> bool {
        self.entries.lock().is_ok_and(|list| {
            list.iter()
                .any(|r| r.principal == principal && r.at.elapsed() <= ttl)
        })
    }

    pub(crate) fn fresh_records(&self, ttl: Duration) -> Vec<UnlockedRecord> {
        self.entries
            .lock()
            .ok()
            .map(|list| {
                list.iter()
                    .filter(|r| r.at.elapsed() <= ttl)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) fn fresh_enrollments(&self, ttl: Duration) -> Vec<EnrolledRecord> {
        self.enrollments
            .lock()
            .ok()
            .map(|list| {
                list.iter()
                    .filter(|r| r.at.elapsed() <= ttl)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Sliding-window rate limiter for unauthenticated relay traffic, keyed per
/// IPv4 address and per IPv6 /64 prefix (see [`RateLimiter::bucket_key`]).
struct RateLimiter {
    max_per_min: usize,
    buckets: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
}

impl RateLimiter {
    fn new(max_per_min: u32) -> Self {
        Self {
            max_per_min: (max_per_min.max(1)) as usize,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Collapse an address to its rate-limit bucket key: IPv6 clients are
    /// grouped by /64 because a single subscriber controls that whole prefix.
    fn bucket_key(ip: IpAddr) -> IpAddr {
        match ip.to_canonical() {
            IpAddr::V6(v6) => {
                let masked = u128::from(v6) & (u128::MAX << 64);
                IpAddr::V6(masked.into())
            }
            v4 @ IpAddr::V4(_) => v4,
        }
    }

    fn allow(&self, ip: IpAddr) -> bool {
        let ip = Self::bucket_key(ip);
        let now = Instant::now();
        let cutoff = now.checked_sub(Duration::from_secs(60)).unwrap_or(now);
        let Ok(mut map) = self.buckets.lock() else {
            return false;
        };
        if map.len() >= MAX_RATE_LIMIT_BUCKETS && !map.contains_key(&ip) {
            map.retain(|_, q| {
                while q.front().is_some_and(|&t| t < cutoff) {
                    let _ = q.pop_front();
                }
                !q.is_empty()
            });
            if map.len() >= MAX_RATE_LIMIT_BUCKETS {
                // Fail closed: evicting active buckets would hand their
                // owners a fresh allowance. Expired buckets free up within 60s.
                return false;
            }
        }
        let q = map.entry(ip).or_default();
        while q.front().is_some_and(|&t| t < cutoff) {
            let _ = q.pop_front();
        }
        if q.len() >= self.max_per_min {
            return false;
        }
        q.push_back(now);
        true
    }
}

/// Parsed upstream target for one allowlisted `kuipad` server.
#[derive(Debug, Clone)]
enum UpstreamTarget {
    Http {
        host: String,
        port: u16,
        base_path: String,
    },
    Https {
        host: String,
        port: u16,
        base_path: String,
    },
    #[cfg(unix)]
    Unix {
        socket_path: String,
        base_path: String,
    },
}

impl UpstreamTarget {
    fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        #[cfg(unix)]
        if let Some(path) = trimmed.strip_prefix("unix:") {
            if path.is_empty() {
                return Err(Error::Protocol("empty unix: kuipad socket path"));
            }
            return Ok(Self::Unix {
                socket_path: path.to_owned(),
                base_path: "/ipa/ku".to_owned(),
            });
        }

        let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            (false, r)
        } else {
            (true, trimmed)
        };

        let (authority, path_part) = match rest.split_once('/') {
            Some((a, p)) => (a, format!("/{}", p.trim_end_matches('/'))),
            None => (rest, String::new()),
        };
        let (host, port) = split_host_port(authority, if is_https { 443 } else { 80 })?;
        let base_path = if path_part.is_empty() {
            "/ipa/ku".to_owned()
        } else if path_part.ends_with("/ipa/ku") {
            path_part
        } else {
            format!("{path_part}/ipa/ku")
        };

        if is_https {
            Ok(Self::Https {
                host,
                port,
                base_path,
            })
        } else {
            Ok(Self::Http {
                host,
                port,
                base_path,
            })
        }
    }
}

fn split_host_port(authority: &str, default_port: u16) -> Result<(String, u16)> {
    if authority.is_empty() {
        return Err(Error::Protocol("empty kuipad upstream authority"));
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or(Error::Protocol("malformed IPv6 kuipad host"))?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| Error::Protocol("invalid kuipad port"))?
        } else if after.is_empty() {
            default_port
        } else {
            return Err(Error::Protocol("malformed kuipad authority"));
        };
        return Ok((host.to_owned(), port));
    }
    if let Some((host, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| Error::Protocol("invalid kuipad port"))?;
        return Ok((host.to_owned(), port));
    }
    Ok((authority.to_owned(), default_port))
}

/// Active pre-auth `kuipa` relay held by [`Gateway`](crate::Gateway).
pub(crate) struct KuipaRelay {
    servers: HashMap<String, UpstreamTarget>,
    /// Pre-built TLS client configuration, present when any upstream is `https://`.
    https_config: Option<Arc<ClientConfig>>,
    limiter: RateLimiter,
    upstream_timeout: Duration,
    fresh_unlock_ttl: Duration,
    require_fresh_unlock: bool,
    peer_principals: RwLock<HashMap<PeerId, String>>,
    allow_seals: Vec<[u8; 16]>,
    allow_realms: Vec<String>,
    require_device: bool,
    min_ipeq_version: u8,
    allow_enrollment_realms: Vec<String>,
    allow_enrollment_suffixes: Vec<String>,
    allow_enrollment_auth_types: Vec<JoinAuthType>,
}

impl KuipaRelay {
    /// Construct a relay from [`KuipaRelayConfig`], validating upstream URLs.
    pub(crate) fn new(cfg: KuipaRelayConfig) -> Result<Self> {
        let mut servers = HashMap::with_capacity(cfg.servers.len());
        for (name, url) in cfg.servers {
            if !is_safe_segment(&name) {
                return Err(Error::Protocol("invalid kuipa server name in allowlist"));
            }
            servers.insert(name, UpstreamTarget::parse(&url)?);
        }
        let needs_tls = servers
            .values()
            .any(|u| matches!(u, UpstreamTarget::Https { .. }));
        let https_config = if needs_tls {
            let policy = cfg
                .ca_cert_pem
                .map_or(TlsCertPolicy::SystemRoots, TlsCertPolicy::CaRootsPem);
            Some(http1_client_config(&policy)?)
        } else {
            None
        };
        let allow_enrollment_auth_types = if cfg.allow_enrollment_auth_types.is_empty() {
            vec![JoinAuthType::Otp, JoinAuthType::Voucher]
        } else {
            cfg.allow_enrollment_auth_types
        };
        Ok(Self {
            servers,
            https_config,
            limiter: RateLimiter::new(cfg.max_requests_per_min),
            upstream_timeout: cfg.upstream_timeout,
            fresh_unlock_ttl: cfg.fresh_unlock_ttl,
            require_fresh_unlock: cfg.require_fresh_unlock,
            peer_principals: RwLock::new(cfg.peer_principals),
            allow_seals: cfg.allow_seals,
            allow_realms: cfg.allow_realms,
            require_device: cfg.require_device,
            min_ipeq_version: cfg.min_ipeq_version.max(1),
            allow_enrollment_realms: cfg.allow_enrollment_realms,
            allow_enrollment_suffixes: cfg.allow_enrollment_suffixes,
            allow_enrollment_auth_types,
        })
    }

    /// Return `SealId`s from fresh unlock records on this connection that
    /// satisfy the relay's `fresh_unlock_ttl`, `require_device`,
    /// `min_ipeq_version`, and `allow_realms` policy (used for `[screenshare]`
    /// `host_seals` admission).
    pub(crate) fn fresh_host_seals(&self, unlocked: &UnlockedPrincipals) -> Vec<[u8; 16]> {
        unlocked
            .fresh_records(self.fresh_unlock_ttl)
            .into_iter()
            .filter(|rec| self.record_matches_base_policy(rec))
            .map(|rec| rec.seal_id)
            .collect()
    }

    /// Replace the `PeerId → IPA principal` bindings (used during live
    /// `authorized_peers` reload).
    pub(crate) fn update_peer_principals(&self, bindings: HashMap<PeerId, String>) {
        if let Ok(mut guard) = self.peer_principals.write() {
            *guard = bindings;
        }
    }

    /// Whether `require_fresh_unlock` is enabled on this relay.
    pub(crate) const fn requires_fresh_unlock(&self) -> bool {
        self.require_fresh_unlock
    }

    /// Check whether `peer_id` satisfies this gateway's fresh-unlock policy on
    /// the current HTTPS/2 connection.
    pub(crate) fn check_fresh_unlock(
        &self,
        peer_id: PeerId,
        unlocked: &UnlockedPrincipals,
    ) -> bool {
        let bound = self
            .peer_principals
            .read()
            .ok()
            .and_then(|map| map.get(&peer_id).cloned());
        match bound {
            Some(principal) => unlocked.is_fresh(&principal, self.fresh_unlock_ttl),
            None => !self.require_fresh_unlock,
        }
    }

    fn record_matches_base_policy(&self, rec: &UnlockedRecord) -> bool {
        if self.require_device && rec.device_id.is_none() {
            return false;
        }
        if rec.version < self.min_ipeq_version {
            return false;
        }
        if !self.allow_realms.is_empty() {
            let realm = rec.principal.split_once('@').map_or("", |(_, r)| r);
            if !self.allow_realms.iter().any(|r| r == realm) {
                return false;
            }
        }
        true
    }

    fn record_matches_policy(&self, rec: &UnlockedRecord) -> bool {
        if !self.record_matches_base_policy(rec) {
            return false;
        }
        if !self.allow_seals.is_empty() && !self.allow_seals.contains(&rec.seal_id) {
            return false;
        }
        true
    }

    /// Return a fresh unlock record satisfying dynamic admission (`allow_seals`
    /// and/or `allow_realms`), if dynamic admission is configured.
    pub(crate) fn matching_dynamic_unlock(
        &self,
        unlocked: &UnlockedPrincipals,
    ) -> Option<UnlockedRecord> {
        if self.allow_seals.is_empty() && self.allow_realms.is_empty() {
            return None;
        }
        unlocked
            .fresh_records(self.fresh_unlock_ttl)
            .into_iter()
            .find(|rec| self.record_matches_policy(rec))
    }

    /// Return a fresh enrollment record satisfying dynamic bootstrap admission
    /// (`allow_enrollment_realms` / `allow_enrollment_suffixes` /
    /// `allow_enrollment_auth_types`), if configured.
    pub(crate) fn matching_enrollment(
        &self,
        unlocked: &UnlockedPrincipals,
    ) -> Option<EnrolledRecord> {
        if self.allow_enrollment_realms.is_empty() {
            return None;
        }
        unlocked
            .fresh_enrollments(self.fresh_unlock_ttl)
            .into_iter()
            .find(|rec| {
                self.allow_enrollment_realms.iter().any(|r| r == &rec.realm)
                    && self.allow_enrollment_auth_types.contains(&rec.auth_type)
                    && (self.allow_enrollment_suffixes.is_empty()
                        || self
                            .allow_enrollment_suffixes
                            .iter()
                            .any(|s| matches_fqdn_suffix(&rec.fqdn, s)))
            })
    }

    /// Check whether a fresh unlock on this connection satisfies relay policy
    /// (and optionally matches `cert` when `require_match` is `true`), and
    /// return the unlocked principal.
    pub(crate) fn check_cert_fresh_unlock(
        &self,
        unlocked: &UnlockedPrincipals,
        cert: &VerifiedClientCert,
        require_match: bool,
    ) -> Option<String> {
        unlocked
            .fresh_records(self.fresh_unlock_ttl)
            .into_iter()
            .find(|rec| {
                self.record_matches_policy(rec)
                    && (!require_match || cert.matches_principal(&rec.principal))
            })
            .map(|rec| rec.principal)
    }

    /// Handle one HTTP/2 stream targeting `/pqpn/v1/kuipa/...`.
    pub(crate) async fn handle_h2_request(
        self: Arc<Self>,
        req: Request<h2::RecvStream>,
        mut respond: h2::server::SendResponse<Bytes>,
        remote_ip: IpAddr,
        unlocked: Arc<UnlockedPrincipals>,
    ) {
        let upstream_timeout = self.upstream_timeout;
        let (status, content_type, body) = self.process(req, remote_ip, &unlocked).await;
        let mut builder = Response::builder().status(status);
        if let Some(ct) = content_type {
            builder = builder.header(header::CONTENT_TYPE, ct);
        }
        let Ok(resp) = builder.body(()) else {
            return;
        };
        if body.is_empty() {
            let _ = respond.send_response(resp, true);
        } else if let Ok(mut send) = respond.send_response(resp, false) {
            // Bound the response write too: a client that never opens its
            // flow-control window must not pin the stream.
            let _ = timeout(upstream_timeout, send_all_h2(&mut send, Bytes::from(body))).await;
        }
    }

    /// Read and validate the request, bounded in time so a client that stalls
    /// mid-body cannot hold the stream open indefinitely.
    async fn prepare_bounded(
        &self,
        method: &Method,
        subpath: &str,
        query: Option<&str>,
        body_stream: h2::RecvStream,
        remote_ip: IpAddr,
    ) -> std::result::Result<PreparedRelayRequest, StatusCode> {
        timeout(
            self.upstream_timeout,
            prepare_relay_request(method, subpath, query, body_stream, remote_ip),
        )
        .await
        .unwrap_or_else(|_| {
            tracing::warn!(%remote_ip, "kuipa relay request body timed out");
            Err(StatusCode::REQUEST_TIMEOUT)
        })
    }

    async fn process(
        &self,
        req: Request<h2::RecvStream>,
        remote_ip: IpAddr,
        unlocked: &UnlockedPrincipals,
    ) -> (StatusCode, Option<String>, Vec<u8>) {
        if !self.limiter.allow(remote_ip) {
            tracing::warn!(%remote_ip, "kuipa relay rate limit exceeded");
            return (StatusCode::TOO_MANY_REQUESTS, None, Vec::new());
        }

        let (parts, body_stream) = req.into_parts();
        let Some(rest) = parts.uri.path().strip_prefix(KUIPA_RELAY_PREFIX) else {
            return (StatusCode::NOT_FOUND, None, Vec::new());
        };
        if parts.method == Method::GET && rest == "servers" {
            let mut names: Vec<&str> = self.servers.keys().map(String::as_str).collect();
            names.sort_unstable();
            let body = names.join("\n").into_bytes();
            return (
                StatusCode::OK,
                Some("text/plain; charset=utf-8".to_owned()),
                body,
            );
        }
        let Some((server_name, subpath)) = rest.split_once('/') else {
            return (StatusCode::NOT_FOUND, None, Vec::new());
        };
        let upstream = if let Some(u) = self.servers.get(server_name) {
            u
        } else if server_name == "_default" && self.servers.len() == 1 {
            let Some(u) = self.servers.values().next() else {
                return (StatusCode::NOT_FOUND, None, Vec::new());
            };
            u
        } else {
            tracing::warn!(%remote_ip, server = %server_name, "kuipa relay rejected unknown server");
            return (StatusCode::NOT_FOUND, None, Vec::new());
        };

        let method = parts.method;
        let query = parts.uri.query();
        if let Some(q) = query
            && !is_safe_query(q)
        {
            return (StatusCode::BAD_REQUEST, None, Vec::new());
        }
        let prepared = match self
            .prepare_bounded(&method, subpath, query, body_stream, remote_ip)
            .await
        {
            Ok(p) => p,
            Err(status) => return (status, None, Vec::new()),
        };

        let result = timeout(
            self.upstream_timeout,
            forward_http1(
                upstream,
                self.https_config.as_ref(),
                &method,
                &prepared.upstream_subpath,
                &prepared.body,
            ),
        )
        .await;

        match result {
            Ok(Ok((status, content_type, body))) => {
                if status == StatusCode::OK {
                    if let Some(meta) = prepared.escrow_meta {
                        tracing::info!(
                            %remote_ip,
                            server = %server_name,
                            principal = %meta.principal,
                            ipeq_version = meta.version,
                            has_device = meta.device_id.is_some(),
                            "kuipa seal recovery succeeded via gateway relay"
                        );
                        unlocked.record(meta);
                    }
                    if let Some(meta) = prepared.join_meta {
                        tracing::info!(
                            %remote_ip,
                            server = %server_name,
                            realm = %meta.realm,
                            fqdn = %meta.fqdn,
                            auth_type = meta.auth_type.as_str(),
                            "kuipa host enrollment succeeded via gateway relay"
                        );
                        unlocked.record_enrollment(meta);
                    }
                }
                (status, content_type, body)
            }
            Ok(Err(err)) => {
                tracing::warn!(%remote_ip, server = %server_name, error = %err, "kuipa upstream error");
                (StatusCode::BAD_GATEWAY, None, Vec::new())
            }
            Err(_) => {
                tracing::warn!(%remote_ip, server = %server_name, "kuipa upstream timed out");
                (StatusCode::GATEWAY_TIMEOUT, None, Vec::new())
            }
        }
    }
}

struct PreparedRelayRequest {
    upstream_subpath: String,
    body: Vec<u8>,
    escrow_meta: Option<EscrowRequestMeta>,
    join_meta: Option<JoinRequestMeta>,
}

async fn prepare_relay_request(
    method: &Method,
    subpath: &str,
    query: Option<&str>,
    body_stream: h2::RecvStream,
    remote_ip: IpAddr,
) -> std::result::Result<PreparedRelayRequest, StatusCode> {
    if *method == Method::POST
        && let Some(kid) = subpath.strip_prefix("rec/")
        && is_safe_segment(kid)
    {
        let body = read_bounded_body(body_stream, MAX_KUIPA_REQUEST_LEN).await?;
        let meta = inspect_escrow_request(&body).map_err(|err| {
            tracing::warn!(%remote_ip, error = %err, "rejected malformed kuipa EscrowRequest");
            StatusCode::BAD_REQUEST
        })?;
        return Ok(PreparedRelayRequest {
            upstream_subpath: format!("/rec/{kid}"),
            body,
            escrow_meta: Some(meta),
            join_meta: None,
        });
    }
    if *method == Method::POST
        && let Some(kid) = subpath.strip_prefix("join/")
        && is_safe_segment(kid)
    {
        let body = read_bounded_body(body_stream, MAX_KUIPA_REQUEST_LEN).await?;
        let meta = inspect_join_request(&body).map_err(|err| {
            tracing::warn!(%remote_ip, error = %err, "rejected malformed kuipa JoinRequest");
            StatusCode::BAD_REQUEST
        })?;
        return Ok(PreparedRelayRequest {
            upstream_subpath: format!("/join/{kid}"),
            body,
            escrow_meta: None,
            join_meta: Some(meta),
        });
    }
    if *method == Method::GET && is_allowed_get_subpath(subpath) {
        let upstream_subpath = match query {
            Some(q) if !q.is_empty() => format!("/{subpath}?{q}"),
            _ => format!("/{subpath}"),
        };
        return Ok(PreparedRelayRequest {
            upstream_subpath,
            body: Vec::new(),
            escrow_meta: None,
            join_meta: None,
        });
    }
    Err(StatusCode::FORBIDDEN)
}

fn matches_fqdn_suffix(fqdn: &str, suffix: &str) -> bool {
    let f = fqdn.to_ascii_lowercase();
    let s = suffix.to_ascii_lowercase();
    if s.starts_with('.') {
        f.ends_with(&s) && f.len() > s.len()
    } else {
        f == s || f.ends_with(&format!(".{s}"))
    }
}

fn is_safe_query(q: &str) -> bool {
    q.len() <= 1024
        && q.bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'"' | b'\''))
}

fn is_allowed_get_subpath(subpath: &str) -> bool {
    if subpath == "adv" || subpath == "anchor-log" {
        return true;
    }
    if let Some(anchor) = subpath.strip_prefix("claim-log/") {
        return is_safe_segment(anchor);
    }
    if let Some(rest) = subpath.strip_prefix("tlog/")
        && let Some((id, action)) = rest.split_once('/')
    {
        return is_safe_segment(id)
            && matches!(action, "head" | "proof" | "consistency" | "leaves");
    }
    false
}

async fn read_bounded_body(
    mut stream: h2::RecvStream,
    max_len: usize,
) -> std::result::Result<Vec<u8>, StatusCode> {
    let mut out = Vec::new();
    while let Some(chunk) = stream.data().await {
        let chunk = chunk.map_err(|_| StatusCode::BAD_REQUEST)?;
        let _ = stream.flow_control().release_capacity(chunk.len());
        if out.len().saturating_add(chunk.len()) > max_len {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

async fn send_all_h2(send: &mut h2::SendStream<Bytes>, mut remaining: Bytes) -> Result<()> {
    while !remaining.is_empty() {
        send.reserve_capacity(remaining.len());
        let avail = std::future::poll_fn(|cx| send.poll_capacity(cx))
            .await
            .ok_or(Error::Closed)??;
        let chunk = remaining.split_to(avail.min(remaining.len()));
        let end = remaining.is_empty();
        send.send_data(chunk, end)?;
    }
    Ok(())
}

async fn forward_http1(
    upstream: &UpstreamTarget,
    https_config: Option<&Arc<ClientConfig>>,
    method: &Method,
    subpath: &str,
    body: &[u8],
) -> Result<(StatusCode, Option<String>, Vec<u8>)> {
    match upstream {
        UpstreamTarget::Http {
            host,
            port,
            base_path,
        } => {
            let mut io = TcpStream::connect((host.as_str(), *port)).await?;
            let host_hdr = format!("{host}:{port}");
            let full_path = format!("{base_path}{subpath}");
            exchange_http1(&mut io, method, &host_hdr, &full_path, body).await
        }
        UpstreamTarget::Https {
            host,
            port,
            base_path,
        } => {
            let tcp = TcpStream::connect((host.as_str(), *port)).await?;
            let cfg = https_config.ok_or(Error::Protocol("missing upstream TLS configuration"))?;
            let connector = TlsConnector::from(Arc::clone(cfg));
            let sni = ServerName::try_from(host.clone())
                .map_err(|_| Error::Protocol("invalid upstream kuipad TLS SNI"))?;
            let mut io = connector.connect(sni, tcp).await?;
            let host_hdr = if *port == 443 {
                host.clone()
            } else {
                format!("{host}:{port}")
            };
            let full_path = format!("{base_path}{subpath}");
            exchange_http1(&mut io, method, &host_hdr, &full_path, body).await
        }
        #[cfg(unix)]
        UpstreamTarget::Unix {
            socket_path,
            base_path,
        } => {
            let mut io = tokio::net::UnixStream::connect(socket_path).await?;
            let full_path = format!("{base_path}{subpath}");
            exchange_http1(&mut io, method, "localhost", &full_path, body).await
        }
    }
}

/// Perform a single HTTP/1.1 request/response over `io` (`Connection: close`).
async fn exchange_http1<IO>(
    io: &mut IO,
    method: &Method,
    host: &str,
    path: &str,
    body: &[u8],
) -> Result<(StatusCode, Option<String>, Vec<u8>)>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if !body.is_empty() {
        head.push_str("Content-Type: application/octet-stream\r\n");
    }
    head.push_str("\r\n");
    io.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        io.write_all(body).await?;
    }
    io.flush().await?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = io.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if raw.len().saturating_add(n) > MAX_UPSTREAM_RESPONSE_LEN + 8192 {
            return Err(Error::Protocol("kuipad response exceeds max size"));
        }
        raw.extend_from_slice(&buf[..n]);
    }

    parse_http1_response(&raw)
}

fn parse_http1_response(raw: &[u8]) -> Result<(StatusCode, Option<String>, Vec<u8>)> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(Error::Protocol("malformed HTTP/1.1 response from kuipad"))?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| Error::Protocol("non-UTF8 HTTP/1.1 response headers from kuipad"))?;
    let body_bytes = &raw[split + 4..];

    let mut lines = head.lines();
    let status_line = lines
        .next()
        .ok_or(Error::Protocol("empty HTTP/1.1 status line"))?;
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or(Error::Protocol("invalid HTTP/1.1 status code"))?;
    let status = StatusCode::from_u16(code)
        .map_err(|_| Error::Protocol("out-of-range HTTP/1.1 status code"))?;

    let mut content_type = None;
    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("content-type") {
                content_type = Some(v.to_owned());
            } else if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            } else if k.eq_ignore_ascii_case("content-length") {
                content_length = v.parse().ok();
            }
        }
    }

    let body = if chunked {
        decode_chunked(body_bytes)?
    } else if let Some(len) = content_length {
        if body_bytes.len() < len {
            return Err(Error::Protocol("truncated kuipad response body"));
        }
        body_bytes[..len].to_vec()
    } else {
        body_bytes.to_vec()
    };

    Ok((status, content_type, body))
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let crlf = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or(Error::Protocol("malformed chunked response"))?;
        let size_str = std::str::from_utf8(&data[..crlf])
            .map_err(|_| Error::Protocol("non-UTF8 chunk size"))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| Error::Protocol("invalid chunk size"))?;
        data = &data[crlf + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 || out.len().saturating_add(size) > MAX_UPSTREAM_RESPONSE_LEN {
            return Err(Error::Protocol("truncated or oversized chunk"));
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_target_normalizes_paths() {
        match UpstreamTarget::parse("https://ipa1.corp.example").unwrap() {
            UpstreamTarget::Https {
                host,
                port,
                base_path,
            } => {
                assert_eq!(host, "ipa1.corp.example");
                assert_eq!(port, 443);
                assert_eq!(base_path, "/ipa/ku");
            }
            _ => panic!("expected https"),
        }
        match UpstreamTarget::parse("http://127.0.0.1:8080/ipa/ku/").unwrap() {
            UpstreamTarget::Http {
                host,
                port,
                base_path,
            } => {
                assert_eq!(host, "127.0.0.1");
                assert_eq!(port, 8080);
                assert_eq!(base_path, "/ipa/ku");
            }
            _ => panic!("expected http"),
        }
    }

    #[test]
    fn http1_parser_handles_fixed_and_chunked() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/vnd.ipa-ku.rec-rsp\r\nContent-Length: 5\r\n\r\nhello";
        let (st, ct, body) = parse_http1_response(raw).unwrap();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(ct.as_deref(), Some("application/vnd.ipa-ku.rec-rsp"));
        assert_eq!(body, b"hello");

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        let (_, _, body) = parse_http1_response(chunked).unwrap();
        assert_eq!(body, b"abcde");
    }

    #[test]
    fn rate_limiter_blocks_bursts() {
        let rl = RateLimiter::new(2);
        let ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        assert!(rl.allow(ip));
        assert!(rl.allow(ip));
        assert!(!rl.allow(ip));
    }

    #[test]
    fn rate_limiter_groups_ipv6_by_prefix_and_keeps_quotas_when_full() {
        let rl = RateLimiter::new(1);
        let a: IpAddr = "2001:db8::1".parse().unwrap();
        let b: IpAddr = "2001:db8::2".parse().unwrap();
        assert!(rl.allow(a));
        assert!(!rl.allow(b), "same /64 shares one bucket");

        for i in 0..MAX_RATE_LIMIT_BUCKETS {
            let ip = IpAddr::V6(((0x2001_0db9_u128 << 96) | ((i as u128) << 64)).into());
            let _ = rl.allow(ip);
        }
        assert_eq!(
            rl.buckets.lock().unwrap().len(),
            MAX_RATE_LIMIT_BUCKETS,
            "loop must fill the table with distinct /64 buckets"
        );
        let fresh: IpAddr = "2001:dba::1".parse().unwrap();
        assert!(!rl.allow(fresh), "full table fails closed for new sources");
        assert!(!rl.allow(a), "existing quota is preserved, not reset");
    }
}
