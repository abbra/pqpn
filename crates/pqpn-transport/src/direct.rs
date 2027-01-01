//! Direct peer-to-peer path broker (gateway side) and typestate Tier 1 TCP
//! direct path engine (`pqpn-direct/v1`).
//!
//! The gateway's [`DirectPathBroker`] remains the sole Policy Decision Point
//! (PDP), minting short-lived ML-DSA-signed [`DirectPathGrant`]s via
//! [`L3Router::project_pair_policy`] and pushing [`DirectControl::Revoke`] on
//! suspension, expiry, disconnect, or policy reload.
//!
//! Each peer runs [`DirectPath<State>`] (`Negotiating<Role> -> Handshaking ->
//! Active -> Closed`), enforcing source anti-spoofing, destination ownership (no
//! transit), directional policy + stateful replies, monotonic grant expiration,
//! and a gateway-tethered dead-man's switch against control-channel eclipse.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{Buf, BytesMut};
use pqpn_crypto::{CipherSuite, IdentityKeyPair, IdentityPublicKey, KemKeyPair, PeerId};
use pqpn_proto::{
    Client, ClientFinish, ClientHello, DirectCloseReason, DirectControl, DirectCounters,
    DirectPathGrant, DirectPathGrantBody, DirectRevokeReason, DirectRevokeTarget, DirectRole,
    DirectScope, DirectTransport, Established, FrameKind, GrantId, GrantTtl, MAX_FRAME_PAYLOAD,
    MAX_GRANT_TTL_SECS, PlainFrame, RendezvousToken, RoutingTable, Server, ServerHello, Session,
    SessionId, VerifiedDirectGrant, inspect_ip_packet,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;

use crate::error::{Error, Result};
use crate::flow::{Packet, Replies};
use crate::framing::MAX_H2_MESSAGE_LEN;
use crate::router::{L3Router, PairDirectPolicy};
use crate::tunnel::TunnelMux;

/// Default grant lifetime (3 minutes).
pub const DEFAULT_DIRECT_GRANT_TTL_SECS: u32 = 180;
/// Default peer-to-peer byte threshold before the gateway offers a direct path (1 MiB).
pub const DEFAULT_DIRECT_TRIGGER_BYTES: NonZeroU64 = NonZeroU64::new(1_048_576).unwrap();
/// Cooldown between automatic direct-path offers for the same session pair.
const OFFER_COOLDOWN: Duration = Duration::from_secs(15);
/// Maximum tracked session pairs for lazy volume triggers.
const MAX_TRACKED_PAIRS: usize = 4096;
/// How long the broker keeps a grant past its TTL. Peers start the TTL when the
/// grant arrives, slightly after it was issued.
const GRANT_RECORD_GRACE: Duration = Duration::from_secs(5);
/// Lowest port a peer may ask another peer to dial, so that advertised
/// endpoints cannot aim it at well-known services.
const MIN_ENDPOINT_PORT: u16 = 1024;

// ── Gateway-side DirectPathBroker ───────────────────────────────────────────

/// Configuration for [`DirectPathBroker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectBrokerConfig {
    /// Maximum underlay scope the gateway permits for direct candidate endpoints.
    /// `None`, the default, turns direct paths off.
    pub scope: Option<DirectScope>,
    /// Lifetime of each issued direct path grant.
    pub grant_ttl: GrantTtl,
    /// Peer-to-peer bytes forwarded through the gateway before lazily offering a
    /// direct path (`None` disables automatic volume triggers).
    pub trigger_bytes: Option<NonZeroU64>,
    /// If non-empty, both peers must belong to at least one of these `[access]` groups.
    pub allow_groups: Vec<String>,
    /// Peers in any of these `[access]` groups are never offered direct paths (wins over `allow_groups`).
    pub deny_groups: Vec<String>,
}

impl Default for DirectBrokerConfig {
    fn default() -> Self {
        Self {
            scope: None,
            grant_ttl: GrantTtl::try_new(DEFAULT_DIRECT_GRANT_TTL_SECS)
                .expect("default grant TTL is within protocol bounds"),
            trigger_bytes: Some(DEFAULT_DIRECT_TRIGGER_BYTES),
            allow_groups: Vec::new(),
            deny_groups: Vec::new(),
        }
    }
}

impl DirectBrokerConfig {
    /// The volume that triggers an offer, if direct paths are on and it may.
    pub(crate) fn active_trigger(&self) -> Option<NonZeroU64> {
        self.scope.and(self.trigger_bytes)
    }
}

/// Snapshot of an active direct path grant for `pqpn-mgmt/v1` (`direct.list`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveDirectGrantInfo {
    /// Grant identifier.
    pub grant_id: GrantId,
    /// First peer identity.
    pub peer_a: PeerId,
    /// Second peer identity.
    pub peer_b: PeerId,
    /// Policy epoch under which this grant was minted.
    pub policy_epoch: u64,
    /// Last advisory counters reported by `peer_a`.
    pub counters_a: DirectCounters,
    /// Last advisory counters reported by `peer_b`.
    pub counters_b: DirectCounters,
}

#[derive(Debug, Clone)]
struct PeerDirectCaps {
    peer_id: PeerId,
    scope: DirectScope,
    transports: Vec<DirectTransport>,
    endpoints: Vec<PeerEndpoint>,
}

/// Two sessions in canonical order, see [`canonical_session_pair`].
type SessionPair = (SessionId, SessionId);

#[derive(Debug, Clone)]
struct ActiveGrantRecord {
    grant_id: GrantId,
    session_a: SessionId,
    session_b: SessionId,
    peer_a: PeerId,
    peer_b: PeerId,
    policy_epoch: u64,
    /// The peers stopped using the grant by now unless it was renewed.
    expires_at: Instant,
    last_counters_a: DirectCounters,
    last_counters_b: DirectCounters,
}

impl ActiveGrantRecord {
    fn involves(&self, session: SessionId) -> bool {
        self.session_a == session || self.session_b == session
    }
}

#[derive(Debug, Default)]
struct PairTrafficState {
    bytes: u64,
    last_offer: Option<Instant>,
}

#[derive(Debug)]
struct BrokerState {
    policy_epoch: u64,
    caps: HashMap<SessionId, PeerDirectCaps>,
    /// At most one grant per pair; all of them belong to `policy_epoch`.
    grants: HashMap<SessionPair, ActiveGrantRecord>,
    pair_traffic: HashMap<SessionPair, PairTrafficState>,
}

impl BrokerState {
    /// Whether `pair` has an unexpired grant; forgets an expired one.
    fn has_live_grant(&mut self, pair: SessionPair, now: Instant) -> bool {
        match self.grants.get(&pair) {
            Some(rec) if now < rec.expires_at => true,
            Some(_) => {
                self.grants.remove(&pair);
                false
            }
            None => false,
        }
    }

    /// The grant `grant_id`, if `session` is one of its two sides.
    fn grant_of(
        &mut self,
        session: SessionId,
        grant_id: GrantId,
    ) -> Option<&mut ActiveGrantRecord> {
        self.grants
            .values_mut()
            .find(|rec| rec.grant_id == grant_id && rec.involves(session))
    }
}

/// Everything an offer needs that was read under `policy_epoch`.
#[derive(Debug)]
struct OfferPlan {
    policy_epoch: u64,
    session_a: SessionId,
    session_b: SessionId,
    role_a: DirectRole,
    role_b: DirectRole,
    projected: PairDirectPolicy,
}

/// Gateway-side coordinator for direct peer path offers, renewals, and
/// immediate push revocations.
///
/// Fails closed if its internal mutex is ever poisoned.
#[derive(Debug)]
pub struct DirectPathBroker {
    config: DirectBrokerConfig,
    state: Mutex<BrokerState>,
}

impl DirectPathBroker {
    /// Create a new broker with `config`.
    #[must_use]
    pub fn new(config: DirectBrokerConfig) -> Self {
        Self {
            config,
            state: Mutex::new(BrokerState {
                policy_epoch: 1,
                caps: HashMap::new(),
                grants: HashMap::new(),
                pair_traffic: HashMap::new(),
            }),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, BrokerState>> {
        self.state
            .lock()
            .map_err(|_| Error::Protocol("direct path broker lock poisoned"))
    }

    /// Snapshot all currently active direct path grants for management RPCs.
    #[must_use]
    pub fn list_grants(&self) -> Vec<ActiveDirectGrantInfo> {
        let Ok(guard) = self.lock() else {
            return Vec::new();
        };
        let now = Instant::now();
        guard
            .grants
            .values()
            .filter(|r| now < r.expires_at)
            .map(|r| ActiveDirectGrantInfo {
                grant_id: r.grant_id,
                peer_a: r.peer_a,
                peer_b: r.peer_b,
                policy_epoch: r.policy_epoch,
                counters_a: r.last_counters_a,
                counters_b: r.last_counters_b,
            })
            .collect()
    }

    /// Account for `bytes` forwarded between two peer sessions on the gateway.
    ///
    /// Returns `true` when the pair crosses `config.trigger_bytes` and is
    /// eligible for a lazy direct-path offer (respecting active grants and
    /// offer cooldown). Fast-paths to `false` without locking when disabled.
    #[must_use]
    pub fn note_pair_traffic(
        &self,
        session_a: SessionId,
        session_b: SessionId,
        bytes: u64,
        now: Instant,
    ) -> bool {
        let Some(trigger_bytes) = self.config.active_trigger() else {
            return false;
        };
        if session_a == session_b {
            return false;
        }
        let Ok(mut guard) = self.lock() else {
            return false;
        };
        if !guard.caps.contains_key(&session_a) || !guard.caps.contains_key(&session_b) {
            return false;
        }
        let key = canonical_session_pair(session_a, session_b);
        if guard.has_live_grant(key, now) {
            return false;
        }
        if guard.pair_traffic.len() >= MAX_TRACKED_PAIRS && !guard.pair_traffic.contains_key(&key) {
            guard.pair_traffic.clear();
        }
        let entry = guard.pair_traffic.entry(key).or_default();
        if entry
            .last_offer
            .is_some_and(|t| now.saturating_duration_since(t) < OFFER_COOLDOWN)
        {
            return false;
        }
        entry.bytes = entry.bytes.saturating_add(bytes);
        if entry.bytes >= trigger_bytes.get() {
            entry.bytes = 0;
            entry.last_offer = Some(now);
            return true;
        }
        false
    }

    /// Current broker configuration.
    #[must_use]
    pub const fn config(&self) -> &DirectBrokerConfig {
        &self.config
    }

    fn peer_groups_permitted(&self, router: &L3Router, session: SessionId) -> bool {
        if self.config.allow_groups.is_empty() && self.config.deny_groups.is_empty() {
            return true;
        }
        let groups = router.session_groups(session);
        if groups.iter().any(|g| self.config.deny_groups.contains(g)) {
            return false;
        }
        self.config.allow_groups.is_empty()
            || groups.iter().any(|g| self.config.allow_groups.contains(g))
    }

    /// The policy between two sessions if both may use direct paths.
    fn project(
        &self,
        router: &L3Router,
        session_a: SessionId,
        session_b: SessionId,
    ) -> Option<PairDirectPolicy> {
        if !self.peer_groups_permitted(router, session_a)
            || !self.peer_groups_permitted(router, session_b)
        {
            return None;
        }
        router.project_pair_policy(session_a, session_b)
    }

    /// Current monotonic gateway policy epoch.
    ///
    /// # Errors
    ///
    /// Fails closed with [`Error::Protocol`] if the broker lock is poisoned.
    pub fn policy_epoch(&self) -> Result<u64> {
        Ok(self.lock()?.policy_epoch)
    }

    /// Number of currently tracked active direct grants.
    #[must_use]
    pub fn active_grant_count(&self) -> usize {
        self.list_grants().len()
    }

    /// Record a peer session's advertised [`DirectControl::Caps`].
    ///
    /// The other peer will dial `endpoints`, so only those that can belong to
    /// this peer are kept, see [`PeerEndpoint`]. The gateway sees the session
    /// connect from `observed_ip`.
    ///
    /// # Errors
    ///
    /// Fails closed if the broker lock is poisoned.
    pub fn register_caps(
        &self,
        session: SessionId,
        peer_id: PeerId,
        scope: DirectScope,
        transports: Vec<DirectTransport>,
        endpoints: Vec<SocketAddr>,
        observed_ip: IpAddr,
    ) -> Result<()> {
        let caps = PeerDirectCaps {
            peer_id,
            scope,
            transports,
            endpoints: endpoints
                .into_iter()
                .filter_map(|ep| PeerEndpoint::new(ep, observed_ip))
                .collect(),
        };
        self.lock()?.caps.insert(session, caps);
        Ok(())
    }

    /// Mint a signed [`DirectControl::Offer`] pair `(offer_for_a, offer_for_b)`
    /// if direct paths are enabled, both peers opted in with compatible
    /// transports/endpoints, and `router` permits at least one direction.
    ///
    /// # Errors
    ///
    /// Returns an error if the broker lock is poisoned, randomness fails, or
    /// ML-DSA signing fails.
    pub fn offer_for_pair(
        &self,
        router: &L3Router,
        gateway_key: &IdentityKeyPair,
        session_a: SessionId,
        session_b: SessionId,
    ) -> Result<Option<(DirectControl, DirectControl)>> {
        match self.plan_offer(router, session_a, session_b)? {
            Some(plan) => self.commit_offer(router, gateway_key, plan),
            None => Ok(None),
        }
    }

    /// Read what an offer needs. The epoch is read before the policy, so that
    /// [`commit_offer`](Self::commit_offer) notices a policy that changed since.
    fn plan_offer(
        &self,
        router: &L3Router,
        session_a: SessionId,
        session_b: SessionId,
    ) -> Result<Option<OfferPlan>> {
        let Some(max_scope) = self.config.scope else {
            return Ok(None);
        };
        let (policy_epoch, caps_a, caps_b) = {
            let mut guard = self.lock()?;
            let pair = canonical_session_pair(session_a, session_b);
            if guard.has_live_grant(pair, Instant::now()) {
                return Ok(None);
            }
            let (Some(caps_a), Some(caps_b)) =
                (guard.caps.get(&session_a), guard.caps.get(&session_b))
            else {
                return Ok(None);
            };
            (guard.policy_epoch, caps_a.clone(), caps_b.clone())
        };
        let Some(projected) = self.project(router, session_a, session_b) else {
            return Ok(None);
        };
        if caps_a.peer_id != projected.peer_a || caps_b.peer_id != projected.peer_b {
            return Ok(None);
        }
        if !caps_a.transports.contains(&DirectTransport::TcpDirect)
            || !caps_b.transports.contains(&DirectTransport::TcpDirect)
        {
            return Ok(None);
        }
        let usable = |caps: &PeerDirectCaps| -> Vec<SocketAddr> {
            let scope = max_scope.min(caps.scope);
            caps.endpoints
                .iter()
                .filter(|ep| ep.is_within(scope))
                .map(|ep| ep.0)
                // A VPN address leads back into the gateway tunnel.
                .filter(|ep| !router.is_virtual_addr(ep.ip()))
                .collect()
        };
        let (endpoints_a, endpoints_b) = (usable(&caps_a), usable(&caps_b));
        // Deterministic: the smaller PeerId initiates if it has somewhere to dial.
        let a_initiates = !endpoints_b.is_empty()
            && (projected.peer_a < projected.peer_b || endpoints_a.is_empty());
        let peer_endpoints = if a_initiates {
            endpoints_b
        } else {
            endpoints_a
        };
        if peer_endpoints.is_empty() {
            return Ok(None);
        }
        let initiator = DirectRole::Initiator { peer_endpoints };
        let (role_a, role_b) = if a_initiates {
            (initiator, DirectRole::Responder)
        } else {
            (DirectRole::Responder, initiator)
        };
        Ok(Some(OfferPlan {
            policy_epoch,
            session_a,
            session_b,
            role_a,
            role_b,
            projected,
        }))
    }

    /// Sign the planned grant (without holding the lock) and record it, unless
    /// the policy or one of the sessions changed since it was planned.
    fn commit_offer(
        &self,
        router: &L3Router,
        gateway_key: &IdentityKeyPair,
        plan: OfferPlan,
    ) -> Result<Option<(DirectControl, DirectControl)>> {
        let OfferPlan {
            policy_epoch,
            session_a,
            session_b,
            role_a,
            role_b,
            projected,
        } = plan;
        let (peer_a, peer_b) = (projected.peer_a, projected.peer_b);
        let now_unix = unix_now_secs();
        let Some(ttl) = effective_ttl(
            self.config.grant_ttl,
            now_unix,
            router.peer_expiry(peer_a),
            router.peer_expiry(peer_b),
        ) else {
            return Ok(None);
        };

        let grant_id = GrantId::from_bytes(random_16()?);
        let rendezvous_token = RendezvousToken::from_bytes(random_16()?);
        let grant = sign_projected_grant(
            grant_id,
            gateway_key,
            policy_epoch,
            now_unix,
            ttl,
            projected,
        )?;

        let offer_a = DirectControl::Offer {
            grant: Box::new(grant.clone()),
            rendezvous_token,
            role: role_a,
        };
        let offer_b = DirectControl::Offer {
            grant: Box::new(grant),
            rendezvous_token,
            role: role_b,
        };
        if let Err(err) = offer_a.to_bytes().and_then(|_| offer_b.to_bytes()) {
            tracing::warn!(%peer_a, %peer_b, error = %err, "direct path offer cannot be sent");
            return Ok(None);
        }

        let now = Instant::now();
        let pair = canonical_session_pair(session_a, session_b);
        let mut guard = self.lock()?;
        if guard.policy_epoch != policy_epoch
            || !guard.caps.contains_key(&session_a)
            || !guard.caps.contains_key(&session_b)
            || guard.has_live_grant(pair, now)
        {
            return Ok(None);
        }
        guard.grants.insert(
            pair,
            ActiveGrantRecord {
                grant_id,
                session_a,
                session_b,
                peer_a,
                peer_b,
                policy_epoch,
                expires_at: now + ttl.as_duration() + GRANT_RECORD_GRACE,
                last_counters_a: DirectCounters::default(),
                last_counters_b: DirectCounters::default(),
            },
        );
        Ok(Some((offer_a, offer_b)))
    }

    /// Process a [`DirectControl::Renew`] from `session`, returning either
    /// [`DirectControl::Renewed`] or a [`DirectControl::Revoke`] if the grant is
    /// no longer authorized.
    ///
    /// # Errors
    ///
    /// Returns an error if the broker lock is poisoned or signing fails.
    pub fn handle_renew(
        &self,
        router: &L3Router,
        gateway_key: &IdentityKeyPair,
        session: SessionId,
        grant_id: GrantId,
        counters: DirectCounters,
    ) -> Result<DirectControl> {
        let denied = |reason| DirectControl::Revoke {
            target: DirectRevokeTarget::Grant(grant_id),
            reason,
        };
        let (policy_epoch, session_a, session_b) = {
            let mut guard = self.lock()?;
            let policy_epoch = guard.policy_epoch;
            let Some(rec) = guard.grant_of(session, grant_id) else {
                return Ok(denied(DirectRevokeReason::RenewalDenied));
            };
            if rec.session_a == session {
                rec.last_counters_a = counters;
            } else {
                rec.last_counters_b = counters;
            }
            (policy_epoch, rec.session_a, rec.session_b)
        };
        if counters.policy_drops > 0 {
            tracing::warn!(
                %grant_id,
                policy_drops = counters.policy_drops,
                "direct peer reported inbound policy drops"
            );
        }

        let Some(projected) = self.project(router, session_a, session_b) else {
            self.forget_grant(session, grant_id)?;
            return Ok(denied(DirectRevokeReason::RenewalDenied));
        };
        let now_unix = unix_now_secs();
        let Some(ttl) = effective_ttl(
            self.config.grant_ttl,
            now_unix,
            router.peer_expiry(projected.peer_a),
            router.peer_expiry(projected.peer_b),
        ) else {
            self.forget_grant(session, grant_id)?;
            return Ok(denied(DirectRevokeReason::PeerExpired));
        };
        let grant = sign_projected_grant(
            grant_id,
            gateway_key,
            policy_epoch,
            now_unix,
            ttl,
            projected,
        )?;

        // Revoked, or the policy changed, while the lock was not held.
        let mut guard = self.lock()?;
        let epoch_is_current = guard.policy_epoch == policy_epoch;
        let Some(rec) = guard
            .grant_of(session, grant_id)
            .filter(|_| epoch_is_current)
        else {
            return Ok(denied(DirectRevokeReason::RenewalDenied));
        };
        rec.expires_at = Instant::now() + ttl.as_duration() + GRANT_RECORD_GRACE;
        Ok(DirectControl::Renewed {
            grant: Box::new(grant),
        })
    }

    fn forget_grant(&self, session: SessionId, grant_id: GrantId) -> Result<()> {
        self.lock()?
            .grants
            .retain(|_, rec| rec.grant_id != grant_id || !rec.involves(session));
        Ok(())
    }

    /// Revoke all direct paths involving `peer` (e.g., on suspension, expiry,
    /// or disconnect) and return the [`DirectControl::Revoke`] messages to push
    /// to every affected live session.
    ///
    /// They name the grants, not the peer, so that the peer can get new grants
    /// as soon as its access is restored. Its sessions get no more offers.
    ///
    /// # Errors
    ///
    /// Fails closed if the broker lock is poisoned.
    pub fn revoke_peer(
        &self,
        peer: PeerId,
        reason: DirectRevokeReason,
    ) -> Result<Vec<(SessionId, DirectControl)>> {
        let mut guard = self.lock()?;
        guard.caps.retain(|_, caps| caps.peer_id != peer);
        Ok(guard
            .grants
            .extract_if(|_, rec| rec.peer_a == peer || rec.peer_b == peer)
            .flat_map(|(_, rec)| {
                let msg = DirectControl::Revoke {
                    target: DirectRevokeTarget::Grant(rec.grant_id),
                    reason,
                };
                [(rec.session_a, msg.clone()), (rec.session_b, msg)]
            })
            .collect())
    }

    /// Increment `policy_epoch` (on gateway policy reload), invalidate all
    /// grants from older epochs, and return `MinPolicyEpoch` revocations for
    /// every affected live session.
    ///
    /// # Errors
    ///
    /// Fails closed if the broker lock is poisoned.
    pub fn bump_policy_epoch(&self) -> Result<Vec<(SessionId, DirectControl)>> {
        let mut guard = self.lock()?;
        guard.policy_epoch = guard.policy_epoch.saturating_add(1);
        let msg = DirectControl::Revoke {
            target: DirectRevokeTarget::MinPolicyEpoch(guard.policy_epoch),
            reason: DirectRevokeReason::PolicyChanged,
        };
        let affected: HashSet<SessionId> = guard
            .grants
            .drain()
            .flat_map(|(_, rec)| [rec.session_a, rec.session_b])
            .collect();
        Ok(affected.into_iter().map(|sid| (sid, msg.clone())).collect())
    }

    /// Record a peer's [`DirectControl::Closed`] notification and remove the
    /// grant from the active table.
    pub fn handle_closed(
        &self,
        session: SessionId,
        grant_id: GrantId,
        reason: DirectCloseReason,
        counters: DirectCounters,
    ) {
        if counters.policy_drops > 0 {
            tracing::warn!(
                %grant_id,
                ?reason,
                policy_drops = counters.policy_drops,
                "direct path closed with inbound policy drops"
            );
        }
        if let Err(err) = self.forget_grant(session, grant_id) {
            tracing::error!(%grant_id, error = %err, "cannot record a closed direct path");
        }
    }

    /// Remove capability and grant state for a disconnected session and return
    /// revocation messages for any counterparty sessions.
    ///
    /// # Errors
    ///
    /// Fails closed if the broker lock is poisoned.
    pub fn remove_session(&self, session: SessionId) -> Result<Vec<(SessionId, DirectControl)>> {
        let mut guard = self.lock()?;
        guard.caps.remove(&session);
        guard
            .pair_traffic
            .retain(|(a, b), _| *a != session && *b != session);
        Ok(guard
            .grants
            .extract_if(|_, rec| rec.involves(session))
            .map(|(_, rec)| {
                let other = if rec.session_a == session {
                    rec.session_b
                } else {
                    rec.session_a
                };
                (
                    other,
                    DirectControl::Revoke {
                        target: DirectRevokeTarget::Grant(rec.grant_id),
                        reason: DirectRevokeReason::PeerDisconnected,
                    },
                )
            })
            .collect())
    }
}

fn sign_projected_grant(
    grant_id: GrantId,
    gateway_key: &IdentityKeyPair,
    policy_epoch: u64,
    issued_at: u64,
    ttl: GrantTtl,
    projected: PairDirectPolicy,
) -> Result<DirectPathGrant> {
    let body = DirectPathGrantBody {
        grant_id,
        gateway_peer_id: gateway_key.peer_id(),
        policy_epoch,
        issued_at,
        ttl,
        peer_a: projected.peer_a,
        peer_a_addrs: projected.peer_a_addrs,
        peer_b: projected.peer_b,
        peer_b_addrs: projected.peer_b_addrs,
        a_to_b: projected.a_to_b,
        b_to_a: projected.b_to_a,
    };
    Ok(DirectPathGrant::sign(body, gateway_key)?)
}

fn canonical_session_pair(a: SessionId, b: SessionId) -> SessionPair {
    if a.as_bytes() <= b.as_bytes() {
        (a, b)
    } else {
        (b, a)
    }
}

/// An endpoint that can belong to the peer that advertised it, so that another
/// peer may be asked to dial it.
#[derive(Debug, Clone, Copy)]
struct PeerEndpoint(SocketAddr);

impl PeerEndpoint {
    /// Accepts LAN addresses, and `observed_ip`, from which the peer connects to
    /// the gateway, if they are a [safe target](is_safe_target).
    fn new(ep: SocketAddr, observed_ip: IpAddr) -> Option<Self> {
        let ip = ep.ip().to_canonical();
        // Tests have no other address to connect to.
        let safe = is_safe_target(ep) || (cfg!(test) && ip.is_loopback());
        (safe && (is_lan_ip(ip) || ip == observed_ip.to_canonical())).then_some(Self(ep))
    }

    fn is_within(self, scope: DirectScope) -> bool {
        match scope {
            DirectScope::Lan => is_lan_ip(self.0.ip().to_canonical()),
            DirectScope::Any => true,
        }
    }
}

/// Whether a peer may be asked to dial `ep`: never itself, a group of hosts, or
/// a well-known service.
fn is_safe_target(ep: SocketAddr) -> bool {
    let ip = ep.ip().to_canonical();
    ep.port() >= MIN_ENDPOINT_PORT
        && !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && ip != IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
}

fn is_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            // ULA fc00::/7 or link-local fe80::/10
            (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

fn effective_ttl(
    configured: GrantTtl,
    now_unix: u64,
    exp_a: Option<u64>,
    exp_b: Option<u64>,
) -> Option<GrantTtl> {
    let mut secs = u64::from(configured.as_secs());
    for exp in [exp_a, exp_b].into_iter().flatten() {
        let remaining = exp.checked_sub(now_unix)?;
        if remaining == 0 {
            return None;
        }
        secs = secs.min(remaining);
    }
    GrantTtl::try_new(u32::try_from(secs).unwrap_or(configured.as_secs())).ok()
}

fn random_16() -> Result<[u8; 16]> {
    let buf = pqpn_crypto::kdf::random_secret(16)?;
    let mut out = [0u8; 16];
    out.copy_from_slice(buf.as_ref());
    Ok(out)
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// ── Peer-side GatewayLinkState (dead-man's switch & revocation watch) ───────

/// Maximum age of individual grant/peer revocation entries kept in
/// [`GatewayLinkState`] before pruning (strictly exceeds [`MAX_GRANT_TTL_SECS`]).
const REVOCATION_RETENTION: Duration = Duration::from_secs(MAX_GRANT_TTL_SECS as u64 + 60);
/// Hard cap on entries retained in [`GatewayLinkState`] maps.
const MAX_REVOCATION_ENTRIES: usize = 4096;

/// Live state of the primary client↔gateway tunnel observed by all active
/// [`DirectPath`] instances.
///
/// Updating this via a [`watch::Sender`] immediately wakes blocked direct-path
/// tasks and tears down paths when the gateway tunnel drops (defeating
/// control-channel eclipse attacks) or pushes a [`DirectControl::Revoke`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayLinkState {
    /// The tunnel is alive and receiving keepalives. Holds what the gateway revoked.
    Up(DirectRevocations),
    /// The tunnel has ended. Final: no grant is valid any more.
    Lost,
}

impl Default for GatewayLinkState {
    fn default() -> Self {
        Self::Up(DirectRevocations::default())
    }
}

/// What the gateway revoked on a live tunnel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirectRevocations {
    /// Highest `min_policy_epoch` received from the gateway.
    min_policy_epoch: u64,
    /// Explicitly revoked grants (with receipt timestamp for bounded pruning).
    revoked_grants: HashMap<GrantId, Instant>,
    /// Explicitly revoked counterparty peers (with receipt timestamp for bounded pruning).
    revoked_peers: HashMap<PeerId, Instant>,
}

impl DirectRevocations {
    /// Record `target`, pruning stale entries so memory stays strictly bounded
    /// on long-lived tunnels.
    fn apply(&mut self, target: DirectRevokeTarget) {
        let now = Instant::now();
        self.revoked_grants
            .retain(|_, ts| now.saturating_duration_since(*ts) <= REVOCATION_RETENTION);
        self.revoked_peers
            .retain(|_, ts| now.saturating_duration_since(*ts) <= REVOCATION_RETENTION);
        match target {
            DirectRevokeTarget::Grant(id) => {
                if self.revoked_grants.len() >= MAX_REVOCATION_ENTRIES {
                    self.revoked_grants.clear();
                }
                self.revoked_grants.insert(id, now);
            }
            DirectRevokeTarget::Peer(peer) => {
                if self.revoked_peers.len() >= MAX_REVOCATION_ENTRIES {
                    self.revoked_peers.clear();
                }
                self.revoked_peers.insert(peer, now);
            }
            DirectRevokeTarget::MinPolicyEpoch(epoch) if epoch > self.min_policy_epoch => {
                self.min_policy_epoch = epoch;
                // Older per-grant revocations are subsumed by the new epoch.
                self.revoked_grants.clear();
            }
            _ => {}
        }
    }

    fn contains(&self, grant: &VerifiedDirectGrant) -> bool {
        grant.policy_epoch() < self.min_policy_epoch
            || self.revoked_grants.contains_key(&grant.grant_id())
            || self.revoked_peers.contains_key(&grant.remote_peer_id())
    }
}

impl GatewayLinkState {
    /// Apply a gateway-pushed [`DirectRevokeTarget`].
    pub fn apply_revoke(&mut self, target: DirectRevokeTarget) {
        match self {
            Self::Up(revocations) => revocations.apply(target),
            Self::Lost => {}
        }
    }

    /// Check whether `grant` is still valid under this gateway link state.
    ///
    /// # Errors
    ///
    /// Returns the [`DirectCloseReason`] requiring teardown if the gateway link
    /// is down, the grant was revoked, or its monotonic TTL elapsed.
    pub fn check_grant(
        &self,
        grant: &VerifiedDirectGrant,
        now: Instant,
    ) -> std::result::Result<(), DirectCloseReason> {
        let Self::Up(revocations) = self else {
            return Err(DirectCloseReason::GatewayLost);
        };
        if revocations.contains(grant) {
            return Err(DirectCloseReason::Revoked);
        }
        if grant.is_expired(now) {
            return Err(DirectCloseReason::Expired);
        }
        Ok(())
    }
}

// ── Peer-side DirectPath<State> typestate machine ───────────────────────────

mod private {
    pub trait Sealed {}
    impl Sealed for super::Initiator {}
    impl Sealed for super::Responder {}
    impl<R: super::PathRole> Sealed for super::Negotiating<R> {}
    impl Sealed for super::Handshaking {}
    impl Sealed for super::Active {}
    impl Sealed for super::Closed {}
}

/// Sealed marker trait for [`DirectPath`] lifecycle phases.
pub trait DirectPathState: private::Sealed {}

/// Sealed marker trait for the two sides of a path that is being established.
pub trait PathRole: private::Sealed {}

/// Side that dials the other.
#[derive(Debug)]
pub struct Initiator {
    peer_endpoints: Vec<SocketAddr>,
}
impl PathRole for Initiator {}

/// Side that waits for the other to connect.
#[derive(Debug)]
pub struct Responder;
impl PathRole for Responder {}

/// Offer verified; ready to establish or accept the direct TCP connection,
/// depending on the role `R`.
#[derive(Debug)]
pub struct Negotiating<R: PathRole> {
    grant: VerifiedDirectGrant,
    rendezvous_token: RendezvousToken,
    role: R,
    gateway_watch: watch::Receiver<GatewayLinkState>,
}
impl<R: PathRole> DirectPathState for Negotiating<R> {}

/// TCP connection established and `RendezvousToken` verified; performing the
/// mutual `pqpn/v1` post-quantum handshake.
#[derive(Debug)]
pub struct Handshaking {
    stream: TcpStream,
    grant: VerifiedDirectGrant,
    gateway_watch: watch::Receiver<GatewayLinkState>,
}
impl DirectPathState for Handshaking {}

enum DirectSession {
    Client(Session<Client, Established>),
    Server(Session<Server, Established>),
}

impl DirectSession {
    fn seal_frame(&self, frame: &PlainFrame) -> pqpn_proto::Result<Vec<u8>> {
        match self {
            Self::Client(s) => s.seal_frame_wire(frame),
            Self::Server(s) => s.seal_frame_wire(frame),
        }
    }

    fn open_wire(&self, wire: &[u8]) -> pqpn_proto::Result<PlainFrame> {
        match self {
            Self::Client(s) => s.open_wire(wire),
            Self::Server(s) => s.open_wire(wire),
        }
    }

    fn respond_rekey(&mut self, payload: &[u8]) -> pqpn_proto::Result<Vec<u8>> {
        match self {
            Self::Client(s) => s.respond_rekey(payload)?.to_bytes(),
            Self::Server(s) => s.respond_rekey(payload)?.to_bytes(),
        }
    }
}

/// Most unsent bytes before no more packets are accepted for sending.
const WRITE_HIGH_WATER: usize = 256 * 1024;
/// A peer that takes no data for this long is gone or hostile.
const WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(10);
/// Space for each read from the socket.
const READ_CHUNK: usize = 16 * 1024;

/// Reads length-prefixed messages. What was read of an incomplete message stays
/// in `buf`, so dropping [`next`](Self::next) loses nothing.
#[derive(Debug)]
struct FrameReader {
    half: OwnedReadHalf,
    buf: BytesMut,
}

impl FrameReader {
    /// The next message; `None` at the end of the stream. Cancel-safe.
    async fn next(&mut self) -> Result<Option<BytesMut>> {
        loop {
            if let Some(prefix) = self.buf.first_chunk::<4>() {
                let len = u32::from_be_bytes(*prefix) as usize;
                if len > MAX_H2_MESSAGE_LEN {
                    return Err(Error::Protocol("direct message exceeds max length"));
                }
                if self.buf.len() >= 4 + len {
                    self.buf.advance(4);
                    return Ok(Some(self.buf.split_to(len)));
                }
            }
            self.buf.reserve(READ_CHUNK);
            if self.half.read_buf(&mut self.buf).await? == 0 {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(Error::Protocol("direct message truncated"))
                };
            }
        }
    }
}

/// Writes length-prefixed messages. What was not written yet stays in
/// `pending`, so dropping [`flush`](Self::flush) neither loses nor repeats bytes.
#[derive(Debug)]
struct FrameWriter {
    half: OwnedWriteHalf,
    pending: BytesMut,
    /// When the peer last took data, or `pending` was last empty.
    progress: Instant,
}

impl FrameWriter {
    fn push(&mut self, payload: &[u8]) -> Result<()> {
        let len = message_len(payload)?;
        if self.pending.is_empty() {
            self.progress = Instant::now();
        }
        self.pending.extend_from_slice(&len);
        self.pending.extend_from_slice(payload);
        Ok(())
    }

    /// Write everything that is pending. Cancel-safe.
    async fn flush(&mut self) -> Result<()> {
        while !self.pending.is_empty() {
            let n = self.half.write(&self.pending).await?;
            if n == 0 {
                return Err(Error::Closed);
            }
            self.pending.advance(n);
            self.progress = Instant::now();
        }
        Ok(())
    }
}

/// What [`DirectPath::next_event`] did.
#[derive(Debug)]
enum PathEvent {
    Received(DirectRecvOutcome),
    /// All pending data was written.
    Flushed,
}

/// What [`DirectPath::queue_packet`] did.
#[derive(Debug, PartialEq, Eq)]
enum Admission {
    Queued,
    /// The grant does not allow the packet here; the path is unaffected.
    Denied(&'static str),
}

/// Mutually authenticated, policy-enforcing direct peer path.
pub struct Active {
    reader: FrameReader,
    writer: FrameWriter,
    session: DirectSession,
    grant: VerifiedDirectGrant,
    /// Flows initiated by remote that local is allowed to answer.
    outbound_replies: Replies,
    /// Flows initiated by local that remote is allowed to answer.
    inbound_replies: Replies,
    gateway_watch: watch::Receiver<GatewayLinkState>,
    counters: DirectCounters,
}
impl DirectPathState for Active {}

impl fmt::Debug for Active {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Active")
            .field("grant_id", &self.grant.grant_id())
            .field("remote_peer_id", &self.grant.remote_peer_id())
            .field("policy_epoch", &self.grant.policy_epoch())
            .field("counters", &self.counters)
            .finish_non_exhaustive()
    }
}

/// Terminal state after graceful close, expiry, revocation, or gateway loss.
#[derive(Debug)]
pub struct Closed {
    grant_id: GrantId,
    reason: DirectCloseReason,
    counters: DirectCounters,
}
impl DirectPathState for Closed {}

/// Result of receiving one L3 packet over [`DirectPath<Active>`].
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DirectRecvOutcome {
    /// Authenticated, policy-compliant L3 packet ready for TUN / local subnet.
    Packet(Vec<u8>),
    /// Packet violated source anti-spoofing, no-transit, or directional policy
    /// and was dropped (incrementing `policy_drops`).
    PolicyDropped,
    /// Path must be closed immediately (revoked, expired, or gateway lost).
    MustClose(DirectCloseReason),
    /// Remote closed the TCP connection cleanly.
    Eof,
}

/// Typestate-enforced Tier 1 direct peer-to-peer path.
#[derive(Debug)]
pub struct DirectPath<S: DirectPathState> {
    state: S,
    _marker: PhantomData<S>,
}

/// A path in the role that the gateway offered.
#[derive(Debug)]
pub enum OfferedPath {
    /// To be [connected](DirectPath::connect).
    Initiator(DirectPath<Negotiating<Initiator>>),
    /// To be [accepted](DirectPath::accept).
    Responder(DirectPath<Negotiating<Responder>>),
}

impl OfferedPath {
    /// Enter the `Negotiating` state from a verified gateway grant and offer.
    #[must_use]
    pub fn new(
        grant: VerifiedDirectGrant,
        rendezvous_token: RendezvousToken,
        role: DirectRole,
        gateway_watch: watch::Receiver<GatewayLinkState>,
    ) -> Self {
        match role {
            DirectRole::Initiator { peer_endpoints } => Self::Initiator(DirectPath::negotiating(
                grant,
                rendezvous_token,
                Initiator { peer_endpoints },
                gateway_watch,
            )),
            DirectRole::Responder => Self::Responder(DirectPath::negotiating(
                grant,
                rendezvous_token,
                Responder,
                gateway_watch,
            )),
        }
    }
}

/// A TCP connection on which the peer has sent a [`RendezvousToken`].
#[derive(Debug)]
pub struct RendezvousStream {
    token: RendezvousToken,
    stream: TcpStream,
}

impl RendezvousStream {
    /// Read the token from a new connection.
    ///
    /// # Errors
    ///
    /// Returns an error if the token does not arrive within `timeout`.
    pub async fn read(mut stream: TcpStream, timeout: Duration) -> Result<Self> {
        let mut preamble = [0u8; 16];
        tokio::time::timeout(timeout, stream.read_exact(&mut preamble))
            .await
            .map_err(|_| Error::Protocol("direct rendezvous preamble timed out"))??;
        Ok(Self {
            token: RendezvousToken::from_bytes(preamble),
            stream,
        })
    }
}

impl<R: PathRole> DirectPath<Negotiating<R>> {
    const fn negotiating(
        grant: VerifiedDirectGrant,
        rendezvous_token: RendezvousToken,
        role: R,
        gateway_watch: watch::Receiver<GatewayLinkState>,
    ) -> Self {
        Self {
            state: Negotiating {
                grant,
                rendezvous_token,
                role,
                gateway_watch,
            },
            _marker: PhantomData,
        }
    }
}

impl DirectPath<Negotiating<Initiator>> {
    /// Dial all candidate endpoints at once, send the 16-byte
    /// [`RendezvousToken`] preamble to the first that answers, and run the
    /// `pqpn/v1` handshake pinning `grant.remote_peer_id()`.
    ///
    /// # Errors
    ///
    /// Fails closed if the grant is or becomes invalid/revoked/expired, the
    /// gateway link is down, no endpoint connects within `timeout`, or the
    /// handshake fails or stalls.
    pub async fn connect(
        self,
        suite: CipherSuite,
        local_id: &IdentityKeyPair,
        timeout: Duration,
    ) -> Result<DirectPath<Active>> {
        let Negotiating {
            grant,
            rendezvous_token,
            role: Initiator { peer_endpoints },
            gateway_watch,
        } = self.state;
        while_authorized(gateway_watch.clone(), &grant.clone(), async move {
            let mut stream = tokio::time::timeout(timeout, dial_first(&peer_endpoints))
                .await
                .ok()
                .flatten()
                .ok_or(Error::Protocol("no reachable direct peer endpoint"))?;
            let _ = stream.set_nodelay(true);
            stream.write_all(rendezvous_token.as_bytes()).await?;
            handshaking(stream, grant, gateway_watch)
                .complete_initiator_handshake(suite, local_id)
                .await
        })
        .await
    }
}

impl DirectPath<Negotiating<Responder>> {
    /// Accept a direct TCP connection on `listener`, verify the 16-byte
    /// [`RendezvousToken`] preamble before touching ML-KEM/ML-DSA, and run the
    /// `pqpn/v1` responder handshake pinning `grant.remote_peer_id()`.
    ///
    /// # Errors
    ///
    /// Fails closed if the grant is or becomes invalid/revoked/expired, no
    /// connection arrives within `timeout`, the preamble token does not match,
    /// or the peer fails authentication or stalls.
    pub async fn accept(
        self,
        local_id: &IdentityKeyPair,
        local_kem: &KemKeyPair,
        listener: &TcpListener,
        timeout: Duration,
    ) -> Result<DirectPath<Active>> {
        let grant = self.state.grant.clone();
        while_authorized(self.state.gateway_watch.clone(), &grant, async move {
            let (stream, _) = tokio::time::timeout(timeout, listener.accept())
                .await
                .map_err(|_| Error::Protocol("direct accept timed out"))??;
            let stream = RendezvousStream::read(stream, timeout).await?;
            self.accept_stream(local_id, local_kem, stream).await
        })
        .await
    }

    /// Complete a responder handshake over a connection from a shared listener.
    ///
    /// # Errors
    ///
    /// Fails closed if the token on the connection is not the offered one, the
    /// grant is not or no longer valid, or mutual authentication fails or stalls.
    pub async fn accept_stream(
        self,
        local_id: &IdentityKeyPair,
        local_kem: &KemKeyPair,
        RendezvousStream { token, stream }: RendezvousStream,
    ) -> Result<DirectPath<Active>> {
        let Negotiating {
            grant,
            rendezvous_token,
            role: Responder,
            gateway_watch,
        } = self.state;
        if token != rendezvous_token {
            return Err(Error::Protocol("invalid direct rendezvous token"));
        }
        let _ = stream.set_nodelay(true);
        while_authorized(
            gateway_watch.clone(),
            &grant.clone(),
            handshaking(stream, grant, gateway_watch)
                .complete_responder_handshake(local_id, local_kem),
        )
        .await
    }
}

/// Deadline for the whole `pqpn/v1` handshake on a connected stream.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

const fn handshaking(
    stream: TcpStream,
    grant: VerifiedDirectGrant,
    gateway_watch: watch::Receiver<GatewayLinkState>,
) -> DirectPath<Handshaking> {
    DirectPath {
        state: Handshaking {
            stream,
            grant,
            gateway_watch,
        },
        _marker: PhantomData,
    }
}

/// Completes once `grant` must not be used any more, with the reason.
/// Cancel-safe.
async fn until_invalid(
    gateway_watch: &mut watch::Receiver<GatewayLinkState>,
    grant: &VerifiedDirectGrant,
) -> DirectCloseReason {
    loop {
        let valid = gateway_watch
            .borrow_and_update()
            .check_grant(grant, Instant::now());
        if let Err(reason) = valid {
            return reason;
        }
        tokio::select! {
            res = gateway_watch.changed() => {
                if res.is_err() {
                    return DirectCloseReason::GatewayLost;
                }
            }
            () = tokio::time::sleep_until(tokio::time::Instant::from_std(grant.expires_at())) => {}
        }
    }
}

/// Run `work`, but give up as soon as `grant` must not be used any more.
async fn while_authorized<T>(
    mut gateway_watch: watch::Receiver<GatewayLinkState>,
    grant: &VerifiedDirectGrant,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    tokio::select! {
        biased;
        _ = until_invalid(&mut gateway_watch, grant) => Err(Error::Closed),
        res = work => res,
    }
}

/// Connect to the first of `endpoints` that answers, trying all at once: the
/// responder does not wait long enough to try them in turn.
async fn dial_first(endpoints: &[SocketAddr]) -> Option<TcpStream> {
    let mut dials = JoinSet::new();
    for &ep in endpoints {
        dials.spawn(async move { (ep, TcpStream::connect(ep).await) });
    }
    while let Some(dialed) = dials.join_next().await {
        match dialed {
            Ok((_, Ok(stream))) => return Some(stream),
            Ok((ep, Err(err))) => {
                tracing::debug!(endpoint = %ep, error = %err, "direct peer connect failed");
            }
            Err(err) => tracing::debug!(error = %err, "direct peer dial task failed"),
        }
    }
    None
}

async fn within_handshake_timeout<T>(work: impl Future<Output = Result<T>>) -> Result<T> {
    // Boxed: the handshake state is large, and every caller would contain it.
    tokio::time::timeout(HANDSHAKE_TIMEOUT, Box::pin(work))
        .await
        .map_err(|_| Error::Protocol("direct handshake timed out"))?
}

impl DirectPath<Handshaking> {
    fn activate(self, session: DirectSession) -> DirectPath<Active> {
        let (read_half, write_half) = self.state.stream.into_split();
        DirectPath {
            state: Active {
                reader: FrameReader {
                    half: read_half,
                    buf: BytesMut::new(),
                },
                writer: FrameWriter {
                    half: write_half,
                    pending: BytesMut::new(),
                    progress: Instant::now(),
                },
                session,
                grant: self.state.grant,
                outbound_replies: Replies::default(),
                inbound_replies: Replies::default(),
                gateway_watch: self.state.gateway_watch,
                counters: DirectCounters::default(),
            },
            _marker: PhantomData,
        }
    }

    async fn complete_initiator_handshake(
        mut self,
        suite: CipherSuite,
        local_id: &IdentityKeyPair,
    ) -> Result<DirectPath<Active>> {
        let remote_peer = self.state.grant.remote_peer_id();
        let stream = &mut self.state.stream;
        let session = within_handshake_timeout(async move {
            let (hello_sent, client_hello) =
                Session::new_client().start_handshake(suite, local_id, remote_peer)?;
            write_len_prefixed(stream, &client_hello.to_bytes()?).await?;

            let sh_bytes = read_len_prefixed(stream).await?.ok_or(Error::Closed)?;
            let server_hello = ServerHello::from_bytes(&sh_bytes)?;
            let (est, client_finish) = hello_sent.handle_server_hello(local_id, &server_hello)?;
            write_len_prefixed(stream, &client_finish.to_bytes()?).await?;
            Ok(est)
        })
        .await?;
        Ok(self.activate(DirectSession::Client(session)))
    }

    async fn complete_responder_handshake(
        mut self,
        local_id: &IdentityKeyPair,
        local_kem: &KemKeyPair,
    ) -> Result<DirectPath<Active>> {
        let expected_remote = self.state.grant.remote_peer_id();
        let stream = &mut self.state.stream;
        let session = within_handshake_timeout(async move {
            let hello_bytes = read_len_prefixed(stream).await?.ok_or(Error::Closed)?;
            let client_hello = ClientHello::from_bytes(&hello_bytes)?;
            let suite = client_hello.suite;
            let (awaiting, server_hello) = Session::new_server().accept_client_hello(
                local_id,
                local_kem,
                &|pid| pid == expected_remote,
                &client_hello,
            )?;
            write_len_prefixed(stream, &server_hello.to_bytes()?).await?;

            let finish_bytes = read_len_prefixed(stream).await?.ok_or(Error::Closed)?;
            let client_finish = ClientFinish::from_bytes(&finish_bytes, suite)?;
            Ok(awaiting.handle_client_finish(local_kem, &client_finish)?)
        })
        .await?;
        Ok(self.activate(DirectSession::Server(session)))
    }
}

impl DirectPath<Active> {
    /// Active verified grant governing this direct path.
    #[must_use]
    pub const fn grant(&self) -> &VerifiedDirectGrant {
        &self.state.grant
    }

    /// Current advisory counters.
    #[must_use]
    pub const fn counters(&self) -> DirectCounters {
        self.state.counters
    }

    /// Check gateway liveness, revocation state, and monotonic grant expiry.
    ///
    /// # Errors
    ///
    /// Returns the [`DirectCloseReason`] requiring immediate teardown.
    pub fn check_liveness(&self, now: Instant) -> std::result::Result<(), DirectCloseReason> {
        self.state
            .gateway_watch
            .borrow()
            .check_grant(&self.state.grant, now)
    }

    /// Refresh the active grant in place after a successful renewal, clearing
    /// stateful reply tables if either directional policy narrowed or changed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] if the replacement grant does not match the
    /// established counterparty peer.
    pub fn update_grant(&mut self, new_grant: VerifiedDirectGrant) -> Result<()> {
        if new_grant.remote_peer_id() != self.state.grant.remote_peer_id()
            || new_grant.local_peer_id() != self.state.grant.local_peer_id()
        {
            return Err(Error::Protocol("renewal grant peer mismatch"));
        }
        if new_grant.outbound_policy() != self.state.grant.outbound_policy()
            || new_grant.inbound_policy() != self.state.grant.inbound_policy()
        {
            self.state.outbound_replies.clear();
            self.state.inbound_replies.clear();
        }
        self.state.grant = new_grant;
        Ok(())
    }

    /// Validate and transmit one L3 IP packet over the direct `pqpn/v1` session.
    ///
    /// Enforces gateway liveness, grant expiry/revocation, local source
    /// ownership, remote destination ownership, and `outbound_policy` (or an
    /// active `outbound_replies` entry). Records flows for asymmetric replies.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] if the path is or becomes revoked/expired/
    /// unhealthy or the peer takes no data, [`Error::Protocol`] if the packet
    /// violates policy or exceeds frame limits (the path stays usable), or
    /// [`Error::Io`] on socket failure.
    pub async fn send_packet(&mut self, packet: &[u8]) -> Result<()> {
        if let Admission::Denied(why) = self.queue_packet(packet, Instant::now())? {
            return Err(Error::Protocol(why));
        }
        let watch = self.state.gateway_watch.clone();
        let flush = tokio::time::timeout(WRITE_STALL_TIMEOUT, self.state.writer.flush());
        while_authorized(watch, &self.state.grant, async {
            flush.await.map_err(|_| Error::Closed)?
        })
        .await
    }

    /// Whether [`queue_packet`](Self::queue_packet) should be given more.
    fn can_queue(&self) -> bool {
        self.state.writer.pending.len() < WRITE_HIGH_WATER
    }

    /// Validate `packet` and queue it for [`next_event`](Self::next_event) to
    /// write. An error means that the path must be closed.
    fn queue_packet(&mut self, packet: &[u8], now: Instant) -> Result<Admission> {
        if self.check_liveness(now).is_err() {
            return Err(Error::Closed);
        }
        if let Err(why) = self.admit_outbound(packet, now) {
            return Ok(Admission::Denied(why));
        }
        let wire = self.state.session.seal_frame(&PlainFrame {
            kind: FrameKind::IpPacket,
            stream_id: 0,
            payload: packet.to_vec(),
        })?;
        self.state.writer.push(&wire)?;
        let counters = &mut self.state.counters;
        counters.tx_bytes = counters.tx_bytes.saturating_add(packet.len() as u64);
        counters.tx_packets = counters.tx_packets.saturating_add(1);
        Ok(Admission::Queued)
    }

    /// Check an outbound packet against the grant and remember its flow.
    fn admit_outbound(
        &mut self,
        packet: &[u8],
        now: Instant,
    ) -> std::result::Result<(), &'static str> {
        if packet.len() > MAX_FRAME_PAYLOAD {
            return Err("direct L3 packet exceeds max frame payload");
        }
        let parsed = Packet::parse(packet).ok_or("malformed L3 packet")?;
        let Active {
            grant,
            outbound_replies,
            inbound_replies,
            ..
        } = &mut self.state;
        if !grant.owns_local_addr(parsed.src) || !grant.owns_remote_addr(parsed.dst) {
            return Err("direct outbound packet outside grant addresses");
        }
        let outbound = grant.outbound_policy();
        let allowed = outbound.check(parsed.dst, parsed.traffic())
            || (!outbound.is_explicitly_denied(parsed.dst, parsed.traffic())
                && parsed
                    .answers()
                    .is_some_and(|flow| outbound_replies.allows(flow, now)));
        if !allowed {
            return Err("direct outbound packet denied by grant");
        }
        // If the remote's inbound_policy would not let it initiate back to us,
        // remember this outbound flow so its reply will be accepted on receive.
        if let Some(flow) = parsed.received()
            && !grant
                .inbound_policy()
                .check(parsed.src, parsed.answer_traffic())
        {
            inbound_replies.note(flow, now);
        }
        Ok(())
    }

    /// Receive and enforce policy on the next L3 IP packet from the direct
    /// peer, waking immediately if the primary gateway tunnel drops or pushes a
    /// revocation. Also writes data that is still pending. Cancel-safe.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] or [`Error::Proto`] on transport/crypto errors.
    pub async fn recv_packet(&mut self) -> Result<DirectRecvOutcome> {
        loop {
            if let PathEvent::Received(outcome) = self.next_event().await? {
                return Ok(outcome);
            }
        }
    }

    /// Write pending data and receive, whichever is possible, while watching the
    /// grant. Neither direction waits for the other, so two peers that both send
    /// cannot block each other, and a peer that does not read cannot keep the
    /// path open. Cancel-safe.
    async fn next_event(&mut self) -> Result<PathEvent> {
        loop {
            if let Err(reason) = self.check_liveness(Instant::now()) {
                return Ok(PathEvent::Received(DirectRecvOutcome::MustClose(reason)));
            }
            let Active {
                reader,
                writer,
                gateway_watch,
                grant,
                ..
            } = &mut self.state;
            let sending = !writer.pending.is_empty();
            let stalled_at = tokio::time::Instant::from_std(writer.progress + WRITE_STALL_TIMEOUT);
            // Not `biased`: constant sending must not starve receiving.
            let raw = tokio::select! {
                reason = until_invalid(gateway_watch, grant) => {
                    return Ok(PathEvent::Received(DirectRecvOutcome::MustClose(reason)));
                }
                () = tokio::time::sleep_until(stalled_at), if sending => {
                    return Ok(PathEvent::Received(DirectRecvOutcome::MustClose(
                        DirectCloseReason::TransportError,
                    )));
                }
                res = writer.flush(), if sending => {
                    res?;
                    return Ok(PathEvent::Flushed);
                }
                msg = reader.next() => match msg? {
                    Some(raw) => raw,
                    None => return Ok(PathEvent::Received(DirectRecvOutcome::Eof)),
                },
            };
            if let Err(reason) = self.check_liveness(Instant::now()) {
                return Ok(PathEvent::Received(DirectRecvOutcome::MustClose(reason)));
            }

            let frame = self.state.session.open_wire(&raw)?;
            let outcome = match frame.kind {
                FrameKind::Close => DirectRecvOutcome::Eof,
                FrameKind::RekeyInit => {
                    // Answers must not pile up for a peer that does not read them.
                    if self.state.writer.pending.len() > 2 * WRITE_HIGH_WATER {
                        return Err(Error::Protocol("direct peer does not read rekey answers"));
                    }
                    let ack = self.state.session.respond_rekey(&frame.payload)?;
                    self.state.writer.push(&ack)?;
                    continue;
                }
                FrameKind::IpPacket => self.admit_inbound(frame.payload, Instant::now()),
                _ => DirectRecvOutcome::PolicyDropped,
            };
            return Ok(PathEvent::Received(outcome));
        }
    }

    /// Check an inbound packet against the grant and remember its flow.
    fn admit_inbound(&mut self, packet: Vec<u8>, now: Instant) -> DirectRecvOutcome {
        let Active {
            grant,
            outbound_replies,
            inbound_replies,
            counters,
            ..
        } = &mut self.state;
        let Some(parsed) = Packet::parse(&packet) else {
            counters.policy_drops = counters.policy_drops.saturating_add(1);
            return DirectRecvOutcome::PolicyDropped;
        };

        // 1. Source anti-spoofing and 2. Destination ownership (no transit).
        let owned = grant.owns_remote_addr(parsed.src) && grant.owns_local_addr(parsed.dst);
        // 3. Directional policy or stateful reply to a flow we opened.
        let inbound = grant.inbound_policy();
        let allowed = owned
            && (inbound.check(parsed.dst, parsed.traffic())
                || (!inbound.is_explicitly_denied(parsed.dst, parsed.traffic())
                    && parsed
                        .answers()
                        .is_some_and(|flow| inbound_replies.allows(flow, now))));
        if !allowed {
            counters.policy_drops = counters.policy_drops.saturating_add(1);
            return DirectRecvOutcome::PolicyDropped;
        }

        // 4. Record asymmetric reply permission for our local stack to answer.
        if let Some(flow) = parsed.received()
            && !grant
                .outbound_policy()
                .check(parsed.src, parsed.answer_traffic())
        {
            outbound_replies.note(flow, now);
        }

        counters.rx_bytes = counters.rx_bytes.saturating_add(packet.len() as u64);
        counters.rx_packets = counters.rx_packets.saturating_add(1);
        DirectRecvOutcome::Packet(packet)
    }

    /// Consume the active direct path, clear stateful reply tables, transition
    /// to [`DirectPath<Closed>`], and return the [`DirectControl::Closed`]
    /// notification to report back to the gateway.
    #[must_use]
    pub fn close(mut self, reason: DirectCloseReason) -> (DirectPath<Closed>, DirectControl) {
        self.state.outbound_replies.clear();
        self.state.inbound_replies.clear();
        let grant_id = self.state.grant.grant_id();
        let counters = self.state.counters;
        let notice = DirectControl::Closed {
            grant_id,
            reason,
            counters,
        };
        let closed = DirectPath {
            state: Closed {
                grant_id,
                reason,
                counters,
            },
            _marker: PhantomData,
        };
        (closed, notice)
    }
}

impl DirectPath<Closed> {
    /// Identifier of the closed grant.
    #[must_use]
    pub const fn grant_id(&self) -> GrantId {
        self.state.grant_id
    }

    /// Why this direct path was closed.
    #[must_use]
    pub const fn reason(&self) -> DirectCloseReason {
        self.state.reason
    }

    /// Final advisory counters collected before close.
    #[must_use]
    pub const fn counters(&self) -> DirectCounters {
        self.state.counters
    }
}

// ── Client-side 5-tuple flow pinning (no mid-stream reordering) ─────────────

/// Maximum pinned flows per generation in [`DirectFlowTable`].
const FLOW_PIN_GENERATION: usize = 2048;
/// Idle timeout for pinned flows.
const FLOW_PIN_IDLE: Duration = Duration::from_secs(180);

/// Path selected for an outbound L3 packet by [`DirectFlowTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowPath {
    /// Route over the primary gateway tunnel.
    Gateway,
    /// Route over the active direct path identified by this grant.
    Direct(GrantId),
}

/// Bounded 5-tuple flow pinning table for client L3 multiplexing.
///
/// Existing flows stay pinned to the path they started on (avoiding mid-stream
/// TCP reordering and asymmetric `Replies` desynchronization when a direct path
/// activates). New flows pick an active direct path when available, and any
/// flow whose direct grant is invalidated falls back to [`FlowPath::Gateway`].
#[derive(Debug, Default)]
pub struct DirectFlowTable {
    current: HashMap<u64, (FlowPath, Instant)>,
    previous: HashMap<u64, (FlowPath, Instant)>,
}

impl DirectFlowTable {
    /// Decide whether `packet` should use the gateway or an active direct path,
    /// pinning new 5-tuples and preserving existing pins.
    #[must_use]
    pub fn decide(
        &mut self,
        packet: &[u8],
        active_direct_grant: Option<GrantId>,
        now: Instant,
    ) -> FlowPath {
        let key = u64::from(pqpn_proto::flow_hash(packet));
        if let Some((path, last)) = self.current.get_mut(&key)
            && now.saturating_duration_since(*last) <= FLOW_PIN_IDLE
        {
            *last = now;
            return match *path {
                FlowPath::Direct(gid) if active_direct_grant == Some(gid) => FlowPath::Direct(gid),
                FlowPath::Direct(_) => {
                    *path = FlowPath::Gateway;
                    FlowPath::Gateway
                }
                FlowPath::Gateway => FlowPath::Gateway,
            };
        }
        if let Some((path, last)) = self.previous.remove(&key)
            && now.saturating_duration_since(last) <= FLOW_PIN_IDLE
        {
            let resolved = match path {
                FlowPath::Direct(gid) if active_direct_grant == Some(gid) => FlowPath::Direct(gid),
                _ => FlowPath::Gateway,
            };
            self.insert(key, resolved, now);
            return resolved;
        }
        let chosen = active_direct_grant.map_or(FlowPath::Gateway, FlowPath::Direct);
        self.insert(key, chosen, now);
        chosen
    }

    /// Keep the flow of `packet` on the gateway from now on.
    pub fn pin_to_gateway(&mut self, packet: &[u8], now: Instant) {
        let key = u64::from(pqpn_proto::flow_hash(packet));
        self.insert(key, FlowPath::Gateway, now);
    }

    /// Unpin all flows associated with `grant_id` so subsequent packets fall
    /// back to the gateway immediately.
    pub fn invalidate_grant(&mut self, grant_id: GrantId) {
        self.current
            .retain(|_, (path, _)| *path != FlowPath::Direct(grant_id));
        self.previous
            .retain(|_, (path, _)| *path != FlowPath::Direct(grant_id));
    }

    fn insert(&mut self, key: u64, path: FlowPath, now: Instant) {
        if self.current.len() >= FLOW_PIN_GENERATION && !self.current.contains_key(&key) {
            self.previous = std::mem::take(&mut self.current);
        }
        self.current.insert(key, (path, now));
    }
}

// ── Client-side DirectOverlay (lifecycle, proactive renewal, flow pinning) ──

/// Configuration for [`DirectOverlay`].
#[derive(Debug, Clone)]
pub struct DirectOverlayConfig {
    /// Opt-in underlay scope advertised in `DirectControl::Caps`.
    pub scope: DirectScope,
    /// Local TCP listen address for responder handshakes (port `0` = ephemeral).
    pub listen_addr: SocketAddr,
    /// Candidate underlay IPs to advertise, paired with the bound listener port
    /// (defaults to the bound listener address if empty).
    pub advertised_ips: Vec<IpAddr>,
    /// Timeout for Tier 1 TCP connect / accept and handshake.
    pub connect_timeout: Duration,
}

struct ActiveDirectHandle {
    remote_addrs: Vec<pqpn_proto::IpNet>,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    grant_update_tx: mpsc::Sender<VerifiedDirectGrant>,
}

#[derive(Default)]
struct OverlayState {
    routes: RoutingTable<GrantId>,
    active: HashMap<GrantId, ActiveDirectHandle>,
    flows: DirectFlowTable,
}

/// Maximum concurrent pre-handshake TCP preamble readers accepted on the
/// direct listener (prevents connection-flood task exhaustion).
const MAX_PREAMBLE_READERS: usize = 32;
/// Maximum pending responder offers awaiting a peer's `RendezvousToken`.
const MAX_PENDING_RESPONDERS: usize = 64;
/// How much later than the responder the initiator may get its offer.
const OFFER_SKEW: Duration = Duration::from_secs(2);
/// When to try again after a `Renew` found the gateway tunnel's queue full.
const RENEW_RETRY: Duration = Duration::from_secs(1);
/// Most packets the worker takes from its queue before it looks at the path.
const OUTBOUND_BURST: usize = 64;

/// Pending responder handshakes indexed by one-time [`RendezvousToken`],
/// preventing concurrent responder offers from racing on `TcpListener::accept`.
type PendingResponderMap = Mutex<HashMap<RendezvousToken, oneshot::Sender<RendezvousStream>>>;

/// Client-side coordinator managing active [`DirectPath<Active>`] sessions,
/// proactive 70%-TTL renewal, 5-tuple flow pinning ([`DirectFlowTable`]), and
/// seamless gateway fallback.
pub struct DirectOverlay {
    local_addr: SocketAddr,
    state: Arc<Mutex<OverlayState>>,
    /// The path workers end when this is dropped.
    _shutdown: watch::Sender<()>,
    coordinator: tokio::task::JoinHandle<()>,
    acceptor: tokio::task::JoinHandle<()>,
}

impl Drop for DirectOverlay {
    fn drop(&mut self) {
        self.coordinator.abort();
        self.acceptor.abort();
    }
}

impl DirectOverlay {
    /// Bind the direct TCP listener once, advertise [`DirectControl::Caps`]
    /// over `mux`, and spawn the central rendezvous acceptor and background
    /// direct-path coordinator.
    ///
    /// Verified inbound L3 packets from any active direct path are forwarded to
    /// `inbound_tx` (bounded).
    ///
    /// # Errors
    ///
    /// Returns an error if binding the TCP listener fails, `direct_control_rx`
    /// was already taken from `mux`, or sending `DirectControl::Caps` fails.
    pub async fn start(
        suite: CipherSuite,
        local_id: impl Into<Arc<IdentityKeyPair>>,
        local_kem: impl Into<Arc<KemKeyPair>>,
        gateway_pk: IdentityPublicKey,
        mux: TunnelMux,
        config: DirectOverlayConfig,
        inbound_tx: mpsc::Sender<Vec<u8>>,
    ) -> Result<Self> {
        let local_id = local_id.into();
        let local_kem = local_kem.into();
        let listener = TcpListener::bind(config.listen_addr).await?;
        let local_addr = listener.local_addr()?;
        let endpoints = advertised_endpoints(local_addr, config.advertised_ips);
        let mut control_rx = mux
            .take_direct_control_rx()
            .await
            .ok_or(Error::Protocol("direct control receiver already taken"))?;

        mux.send_direct_control(&DirectControl::Caps {
            scope: config.scope,
            transports: vec![DirectTransport::TcpDirect],
            endpoints,
        })
        .await?;

        let state = Arc::new(Mutex::new(OverlayState::default()));
        let pending_responders: Arc<PendingResponderMap> = Arc::default();
        let (shutdown_tx, shutdown_rx) = watch::channel(());
        let connect_timeout = config.connect_timeout;

        let acceptor =
            spawn_rendezvous_acceptor(listener, Arc::clone(&pending_responders), connect_timeout);

        let coord_state = Arc::clone(&state);
        let coordinator = tokio::spawn(async move {
            let verify = |grant: &DirectPathGrant| {
                VerifiedDirectGrant::verify(grant, &gateway_pk, local_id.peer_id(), Instant::now())
                    .inspect_err(|err| {
                        tracing::warn!(error = %err, "rejected DirectPathGrant from gateway");
                    })
            };
            while let Some(ctrl) = control_rx.recv().await {
                let (grant, rendezvous_token, role) = match ctrl {
                    DirectControl::Offer {
                        grant,
                        rendezvous_token,
                        role,
                    } => (grant, rendezvous_token, role),
                    DirectControl::Renewed { grant } => {
                        if let Ok(grant) = verify(&grant) {
                            renew_active_path(&coord_state, grant);
                        }
                        continue;
                    }
                    _ => continue,
                };
                let Ok(verified) = verify(&grant) else {
                    continue;
                };
                let grant_id = verified.grant_id();
                let link = mux.gateway_link_watch();
                let path = match OfferedPath::new(verified, rendezvous_token, role, link) {
                    OfferedPath::Initiator(path) => PendingPath::Initiator(path),
                    OfferedPath::Responder(path) => {
                        let Some(stream_rx) =
                            register_pending_responder(&pending_responders, rendezvous_token)
                        else {
                            let _ = mux.try_send_direct_control(&never_active(grant_id));
                            continue;
                        };
                        PendingPath::Responder { path, stream_rx }
                    }
                };
                spawn_direct_path_worker(DirectWorkerParams {
                    suite,
                    local_id: Arc::clone(&local_id),
                    local_kem: Arc::clone(&local_kem),
                    pending_responders: Arc::clone(&pending_responders),
                    mux: mux.clone(),
                    state: Arc::clone(&coord_state),
                    inbound_tx: inbound_tx.clone(),
                    shutdown_rx: shutdown_rx.clone(),
                    connect_timeout,
                    grant_id,
                    path,
                });
            }
        });

        Ok(Self {
            local_addr,
            state,
            _shutdown: shutdown_tx,
            coordinator,
            acceptor,
        })
    }

    /// Local TCP listen address bound by this overlay.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Number of currently active direct peer paths.
    #[must_use]
    pub fn active_path_count(&self) -> usize {
        self.state.lock().map_or(0, |g| g.active.len())
    }

    /// Keep the flow of `packet`, which was sent over the gateway, there.
    pub(crate) fn pin_to_gateway(&self, packet: &[u8]) {
        if let Ok(mut guard) = self.state.lock() {
            guard.flows.pin_to_gateway(packet, Instant::now());
        }
    }

    /// Decide whether `packet` should be sent over an active direct path
    /// (returning its bounded outbound sender) or over the primary gateway
    /// tunnel (`None`), applying 5-tuple flow pinning.
    ///
    /// Fails closed to `None` (gateway fallback) if the overlay lock is
    /// poisoned or the packet cannot be parsed.
    #[must_use]
    pub fn route_outbound(&self, packet: &[u8]) -> Option<mpsc::Sender<Vec<u8>>> {
        let meta = inspect_ip_packet(packet).ok()?;
        let mut guard = self.state.lock().ok()?;
        let active_grant = guard.routes.lookup(meta.dst).map(|(_, &gid)| gid);
        match guard.flows.decide(packet, active_grant, Instant::now()) {
            FlowPath::Direct(gid) => guard.active.get(&gid).map(|h| h.outbound_tx.clone()),
            FlowPath::Gateway => None,
        }
    }
}

/// The endpoints to advertise for a listener at `local`. One bound to an IPv4
/// address cannot be reached over IPv6.
fn advertised_endpoints(local: SocketAddr, ips: Vec<IpAddr>) -> Vec<SocketAddr> {
    if ips.is_empty() {
        return vec![local];
    }
    ips.into_iter()
        .filter(|ip| local.is_ipv6() || ip.is_ipv4())
        .map(|ip| SocketAddr::new(ip, local.port()))
        .collect()
}

/// Tells the gateway that the path for `grant_id` was not established, so that
/// it can offer another.
fn never_active(grant_id: GrantId) -> DirectControl {
    DirectControl::Closed {
        grant_id,
        reason: DirectCloseReason::TransportError,
        counters: DirectCounters::default(),
    }
}

/// A path that a worker is to establish.
enum PendingPath {
    Initiator(DirectPath<Negotiating<Initiator>>),
    Responder {
        path: DirectPath<Negotiating<Responder>>,
        stream_rx: oneshot::Receiver<RendezvousStream>,
    },
}

/// Wait for a connection with `token`. `None` if too many are awaited already.
fn register_pending_responder(
    pending: &PendingResponderMap,
    token: RendezvousToken,
) -> Option<oneshot::Receiver<RendezvousStream>> {
    let mut guard = pending.lock().ok()?;
    if guard.len() >= MAX_PENDING_RESPONDERS {
        return None;
    }
    let (tx, rx) = oneshot::channel();
    guard.insert(token, tx);
    Some(rx)
}

/// Pass a renewed grant to the worker of its path, if that is still active.
fn renew_active_path(state: &Mutex<OverlayState>, grant: VerifiedDirectGrant) {
    if let Ok(guard) = state.lock()
        && let Some(handle) = guard.active.get(&grant.grant_id())
    {
        let _ = handle.grant_update_tx.try_send(grant);
    }
}

/// Route new flows to the path. `false` if the overlay lock is poisoned.
fn register_direct_handle(
    state: &Mutex<OverlayState>,
    grant_id: GrantId,
    handle: ActiveDirectHandle,
) -> bool {
    let Ok(mut guard) = state.lock() else {
        return false;
    };
    for &net in &handle.remote_addrs {
        guard.routes.insert(net, grant_id);
    }
    guard.active.insert(grant_id, handle);
    true
}

fn unregister_direct_handle(state: &Mutex<OverlayState>, grant_id: GrantId) {
    if let Ok(mut guard) = state.lock() {
        if let Some(handle) = guard.active.remove(&grant_id) {
            for net in handle.remote_addrs {
                if guard.routes.get(net) == Some(&grant_id) {
                    guard.routes.remove(net);
                }
            }
        }
        guard.flows.invalidate_grant(grant_id);
    }
}

fn spawn_rendezvous_acceptor(
    listener: TcpListener,
    pending: Arc<PendingResponderMap>,
    read_timeout: Duration,
) -> tokio::task::JoinHandle<()> {
    let permits = Arc::new(Semaphore::new(MAX_PREAMBLE_READERS));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let pending = Arc::clone(&pending);
            tokio::spawn(async move {
                let _permit = permit;
                if let Ok(stream) = RendezvousStream::read(stream, read_timeout).await {
                    let waiter = pending
                        .lock()
                        .ok()
                        .and_then(|mut g| g.remove(&stream.token));
                    if let Some(tx) = waiter {
                        let _ = tx.send(stream);
                    }
                }
            });
        }
    })
}

struct DirectWorkerParams {
    suite: CipherSuite,
    local_id: Arc<IdentityKeyPair>,
    local_kem: Arc<KemKeyPair>,
    pending_responders: Arc<PendingResponderMap>,
    mux: TunnelMux,
    state: Arc<Mutex<OverlayState>>,
    inbound_tx: mpsc::Sender<Vec<u8>>,
    shutdown_rx: watch::Receiver<()>,
    connect_timeout: Duration,
    grant_id: GrantId,
    path: PendingPath,
}

fn spawn_direct_path_worker(params: DirectWorkerParams) {
    tokio::spawn(async move {
        let grant_id = params.grant_id;
        let mux = params.mux.clone();
        let notice = run_direct_path(params)
            .await
            .unwrap_or_else(|| never_active(grant_id));
        let _ = mux.send_direct_control(&notice).await;
    });
}

/// Establish the path and serve it until it must close. Returns the notice for
/// the gateway, or `None` if the path never became active.
async fn run_direct_path(params: DirectWorkerParams) -> Option<DirectControl> {
    let DirectWorkerParams {
        suite,
        local_id,
        local_kem,
        pending_responders,
        mux,
        state,
        inbound_tx,
        mut shutdown_rx,
        connect_timeout,
        grant_id,
        path,
    } = params;
    let establish = async {
        match path {
            PendingPath::Initiator(path) => path.connect(suite, &local_id, connect_timeout).await,
            PendingPath::Responder { path, stream_rx } => {
                let wait = connect_timeout + OFFER_SKEW;
                let Ok(Ok(stream)) = tokio::time::timeout(wait, stream_rx).await else {
                    if let Ok(mut guard) = pending_responders.lock() {
                        guard.remove(&path.state.rendezvous_token);
                    }
                    return Err(Error::Protocol("direct peer did not connect"));
                };
                path.accept_stream(&local_id, &local_kem, stream).await
            }
        }
    };
    let established = tokio::select! {
        biased;
        _ = shutdown_rx.changed() => return None,
        res = establish => res,
    };
    let mut path = match established {
        Ok(path) => path,
        Err(err) => {
            tracing::debug!(error = %err, "direct path not established; staying on the gateway");
            return None;
        }
    };

    let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(256);
    let (grant_update_tx, mut grant_update_rx) = mpsc::channel::<VerifiedDirectGrant>(8);
    let handle = ActiveDirectHandle {
        remote_addrs: path.grant().remote_addrs().to_vec(),
        outbound_tx,
        grant_update_tx,
    };
    if !register_direct_handle(&state, grant_id, handle) {
        return None;
    }

    let mut renew_at = renewal_deadline(path.grant());
    // Nothing here waits for the peer or the gateway except `next_event`, so
    // that revocation and expiry always take effect at once.
    let close_reason = loop {
        let can_queue = path.can_queue();
        tokio::select! {
            _ = shutdown_rx.changed() => break DirectCloseReason::Normal,
            Some(new_grant) = grant_update_rx.recv() => {
                if path.update_grant(new_grant).is_ok() {
                    renew_at = renewal_deadline(path.grant());
                }
            }
            () = tokio::time::sleep_until(tokio::time::Instant::from_std(renew_at)) => {
                let sent = mux.try_send_direct_control(&DirectControl::Renew {
                    grant_id,
                    counters: path.counters(),
                });
                renew_at = if sent.is_ok() {
                    // Wait for the answer until the grant expires.
                    path.grant().expires_at()
                } else {
                    Instant::now() + RENEW_RETRY
                };
            }
            event = path.next_event() => match event {
                Ok(PathEvent::Received(DirectRecvOutcome::Packet(pkt))) => {
                    let _ = inbound_tx.try_send(pkt);
                }
                Ok(PathEvent::Flushed | PathEvent::Received(DirectRecvOutcome::PolicyDropped)) => {}
                Ok(PathEvent::Received(DirectRecvOutcome::MustClose(reason))) => break reason,
                Ok(PathEvent::Received(DirectRecvOutcome::Eof)) => break DirectCloseReason::Normal,
                Err(err) => {
                    tracing::debug!(%grant_id, error = %err, "direct path failed");
                    break DirectCloseReason::TransportError;
                }
            },
            Some(pkt) = outbound_rx.recv(), if can_queue => {
                if queue_burst(&mut path, pkt, &mut outbound_rx, &state, &mux).is_err() {
                    break path
                        .check_liveness(Instant::now())
                        .err()
                        .unwrap_or(DirectCloseReason::TransportError);
                }
            }
        }
    };

    unregister_direct_handle(&state, grant_id);
    let (_closed, notice) = path.close(close_reason);
    Some(notice)
}

/// Queue `first` and what else waits in `outbound_rx`. Packets that the grant
/// does not allow go to the gateway, which decides about them and logs denials.
fn queue_burst(
    path: &mut DirectPath<Active>,
    first: Vec<u8>,
    outbound_rx: &mut mpsc::Receiver<Vec<u8>>,
    state: &Mutex<OverlayState>,
    mux: &TunnelMux,
) -> Result<()> {
    let mut next = Some(first);
    let mut left = OUTBOUND_BURST;
    while let Some(pkt) = next {
        if let Admission::Denied(why) = path.queue_packet(&pkt, Instant::now())? {
            tracing::debug!(why, "packet goes to the gateway instead of the direct path");
            if let Ok(mut guard) = state.lock() {
                guard.flows.pin_to_gateway(&pkt, Instant::now());
            }
            mux.try_send_ip_packet(pkt);
        }
        left -= 1;
        next = if left > 0 && path.can_queue() {
            outbound_rx.try_recv().ok()
        } else {
            None
        };
    }
    Ok(())
}

fn renewal_deadline(grant: &VerifiedDirectGrant) -> Instant {
    let ttl = grant.ttl().as_duration();
    let ahead = ttl.mul_f64(0.3);
    grant
        .expires_at()
        .checked_sub(ahead)
        .unwrap_or_else(Instant::now)
}

// ── Length-prefixed TCP wire helpers ────────────────────────────────────────

/// The length prefix of `payload`.
fn message_len(payload: &[u8]) -> Result<[u8; 4]> {
    u32::try_from(payload.len())
        .ok()
        .filter(|_| payload.len() <= MAX_H2_MESSAGE_LEN)
        .map(u32::to_be_bytes)
        .ok_or(Error::Protocol("direct message exceeds max length"))
}

async fn write_len_prefixed(stream: &mut TcpStream, payload: &[u8]) -> Result<()> {
    stream.write_all(&message_len(payload)?).await?;
    stream.write_all(payload).await?;
    Ok(())
}

async fn read_len_prefixed(stream: &mut TcpStream) -> Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match stream.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(Error::Io(e)),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_H2_MESSAGE_LEN {
        return Err(Error::Protocol("direct message exceeds max length"));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(Some(buf))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    use pqpn_proto::{AclRule, DestinationAcl, IpNet, RouteAction, Traffic};
    use tokio::sync::mpsc;

    use super::*;
    use crate::access::{AccessGroup, AccessRules, Grant, Identity};
    use crate::router::PeerPolicy;

    fn make_tcp_v4(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
        syn_only: bool,
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[32] = 0x50; // data offset = 5
        pkt[33] = if syn_only { 0x02 } else { 0x12 }; // SYN vs SYN+ACK
        pkt
    }

    async fn setup_asymmetric_router() -> (
        L3Router,
        SessionId,
        SessionId,
        IdentityKeyPair,
        IdentityKeyPair,
        Ipv4Addr,
        Ipv4Addr,
    ) {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let key_a = IdentityKeyPair::generate(suite.sig()).expect("key a");
        let key_b = IdentityKeyPair::generate(suite.sig()).expect("key b");

        let mut acl = DestinationAcl::default_secure();
        acl.add_rule(AclRule {
            net: "10.0.5.10/32".parse().unwrap(),
            port_range: Some((22, 22)),
            action: RouteAction::Deny,
        });

        let rules = AccessRules {
            groups: BTreeMap::from([(
                "dba".to_owned(),
                AccessGroup {
                    members: vec!["alice@CORP".to_owned()],
                    allow: vec![Grant {
                        group: "dba".to_owned(),
                        resource: "db".to_owned(),
                        net: "10.0.5.0/24".parse().unwrap(),
                        ports: vec!["tcp/5432".parse().unwrap()],
                    }],
                },
            )]),
            default_allow: false,
        };

        let router = L3Router::new("10.100.0.0/16".parse().unwrap(), acl).with_access_rules(rules);
        let mut policies = HashMap::new();
        policies.insert(
            key_a.peer_id(),
            PeerPolicy {
                deny_cidrs: vec!["10.0.5.99/32".parse().unwrap()],
                principal: Some("alice@CORP".to_owned()),
                ..Default::default()
            },
        );
        policies.insert(key_b.peer_id(), PeerPolicy::default());
        router.set_peer_policies(policies);

        let sid_a = SessionId::from_bytes([1; 16]);
        let sid_b = SessionId::from_bytes([2; 16]);
        let (tx_a, _rx_a) = mpsc::channel(8);
        let (tx_b, _rx_b) = mpsc::channel(8);
        let ip_a = router
            .register_peer(sid_a, key_a.peer_id(), tx_a)
            .await
            .expect("ip a");
        let ip_b = router
            .register_peer_with_subnets(
                sid_b,
                key_b.peer_id(),
                tx_b,
                vec!["10.0.5.0/24".parse().unwrap()],
            )
            .await
            .expect("ip b");
        router.identify(sid_a, Identity::principal("alice@CORP"));

        (router, sid_a, sid_b, key_a, key_b, ip_a, ip_b)
    }

    #[tokio::test]
    async fn pairwise_projection_matches_router_and_hides_unrelated_rules() {
        let (router, sid_a, sid_b, _, _, _, _) = setup_asymmetric_router().await;
        let pair = router
            .project_pair_policy(sid_a, sid_b)
            .expect("pair policy");

        // A -> B: tcp/5432 to 10.0.5.10 allowed, tcp/22 denied by ACL, 10.0.5.99 denied by deny_cidrs, tcp/8080 denied by port rule.
        assert!(
            pair.a_to_b
                .check("10.0.5.10".parse().unwrap(), Traffic::Tcp(5432))
        );
        assert!(
            !pair
                .a_to_b
                .check("10.0.5.10".parse().unwrap(), Traffic::Tcp(22))
        );
        assert!(
            !pair
                .a_to_b
                .check("10.0.5.99".parse().unwrap(), Traffic::Tcp(5432))
        );
        assert!(
            !pair
                .a_to_b
                .check("10.0.5.10".parse().unwrap(), Traffic::Tcp(8080))
        );
        // B -> A: default=deny, so B cannot initiate anything to A.
        assert!(pair.b_to_a.is_empty());
        // Unrelated global ACL entries (e.g., 127.0.0.0/8) were not leaked into the grant.
        assert!(
            !pair
                .a_to_b
                .acl_rules
                .iter()
                .any(|r| r.net == "127.0.0.0/8".parse::<IpNet>().unwrap())
        );
    }

    #[tokio::test]
    async fn end_to_end_direct_path_enforces_policy_replies_revocation_and_eclipse() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let gw_key = IdentityKeyPair::generate(suite.sig()).expect("gw key");
        let kem_a = KemKeyPair::generate(suite.kem()).expect("kem a");
        let kem_b = KemKeyPair::generate(suite.kem()).expect("kem b");

        let (router, sid_a, sid_b, sign_a, sign_b, ip_a, _ip_b) = setup_asymmetric_router().await;

        let broker = DirectPathBroker::new(DirectBrokerConfig {
            scope: Some(DirectScope::Any),
            grant_ttl: GrantTtl::try_new(60).expect("ttl"),
            ..DirectBrokerConfig::default()
        });

        let listener_a = TcpListener::bind("127.0.0.1:0").await.expect("bind a");
        let listener_b = TcpListener::bind("127.0.0.1:0").await.expect("bind b");
        let addr_a = listener_a.local_addr().expect("addr a");
        let addr_b = listener_b.local_addr().expect("addr b");

        for (sid, pid, ep) in [
            (sid_a, sign_a.peer_id(), addr_a),
            (sid_b, sign_b.peer_id(), addr_b),
        ] {
            broker
                .register_caps(
                    sid,
                    pid,
                    DirectScope::Any,
                    vec![DirectTransport::TcpDirect],
                    vec![ep],
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                )
                .expect("caps");
        }

        let (offer_a, offer_b) = broker
            .offer_for_pair(&router, &gw_key, sid_a, sid_b)
            .expect("offer")
            .expect("some offer");
        // Calling offer_for_pair again for an already-active pair must not duplicate the grant.
        assert!(
            broker
                .offer_for_pair(&router, &gw_key, sid_a, sid_b)
                .expect("dup offer")
                .is_none()
        );

        let (gw_state_a, gw_watch_a) = watch::channel(GatewayLinkState::default());
        let (gw_state_b, gw_watch_b) = watch::channel(GatewayLinkState::default());
        let (mut path_a, mut path_b) = Box::pin(establish_direct_pair(
            suite,
            gw_key.public(),
            (&sign_a, &kem_a, &listener_a, offer_a, gw_watch_a),
            (&sign_b, &kem_b, &listener_b, offer_b, gw_watch_b),
        ))
        .await;

        assert_asymmetric_policy_and_replies(&mut path_a, &mut path_b, ip_a).await;
        assert_spoofed_packet_dropped(&mut path_a, &mut path_b).await;

        // 6. Gateway policy reload bumps policy_epoch -> push revocation tears down path_b immediately.
        let revokes = broker.bump_policy_epoch().expect("bump epoch");
        assert_eq!(revokes.len(), 2);
        for (_, ctrl) in revokes {
            if let DirectControl::Revoke { target, .. } = ctrl {
                gw_state_b.send_modify(|s| s.apply_revoke(target));
            }
        }
        assert_eq!(
            path_b.recv_packet().await.expect("revoked"),
            DirectRecvOutcome::MustClose(DirectCloseReason::Revoked)
        );
        let (closed_b, notice_b) = path_b.close(DirectCloseReason::Revoked);
        assert_eq!(closed_b.reason(), DirectCloseReason::Revoked);
        assert!(matches!(notice_b, DirectControl::Closed { .. }));

        // 7. Control-channel eclipse (dead-man's switch): gateway link drops on A -> A fails closed.
        gw_state_a.send_replace(GatewayLinkState::Lost);
        assert_eq!(
            path_a.check_liveness(Instant::now()),
            Err(DirectCloseReason::GatewayLost)
        );
        assert!(
            path_a
                .send_packet(&make_tcp_v4(
                    ip_a,
                    Ipv4Addr::new(10, 0, 5, 10),
                    40005,
                    5432,
                    true
                ))
                .await
                .is_err()
        );
    }

    async fn assert_asymmetric_policy_and_replies(
        path_a: &mut DirectPath<Active>,
        path_b: &mut DirectPath<Active>,
        ip_a: Ipv4Addr,
    ) {
        let syn = make_tcp_v4(ip_a, Ipv4Addr::new(10, 0, 5, 10), 40000, 5432, true);
        path_a.send_packet(&syn).await.expect("send allowed syn");
        assert_eq!(
            path_b.recv_packet().await.expect("recv syn"),
            DirectRecvOutcome::Packet(syn)
        );

        let syn_ack = make_tcp_v4(Ipv4Addr::new(10, 0, 5, 10), ip_a, 5432, 40000, false);
        path_b
            .send_packet(&syn_ack)
            .await
            .expect("send asymmetric reply");
        assert_eq!(
            path_a.recv_packet().await.expect("recv reply"),
            DirectRecvOutcome::Packet(syn_ack)
        );

        let rogue_syn = make_tcp_v4(Ipv4Addr::new(10, 0, 5, 10), ip_a, 5432, 40000, true);
        assert!(path_b.send_packet(&rogue_syn).await.is_err());

        let bad_port = make_tcp_v4(ip_a, Ipv4Addr::new(10, 0, 5, 10), 40001, 22, true);
        assert!(path_a.send_packet(&bad_port).await.is_err());
        let denied_ip = make_tcp_v4(ip_a, Ipv4Addr::new(10, 0, 5, 99), 40002, 5432, true);
        assert!(path_a.send_packet(&denied_ip).await.is_err());
    }

    async fn assert_spoofed_packet_dropped(
        path_a: &mut DirectPath<Active>,
        path_b: &mut DirectPath<Active>,
    ) {
        let spoofed = make_tcp_v4(
            Ipv4Addr::new(10, 100, 0, 99),
            Ipv4Addr::new(10, 0, 5, 10),
            40003,
            5432,
            true,
        );
        let wire_spoof = path_a
            .state
            .session
            .seal_frame(&PlainFrame {
                kind: FrameKind::IpPacket,
                stream_id: 0,
                payload: spoofed,
            })
            .expect("seal spoof");
        write_raw(path_a, &wire_spoof).await.expect("write spoof");
        assert_eq!(
            path_b.recv_packet().await.expect("recv spoof"),
            DirectRecvOutcome::PolicyDropped
        );
        assert_eq!(path_b.counters().policy_drops, 1);
    }

    /// Put `wire` on the connection without any checks.
    async fn write_raw(path: &mut DirectPath<Active>, wire: &[u8]) -> Result<()> {
        path.state.writer.push(wire)?;
        path.state.writer.flush().await
    }

    const VIP_A: Ipv4Addr = Ipv4Addr::new(10, 100, 0, 2);
    const VIP_B: Ipv4Addr = Ipv4Addr::new(10, 100, 0, 3);
    const SUITE: CipherSuite = CipherSuite::MlKem768MlDsa65Aes256Gcm;

    fn key() -> IdentityKeyPair {
        IdentityKeyPair::generate(SUITE.sig()).expect("identity")
    }

    fn allow_to(ip: Ipv4Addr, ports: &[&str]) -> pqpn_proto::DirectionalPolicy {
        pqpn_proto::DirectionalPolicy {
            allow: vec![pqpn_proto::PolicyRule {
                net: IpNet::host(IpAddr::V4(ip)),
                ports: ports.iter().map(|p| p.parse().unwrap()).collect(),
            }],
            ..Default::default()
        }
    }

    /// A UDP packet with `len` bytes of payload.
    fn udp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, len: usize) -> Vec<u8> {
        let mut pkt = vec![0u8; 28 + len];
        let total = u16::try_from(pkt.len()).unwrap();
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total.to_be_bytes());
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt
    }

    /// Two peers, A and B, and their gateway.
    struct Peers {
        gateway: IdentityKeyPair,
        a: IdentityKeyPair,
        b: IdentityKeyPair,
        kem_b: KemKeyPair,
    }

    impl Peers {
        fn new() -> Self {
            Self {
                gateway: key(),
                a: key(),
                b: key(),
                kem_b: KemKeyPair::generate(SUITE.kem()).expect("kem"),
            }
        }

        fn grant(
            &self,
            ttl: u32,
            a_to_b: pqpn_proto::DirectionalPolicy,
            b_to_a: pqpn_proto::DirectionalPolicy,
        ) -> DirectPathGrant {
            let body = DirectPathGrantBody {
                grant_id: GrantId::from_bytes([0x42; 16]),
                gateway_peer_id: self.gateway.peer_id(),
                policy_epoch: 1,
                issued_at: unix_now_secs(),
                ttl: GrantTtl::try_new(ttl).expect("ttl"),
                peer_a: self.a.peer_id(),
                peer_a_addrs: vec![IpNet::host(IpAddr::V4(VIP_A))],
                peer_b: self.b.peer_id(),
                peer_b_addrs: vec![IpNet::host(IpAddr::V4(VIP_B))],
                a_to_b,
                b_to_a,
            };
            DirectPathGrant::sign(body, &self.gateway).expect("sign")
        }

        fn verify(&self, grant: &DirectPathGrant, local: &IdentityKeyPair) -> VerifiedDirectGrant {
            let now = Instant::now();
            VerifiedDirectGrant::verify(grant, self.gateway.public(), local.peer_id(), now)
                .expect("verify")
        }

        /// Both ends of an active path for `grant`, and their gateway links.
        async fn connect(&self, grant: &DirectPathGrant) -> (End, End) {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let token = RendezvousToken::from_bytes([7; 16]);
            let (link_a, watch_a) = watch::channel(GatewayLinkState::default());
            let (link_b, watch_b) = watch::channel(GatewayLinkState::default());
            let a = DirectPath::negotiating(
                self.verify(grant, &self.a),
                token,
                Initiator {
                    peer_endpoints: vec![listener.local_addr().expect("addr")],
                },
                watch_a,
            );
            let b = DirectPath::negotiating(self.verify(grant, &self.b), token, Responder, watch_b);
            let wait = Duration::from_secs(5);
            let (a, b) = tokio::try_join!(
                a.connect(SUITE, &self.a, wait),
                b.accept(&self.b, &self.kem_b, &listener, wait),
            )
            .expect("handshake");
            (
                End {
                    path: a,
                    link: link_a,
                },
                End {
                    path: b,
                    link: link_b,
                },
            )
        }
    }

    struct End {
        path: DirectPath<Active>,
        link: watch::Sender<GatewayLinkState>,
    }

    /// Send `count` copies of `packet` while receiving as many, as the worker does.
    async fn exchange(path: &mut DirectPath<Active>, packet: &[u8], count: usize) {
        let (mut sent, mut received) = (0, 0);
        while sent < count || received < count || !path.state.writer.pending.is_empty() {
            let can_queue = sent < count && path.can_queue();
            tokio::select! {
                event = path.next_event() => match event.expect("path works") {
                    PathEvent::Received(DirectRecvOutcome::Packet(_)) => received += 1,
                    PathEvent::Flushed => {}
                    other @ PathEvent::Received(_) => panic!("after {received}: {other:?}"),
                },
                () = tokio::task::yield_now(), if can_queue => {
                    let queued = path.queue_packet(packet, Instant::now());
                    assert_eq!(queued.expect("path works"), Admission::Queued);
                    sent += 1;
                }
            }
        }
    }

    #[tokio::test]
    async fn bulk_data_in_both_directions_neither_blocks_nor_corrupts_the_stream() {
        let peers = Peers::new();
        let grant = peers.grant(60, allow_to(VIP_B, &[]), allow_to(VIP_A, &[]));
        let (mut a, mut b) = Box::pin(peers.connect(&grant)).await;
        // Much more than the socket buffers hold, in packets that take several reads.
        let (to_b, to_a) = (
            udp(VIP_A, VIP_B, 1, 2, 60_000),
            udp(VIP_B, VIP_A, 2, 1, 60_000),
        );
        tokio::time::timeout(Duration::from_secs(60), async {
            tokio::join!(
                exchange(&mut a.path, &to_b, 300),
                exchange(&mut b.path, &to_a, 300),
            )
        })
        .await
        .expect("both directions finish");
        assert_eq!(a.path.counters().rx_packets, 300);
        assert_eq!(b.path.counters().rx_packets, 300);
    }

    #[tokio::test]
    async fn a_peer_that_does_not_read_cannot_delay_revocation() {
        let peers = Peers::new();
        let grant = peers.grant(60, allow_to(VIP_B, &[]), allow_to(VIP_A, &[]));
        let (mut a, _b) = Box::pin(peers.connect(&grant)).await;
        let packet = udp(VIP_A, VIP_B, 1, 2, 60_000);
        // Until the socket takes no more and the queue is full.
        loop {
            while a.path.can_queue() {
                a.path.queue_packet(&packet, Instant::now()).expect("queue");
            }
            let flushed = a.path.next_event();
            if tokio::time::timeout(Duration::from_millis(300), flushed)
                .await
                .is_err()
            {
                break;
            }
        }
        let revoked = grant.body.grant_id;
        a.link
            .send_modify(|s| s.apply_revoke(DirectRevokeTarget::Grant(revoked)));
        let outcome = tokio::time::timeout(Duration::from_secs(1), a.path.recv_packet())
            .await
            .expect("at once")
            .expect("outcome");
        assert_eq!(
            outcome,
            DirectRecvOutcome::MustClose(DirectCloseReason::Revoked)
        );
    }

    #[tokio::test]
    async fn time_passes_for_an_active_path() {
        let peers = Peers::new();
        // B may only answer.
        let grant = peers.grant(1, allow_to(VIP_B, &[]), allow_to(VIP_A, &["tcp/1"]));
        let (mut a, mut b) = Box::pin(peers.connect(&grant)).await;
        let request = udp(VIP_A, VIP_B, 4000, 53, 1);
        let answer = udp(VIP_B, VIP_A, 53, 4000, 1);

        let start = Instant::now();
        assert!(matches!(
            b.path.admit_inbound(request.clone(), start),
            DirectRecvOutcome::Packet(_)
        ));
        let minute = Duration::from_secs(60);
        assert!(b.path.admit_outbound(&answer, start + minute).is_ok());
        assert!(b.path.admit_outbound(&answer, start + 10 * minute).is_err());

        // The expiry is checked against the present, not the first packet.
        a.path.send_packet(&request).await.expect("grant is valid");
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(matches!(
            a.path.send_packet(&request).await,
            Err(Error::Closed)
        ));
    }

    #[tokio::test]
    async fn a_renewed_grant_applies_at_once_and_only_to_the_same_peers() {
        let peers = Peers::new();
        let wide = peers.grant(60, allow_to(VIP_B, &[]), allow_to(VIP_A, &["tcp/1"]));
        let (mut a, mut b) = Box::pin(peers.connect(&wide)).await;
        let now = Instant::now();
        let request = udp(VIP_A, VIP_B, 4000, 53, 1);
        let answer = udp(VIP_B, VIP_A, 53, 4000, 1);
        assert!(a.path.admit_outbound(&request, now).is_ok());
        b.path.admit_inbound(request.clone(), now);
        assert!(b.path.admit_outbound(&answer, now).is_ok());

        let narrow = peers.grant(
            60,
            allow_to(VIP_B, &["tcp/22"]),
            allow_to(VIP_A, &["tcp/1"]),
        );
        a.path
            .update_grant(peers.verify(&narrow, &peers.a))
            .expect("same peers");
        b.path
            .update_grant(peers.verify(&narrow, &peers.b))
            .expect("same peers");
        assert!(a.path.admit_outbound(&request, now).is_err());
        assert!(b.path.admit_outbound(&answer, now).is_err(), "forgotten");

        let others = Peers {
            gateway: key(),
            ..Peers::new()
        };
        let foreign = others.grant(60, allow_to(VIP_B, &[]), allow_to(VIP_A, &[]));
        let foreign = others.verify(&foreign, &others.a);
        assert!(a.path.update_grant(foreign).is_err());
    }

    #[tokio::test]
    async fn another_identity_cannot_use_the_rendezvous_token() {
        let mut peers = Peers::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let token = RendezvousToken::from_bytes([7; 16]);
        let grant = peers.grant(60, allow_to(VIP_B, &[]), allow_to(VIP_A, &[]));
        let (_link_b, watch_b) = watch::channel(GatewayLinkState::default());
        let b = DirectPath::negotiating(peers.verify(&grant, &peers.b), token, Responder, watch_b);
        // Knows the token, and has a grant for itself, but is not A.
        peers.a = key();
        let own_grant = peers.grant(60, allow_to(VIP_B, &[]), allow_to(VIP_A, &[]));
        let (_link_x, watch_x) = watch::channel(GatewayLinkState::default());
        let intruder = DirectPath::negotiating(
            peers.verify(&own_grant, &peers.a),
            token,
            Initiator {
                peer_endpoints: vec![listener.local_addr().expect("addr")],
            },
            watch_x,
        );
        let wait = Duration::from_secs(5);
        let (intruder, b) = tokio::join!(
            intruder.connect(SUITE, &peers.a, wait),
            b.accept(&peers.b, &peers.kem_b, &listener, wait),
        );
        assert!(intruder.is_err() && b.is_err());
    }

    #[tokio::test]
    async fn a_stalled_handshake_ends_on_revocation_and_on_its_deadline() {
        let peers = Peers::new();
        let grant = peers.grant(60, allow_to(VIP_B, &[]), allow_to(VIP_A, &[]));
        // Accepts connections (in the kernel) but never answers.
        let silent = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let dial = |watch| {
            DirectPath::negotiating(
                peers.verify(&grant, &peers.a),
                RendezvousToken::from_bytes([7; 16]),
                Initiator {
                    peer_endpoints: vec![silent.local_addr().expect("addr")],
                },
                watch,
            )
            .connect(SUITE, &peers.a, Duration::from_secs(1))
        };

        let (link, watch) = watch::channel(GatewayLinkState::default());
        let revoke = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            link.send_replace(GatewayLinkState::Lost);
        };
        let start = Instant::now();
        let (res, ()) = tokio::join!(dial(watch), revoke);
        assert!(matches!(res, Err(Error::Closed)));
        assert!(start.elapsed() < HANDSHAKE_TIMEOUT / 2);

        let (_link, watch) = watch::channel(GatewayLinkState::default());
        let res = tokio::time::timeout(HANDSHAKE_TIMEOUT * 2, dial(watch)).await;
        let err = res.expect("has a deadline").expect_err("no answer");
        assert!(err.to_string().contains("timed out"), "{err}");
    }

    #[tokio::test]
    async fn an_unreachable_endpoint_does_not_use_up_the_time_of_the_next() {
        let good = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        // TEST-NET-1: dropped, or refused at once on a host without a route.
        let dead = "192.0.2.1:4000".parse().unwrap();
        let endpoints = [dead, dead, good.local_addr().expect("addr")];
        let dialed = tokio::time::timeout(Duration::from_millis(500), dial_first(&endpoints)).await;
        assert!(dialed.expect("in time").is_some());
    }

    #[test]
    fn only_reachable_address_families_are_advertised() {
        let ips: Vec<IpAddr> = vec!["192.168.1.2".parse().unwrap(), "fd00::2".parse().unwrap()];
        let v4_only = advertised_endpoints("0.0.0.0:5000".parse().unwrap(), ips.clone());
        assert_eq!(v4_only, ["192.168.1.2:5000".parse().unwrap()]);
        let both = advertised_endpoints("[::]:5000".parse().unwrap(), ips);
        assert_eq!(both.len(), 2);
    }

    /// A broker that offers everything, and the two sessions of
    /// [`setup_asymmetric_router`] with `endpoints` each.
    fn open_broker(
        sessions: [(SessionId, PeerId); 2],
        endpoints: &[&str],
        observed: &str,
    ) -> DirectPathBroker {
        let broker = DirectPathBroker::new(DirectBrokerConfig {
            scope: Some(DirectScope::Any),
            trigger_bytes: NonZeroU64::new(1),
            ..DirectBrokerConfig::default()
        });
        for (sid, pid) in sessions {
            opt_in(&broker, sid, pid, endpoints, observed);
        }
        broker
    }

    fn opt_in(
        broker: &DirectPathBroker,
        sid: SessionId,
        pid: PeerId,
        endpoints: &[&str],
        observed: &str,
    ) {
        broker
            .register_caps(
                sid,
                pid,
                DirectScope::Any,
                vec![DirectTransport::TcpDirect],
                endpoints.iter().map(|ep| ep.parse().unwrap()).collect(),
                observed.parse().unwrap(),
            )
            .expect("caps");
    }

    fn grant_id_of(offer: &DirectControl) -> GrantId {
        let DirectControl::Offer { grant, .. } = offer else {
            panic!("not an offer: {offer:?}");
        };
        grant.body.grant_id
    }

    const LAN: &[&str] = &["192.168.1.10:4000"];

    #[tokio::test]
    async fn an_offer_planned_before_a_policy_change_is_not_made() {
        let gw = key();
        let (router, sid_a, sid_b, a, b, _, _) = setup_asymmetric_router().await;
        let broker = open_broker([(sid_a, a.peer_id()), (sid_b, b.peer_id())], LAN, "::1");

        let stale = broker.plan_offer(&router, sid_a, sid_b).expect("plan");
        broker.bump_policy_epoch().expect("bump");
        let made = broker.commit_offer(&router, &gw, stale.expect("planned"));
        assert!(made.expect("commit").is_none());

        // The same for a peer whose access ended.
        let stale = broker.plan_offer(&router, sid_a, sid_b).expect("plan");
        broker
            .revoke_peer(a.peer_id(), DirectRevokeReason::PeerSuspended)
            .expect("revoke");
        let made = broker.commit_offer(&router, &gw, stale.expect("planned"));
        assert!(made.expect("commit").is_none());
        assert_eq!(broker.active_grant_count(), 0);
    }

    #[tokio::test]
    async fn a_pair_is_offered_a_path_again_after_the_grant_is_gone() {
        let gw = key();
        let (router, sid_a, sid_b, a, b, _, _) = setup_asymmetric_router().await;
        let broker = open_broker([(sid_a, a.peer_id()), (sid_b, b.peer_id())], LAN, "::1");
        let offer = || {
            broker
                .offer_for_pair(&router, &gw, sid_a, sid_b)
                .expect("offer")
        };

        // Nobody reports back: it lasts as long as the grant.
        offer().expect("first");
        let now = Instant::now();
        assert!(!broker.note_pair_traffic(sid_a, sid_b, 10, now));
        let later = now + broker.config().grant_ttl.as_duration() + 2 * GRANT_RECORD_GRACE;
        assert!(broker.note_pair_traffic(sid_a, sid_b, 10, later));
        assert_eq!(broker.active_grant_count(), 0);

        // A peer reports a failure; others cannot.
        let (offer_a, _) = offer().expect("second");
        let id = grant_id_of(&offer_a);
        let close = |sid| {
            let reason = DirectCloseReason::TransportError;
            broker.handle_closed(sid, id, reason, DirectCounters::default());
        };
        close(SessionId::from_bytes([9; 16]));
        assert!(offer().is_none(), "still active");
        close(sid_b);
        assert!(offer().is_some());

        // A side disconnects: only the other one is told.
        let told = broker.remove_session(sid_a).expect("remove");
        assert!(matches!(told.as_slice(), [(sid, _)] if *sid == sid_b));
        assert!(offer().is_none(), "no longer opted in");
    }

    #[tokio::test]
    async fn renewal_extends_a_grant_while_both_sides_are_allowed() {
        let gw = key();
        let (router, sid_a, sid_b, a, b, _, _) = setup_asymmetric_router().await;
        let broker = open_broker([(sid_a, a.peer_id()), (sid_b, b.peer_id())], LAN, "::1");
        let (offer_a, _) = broker
            .offer_for_pair(&router, &gw, sid_a, sid_b)
            .expect("offer")
            .expect("offer");
        let id = grant_id_of(&offer_a);
        let renew = |sid| {
            broker
                .handle_renew(&router, &gw, sid, id, DirectCounters::default())
                .expect("renew")
        };
        for (sid, peer) in [(sid_a, &a), (sid_b, &b)] {
            let DirectControl::Renewed { grant } = renew(sid) else {
                panic!("renewal refused");
            };
            let now = Instant::now();
            VerifiedDirectGrant::verify(&grant, gw.public(), peer.peer_id(), now).expect("valid");
            assert_eq!(grant.body.grant_id, id);
        }
        let outsider = renew(SessionId::from_bytes([9; 16]));
        assert!(matches!(outsider, DirectControl::Revoke { .. }));
        assert_eq!(broker.active_grant_count(), 1);

        broker
            .revoke_peer(b.peer_id(), DirectRevokeReason::PeerSuspended)
            .expect("suspend");
        assert!(matches!(renew(sid_a), DirectControl::Revoke { .. }));
        assert_eq!(broker.active_grant_count(), 0);

        // After a policy change, nothing is left to renew.
        opt_in(&broker, sid_b, b.peer_id(), LAN, "::1");
        let (offer_a, _) = broker
            .offer_for_pair(&router, &gw, sid_a, sid_b)
            .expect("offer")
            .expect("offer");
        broker.bump_policy_epoch().expect("bump");
        let id = grant_id_of(&offer_a);
        let reply = broker.handle_renew(&router, &gw, sid_a, id, DirectCounters::default());
        assert!(matches!(
            reply.expect("renew"),
            DirectControl::Revoke { .. }
        ));
    }

    #[tokio::test]
    async fn a_resumed_peer_can_use_new_grants_at_once() {
        let gw = key();
        let (router, sid_a, sid_b, a, b, _, _) = setup_asymmetric_router().await;
        let broker = open_broker([(sid_a, a.peer_id()), (sid_b, b.peer_id())], LAN, "::1");
        let mut link_of_b = GatewayLinkState::default();
        let verified = || {
            let (_, offer_b) = broker
                .offer_for_pair(&router, &gw, sid_a, sid_b)
                .expect("offer")
                .expect("offer");
            let DirectControl::Offer { grant, .. } = offer_b else {
                panic!("expected an offer");
            };
            VerifiedDirectGrant::verify(&grant, gw.public(), b.peer_id(), Instant::now())
                .expect("valid")
        };

        let before = verified();
        let revokes = broker
            .revoke_peer(a.peer_id(), DirectRevokeReason::PeerSuspended)
            .expect("revoke");
        assert_eq!(revokes.len(), 2);
        for (sid, msg) in revokes {
            if let DirectControl::Revoke { target, .. } = msg
                && sid == sid_b
            {
                link_of_b.apply_revoke(target);
            }
        }
        let now = Instant::now();
        assert_eq!(
            link_of_b.check_grant(&before, now),
            Err(DirectCloseReason::Revoked)
        );
        opt_in(&broker, sid_a, a.peer_id(), LAN, "::1");
        assert_eq!(link_of_b.check_grant(&verified(), now), Ok(()));
    }

    #[tokio::test]
    async fn peers_are_not_sent_to_addresses_that_are_not_the_other_peer() {
        for bad in ["127.0.0.1:4000", "[::1]:4000", "[::ffff:127.0.0.1]:4000"] {
            assert!(!is_safe_target(bad.parse().unwrap()), "{bad}");
        }
        let gw = key();
        let (router, sid_a, sid_b, a, b, ip_a, _) = setup_asymmetric_router().await;
        let advertised = [
            "192.168.1.10:4000",
            "203.0.113.7:4000", // where the gateway sees it
            "203.0.113.8:4000", // somebody else
            "192.168.1.10:22",  // a well-known service
            "0.0.0.0:4000",
            "224.0.0.1:4000",
            "255.255.255.255:4000",
            &format!("{ip_a}:4000"), // through the VPN
        ];
        let broker = open_broker(
            [(sid_a, a.peer_id()), (sid_b, b.peer_id())],
            &advertised,
            "203.0.113.7",
        );
        let (offer_a, offer_b) = broker
            .offer_for_pair(&router, &gw, sid_a, sid_b)
            .expect("offer")
            .expect("offer");
        // Only the side that dials is told where the other one is.
        let ((
            DirectControl::Offer {
                role: DirectRole::Initiator { peer_endpoints },
                ..
            },
            DirectControl::Offer {
                role: DirectRole::Responder,
                ..
            },
        )
        | (
            DirectControl::Offer {
                role: DirectRole::Responder,
                ..
            },
            DirectControl::Offer {
                role: DirectRole::Initiator { peer_endpoints },
                ..
            },
        )) = (offer_a, offer_b)
        else {
            panic!("expected complementary offers");
        };
        let expected: Vec<SocketAddr> =
            advertised[..2].iter().map(|s| s.parse().unwrap()).collect();
        assert_eq!(peer_endpoints, expected);
    }

    async fn establish_direct_pair(
        suite: CipherSuite,
        gw_pk: &IdentityPublicKey,
        a: (
            &IdentityKeyPair,
            &KemKeyPair,
            &TcpListener,
            DirectControl,
            watch::Receiver<GatewayLinkState>,
        ),
        b: (
            &IdentityKeyPair,
            &KemKeyPair,
            &TcpListener,
            DirectControl,
            watch::Receiver<GatewayLinkState>,
        ),
    ) -> (DirectPath<Active>, DirectPath<Active>) {
        let DirectControl::Offer {
            grant: grant_a,
            rendezvous_token: tok_a,
            role: role_a,
        } = a.3
        else {
            panic!("expected Offer");
        };
        let DirectControl::Offer {
            grant: grant_b,
            rendezvous_token: tok_b,
            role: role_b,
        } = b.3
        else {
            panic!("expected Offer");
        };
        let now = Instant::now();
        let va = VerifiedDirectGrant::verify(&grant_a, gw_pk, a.0.peer_id(), now).expect("va");
        let vb = VerifiedDirectGrant::verify(&grant_b, gw_pk, b.0.peer_id(), now).expect("vb");
        let offered_a = OfferedPath::new(va, tok_a, role_a, a.4);
        let offered_b = OfferedPath::new(vb, tok_b, role_b, b.4);
        let timeout = Duration::from_secs(5);
        match (offered_a, offered_b) {
            (OfferedPath::Initiator(path_a), OfferedPath::Responder(path_b)) => tokio::try_join!(
                path_a.connect(suite, a.0, timeout),
                path_b.accept(b.0, b.1, b.2, timeout),
            )
            .expect("direct handshake"),
            (OfferedPath::Responder(path_a), OfferedPath::Initiator(path_b)) => tokio::try_join!(
                path_a.accept(a.0, a.1, a.2, timeout),
                path_b.connect(suite, b.0, timeout),
            )
            .expect("direct handshake"),
            _ => panic!("roles must be complementary"),
        }
    }

    #[tokio::test]
    async fn invalid_rendezvous_token_is_rejected_before_handshake() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let gw_key = IdentityKeyPair::generate(suite.sig()).expect("gw");
        let id_a = IdentityKeyPair::generate(suite.sig()).expect("a");
        let id_b = IdentityKeyPair::generate(suite.sig()).expect("b");
        let kem_b = KemKeyPair::generate(suite.kem()).expect("kem b");

        let grant = DirectPathGrant::sign(
            DirectPathGrantBody {
                grant_id: GrantId::from_bytes([0x55; 16]),
                gateway_peer_id: gw_key.peer_id(),
                policy_epoch: 1,
                issued_at: unix_now_secs(),
                ttl: GrantTtl::try_new(60).expect("ttl"),
                peer_a: id_a.peer_id(),
                peer_a_addrs: vec!["10.100.0.2/32".parse().unwrap()],
                peer_b: id_b.peer_id(),
                peer_b_addrs: vec!["10.100.0.3/32".parse().unwrap()],
                a_to_b: pqpn_proto::DirectionalPolicy::default(),
                b_to_a: pqpn_proto::DirectionalPolicy::default(),
            },
            &gw_key,
        )
        .expect("sign");

        let vb =
            VerifiedDirectGrant::verify(&grant, gw_key.public(), id_b.peer_id(), Instant::now())
                .expect("verify b");
        let (_tx, rx) = watch::channel(GatewayLinkState::default());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let neg_b =
            DirectPath::negotiating(vb, RendezvousToken::from_bytes([0xAA; 16]), Responder, rx);

        let client_task = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.expect("connect");
            s.write_all(&[0xFF; 16]).await.expect("write bad token");
        });

        let err = neg_b
            .accept(&id_b, &kem_b, &listener, Duration::from_secs(2))
            .await
            .expect_err("must reject invalid rendezvous token");
        assert!(err.to_string().contains("rendezvous"), "{err}");
        client_task.await.expect("join");
    }

    #[tokio::test]
    async fn broker_off_by_default_lan_scope_filters_public_and_renew_denies_expired() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let gw_key = IdentityKeyPair::generate(suite.sig()).expect("gw");
        let (router, sid_a, sid_b, key_a, key_b, _, _) = setup_asymmetric_router().await;

        let off_broker = DirectPathBroker::new(DirectBrokerConfig::default());
        assert_eq!(off_broker.config().scope, None);
        for (sid, pid, ep) in [
            (sid_a, key_a.peer_id(), "192.168.1.10:4000"),
            (sid_b, key_b.peer_id(), "192.168.1.20:4000"),
        ] {
            off_broker
                .register_caps(
                    sid,
                    pid,
                    DirectScope::Lan,
                    vec![DirectTransport::TcpDirect],
                    vec![ep.parse().unwrap()],
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                )
                .expect("caps");
        }
        assert!(
            off_broker
                .offer_for_pair(&router, &gw_key, sid_a, sid_b)
                .expect("offer")
                .is_none()
        );

        let lan_broker = DirectPathBroker::new(DirectBrokerConfig {
            scope: Some(DirectScope::Lan),
            grant_ttl: GrantTtl::try_new(60).expect("ttl"),
            ..DirectBrokerConfig::default()
        });
        lan_broker
            .register_caps(
                sid_a,
                key_a.peer_id(),
                DirectScope::Any,
                vec![DirectTransport::TcpDirect],
                vec![
                    "203.0.113.10:4000".parse().unwrap(),
                    "192.168.1.10:4000".parse().unwrap(),
                ],
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            )
            .expect("caps a");
        lan_broker
            .register_caps(
                sid_b,
                key_b.peer_id(),
                DirectScope::Any,
                vec![DirectTransport::TcpDirect],
                vec!["198.51.100.20:4000".parse().unwrap()],
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            )
            .expect("caps b");

        let (offer_a, offer_b) = lan_broker
            .offer_for_pair(&router, &gw_key, sid_a, sid_b)
            .expect("offer")
            .expect("lan offer");
        // Only A has an address in the LAN, so B dials.
        let (
            DirectControl::Offer {
                grant,
                role: DirectRole::Responder,
                ..
            },
            DirectControl::Offer {
                role: DirectRole::Initiator { peer_endpoints },
                ..
            },
        ) = (&offer_a, &offer_b)
        else {
            panic!("expected offers");
        };
        assert_eq!(peer_endpoints, &["192.168.1.10:4000".parse().unwrap()]);
        let grant_id = grant.body.grant_id;

        router.set_peer_policies(HashMap::from([
            (
                key_a.peer_id(),
                PeerPolicy {
                    expires_at: Some(1),
                    principal: Some("alice@CORP".to_owned()),
                    ..Default::default()
                },
            ),
            (key_b.peer_id(), PeerPolicy::default()),
        ]));

        let renew_reply = lan_broker
            .handle_renew(&router, &gw_key, sid_a, grant_id, DirectCounters::default())
            .expect("renew");
        assert!(matches!(
            renew_reply,
            DirectControl::Revoke {
                target: DirectRevokeTarget::Grant(id),
                ..
            } if id == grant_id
        ));
        assert_eq!(lan_broker.active_grant_count(), 0);
    }

    #[tokio::test]
    async fn transit_packet_dropped_and_grant_ttl_expiry_fails_closed() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let gw_key = IdentityKeyPair::generate(suite.sig()).expect("gw");
        let sign_a = IdentityKeyPair::generate(suite.sig()).expect("a");
        let sign_b = IdentityKeyPair::generate(suite.sig()).expect("b");
        let kem_b = KemKeyPair::generate(suite.kem()).expect("kem b");

        let ip_a = Ipv4Addr::new(10, 100, 0, 2);
        let ip_b = Ipv4Addr::new(10, 100, 0, 3);
        let grant = DirectPathGrant::sign(
            DirectPathGrantBody {
                grant_id: GrantId::from_bytes([0x77; 16]),
                gateway_peer_id: gw_key.peer_id(),
                policy_epoch: 1,
                issued_at: unix_now_secs(),
                ttl: GrantTtl::try_new(1).expect("1s ttl"),
                peer_a: sign_a.peer_id(),
                peer_a_addrs: vec![IpNet::host(IpAddr::V4(ip_a))],
                peer_b: sign_b.peer_id(),
                peer_b_addrs: vec![IpNet::host(IpAddr::V4(ip_b))],
                a_to_b: pqpn_proto::DirectionalPolicy {
                    acl_rules: Vec::new(),
                    acl_default: RouteAction::Allow,
                    deny: Vec::new(),
                    allow: vec![pqpn_proto::PolicyRule {
                        net: IpNet::host(IpAddr::V4(ip_b)),
                        ports: Vec::new(),
                    }],
                },
                b_to_a: pqpn_proto::DirectionalPolicy::default(),
            },
            &gw_key,
        )
        .expect("sign");

        let now = Instant::now();
        let va = VerifiedDirectGrant::verify(&grant, gw_key.public(), sign_a.peer_id(), now)
            .expect("verify a");
        let vb = VerifiedDirectGrant::verify(&grant, gw_key.public(), sign_b.peer_id(), now)
            .expect("verify b");
        let (_tx_a, rx_a) = watch::channel(GatewayLinkState::default());
        let (_tx_b, rx_b) = watch::channel(GatewayLinkState::default());
        let listener_b = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr_b = listener_b.local_addr().expect("addr");
        let tok = RendezvousToken::from_bytes([0x33; 16]);

        let neg_a = DirectPath::negotiating(
            va,
            tok,
            Initiator {
                peer_endpoints: vec![addr_b],
            },
            rx_a,
        );
        let neg_b = DirectPath::negotiating(vb, tok, Responder, rx_b);
        let (mut path_a, mut path_b) = tokio::try_join!(
            neg_a.connect(suite, &sign_a, Duration::from_secs(2)),
            neg_b.accept(&sign_b, &kem_b, &listener_b, Duration::from_secs(2)),
        )
        .expect("handshake");

        // Inject a transit packet addressed to third peer 10.100.0.42 directly on the wire.
        let transit = make_tcp_v4(ip_a, Ipv4Addr::new(10, 100, 0, 42), 41000, 80, true);
        let wire = path_a
            .state
            .session
            .seal_frame(&PlainFrame {
                kind: FrameKind::IpPacket,
                stream_id: 0,
                payload: transit,
            })
            .expect("seal transit");
        write_raw(&mut path_a, &wire).await.expect("write transit");
        assert_eq!(
            path_b.recv_packet().await.expect("recv transit"),
            DirectRecvOutcome::PolicyDropped
        );
        assert_eq!(path_b.counters().policy_drops, 1);

        // Wait for the 1s monotonic TTL to expire -> recv_packet wakes up and fails closed.
        assert_eq!(
            path_b.recv_packet().await.expect("ttl expire"),
            DirectRecvOutcome::MustClose(DirectCloseReason::Expired)
        );
    }

    #[test]
    fn flow_table_pins_existing_gateway_flows_and_falls_back_on_invalidation() {
        let mut table = DirectFlowTable::default();
        let now = Instant::now();
        let grant_id = GrantId::from_bytes([0x99; 16]);
        let flow1 = make_tcp_v4(
            Ipv4Addr::new(10, 100, 0, 2),
            Ipv4Addr::new(10, 100, 0, 3),
            50001,
            5432,
            true,
        );
        let flow2 = make_tcp_v4(
            Ipv4Addr::new(10, 100, 0, 2),
            Ipv4Addr::new(10, 100, 0, 3),
            50002,
            5432,
            true,
        );

        // Flow 1 starts before any direct path exists -> pinned to Gateway.
        assert_eq!(table.decide(&flow1, None, now), FlowPath::Gateway);
        // Once direct path activates, Flow 1 stays pinned to Gateway (no reordering).
        assert_eq!(table.decide(&flow1, Some(grant_id), now), FlowPath::Gateway);
        // New Flow 2 picks the active direct path.
        assert_eq!(
            table.decide(&flow2, Some(grant_id), now),
            FlowPath::Direct(grant_id)
        );
        // Invalidating the grant falls Flow 2 back to Gateway immediately.
        table.invalidate_grant(grant_id);
        assert_eq!(table.decide(&flow2, None, now), FlowPath::Gateway);
    }

    #[tokio::test]
    async fn broker_deny_groups_and_allow_groups_gate_direct_offers() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let gw_key = IdentityKeyPair::generate(suite.sig()).expect("gw");
        let (router, sid_a, sid_b, id_a, id_b, _, _) = setup_asymmetric_router().await;

        // Peer A is in group "dba"; denying "dba" must refuse offers.
        let denied_broker = DirectPathBroker::new(DirectBrokerConfig {
            scope: Some(DirectScope::Any),
            grant_ttl: GrantTtl::try_new(60).expect("ttl"),
            deny_groups: vec!["dba".to_owned()],
            ..DirectBrokerConfig::default()
        });
        denied_broker
            .register_caps(
                sid_a,
                id_a.peer_id(),
                DirectScope::Any,
                vec![DirectTransport::TcpDirect],
                vec!["127.0.0.1:41001".parse().unwrap()],
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            )
            .expect("caps a");
        denied_broker
            .register_caps(
                sid_b,
                id_b.peer_id(),
                DirectScope::Any,
                vec![DirectTransport::TcpDirect],
                vec!["127.0.0.1:41002".parse().unwrap()],
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            )
            .expect("caps b");
        assert!(
            denied_broker
                .offer_for_pair(&router, &gw_key, sid_a, sid_b)
                .expect("offer")
                .is_none()
        );

        // Requiring allow_groups = ["dba"] must refuse because Peer B is not in "dba".
        let allow_broker = DirectPathBroker::new(DirectBrokerConfig {
            scope: Some(DirectScope::Any),
            grant_ttl: GrantTtl::try_new(60).expect("ttl"),
            allow_groups: vec!["dba".to_owned()],
            ..DirectBrokerConfig::default()
        });
        allow_broker
            .register_caps(
                sid_a,
                id_a.peer_id(),
                DirectScope::Any,
                vec![DirectTransport::TcpDirect],
                vec!["127.0.0.1:41001".parse().unwrap()],
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            )
            .expect("caps a");
        allow_broker
            .register_caps(
                sid_b,
                id_b.peer_id(),
                DirectScope::Any,
                vec![DirectTransport::TcpDirect],
                vec!["127.0.0.1:41002".parse().unwrap()],
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            )
            .expect("caps b");
        assert!(
            allow_broker
                .offer_for_pair(&router, &gw_key, sid_a, sid_b)
                .expect("offer")
                .is_none()
        );
    }
}
