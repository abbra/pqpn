//! Client session setup shared by every PQPN front end: connect over
//! HTTPS/2, authenticate, receive the gateway's [`RouteConfig`] and attach
//! extra data shards. Holds no I/O policy beyond the network connection, so
//! it also builds for mobile targets.
//!
//! The lifecycle is a sealed typestate, like `Tunnel` in `pqpn-transport`:
//!
//! ```text
//! Session<Configured> --connect--> Session<Connected>
//!   --identify / with_identity--> Session<Identified>
//!   --handshake--> Session<Established>
//! ```
//!
//! Every transition consumes the session, so authenticating before the
//! gateway is reachable, handshaking without an identity, or using a failed
//! session are compile errors:
//!
//! ```compile_fail
//! # async fn f(s: pqpn_client::Session<pqpn_client::Connected>) {
//! s.handshake().await; // no identity yet
//! # }
//! ```
//!
//! [`open_session`] drives the whole sequence with
//! gateway fallback.

mod invite;

pub use invite::{Invite, InviteError, Joined, fetch_scope, join, join_and_resolve_ca};
pub use pqpn_transport::{JoinScope, has_default_route};

use std::error::Error as StdError;
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use pqpn_crypto::{CipherSuite, IdentityKeyPair, PeerId};
use pqpn_proto::{RouteConfig, SessionId};
use pqpn_transport::{
    H2Connection, Liveness, SocketHook, TlsCertPolicy, Tunnel, TunnelMux, WorkerPool,
};

/// Failure while establishing a session.
#[derive(Debug)]
pub enum Error {
    /// Transport, TLS, or handshake failure.
    Transport(pqpn_transport::Error),
    /// The identity hook (enrollment, unlock, key load) failed.
    Identity(Box<dyn StdError + Send + Sync>),
    /// The gateway pushes a default route (all traffic) that the profile's
    /// recorded approval does not cover.
    DefaultRouteNotApproved,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(e) => e.fmt(f),
            Self::Identity(e) => e.fmt(f),
            Self::DefaultRouteNotApproved => f.write_str(
                "the gateway now routes all traffic through itself, which this profile did not approve; \
                 set `allow_default_route = true` only if you trust it",
            ),
        }
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Transport(e) => Some(e),
            Self::Identity(e) => Some(e.as_ref()),
            Self::DefaultRouteNotApproved => None,
        }
    }
}

impl From<pqpn_transport::Error> for Error {
    fn from(e: pqpn_transport::Error) -> Self {
        Self::Transport(e)
    }
}

/// Error type of an [`IdentitySource`].
pub type BoxError = Box<dyn StdError + Send + Sync>;

/// Supplies the client identity once the primary connection is open, so
/// kuipa enrollment or sealed-identity unlock can reuse that connection.
pub trait IdentitySource: Sync {
    /// Return the identity to authenticate with.
    fn identity(
        &self,
        h2: &H2Connection,
    ) -> impl Future<Output = Result<IdentityKeyPair, BoxError>> + Send;
}

/// What to connect to and how to authenticate the gateway.
#[derive(Debug, Clone)]
pub struct SessionParams {
    /// `(host:port, sni)` gateways, tried in order.
    pub gateways: Vec<(String, String)>,
    /// Pinned gateway identity.
    pub server_peer_id: PeerId,
    /// Post-quantum suite.
    pub suite: CipherSuite,
    /// PEM CA bundle verifying the gateway's TLS certificate; `None` uses the
    /// system roots, falling back to inner-PeerId pinning only.
    pub ca_pem: Option<Vec<u8>>,
    /// DER ML-DSA client certificate chain (empty for bare-key identities).
    pub client_cert_chain: Vec<Vec<u8>>,
    /// Parallel data connections (at least 1).
    pub shards: u8,
    /// Runs on every outgoing TCP socket before it connects (Android
    /// `VpnService.protect`).
    pub socket_hook: Option<SocketHook>,
    /// Dead-peer detection for every connection.
    pub liveness: Liveness,
    /// Whether the user approved a gateway-pushed default route when the
    /// profile was created. `Some(false)` refuses one; `None` (a profile
    /// without a recorded approval) allows it.
    pub allow_default_route: Option<bool>,
}

mod private {
    pub trait Sealed {}
}

/// Sealed typestate trait for [`Session`] lifecycle states.
pub trait SessionState: private::Sealed + fmt::Debug {
    /// Human-readable state name.
    const NAME: &'static str;
}

/// No connection yet.
#[derive(Debug)]
pub struct Configured;

/// Primary HTTPS/2 connection open; the gateway is not yet authenticated.
pub struct Connected {
    h2: H2Connection,
    tls_policy: TlsCertPolicy,
    server: String,
    sni: String,
    workers: Option<Arc<WorkerPool>>,
}

/// Client identity chosen; ready for the post-quantum handshake.
pub struct Identified {
    h2: H2Connection,
    tls_policy: TlsCertPolicy,
    server: String,
    sni: String,
    id: IdentityKeyPair,
    workers: Option<Arc<WorkerPool>>,
}

/// Authenticated tunnel plus the configuration pushed by the gateway.
pub struct Established {
    /// The multiplexed tunnel.
    pub mux: TunnelMux,
    /// Gateway-pushed addresses, routes, DNS and MTU.
    pub route: RouteConfig,
    /// The gateway that accepted the session.
    pub gateway: String,
    /// Gateway identity.
    pub peer_id: PeerId,
    /// Session identifier.
    pub session_id: SessionId,
    /// The identity this client authenticated with, to authenticate to other
    /// peers without unlocking it again.
    pub identity: Arc<IdentityKeyPair>,
}

macro_rules! session_state {
    ($($t:ident),*) => {$(
        impl private::Sealed for $t {}
        impl SessionState for $t {
            const NAME: &'static str = stringify!($t);
        }
    )*};
}
session_state!(Configured, Connected, Identified, Established);

impl fmt::Debug for Connected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connected")
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Established {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Established")
            .field("gateway", &self.gateway)
            .field("peer_id", &self.peer_id)
            .field("session_id", &self.session_id)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Identified {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identified")
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

/// A client session in lifecycle state `S`.
#[derive(Debug)]
pub struct Session<S: SessionState> {
    params: Arc<SessionParams>,
    state: S,
}

impl<S: SessionState> Session<S> {
    /// State-specific data.
    pub fn state(&self) -> &S {
        &self.state
    }
}

impl Session<Configured> {
    /// Start a session with `params`.
    #[must_use]
    pub fn new(params: impl Into<Arc<SessionParams>>) -> Self {
        Self {
            params: params.into(),
            state: Configured,
        }
    }

    /// Open the primary connection to `server`. Without a CA bundle a failed
    /// system-root verification degrades to inner-PeerId pinning (logged at
    /// `warn`).
    ///
    /// # Errors
    ///
    /// Returns the transport error if the connection fails.
    pub async fn connect(self, server: &str, sni: &str) -> Result<Session<Connected>, Error> {
        let workers = if self.params.shards > 1 {
            Some(Arc::new(
                WorkerPool::new(usize::from(self.params.shards))
                    .map_err(pqpn_transport::Error::Io)?,
            ))
        } else {
            None
        };
        let (h2, tls_policy) = if let Some(ref pool) = workers {
            let params = Arc::clone(&self.params);
            let server = server.to_owned();
            let sni = sni.to_owned();
            pool.spawn_on(
                0,
                async move { connect_primary(&params, &server, &sni).await },
            )
            .await
            .map_err(|_| pqpn_transport::Error::Closed)??
        } else {
            connect_primary(&self.params, server, sni).await?
        };
        Ok(Session {
            params: self.params,
            state: Connected {
                h2,
                tls_policy,
                server: server.to_owned(),
                sni: sni.to_owned(),
                workers,
            },
        })
    }
}

impl Connected {
    /// The connection to the gateway, for requests that need no identity.
    #[must_use]
    pub fn connection(&self) -> &H2Connection {
        &self.h2
    }
}

impl Session<Connected> {
    /// Obtain the identity from `source`, which gets the primary connection
    /// so kuipa enrollment or unlock over the pre-auth relay can reuse it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Identity`] if `source` fails.
    pub async fn identify(
        self,
        source: &impl IdentitySource,
    ) -> Result<Session<Identified>, Error> {
        let id = source
            .identity(&self.state.h2)
            .await
            .map_err(Error::Identity)?;
        Ok(self.with_identity(id))
    }

    /// Use an identity that needs no gateway round trip (for example one
    /// loaded from app storage).
    #[must_use]
    pub fn with_identity(self, id: IdentityKeyPair) -> Session<Identified> {
        let Connected {
            h2,
            tls_policy,
            server,
            sni,
            workers,
        } = self.state;
        Session {
            params: self.params,
            state: Identified {
                h2,
                tls_policy,
                server,
                sni,
                id,
                workers,
            },
        }
    }
}

impl Session<Identified> {
    /// Run the post-quantum handshake, wait for the gateway's route
    /// configuration and attach the remaining shards.
    ///
    /// # Errors
    ///
    /// Returns the transport error if the handshake or a shard fails.
    pub async fn handshake(self) -> Result<Session<Established>, Error> {
        let Self { params, state } = self;
        let Identified {
            h2,
            tls_policy,
            server,
            sni,
            id,
            workers,
        } = state;
        let p = &params;
        let active = h2
            .open_tunnel()
            .await?
            .handshake_with_cert(p.suite, &id, p.server_peer_id, p.client_cert_chain.clone())
            .await?;
        let (peer_id, session_id) = (active.peer_id(), active.session_id());
        let mut mux = active.into_multiplexed_with_workers(p.liveness, workers.clone());
        let route = mux.wait_route_config().await?;
        if p.allow_default_route == Some(false) && has_default_route(&route.routes) {
            return Err(Error::DefaultRouteNotApproved);
        }
        for n in 1..p.shards {
            let ready = if let Some(ref pool) = workers {
                let server = server.clone();
                let sni = sni.clone();
                let tls_policy = tls_policy.clone();
                let hook = p.socket_hook.clone();
                pool.spawn_on(usize::from(n), async move {
                    Tunnel::new()
                        .connect_https_with(&server, &sni, &tls_policy, hook.as_ref())
                        .await
                })
                .await
                .map_err(|_| pqpn_transport::Error::Closed)??
            } else {
                Tunnel::new()
                    .connect_https_with(&server, &sni, &tls_policy, p.socket_hook.as_ref())
                    .await?
            };
            let shard = ready
                .handshake_with_cert(p.suite, &id, p.server_peer_id, p.client_cert_chain.clone())
                .await?;
            mux.attach_shard(shard).await?;
            tracing::debug!(shard = n, "attached data shard");
        }
        Ok(Session {
            state: Established {
                mux,
                route,
                gateway: server,
                peer_id,
                session_id,
                identity: Arc::new(id),
            },
            params,
        })
    }
}

impl Session<Established> {
    /// Take the tunnel, route configuration and identifiers.
    #[must_use]
    pub fn into_state(self) -> Established {
        self.state
    }
}

async fn connect_primary(
    params: &SessionParams,
    server: &str,
    sni: &str,
) -> Result<(H2Connection, TlsCertPolicy), pqpn_transport::Error> {
    let hook = params.socket_hook.as_ref();
    if let Some(pem) = &params.ca_pem {
        let policy = TlsCertPolicy::CaRootsPem(pem.clone());
        let h2 = H2Connection::connect_https_with(server, sni, &policy, hook).await?;
        return Ok((h2, policy));
    }
    let system = TlsCertPolicy::SystemRoots;
    match H2Connection::connect_https_with(server, sni, &system, hook).await {
        Ok(h2) => Ok((h2, TlsCertPolicy::SystemRoots)),
        Err(err) if err.is_tls_failure() => {
            tracing::warn!(
                %err,
                "the gateway's TLS certificate does not verify against the system trust \
                 store; continuing because the gateway is authenticated by its pinned \
                 PeerId, but an on-path attacker can observe or disrupt traffic metadata"
            );
            let policy = TlsCertPolicy::InnerPinOnly;
            let h2 = H2Connection::connect_https_with(server, sni, &policy, hook).await?;
            Ok((h2, policy))
        }
        Err(err) => Err(err),
    }
}

/// How long a gateway may take to accept a TCP connection before it is
/// considered unreachable for ordering purposes.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Order `gateways` so reachable ones come first, keeping the configured
/// order within each group. All gateways are probed at once with a plain TCP
/// connect, so a primary that silently drops packets costs at most
/// `timeout` instead of the operating system's much longer connect timeout,
/// and a recovered primary is preferred again on the next connection.
/// Unreachable gateways stay in the list (last): a failed probe is a hint,
/// not a verdict.
async fn order_by_health(
    gateways: &[(String, String)],
    timeout: Duration,
) -> Vec<(String, String)> {
    if gateways.len() < 2 {
        return gateways.to_vec();
    }
    let mut probes = tokio::task::JoinSet::new();
    for (idx, (server, _)) in gateways.iter().enumerate() {
        let server = server.clone();
        probes.spawn(async move {
            let up = matches!(
                tokio::time::timeout(timeout, tokio::net::TcpStream::connect(&server)).await,
                Ok(Ok(_))
            );
            (idx, up)
        });
    }
    let mut up = vec![false; gateways.len()];
    while let Some(Ok((idx, ok))) = probes.join_next().await {
        up[idx] = ok;
    }
    let (good, bad): (Vec<_>, Vec<_>) = gateways
        .iter()
        .enumerate()
        .map(|(i, g)| (up[i], g))
        .partition(|(ok, _)| *ok);
    for (_, (server, _)) in &bad {
        tracing::warn!(%server, "gateway did not answer a TCP probe; trying it last");
    }
    good.into_iter()
        .chain(bad)
        .map(|(_, g)| g.clone())
        .collect()
}

/// Drive a [`Session`] through every state against the first usable
/// gateway in `params` (reachable ones first, in configured order; see
/// [`order_by_health`]), taking the identity from `identity`.
///
/// # Errors
///
/// Returns the last gateway's error if none could be established.
///
/// # Panics
///
/// Panics if `params.gateways` is empty.
pub async fn open_session(
    params: &SessionParams,
    identity: &impl IdentitySource,
) -> Result<Session<Established>, Error> {
    let params = Arc::new(params.clone());
    let mut last_err = None;
    // A socket hook may route through a specific interface, which a plain probe would not use.
    let ordered = if params.socket_hook.is_some() {
        params.gateways.clone()
    } else {
        order_by_health(&params.gateways, PROBE_TIMEOUT).await
    };
    for (server, sni) in &ordered {
        let attempt = async {
            Session::new(Arc::clone(&params))
                .connect(server, sni)
                .await?
                .identify(identity)
                .await?
                .handshake()
                .await
        };
        match attempt.await {
            Ok(session) => return Ok(session),
            Err(err) => {
                tracing::warn!(%server, error = %err, "gateway unavailable");
                last_err = Some(err);
            }
        }
    }
    Err(last_err.expect("SessionParams::gateways must not be empty"))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use pqpn_crypto::{CipherSuite, KemKeyPair};
    use pqpn_transport::{Gateway, GatewayConfig, H2Connection, Liveness, PeerAllowlist};

    use super::*;

    /// Handshake with a gateway that pushes `0.0.0.0/0`, with the given recorded approval.
    async fn connect_to_default_route_gateway(
        allow_default_route: Option<bool>,
    ) -> Result<Session<Established>, Error> {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let gw_id = IdentityKeyPair::generate(suite.sig()).expect("gateway id");
        let me = IdentityKeyPair::generate(suite.sig()).expect("client id");
        let server_peer_id = gw_id.peer_id();
        let my_peer_id = me.peer_id();
        let gateway = Arc::new(Gateway::with_config(
            gw_id,
            KemKeyPair::generate(suite.kem()).expect("kem"),
            PeerAllowlist::AllowSet(HashSet::from([me.peer_id()])),
            GatewayConfig {
                pushed_routes: vec!["0.0.0.0/0".parse().expect("route")],
                ..GatewayConfig::default()
            },
        ));
        let (c, s) = tokio::io::duplex(65_536);
        tokio::spawn(gateway.serve_h2_io(s));
        let h2 = H2Connection::connect_over_io(c, "gw.test")
            .await
            .expect("h2");
        let params = Arc::new(SessionParams {
            gateways: vec![("gw.test:1".into(), "gw.test".into())],
            server_peer_id,
            suite,
            ca_pem: None,
            client_cert_chain: Vec::new(),
            shards: 1,
            socket_hook: None,
            liveness: Liveness::DEFAULT,
            allow_default_route,
        });
        Session {
            params,
            state: Connected {
                h2,
                tls_policy: TlsCertPolicy::SystemRoots,
                server: "gw.test:1".into(),
                sni: "gw.test".into(),
                workers: None,
            },
        }
        .with_identity(me)
        .handshake()
        .await
        // Direct paths authenticate with it; a sealed one cannot be read again.
        .inspect(|s| assert_eq!(s.state().identity.peer_id(), my_peer_id))
    }

    #[tokio::test]
    async fn unreachable_gateways_are_tried_last_in_configured_order() {
        let up1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        // A port that was just released refuses connections.
        let dead = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let g = |a: std::net::SocketAddr, sni: &str| (a.to_string(), sni.to_owned());
        let list = vec![
            g(dead, "primary"),
            g(up1.local_addr().unwrap(), "second"),
            g(up2.local_addr().unwrap(), "third"),
        ];
        let ordered = order_by_health(&list, Duration::from_secs(2)).await;
        let snis: Vec<_> = ordered.iter().map(|(_, s)| s.as_str()).collect();
        assert_eq!(snis, ["second", "third", "primary"]);
        // Everything reachable keeps the configured order; one gateway is untouched.
        let all_up = vec![list[1].clone(), list[2].clone()];
        assert_eq!(
            order_by_health(&all_up, Duration::from_secs(2)).await,
            all_up
        );
        assert_eq!(
            order_by_health(&list[..1], Duration::from_secs(2)).await,
            list[..1]
        );
    }

    #[tokio::test]
    async fn unapproved_default_route_is_refused_but_approved_or_unrecorded_connects() {
        let refused = connect_to_default_route_gateway(Some(false)).await;
        assert!(matches!(refused, Err(Error::DefaultRouteNotApproved)));
        for recorded in [Some(true), None] {
            let est = connect_to_default_route_gateway(recorded)
                .await
                .expect("connects");
            assert!(has_default_route(&est.state().route.routes));
        }
    }
}
