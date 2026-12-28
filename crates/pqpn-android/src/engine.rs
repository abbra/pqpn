//! Platform-neutral engine behind the FFI object. The lifecycle is a sealed
//! typestate, like `Session` in `pqpn-client`:
//!
//! ```text
//! Engine<Idle> --connect--> Engine<Connected> --run(tun fd)--> Engine<Running>
//! ```
//!
//! The split exists because Android only hands out the TUN fd
//! (`VpnService.Builder.establish`) after the app knows the gateway's route
//! configuration, which only the handshake yields.

use std::fs::File;
use std::future::Future;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use pqpn_client::{BoxError, IdentitySource, Invite, SessionParams, open_session};
use pqpn_crypto::{CipherSuite, IdentityKeyPair, PeerId};
use pqpn_proto::RouteConfig;
use pqpn_transport::{
    Error, H2Connection, Liveness, PacketDevice, PushedShares, Result, SocketHook, TunnelMux,
};
use tokio::io::unix::AsyncFd;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::screenshare::ScreenshareContext;
use crate::{
    Enrollment, Host, JoinScopeInfo, Profile, RouteInfo, SharedService, State, Stats, VpnError,
};

/// Suite for new identities and invite-derived profiles.
const DEFAULT_SUITE: CipherSuite = CipherSuite::MlKem768MlDsa65Aes256Gcm;

/// Bound on the whole connect (all gateways, handshake, shards).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

mod private {
    pub trait Sealed {}
}

/// Lifecycle state of an [`Engine`]; sealed.
pub trait EngineState: private::Sealed {}

/// Nothing connected.
pub struct Idle;
/// Handshake done; waiting for the TUN fd.
pub struct Connected {
    mux: TunnelMux,
    route: RouteConfig,
    suite: CipherSuite,
    identity: IdentityKeyPair,
}
/// Packets flowing between the TUN fd and the gateway.
pub struct Running {
    counters: Arc<Counters>,
    shares: PushedShares,
    screenshare: Arc<ScreenshareContext>,
    supervisor: JoinHandle<()>,
}

#[cfg(test)]
impl Connected {
    pub(crate) fn for_test(
        mux: TunnelMux,
        route: RouteConfig,
        suite: CipherSuite,
        identity: IdentityKeyPair,
    ) -> Self {
        Self {
            mux,
            route,
            suite,
            identity,
        }
    }
}

#[cfg(test)]
impl Engine<Connected> {
    pub(crate) fn from_connected_for_test(
        rt: Runtime,
        host: Arc<dyn Host>,
        state: Connected,
    ) -> Self {
        Self { rt, host, state }
    }
}

impl private::Sealed for Idle {}
impl private::Sealed for Connected {}
impl private::Sealed for Running {}
impl EngineState for Idle {}
impl EngineState for Connected {}
impl EngineState for Running {}

/// One VPN session. Owns a small tokio runtime so a phone pays for two
/// worker threads, not one per core.
pub struct Engine<S: EngineState> {
    rt: Runtime,
    host: Arc<dyn Host>,
    state: S,
}

#[derive(Default)]
struct Counters {
    rx_bytes: AtomicU64,
    tx_bytes: AtomicU64,
    rx_packets: AtomicU64,
    tx_packets: AtomicU64,
}

/// Async packet I/O over the `VpnService` TUN fd: one read or write per IP
/// packet.
struct FdDevice {
    fd: AsyncFd<File>,
}

impl FdDevice {
    /// Switch `fd` to non-blocking mode (`establish()` hands out a blocking
    /// one) and register it with the reactor. Needs a runtime context.
    fn new(fd: OwnedFd) -> io::Result<Self> {
        let raw = fd.as_raw_fd();
        // SAFETY: `raw` is a valid open fd owned by `fd` for the whole block;
        // F_GETFL/F_SETFL take and return plain ints.
        #[allow(unsafe_code)]
        unsafe {
            let flags = libc::fcntl(raw, libc::F_GETFL);
            if flags < 0 || libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        // `AsyncFd::register` needs a newer tokio than the workspace's `1`;
        // a `File` built from an `OwnedFd` is I/O-safe.
        #[allow(deprecated)]
        let fd = AsyncFd::new(File::from(fd))?;
        Ok(Self { fd })
    }
}

impl PacketDevice for FdDevice {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<usize> {
        loop {
            let mut guard = self.fd.readable().await.map_err(Error::from)?;
            if let Ok(res) = guard.try_io(|fd| fd.get_ref().read(buf)) {
                return res.map_err(Error::from);
            }
        }
    }

    fn try_read_packet(&self, buf: &mut [u8]) -> Option<Result<usize>> {
        match self.fd.get_ref().read(buf) {
            Ok(n) => Some(Ok(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
            Err(e) => Some(Err(Error::from(e))),
        }
    }

    async fn write_packet(&self, packet: &[u8]) -> Result<()> {
        loop {
            let mut guard = self.fd.writable().await.map_err(Error::from)?;
            if let Ok(res) = guard.try_io(|fd| fd.get_ref().write(packet)) {
                return res.map(drop).map_err(Error::from);
            }
        }
    }
}

/// Counts packets crossing the TUN fd. `tx` is device → gateway.
struct Counted {
    inner: FdDevice,
    counters: Arc<Counters>,
}

impl Counted {
    fn tx(&self, n: usize) {
        self.counters.tx_bytes.fetch_add(n as u64, Relaxed);
        self.counters.tx_packets.fetch_add(1, Relaxed);
    }
}

impl PacketDevice for Counted {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<usize> {
        let n = self.inner.read_packet(buf).await?;
        self.tx(n);
        Ok(n)
    }

    fn try_read_packet(&self, buf: &mut [u8]) -> Option<Result<usize>> {
        let res = self.inner.try_read_packet(buf);
        if let Some(Ok(n)) = &res {
            self.tx(*n);
        }
        res
    }

    async fn write_packet(&self, packet: &[u8]) -> Result<()> {
        self.inner.write_packet(packet).await?;
        self.counters
            .rx_bytes
            .fetch_add(packet.len() as u64, Relaxed);
        self.counters.rx_packets.fetch_add(1, Relaxed);
        Ok(())
    }
}

/// The identity bytes from the profile, parsed when the gateway asks.
struct StoredIdentity(Vec<u8>);

impl IdentitySource for StoredIdentity {
    fn identity(
        &self,
        _: &H2Connection,
    ) -> impl Future<Output = std::result::Result<IdentityKeyPair, BoxError>> + Send {
        std::future::ready(IdentityKeyPair::from_key_bytes(&self.0).map_err(Into::into))
    }
}

/// Run `Host::protect` on every socket before it connects.
fn protect_hook(host: &Arc<dyn Host>) -> SocketHook {
    let host = Arc::clone(host);
    SocketHook::new(move |sock| {
        if host.protect(sock.as_raw_fd()) {
            Ok(())
        } else {
            Err(io::Error::other("VpnService.protect refused the socket"))
        }
    })
}

/// Settings an invite does not carry: the default suite and conservative
/// battery-friendly liveness timing.
fn profile_from_invite(
    invite: &Invite,
    identity: Vec<u8>,
    ca_pem: Option<Vec<u8>>,
    allow_default_route: bool,
) -> Profile {
    Profile {
        gateways: vec![crate::Gateway {
            addr: invite.server().to_owned(),
            sni: invite.server_name().to_owned(),
        }],
        server_peer_id: invite.server_peer_id().to_string(),
        suite: DEFAULT_SUITE.id(),
        ca_pem,
        identity,
        client_cert_chain: Vec::new(),
        shards: 1,
        probe_interval_secs: 30,
        dead_after_secs: 90,
        allow_default_route: Some(allow_default_route),
    }
}

/// The parts of a `shares.list` row that the app shows.
#[derive(serde::Deserialize)]
struct ShareRow {
    name: String,
    owner_peer_id: String,
    owner: Option<String>,
    address: IpAddr,
    port: u16,
    expires_in_secs: u64,
}

/// The rows of `json`, received `age` ago, that have not expired since.
/// Rows this version does not understand are left out.
fn shared_services(json: &str, age: Duration) -> Option<Vec<SharedService>> {
    let rows: Vec<serde_json::Value> = serde_json::from_str(json).ok()?;
    let shown = rows.into_iter().filter_map(|row| {
        let row: ShareRow = serde_json::from_value(row).ok()?;
        let left = row.expires_in_secs.saturating_sub(age.as_secs());
        (left > 0).then(|| SharedService {
            name: row.name,
            owner: row
                .owner
                .unwrap_or_else(|| row.owner_peer_id.chars().take(12).collect()),
            host: SocketAddr::new(row.address, row.port).to_string(),
            expires_in_secs: left,
        })
    });
    Some(shown.collect())
}

/// Generate a fresh device identity.
///
/// # Errors
///
/// [`VpnError::Identity`] if key generation fails.
pub fn new_identity() -> std::result::Result<crate::NewIdentity, VpnError> {
    let id = IdentityKeyPair::generate(DEFAULT_SUITE.sig())
        .map_err(|e| VpnError::Identity(e.to_string()))?;
    let json = id
        .to_seed_json()
        .map_err(|e| VpnError::Identity(e.to_string()))?;
    Ok(crate::NewIdentity {
        identity: json.as_ref().to_vec(),
        peer_id: id.peer_id().to_string(),
    })
}

/// Redeem `invite` for the device owning `identity` and return the profile
/// to connect with. Blocks, at most [`CONNECT_TIMEOUT`].
///
/// # Errors
///
/// [`VpnError::InvalidProfile`] for a malformed invite, [`VpnError::Identity`]
/// for an unusable identity, [`VpnError::Connect`] if the gateway cannot be
/// reached or refuses the token.
pub fn join(
    host: &Arc<dyn Host>,
    invite: &str,
    identity: Vec<u8>,
    approved: &JoinScopeInfo,
) -> std::result::Result<Enrollment, VpnError> {
    let invite: Invite = invite
        .parse()
        .map_err(|e: pqpn_client::InviteError| VpnError::InvalidProfile(e.to_string()))?;
    let my_id = IdentityKeyPair::from_key_bytes(&identity)
        .map_err(|e| VpnError::Identity(e.to_string()))?
        .peer_id();
    let rt = Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| VpnError::Connect(e.to_string()))?;
    let hook = protect_hook(host);
    // `timeout` must be created inside the runtime: it reads the time driver
    // when constructed, not when polled.
    let joined = rt
        .block_on(async {
            tokio::time::timeout(
                CONNECT_TIMEOUT,
                // The gateway must still state exactly the scope the user approved.
                pqpn_client::join_and_resolve_ca(&invite, my_id, Some(&hook), |scope| {
                    JoinScopeInfo::from(scope) == *approved
                }),
            )
            .await
        })
        .map_err(|_| VpnError::Connect("timed out".into()))?
        .map_err(|e| VpnError::Connect(e.to_string()))?;
    // A pending approval still yields a profile: the tunnel is refused until
    // an administrator approves this device.
    let (ca, pending) = match joined {
        pqpn_client::Joined::Admitted { ca, .. } => (ca, false),
        pqpn_client::Joined::Pending { ca } => (ca, true),
    };
    Ok(Enrollment {
        profile: profile_from_invite(&invite, identity, ca, approved.default_route),
        pending,
    })
}

/// The routing scope `invite`'s gateway proves and signs, without sending the token.
///
/// # Errors
///
/// [`VpnError::InvalidProfile`] for a malformed invite, [`VpnError::Connect`]
/// if the gateway is unreachable or cannot prove the invited identity.
pub fn join_scope(
    host: &Arc<dyn Host>,
    invite: &str,
) -> std::result::Result<JoinScopeInfo, VpnError> {
    let invite: Invite = invite
        .parse()
        .map_err(|e: pqpn_client::InviteError| VpnError::InvalidProfile(e.to_string()))?;
    let rt = Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| VpnError::Connect(e.to_string()))?;
    let hook = protect_hook(host);
    let scope = rt
        .block_on(async {
            tokio::time::timeout(
                CONNECT_TIMEOUT,
                pqpn_client::fetch_scope(&invite, Some(&hook)),
            )
            .await
        })
        .map_err(|_| VpnError::Connect("timed out".into()))?
        .map_err(|e| VpnError::Connect(e.to_string()))?;
    Ok(JoinScopeInfo::from(&scope))
}

fn session_params(
    p: Profile,
    host: &Arc<dyn Host>,
) -> std::result::Result<SessionParams, VpnError> {
    let bad =
        |what: &str, e: &dyn std::fmt::Display| VpnError::InvalidProfile(format!("{what}: {e}"));
    if p.gateways.is_empty() {
        return Err(VpnError::InvalidProfile("no gateways".into()));
    }
    if p.shards == 0 {
        return Err(VpnError::InvalidProfile("shards must be at least 1".into()));
    }
    Ok(SessionParams {
        gateways: p.gateways.into_iter().map(|g| (g.addr, g.sni)).collect(),
        server_peer_id: p
            .server_peer_id
            .parse::<PeerId>()
            .map_err(|e| bad("server_peer_id", &e))?,
        suite: CipherSuite::from_id(p.suite).map_err(|e| bad("suite", &e))?,
        ca_pem: p.ca_pem,
        client_cert_chain: p.client_cert_chain,
        shards: p.shards,
        socket_hook: Some(protect_hook(host)),
        allow_default_route: p.allow_default_route,
        liveness: Liveness::new(
            Duration::from_secs(p.probe_interval_secs.into()),
            Duration::from_secs(p.dead_after_secs.into()),
        )
        .map_err(|e| bad("liveness", &e))?,
    })
}

impl Engine<Idle> {
    /// Create the runtime.
    ///
    /// # Errors
    ///
    /// Fails if the runtime cannot start.
    pub fn new(host: Arc<dyn Host>) -> io::Result<Self> {
        let rt = Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("pqpn")
            .enable_all()
            .build()?;
        Ok(Self {
            rt,
            host,
            state: Idle,
        })
    }

    /// Connect, authenticate and learn the route configuration. Blocks until
    /// done, timed out, or `cancel` is notified.
    ///
    /// # Errors
    ///
    /// [`VpnError::InvalidProfile`], [`VpnError::Identity`] or
    /// [`VpnError::Connect`].
    pub fn connect(
        self,
        profile: Profile,
        cancel: &Notify,
    ) -> std::result::Result<Engine<Connected>, VpnError> {
        let parsed_identity = IdentityKeyPair::from_key_bytes(&profile.identity)
            .map_err(|e| VpnError::Identity(e.to_string()))?;
        let identity = StoredIdentity(profile.identity.clone());
        let params = session_params(profile, &self.host)?;
        let suite = params.suite;
        let est = self
            .rt
            .block_on(async {
                tokio::select! {
                    r = tokio::time::timeout(CONNECT_TIMEOUT, open_session(&params, &identity)) => Some(r),
                    () = cancel.notified() => None,
                }
            })
            .ok_or_else(|| VpnError::Connect("cancelled".into()))?
            .map_err(|_| VpnError::Connect("timed out".into()))?
            .map_err(|e| match e {
                pqpn_client::Error::Identity(e) => VpnError::Identity(e.to_string()),
                e @ (pqpn_client::Error::Transport(_)
                | pqpn_client::Error::DefaultRouteNotApproved) => VpnError::Connect(e.to_string()),
            })?
            .into_state();
        Ok(Engine {
            rt: self.rt,
            host: self.host,
            state: Connected {
                mux: est.mux,
                route: est.route,
                suite,
                identity: parsed_identity,
            },
        })
    }
}

impl Engine<Connected> {
    /// Route configuration to build the `VpnService` interface from.
    #[must_use]
    pub fn route(&self) -> RouteInfo {
        let r = &self.state.route;
        let ip = |a: Option<IpAddr>| a.map(|a| a.to_string());
        RouteInfo {
            assigned_ipv4: ip(r.assigned_ipv4.map(Into::into)),
            assigned_ipv6: ip(r.assigned_ipv6.map(Into::into)),
            routes: r.routes.iter().map(ToString::to_string).collect(),
            dns_servers: r.dns_servers.iter().map(ToString::to_string).collect(),
            mtu: r.mtu.into(),
        }
    }

    /// Start moving packets between `tun` (non-blocking) and the gateway.
    /// A lost tunnel is reported once through [`Host::on_state`].
    ///
    /// # Errors
    ///
    /// [`VpnError::Tun`] if the fd cannot be registered, or the packet
    /// receiver was already taken.
    pub fn run(self, tun: OwnedFd) -> std::result::Result<Engine<Running>, VpnError> {
        let Self { rt, host, state } = self;
        let counters = Arc::new(Counters::default());
        let mux = state.mux;
        let bridge = rt.block_on(async {
            let device = Counted {
                inner: FdDevice::new(tun)?,
                counters: Arc::clone(&counters),
            };
            mux.bridge_packet_device(Arc::new(device))
                .await
                .map_err(io::Error::other)
        });
        let mut bridge = bridge.map_err(|e| VpnError::Tun(e.to_string()))?;
        let supervisor = rt.spawn({
            let (mux, host) = (mux.clone(), Arc::clone(&host));
            async move {
                let why = tokio::select! {
                    () = mux.closed() => "gateway connection lost",
                    _ = &mut bridge => "tun device closed",
                };
                bridge.abort();
                host.on_state(State::Disconnected, why.into());
            }
        });
        let screenshare = Arc::new(ScreenshareContext::new(
            rt.handle().clone(),
            mux.clone(),
            state.suite,
            state.identity,
        ));
        Ok(Engine {
            rt,
            host,
            state: Running {
                counters,
                shares: mux.shares(),
                screenshare,
                supervisor,
            },
        })
    }
}

impl Engine<Running> {
    /// Traffic counters since `run`.
    #[must_use]
    pub fn stats(&self) -> Stats {
        let c = &self.state.counters;
        Stats {
            rx_bytes: c.rx_bytes.load(Relaxed),
            tx_bytes: c.tx_bytes.load(Relaxed),
            rx_packets: c.rx_packets.load(Relaxed),
            tx_packets: c.tx_packets.load(Relaxed),
        }
    }

    /// Services shared with this device, if the gateway said so.
    #[must_use]
    pub fn shares(&self) -> Option<Vec<SharedService>> {
        let (json, age) = self.state.shares.latest()?;
        shared_services(&json, age)
    }

    /// Handle for running screenshare RPCs and loopback E2E bridges on this
    /// tunnel without holding `Vpn::slot`.
    #[must_use]
    pub(crate) fn screenshare(&self) -> Arc<ScreenshareContext> {
        Arc::clone(&self.state.screenshare)
    }

    /// Tear everything down. The supervisor is aborted first, so a
    /// deliberate stop is not reported as a lost connection; dropping the
    /// runtime then closes the tunnel and the TUN fd. The other states need
    /// no method: dropping them does the same.
    pub fn stop(self) {
        self.state.supervisor.abort();
        self.rt.shutdown_timeout(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixDatagram;
    use std::sync::Mutex;

    use pqpn_crypto::KemKeyPair;
    use pqpn_transport::{Gateway, PeerAllowlist, Tunnel};

    use super::*;

    #[derive(Default)]
    struct Recorder(Mutex<Vec<(State, String)>>);

    impl Host for Recorder {
        fn protect(&self, _: i32) -> bool {
            true
        }
        fn on_state(&self, state: State, detail: String) {
            self.0.lock().unwrap().push((state, detail));
        }
    }

    fn profile() -> Profile {
        Profile {
            gateways: vec![crate::Gateway {
                addr: "127.0.0.1:1".into(),
                sni: "gw.test".into(),
            }],
            server_peer_id: "00".repeat(32),
            suite: 1,
            ca_pem: None,
            identity: Vec::new(),
            client_cert_chain: Vec::new(),
            shards: 1,
            probe_interval_secs: 30,
            dead_after_secs: 90,
            allow_default_route: None,
        }
    }

    #[test]
    fn join_gives_a_connectable_profile_and_rejects_bad_input() {
        let uri = format!(
            "pqpn://join?server=gw.test:8444&peer={}&token=abc123&sni=gw.test",
            "ab".repeat(32)
        );
        let id = new_identity().unwrap();
        assert_eq!(id.peer_id.len(), 64);
        let host: Arc<dyn Host> = Arc::new(Recorder::default());
        let parsed: Invite = uri.parse().unwrap();
        let p = profile_from_invite(
            &parsed,
            id.identity.clone(),
            parsed.ca_pem().map(<[u8]>::to_vec),
            false,
        );
        assert_eq!(p.gateways[0].addr, "gw.test:8444");
        assert_eq!(p.server_peer_id, "ab".repeat(32));
        assert!(session_params(p, &host).is_ok());
        assert!(IdentityKeyPair::from_key_bytes(&id.identity).is_ok());

        let approved = JoinScopeInfo {
            routes: Vec::new(),
            dns_servers: Vec::new(),
            default_route: false,
        };
        assert!(matches!(
            join(&host, "https://nope", id.identity.clone(), &approved),
            Err(VpnError::InvalidProfile(_))
        ));
        // Reaches the network: a refused connection is an error, not a panic
        // from a runtime-less `timeout`.
        let refused = uri.replace("gw.test:8444", "127.0.0.1:1");
        assert!(matches!(
            join(&host, &refused, id.identity.clone(), &approved),
            Err(VpnError::Connect(_))
        ));
        let mut p = profile();
        p.identity = id.identity.clone();
        let engine = Engine::<Idle>::new(Arc::clone(&host)).unwrap();
        assert!(matches!(
            engine.connect(p, &Notify::new()),
            Err(VpnError::Connect(_))
        ));
        assert!(matches!(
            join(&host, &uri, b"junk".to_vec(), &approved),
            Err(VpnError::Identity(_))
        ));
    }

    #[test]
    fn shared_services_expire_and_unknown_rows_are_skipped() {
        let row = |name: &str, owner: &str, left: u32| {
            format!(
                r#"{{"name":"{name}","owner_peer_id":"{}","owner":{owner},"address":"10.0.0.3","port":80,"expires_in_secs":{left}}}"#,
                "ab".repeat(32)
            )
        };
        let json = format!(
            r#"[{},{},{},{{"name":"later version"}}]"#,
            row("wiki", r#""laptop""#, 100),
            row("gone", "null", 40),
            row("files", "null", 41)
        );
        let found = shared_services(&json, Duration::from_secs(40)).unwrap();
        let service = |name: &str, owner: &str, left| SharedService {
            name: name.into(),
            owner: owner.into(),
            host: "10.0.0.3:80".into(),
            expires_in_secs: left,
        };
        assert_eq!(
            found,
            [
                service("wiki", "laptop", 60),
                service("files", "abababababab", 1)
            ]
        );
        assert_eq!(shared_services("[]", Duration::ZERO), Some(Vec::new()));
        assert_eq!(shared_services("{}", Duration::ZERO), None);
    }

    #[test]
    fn stop_cancels_a_connect_stuck_in_the_handshake() {
        // Accepts TCP, never answers the TLS handshake.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let host: Arc<dyn Host> = Arc::new(Recorder::default());
        let vpn = crate::Vpn::new(host);
        let mut p = profile();
        p.gateways[0].addr = silent.local_addr().unwrap().to_string();
        p.identity = new_identity().unwrap().identity;
        let t = std::thread::spawn({
            let vpn = Arc::clone(&vpn);
            move || vpn.connect(p)
        });
        std::thread::sleep(Duration::from_millis(500));
        let start = std::time::Instant::now();
        vpn.stop();
        let r = t.join().unwrap();
        assert!(
            matches!(&r, Err(VpnError::Connect(m)) if m == "cancelled"),
            "{r:?}"
        );
        assert!(start.elapsed() < Duration::from_secs(5));
        // Idle again: a second stop is harmless and connect is allowed.
        vpn.stop();
    }

    #[test]
    fn invalid_profiles_are_rejected_before_any_network_use() {
        let host: Arc<dyn Host> = Arc::new(Recorder::default());
        for (name, edit) in [
            (
                "no gateways",
                Box::new(|p: &mut Profile| p.gateways.clear()) as Box<dyn Fn(&mut Profile)>,
            ),
            ("zero shards", Box::new(|p| p.shards = 0)),
            ("bad peer id", Box::new(|p| p.server_peer_id = "zz".into())),
            ("bad suite", Box::new(|p| p.suite = 200)),
            ("short window", Box::new(|p| p.dead_after_secs = 10)),
        ] {
            let mut p = profile();
            edit(&mut p);
            assert!(
                matches!(session_params(p, &host), Err(VpnError::InvalidProfile(_))),
                "{name}"
            );
        }
        assert!(session_params(profile(), &host).is_ok());
    }

    #[test]
    fn running_engine_counts_tun_traffic_and_reports_a_lost_gateway() {
        let host = Arc::new(Recorder::default());
        let rt = Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let server_identity = IdentityKeyPair::generate(suite.sig()).unwrap();
        let server_kem = KemKeyPair::generate(suite.kem()).unwrap();
        let client_identity = IdentityKeyPair::generate(suite.sig()).unwrap();
        let gw_peer_id = server_identity.peer_id();
        let gateway = Arc::new(Gateway::new(
            server_identity,
            server_kem,
            PeerAllowlist::AllowAny,
        ));
        let (c_io, s_io) = tokio::io::duplex(65_536);
        let gw_task = rt.spawn(Arc::clone(&gateway).serve_h2_io(s_io));
        let mut mux = rt.block_on(async {
            Tunnel::new()
                .connect_over_io(c_io, "gw.test")
                .await
                .unwrap()
                .handshake(suite, &client_identity, gw_peer_id)
                .await
                .unwrap()
                .into_multiplexed()
        });
        let route = rt.block_on(mux.wait_route_config()).unwrap();

        let engine = Engine {
            rt,
            host: host.clone() as Arc<dyn Host>,
            state: Connected {
                mux,
                route,
                suite,
                identity: client_identity,
            },
        };
        let info = engine.route();
        assert!(info.assigned_ipv4.is_some());

        let (tun, app) = UnixDatagram::pair().unwrap();
        tun.set_nonblocking(true).unwrap();
        let engine = engine
            .run(tun.as_fd().try_clone_to_owned().unwrap())
            .unwrap();
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[3] = 28;
        app.send(&pkt).unwrap();
        wait_until(|| engine.stats().tx_packets == 1);
        assert_eq!(engine.stats().tx_bytes, 28);

        // A deliberate stop reports nothing; a dead gateway reports once.
        gw_task.abort();
        wait_until(|| !host.0.lock().unwrap().is_empty());
        assert_eq!(host.0.lock().unwrap().len(), 1);
        assert_eq!(host.0.lock().unwrap()[0].0, State::Disconnected);
        engine.stop();
        assert_eq!(host.0.lock().unwrap().len(), 1);
    }

    fn wait_until(mut cond: impl FnMut() -> bool) {
        for _ in 0..250 {
            if cond() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("condition not reached in 5 s");
    }
}
