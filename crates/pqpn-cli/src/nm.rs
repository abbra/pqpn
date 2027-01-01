//! `NetworkManager` VPN plugin service (`nm-pqpn-service`) and CLI helpers.
//!
//! `NetworkManager` starts this program (as root) when a `pqpn` VPN connection
//! is activated and drives it over D-Bus via
//! `org.freedesktop.NetworkManager.VPN.Plugin`. The service:
//!
//! 1. translates the connection's `vpn.data` into the same settings used by
//!    `pqpn connect` (either referencing a `config=<profile.toml>` or inline
//!    `gateway`, `server-peer-id`, `identity`, `sni`, `ca-cert`, `suite`,
//!    `shards`, `routes`),
//! 2. establishes the post-quantum tunnel (`NetworkManager` installs the host
//!    route to `gateway` via the underlying interface so the tunnel's own
//!    traffic never loops),
//! 3. creates a TUN device in the host network namespace and bridges it to the
//!    tunnel,
//! 4. reports `tundev`, the assigned IPv4 address, routes, DNS and MTU back via
//!    the `Config` and `Ip4Config` signals so `NetworkManager` owns addressing,
//!    routing, DNS and desktop UI status,
//! 5. opens a new tunnel for the same TUN device when the gateway goes away,
//!    for example because it restarts.
//!
//! Root (or `CAP_NET_ADMIN`) is required for the host TUN device; this path
//! complements the unprivileged `--netns` mode.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use clap::Parser;
use pqpn_proto::{IpNet, RouteConfig};
use pqpn_transport::{PacketDevice, SocketHook};
use tokio::sync::{Mutex, oneshot};
use zbus::fdo;
use zbus::object_server::SignalEmitter;
use zbus::zvariant::{OwnedValue, Value};

use crate::config::SuiteArg;
use crate::kuipa_shim::{KuipaPrompter, RunAs};
use crate::{
    CliError, ConnectArgs, ConnectError, ConnectFailure, ConnectSettings, Established,
    open_session, resolve_connect,
};

/// Object path every `NetworkManager` VPN plugin exports.
const PLUGIN_PATH: &str = "/org/freedesktop/NetworkManager/VPN/Plugin";
/// Default D-Bus service name (overridden by `--bus-name`).
const DEFAULT_BUS_NAME: &str = "org.freedesktop.NetworkManager.pqpn";

/// `NMVpnServiceState`.
mod state {
    pub const INIT: u32 = 1;
    pub const STARTING: u32 = 3;
    pub const STARTED: u32 = 4;
    pub const STOPPING: u32 = 5;
    pub const STOPPED: u32 = 6;
}

/// `NMVpnPluginFailure`.
mod failure {
    pub const CONNECT_FAILED: u32 = 1;
}

type Setting = HashMap<String, OwnedValue>;
type Connection = HashMap<String, Setting>;

/// Aborts a spawned task when dropped so cancelling the activation task
/// immediately closes the TUN device and tears down the interface.
struct AbortOnDrop(tokio::task::JoinHandle<Vec<Vec<u8>>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Default)]
struct Inner {
    state: u32,
    interactive: bool,
    task: Option<tokio::task::JoinHandle<()>>,
    pending_secret: Option<oneshot::Sender<HashMap<String, String>>>,
    /// UUID and name of the connection this process runs.
    connection: (String, String),
    /// Who may ask about it, besides root: the user it runs as.
    viewer: Option<u32>,
    shares: Option<pqpn_transport::PushedShares>,
    /// The gateway went away and [`reconnect`] is trying to get it back.
    reconnecting: bool,
}

/// What a running connection tells its user (`pqpn nm shares`), on the same
/// object as [`Plugin`]. The D-Bus policy lets everyone call it, so it checks
/// the caller itself.
struct ClientInfo {
    inner: Arc<Mutex<Inner>>,
}

#[zbus::interface(name = "org.pqpn.Client1")]
impl ClientInfo {
    /// UUID and name of the connection, and a JSON array of the services shared
    /// with this device (`null` if the gateway does not push them), or the JSON
    /// string `"reconnecting"` while there is no tunnel to the gateway.
    async fn shares(
        &self,
        #[zbus(header)] header: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> fdo::Result<(String, String, String)> {
        let sender = header
            .sender()
            .ok_or_else(|| fdo::Error::AccessDenied("no sender".into()))?;
        let caller = fdo::DBusProxy::new(conn)
            .await?
            .get_connection_unix_user(sender.to_owned().into())
            .await?;
        let inner = self.inner.lock().await;
        if caller != 0 && Some(caller) != inner.viewer {
            return Err(fdo::Error::AccessDenied(
                "this connection belongs to another user".into(),
            ));
        }
        let answer = if inner.reconnecting {
            "reconnecting".into()
        } else {
            let shares = inner.shares.as_ref();
            serde_json::json!(shares.and_then(crate::status::current_shares))
        };
        let json = serde_json::to_string(&answer).map_err(|e| fdo::Error::Failed(e.to_string()))?;
        let (uuid, name) = inner.connection.clone();
        Ok((uuid, name, json))
    }
}

struct Plugin {
    inner: Arc<Mutex<Inner>>,
    conn: zbus::Connection,
    persist: bool,
}

impl Plugin {
    fn emitter(&self) -> zbus::Result<SignalEmitter<'static>> {
        SignalEmitter::new(&self.conn, PLUGIN_PATH)
    }
}

#[zbus::interface(name = "org.freedesktop.NetworkManager.VPN.Plugin")]
impl Plugin {
    async fn connect(&self, connection: Connection) -> fdo::Result<()> {
        self.start(connection, false).await
    }

    async fn connect_interactive(
        &self,
        connection: Connection,
        details: HashMap<String, OwnedValue>,
    ) -> fdo::Result<()> {
        tracing::debug!(
            bus = ?self.conn.unique_name(),
            detail_keys = ?details.into_keys().collect::<Vec<_>>(),
            "ConnectInteractive called"
        );
        self.start(connection, true).await
    }

    /// Ask `NetworkManager` for `"vpn"` secrets when `kuipa-ask-passphrase` or
    /// `kuipa-ask-passkey-pin` is enabled in `vpn.data` and the requested
    /// secret is not already supplied.
    fn need_secrets(&self, mut connection: Connection) -> String {
        let Some(vpn) = connection.remove("vpn") else {
            return String::new();
        };
        let data = vpn_string_map(&vpn, "data").unwrap_or_default();
        let secrets = vpn_string_map(&vpn, "secrets").unwrap_or_default();
        let asks_pw = data
            .get("kuipa-ask-passphrase")
            .is_some_and(|v| matches!(v.trim(), "yes" | "true" | "1"));
        let asks_pin = data
            .get("kuipa-ask-passkey-pin")
            .is_some_and(|v| matches!(v.trim(), "yes" | "true" | "1"));
        let missing_pw = asks_pw && secrets.get("kuipa-passphrase").is_none_or(String::is_empty);
        let missing_pin = asks_pin
            && secrets
                .get("kuipa-passkey-pin")
                .is_none_or(String::is_empty);
        if missing_pw || missing_pin {
            tracing::debug!(
                bus = ?self.conn.unique_name(),
                missing_pw,
                missing_pin,
                "requesting kuipa secret(s) from NetworkManager"
            );
            "vpn".to_owned()
        } else {
            String::new()
        }
    }

    async fn new_secrets(&self, mut connection: Connection) {
        let secrets = connection
            .remove("vpn")
            .and_then(|vpn| vpn_string_map(&vpn, "secrets").ok())
            .unwrap_or_default();
        tracing::debug!(
            bus = ?self.conn.unique_name(),
            secret_keys = ?secrets.keys().collect::<Vec<_>>(),
            "received NewSecrets from NetworkManager"
        );
        if let Some(tx) = self.inner.lock().await.pending_secret.take() {
            let _ = tx.send(secrets);
        }
    }

    async fn disconnect(&self) -> fdo::Result<()> {
        tracing::info!("NetworkManager requested disconnect");
        self.set_state(state::STOPPING).await;
        let task = {
            let mut inner = self.inner.lock().await;
            inner.shares = None;
            inner.reconnecting = false;
            inner.task.take()
        };
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
        self.set_state(state::STOPPED).await;
        if !self.persist {
            schedule_exit(0);
        }
        Ok(())
    }

    fn set_config(&self, config: HashMap<String, OwnedValue>) {
        tracing::debug!(
            bus = ?self.conn.unique_name(),
            keys = ?config.into_keys().collect::<Vec<_>>(),
            "ignoring external SetConfig (config is reported internally)"
        );
    }

    fn set_ip4_config(&self, config: HashMap<String, OwnedValue>) {
        tracing::debug!(
            bus = ?self.conn.unique_name(),
            keys = ?config.into_keys().collect::<Vec<_>>(),
            "ignoring external SetIp4Config (config is reported internally)"
        );
    }

    fn set_ip6_config(&self, config: HashMap<String, OwnedValue>) {
        tracing::debug!(
            bus = ?self.conn.unique_name(),
            keys = ?config.into_keys().collect::<Vec<_>>(),
            "ignoring external SetIp6Config (config is reported internally)"
        );
    }

    async fn set_failure(&self, reason: &str) {
        tracing::warn!(bus = ?self.conn.unique_name(), %reason, "NetworkManager reported failure");
        if let Ok(e) = self.emitter() {
            let _ = Self::failure(&e, failure::CONNECT_FAILED).await;
        }
        self.set_state(state::STOPPED).await;
    }

    #[zbus(property)]
    async fn state(&self) -> u32 {
        self.inner.lock().await.state
    }

    #[zbus(signal, name = "StateChanged")]
    async fn emit_state_changed(emitter: &SignalEmitter<'_>, state: u32) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn config(
        emitter: &SignalEmitter<'_>,
        config: HashMap<&str, Value<'_>>,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn ip4_config(
        emitter: &SignalEmitter<'_>,
        config: HashMap<&str, Value<'_>>,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn ip6_config(
        emitter: &SignalEmitter<'_>,
        config: HashMap<&str, Value<'_>>,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn failure(emitter: &SignalEmitter<'_>, reason: u32) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn secrets_required(
        emitter: &SignalEmitter<'_>,
        message: &str,
        secrets: Vec<&str>,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn banner(emitter: &SignalEmitter<'_>, banner: &str) -> zbus::Result<()>;
}

/// Interactive `kuipa` prompter backed by `NetworkManager`'s `SecretsRequired`
/// / `NewSecrets` / `Banner` D-Bus protocol.
struct NmPrompter {
    conn: zbus::Connection,
    shared: Arc<Mutex<Inner>>,
}

impl KuipaPrompter for NmPrompter {
    fn prompt_secret<'a>(
        &'a self,
        message: &'a str,
        secret_key: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String, CliError>> + Send + 'a>> {
        Box::pin(async move {
            let rx = {
                let mut guard = self.shared.lock().await;
                if !guard.interactive {
                    return Err(format!(
                        "kuipa requires interactive input (`{message}`) but NetworkManager did not call ConnectInteractive"
                    )
                    .into());
                }
                let (tx, rx) = oneshot::channel();
                guard.pending_secret = Some(tx);
                rx
            };
            let emitter = SignalEmitter::new(&self.conn, PLUGIN_PATH)
                .map_err(|e| format!("cannot create NM signal emitter: {e}"))?;
            Plugin::secrets_required(&emitter, message, vec![secret_key])
                .await
                .map_err(|e| format!("failed to emit NM SecretsRequired: {e}"))?;

            let secrets = tokio::time::timeout(Duration::from_secs(120), rx)
                .await
                .map_err(|_| format!("timed out waiting for user secret (`{message}`)"))?
                .map_err(|_| "NetworkManager cancelled interactive secret prompt")?;

            secrets
                .get(secret_key)
                .filter(|v| !v.is_empty())
                .or_else(|| secrets.values().find(|v| !v.is_empty()))
                .cloned()
                .ok_or_else(|| {
                    format!("NetworkManager returned no value for `{secret_key}` (`{message}`)")
                        .into()
                })
        })
    }

    fn notify(&self, message: &str) {
        tracing::info!(notice = %message, "kuipa interactive notice");
        let conn = self.conn.clone();
        let msg = message.to_owned();
        tokio::spawn(async move {
            if let Ok(emitter) = SignalEmitter::new(&conn, PLUGIN_PATH) {
                let _ = Plugin::banner(&emitter, &msg).await;
            }
        });
    }
}

impl Plugin {
    async fn set_state(&self, new: u32) {
        self.inner.lock().await.state = new;
        if let Ok(e) = self.emitter() {
            let _ = Self::emit_state_changed(&e, new).await;
            let _ = self.state_changed(&e).await;
        }
    }

    /// Report why a connection cannot start and stop this process, which may
    /// have given up root already.
    fn refuse(&self, error: &dyn std::error::Error) -> fdo::Error {
        tracing::error!(%error, "cannot start the connection");
        if !self.persist {
            schedule_exit(1);
        }
        fdo::Error::InvalidArgs(error.to_string())
    }

    /// Validate the request synchronously (so `NetworkManager` gets an
    /// immediate error for bad settings), then run the tunnel in the background.
    async fn start(&self, connection: Connection, interactive: bool) -> fdo::Result<()> {
        let mut inner = self.inner.lock().await;
        if inner.task.is_some() {
            return Err(fdo::Error::Failed("a connection is already active".into()));
        }
        let vpn = connection
            .get("vpn")
            .ok_or_else(|| fdo::Error::InvalidArgs("missing vpn setting".into()))?;
        let data =
            vpn_string_map(vpn, "data").map_err(|e| fdo::Error::InvalidArgs(e.to_string()))?;
        let exit_node =
            exit_node_override(&data).map_err(|e| fdo::Error::InvalidArgs(e.to_string()))?;
        // NetworkManager's `vpn.persistent`: stay connected until told otherwise.
        let persistent = vpn
            .get("persistent")
            .is_some_and(|v| v.downcast_ref::<bool>().unwrap_or(false));
        let (mut settings, tun) = match prepare(&connection, &data).await {
            Ok(prepared) => prepared,
            // Perhaps no longer root, so of no use to another connection.
            Err(e) => return Err(self.refuse(&*e)),
        };
        inner.state = state::STARTING;
        inner.interactive = interactive;
        inner.pending_secret = None;
        inner.shares = None;
        inner.reconnecting = false;
        inner.connection = (
            connection_field(&connection, "uuid"),
            connection_field(&connection, "id"),
        );
        inner.viewer = Some(pqpn_tun::effective_uid());
        let shared = Arc::clone(&self.inner);
        let conn = self.conn.clone();
        let persist = self.persist;
        let prompter: Arc<dyn KuipaPrompter> = Arc::new(NmPrompter {
            conn: conn.clone(),
            shared: Arc::clone(&shared),
        });
        settings.kuipa.prompter = Some(Arc::clone(&prompter));
        if let Some(enroll) = settings.kuipa_enroll.as_mut() {
            enroll.prompter = Some(prompter);
        }
        inner.task = Some(tokio::spawn(async move {
            let emitter = match SignalEmitter::new(&conn, PLUGIN_PATH) {
                Ok(e) => e,
                Err(err) => {
                    tracing::error!(%err, "cannot create signal emitter");
                    let mut guard = shared.lock().await;
                    guard.state = state::STOPPED;
                    guard.task = None;
                    return;
                }
            };
            let _ = Plugin::emit_state_changed(&emitter, state::STARTING).await;
            let options = TunnelOptions {
                exit_node,
                persistent,
            };
            if let Err(err) = run_tunnel(&emitter, &shared, settings, options, tun).await {
                tracing::error!(error = %err, "tunnel failed");
                {
                    let mut guard = shared.lock().await;
                    guard.state = state::STOPPED;
                    guard.reconnecting = false;
                    guard.task = None;
                }
                let _ = Plugin::failure(&emitter, failure::CONNECT_FAILED).await;
                let _ = Plugin::emit_state_changed(&emitter, state::STOPPED).await;
                if !persist {
                    schedule_exit(1);
                }
            }
        }));
        Ok(())
    }
}

/// Exit shortly after returning from the current D-Bus call.
fn schedule_exit(code: i32) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        std::process::exit(code);
    });
}

/// Convert an IPv4 address to the network-byte-order `u32` expected by
/// `NetworkManager`'s D-Bus API.
fn ne(ip: Ipv4Addr) -> u32 {
    u32::from_ne_bytes(ip.octets())
}

/// An address as `NetworkManager`'s D-Bus API expects it: a network-byte-order
/// `u32`, or 16 bytes for IPv6.
fn nm_address(ip: IpAddr) -> Value<'static> {
    match ip {
        IpAddr::V4(v4) => Value::from(ne(v4)),
        IpAddr::V6(v6) => Value::from(v6.octets().to_vec()),
    }
}

/// The gateway's address, IPv4 if it has one.
async fn resolve_gateway(server: &str) -> Result<IpAddr, CliError> {
    let addresses: Vec<IpAddr> = tokio::net::lookup_host(server)
        .await
        .map_err(|e| format!("cannot resolve {server}: {e}"))?
        .map(|a| a.ip().to_canonical())
        .collect();
    addresses
        .iter()
        .find(|ip| ip.is_ipv4())
        .or(addresses.first())
        .copied()
        .ok_or_else(|| format!("{server} has no address").into())
}

/// An address no network uses (RFC 5737, RFC 3849), to look up the default
/// route of the same family as `ip`.
fn default_route_probe(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => Ipv4Addr::new(192, 0, 2, 1).into(),
        IpAddr::V6(_) => Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into(),
    }
}

/// How long to try to get a lost gateway back: enough for it to reboot. The
/// routes stay meanwhile, so traffic meant for the VPN waits rather than going
/// around it, but the user should learn at some point that it is gone.
const RECONNECT_FOR: Duration = Duration::from_secs(5 * 60);
/// For one attempt. A gateway that is down may not answer at all.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(45);
/// A tunnel that lasted less is a continuation of the outage before it.
const STABLE_AFTER: Duration = Duration::from_secs(30);
/// How often a gateway may refuse us before we believe it. One that is
/// shutting down can look the same.
const MAX_REFUSALS: u32 = 3;

/// How long to wait before attempt `n` (from 0): 1, 2, 4, 8 and then 15 seconds.
fn reconnect_delay(n: u32) -> Duration {
    Duration::from_secs(1 << n.min(4)).min(Duration::from_secs(15))
}

/// A loss of the gateway, which may take several attempts, and even tunnels, to end.
struct Outage {
    since: tokio::time::Instant,
    attempts: u32,
    refusals: u32,
}

impl Outage {
    fn new() -> Self {
        Self {
            since: tokio::time::Instant::now(),
            attempts: 0,
            refusals: 0,
        }
    }

    /// Whether to try again after an attempt that ended with `failure`.
    fn goes_on(&mut self, failure: ConnectFailure, persistent: bool) -> bool {
        match failure {
            ConnectFailure::Final => return false,
            ConnectFailure::Refused => {
                self.refusals += 1;
                if self.refusals >= MAX_REFUSALS {
                    return false;
                }
            }
            ConnectFailure::Unreachable => self.refusals = 0,
        }
        persistent || self.since.elapsed() < RECONNECT_FOR
    }
}

/// Stands in for the user while reconnecting: nobody waits for a prompt then.
struct Unattended {
    inner: Arc<dyn KuipaPrompter>,
    /// `kuipa` wanted something from the user.
    asked: Arc<AtomicBool>,
}

impl KuipaPrompter for Unattended {
    fn prompt_secret<'a>(
        &'a self,
        _message: &'a str,
        _secret_key: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String, CliError>> + Send + 'a>> {
        self.asked.store(true, Ordering::Relaxed);
        Box::pin(async { Err("the key must be opened by the user; connect again".into()) })
    }

    fn notify(&self, message: &str) {
        self.asked.store(true, Ordering::Relaxed);
        self.inner.notify(message);
    }
}

/// Settings to reconnect with. The DNS server may be behind the lost tunnel, so
/// use the address the gateway had, and its name only in every other attempt.
fn reconnect_settings(
    settings: &ConnectSettings,
    gateway_ip: IpAddr,
    attempt: u32,
) -> ConnectSettings {
    let mut settings = settings.clone();
    if attempt.is_multiple_of(2)
        && let Some(port) = settings
            .server
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse().ok())
    {
        settings.server = std::net::SocketAddr::new(gateway_ip, port).to_string();
    }
    settings
}

/// Open a new session after the last one was lost.
async fn reconnect(
    settings: &ConnectSettings,
    gateway_ip: IpAddr,
    hook: Option<&SocketHook>,
    persistent: bool,
    outage: &mut Outage,
) -> Result<Established, CliError> {
    let asked = Arc::new(AtomicBool::new(false));
    loop {
        // All clients of a restarted gateway come back at once: spread them a little.
        let jitter = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |t| t.subsec_millis());
        tokio::time::sleep(
            reconnect_delay(outage.attempts) + Duration::from_millis(u64::from(jitter)),
        )
        .await;
        let mut settings = reconnect_settings(settings, gateway_ip, outage.attempts);
        if let Some(inner) = settings.kuipa.prompter.take() {
            let unattended: Arc<dyn KuipaPrompter> = Arc::new(Unattended {
                inner,
                asked: Arc::clone(&asked),
            });
            if let Some(enroll) = settings.kuipa_enroll.as_mut() {
                enroll.prompter = Some(Arc::clone(&unattended));
            }
            settings.kuipa.prompter = Some(unattended);
        }
        outage.attempts += 1;
        let session = open_session(&settings, settings.shards, hook.cloned());
        let (error, failure): (CliError, _) =
            match tokio::time::timeout(ATTEMPT_TIMEOUT, session).await {
                Ok(Ok(established)) => return Ok(established),
                Ok(Err(e)) => {
                    let failure = e
                        .downcast_ref::<ConnectError>()
                        .map_or(ConnectFailure::Final, |e| e.failure);
                    (e, failure)
                }
                Err(_) => (
                    "the gateway does not answer".into(),
                    ConnectFailure::Unreachable,
                ),
            };
        // Do not make a security key blink again and again.
        let failure = if asked.load(Ordering::Relaxed) {
            ConnectFailure::Final
        } else {
            failure
        };
        if !outage.goes_on(failure, persistent) {
            return Err(error);
        }
        tracing::warn!(%error, attempt = outage.attempts, "cannot reconnect yet");
    }
}

/// What the connection says about the tunnel, besides the session settings.
#[derive(Clone, Copy)]
struct TunnelOptions {
    exit_node: Option<bool>,
    persistent: bool,
}

/// The body of an activation: connect, create the TUN (unless given), report, then pump
/// packets, over a new tunnel if one is lost, until that fails or `Disconnect()` aborts
/// this task.
async fn run_tunnel(
    emitter: &SignalEmitter<'_>,
    shared: &Arc<Mutex<Inner>>,
    settings: ConnectSettings,
    options: TunnelOptions,
    tun: Option<Tun>,
) -> Result<(), CliError> {
    let gateway_ip = resolve_gateway(&settings.server).await?;
    // NetworkManager pins a host route to the gateway on the default-route
    // device. On a host whose gateway is reached over another NIC (a separate
    // management NIC holds the default route) that route is wrong, so keep the
    // control connection on the interface it uses now, before NM changes routes.
    let gateway_dev = pqpn_tun::route_interface(gateway_ip).ok();
    // Do not tell NetworkManager the gateway's address then: its route would cut
    // off all other sessions, such as `pqpn manage`. The route in use now is more
    // specific than a default route through the tunnel, so it stays in effect.
    let default_dev = pqpn_tun::route_interface(default_route_probe(gateway_ip)).ok();
    let pin_gateway = default_dev.is_none() || gateway_dev.is_none() || gateway_dev == default_dev;
    let socket_hook = gateway_dev
        .map(|ifname| SocketHook::new(move |sock| sock.bind_device(Some(ifname.as_bytes()))));
    let mut established = open_session(&settings, settings.shards, socket_hook.clone()).await?;

    let (fd, tundev) = match tun {
        Some(tun) => tun,
        None => open_tun()?,
    };
    let device = Arc::new(pqpn_tun::TunDevice::new(fd)?);
    let mut reported: Option<RouteConfig> = None;
    let mut outage: Option<Outage> = None;
    loop {
        let Established { mux, route, .. } = established;
        let opened = tokio::time::Instant::now();
        drop_queued_packets(&*device);
        let mut bridge = AbortOnDrop(mux.bridge_packet_device(Arc::clone(&device)).await?);
        if reported.as_ref() != Some(&route) {
            let pinned = pin_gateway.then_some(gateway_ip);
            report_config(emitter, &tundev, &route, &settings.routes, options, pinned).await?;
        }
        let first = reported.replace(route).is_none();
        {
            let mut inner = shared.lock().await;
            inner.state = state::STARTED;
            inner.reconnecting = false;
            inner.shares = Some(mux.shares());
        }
        if first {
            Plugin::emit_state_changed(emitter, state::STARTED).await?;
            tracing::info!(%tundev, "VPN started");
        } else {
            tracing::info!(%tundev, "VPN reconnected");
        }

        // Runs until the tunnel or TUN device fails (a disconnect aborts this task
        // and drops `bridge`, immediately closing the TUN fd).
        let _ = (&mut bridge.0).await;
        let reason = mux.termination().map_or("unknown", |(reason, _)| reason);
        if reason.starts_with("packet_device") {
            return Err(format!("the network device failed ({reason})").into());
        }
        {
            let mut inner = shared.lock().await;
            inner.reconnecting = true;
            inner.shares = None;
        }
        tracing::warn!(reason, "tunnel to the gateway closed; reconnecting");
        let outage = match &mut outage {
            Some(outage) if opened.elapsed() < STABLE_AFTER => outage,
            other => other.insert(Outage::new()),
        };
        established = reconnect(
            &settings,
            gateway_ip,
            socket_hook.as_ref(),
            options.persistent,
            outage,
        )
        .await
        .map_err(|e| format!("tunnel to the gateway closed ({reason}); cannot reconnect: {e}"))?;
    }
}

/// Forget what programs sent while there was no tunnel: they have given up or
/// sent it again.
fn drop_queued_packets(device: &impl PacketDevice) {
    let mut buf = vec![0u8; 65_536];
    while let Some(Ok(1..)) = device.try_read_packet(&mut buf) {}
}

/// Tell `NetworkManager` which addresses, routes and DNS servers to use with
/// `tundev`. `gateway` is the address to keep outside the tunnel, if it should.
async fn report_config(
    emitter: &SignalEmitter<'_>,
    tundev: &str,
    route: &RouteConfig,
    extra_routes: &[IpNet],
    options: TunnelOptions,
    gateway: Option<IpAddr>,
) -> Result<(), CliError> {
    let address = route
        .assigned_ipv4
        .ok_or("gateway did not assign an IPv4 address")?;
    let (v4_routes, default_route) =
        nm_ipv4_routes(route.routes.iter().chain(extra_routes), options.exit_node);
    let dns: Vec<u32> = route
        .dns_servers
        .iter()
        .filter_map(|d| match d {
            IpAddr::V4(v4) => Some(ne(*v4)),
            IpAddr::V6(_) => None,
        })
        .collect();
    let ip6 = nm_ip6_config(route, extra_routes);
    // `~` makes these routing-only domains: just these names use the pushed
    // resolvers; the rest keep the host's own.
    let domains: Vec<String> = route.dns_domains.iter().map(|d| format!("~{d}")).collect();

    let mut config: HashMap<&str, Value<'_>> = HashMap::new();
    config.insert("tundev", Value::from(tundev));
    // NetworkManager requires an address. A route to our own is harmless.
    config.insert("gateway", nm_address(gateway.unwrap_or(address.into())));
    config.insert("mtu", Value::from(u32::from(route.mtu)));
    config.insert("has-ip4", Value::from(true));
    config.insert("has-ip6", Value::from(ip6.is_some()));
    Plugin::config(emitter, config).await?;

    let mut ip4: HashMap<&str, Value<'_>> = HashMap::new();
    ip4.insert("address", Value::from(ne(address)));
    ip4.insert("prefix", Value::from(32u32));
    ip4.insert("mtu", Value::from(u32::from(route.mtu)));
    ip4.insert("never-default", Value::from(!default_route));
    if !dns.is_empty() {
        ip4.insert("dns", Value::from(dns));
    }
    if !domains.is_empty() {
        ip4.insert("domains", Value::from(domains.clone()));
    }
    if !v4_routes.is_empty() {
        ip4.insert("routes", Value::from(v4_routes));
    }
    Plugin::ip4_config(emitter, ip4).await?;
    if let Some(mut ip6) = ip6 {
        if ip6.contains_key("dns") && !domains.is_empty() {
            ip6.insert("domains", Value::from(domains));
        }
        Plugin::ip6_config(emitter, ip6).await?;
    }
    tracing::info!(%address, "reported the addresses and routes to NetworkManager");
    Ok(())
}

fn nm_ipv4_routes<'a>(
    routes: impl Iterator<Item = &'a IpNet>,
    exit_node: Option<bool>,
) -> (Vec<Vec<u32>>, bool) {
    let mut v4_routes = Vec::new();
    let mut default_route = false;
    for net in routes {
        match *net {
            IpNet::V4 { prefix_len: 0, .. } => default_route = true,
            IpNet::V4 {
                network,
                prefix_len,
            } => v4_routes.push(vec![ne(network), u32::from(prefix_len), 0, 0]),
            IpNet::V6 { .. } => {} // nm_ip6_config
        }
    }
    (v4_routes, exit_node.unwrap_or(default_route))
}

/// The smallest MTU IPv6 works with (RFC 8200).
const IPV6_MIN_MTU: u16 = 1280;

/// `Ip6Config` for the plugin, or `None` when the gateway gives us no usable
/// IPv6 address. The `exit-node` setting is about IPv4 only: IPv6 has a default
/// route exactly when the gateway or the profile names `::/0`.
fn nm_ip6_config(
    route: &RouteConfig,
    extra: &[IpNet],
) -> Option<HashMap<&'static str, Value<'static>>> {
    let mut routes = Vec::new();
    let mut default_route = false;
    for net in route.routes.iter().chain(extra) {
        match *net {
            IpNet::V6 { prefix_len: 0, .. } => default_route = true,
            IpNet::V6 {
                network,
                prefix_len,
            } => routes.push((
                network.octets().to_vec(),
                u32::from(prefix_len),
                Ipv6Addr::UNSPECIFIED.octets().to_vec(),
                0u32,
            )),
            IpNet::V4 { .. } => {}
        }
    }
    let Some(address) = route.assigned_ipv6 else {
        if default_route || !routes.is_empty() {
            tracing::warn!("the gateway assigned no IPv6 address: skipping IPv6 routes");
        }
        return None;
    };
    if route.mtu < IPV6_MIN_MTU {
        tracing::warn!(mtu = route.mtu, "the tunnel MTU is too small for IPv6");
        return None;
    }
    let dns: Vec<Vec<u8>> = route
        .dns_servers
        .iter()
        .filter_map(|d| match d {
            IpAddr::V6(v6) => Some(v6.octets().to_vec()),
            IpAddr::V4(_) => None,
        })
        .collect();

    let mut ip6: HashMap<&str, Value<'_>> = HashMap::new();
    ip6.insert("address", nm_address(address.into()));
    ip6.insert("prefix", Value::from(128u32));
    ip6.insert("mtu", Value::from(u32::from(route.mtu)));
    ip6.insert("never-default", Value::from(!default_route));
    if !dns.is_empty() {
        ip6.insert("dns", Value::from(dns));
    }
    if !routes.is_empty() {
        ip6.insert("routes", Value::from(routes));
    }
    Some(ip6)
}

fn exit_node_override(data: &HashMap<String, String>) -> Result<Option<bool>, CliError> {
    match data.get("exit-node").map(String::as_str) {
        None => Ok(None),
        Some("yes") => Ok(Some(true)),
        Some("no") => Ok(Some(false)),
        Some(_) => Err("exit-node must be yes or no".into()),
    }
}

/// Secrets `kuipa` may ask for while connecting (`classify_prompt_key`).
const ASKED_SECRETS: [&str; 4] = [
    "kuipa-passphrase",
    "kuipa-passkey-pin",
    "kuipa-password",
    "kuipa-response",
];

/// `vpn.data` telling `NetworkManager` to ask for them each time and never store
/// them. Without it, it drops what an unprivileged user's desktop answers.
fn ask_each_time() -> impl Iterator<Item = (String, String)> {
    ASKED_SECRETS
        .iter()
        .map(|s| (format!("{s}-flags"), "2".to_owned()))
}

/// Translate `NetworkManager` VPN data into arguments for the shared settings resolver.
fn connect_argv(data: &HashMap<String, String>) -> Result<Vec<OsString>, CliError> {
    for key in data.keys() {
        if !ASKED_SECRETS.contains(&key.strip_suffix("-flags").unwrap_or_default())
            && !matches!(
                key.as_str(),
                "config"
                    | "gateway"
                    | "sni"
                    | "server-peer-id"
                    | "identity"
                    | "client-cert"
                    | "ca-cert"
                    | "suite"
                    | "shards"
                    | "routes"
                    | "exit-node"
                    | "kuipa-bin"
                    | "kuipa-passphrase-file"
                    | "kuipa-passkey-pin-file"
                    | "kuipa-request"
                    | "kuipa-host-keytab"
                    | "kuipa-ask-passphrase"
                    | "kuipa-ask-passkey-pin"
                    | "service-type"
                    | "connection-type"
            )
        {
            return Err(format!("unknown vpn.data key `{key}`").into());
        }
    }
    let mut argv: Vec<OsString> = vec!["pqpn".into(), "--proxy".into()];
    let mut flag = |name: &str, value: Option<&String>| {
        if let Some(v) = value.filter(|v| !v.trim().is_empty()) {
            argv.push(name.into());
            argv.push(v.trim().into());
        }
    };
    flag("--config", data.get("config"));
    flag("--server", data.get("gateway"));
    flag("--sni", data.get("sni"));
    flag("--server-peer-id", data.get("server-peer-id"));
    flag("--identity", data.get("identity"));
    flag("--client-cert", data.get("client-cert"));
    flag("--ca-cert", data.get("ca-cert"));
    flag("--suite", data.get("suite"));
    flag("--shards", data.get("shards"));
    flag("--kuipa-bin", data.get("kuipa-bin"));
    flag("--kuipa-passphrase-file", data.get("kuipa-passphrase-file"));
    flag(
        "--kuipa-passkey-pin-file",
        data.get("kuipa-passkey-pin-file"),
    );
    flag("--kuipa-request", data.get("kuipa-request"));
    flag("--kuipa-host-keytab", data.get("kuipa-host-keytab"));
    if let Some(routes) = data.get("routes") {
        for r in routes.split(',').map(str::trim).filter(|r| !r.is_empty()) {
            argv.push("--route".into());
            argv.push(r.into());
        }
    }
    Ok(argv)
}

/// Wrapper so `ConnectArgs` can be parsed from an argv vector.
#[derive(Debug, Parser)]
struct ArgvParser {
    #[command(flatten)]
    args: ConnectArgs,
}

fn vpn_string_map(vpn: &Setting, field: &str) -> Result<HashMap<String, String>, CliError> {
    Ok(vpn
        .get(field)
        .map(|v| HashMap::<String, String>::try_from(v.try_clone()?))
        .transpose()
        .map_err(|e: zbus::zvariant::Error| format!("malformed vpn.{field}: {e}"))?
        .unwrap_or_default())
}

/// Read the settings, as root only while nobody else has a say in them.
///
/// The tunnel is the system's, but the profile, keys and `kuipa` seal may be a
/// user's: those name files to read and even the program to run. This process
/// then becomes that user, for good, before it uses any of them. Only the TUN
/// device needs root, and `NetworkManager` itself sets up addresses and routes.
/// The user is, for
///
/// - a private connection, the one it belongs to. An administrator has not seen
///   its settings at all, and `nm-pqpn-service.name` promises this to
///   `NetworkManager` (`supports-safe-private-file-access`);
/// - a connection of all users, whoever controls a file it names, or a file named
///   in a profile that only root controls.
async fn prepare(
    connection: &Connection,
    data: &HashMap<String, String>,
) -> Result<(ConnectSettings, Option<Tun>), CliError> {
    let private = private_user(connection)?;
    if pqpn_tun::effective_uid() != 0 && private.is_none() {
        return Ok((settings_from_connection(connection)?, None)); // a test, on the session bus
    }
    let user = match private {
        Some(name) => Some(RunAs::for_user(&name).await?),
        None => controlling_user(named_files(data)).await?,
    };
    if let Some(user) = user {
        let tun = become_user(&user)?;
        let mut settings = settings_from_connection(connection)?;
        settings.kuipa.run_as = Some(user);
        return Ok((settings, Some(tun)));
    }
    let mut settings = settings_from_connection(connection)?;
    let Some(user) = controlling_user(settings_files(&settings)).await? else {
        return Ok((settings, None));
    };
    let tun = become_user(&user)?;
    settings.kuipa.run_as = Some(user);
    Ok((settings, Some(tun)))
}

/// Files the connection itself names, the profile first.
fn named_files(data: &HashMap<String, String>) -> Vec<PathBuf> {
    [
        "config",
        "identity",
        "client-cert",
        "ca-cert",
        "kuipa-bin",
        "kuipa-passphrase-file",
        "kuipa-passkey-pin-file",
        "kuipa-host-keytab",
    ]
    .into_iter()
    .filter_map(|key| data.get(key).map(|v| (key, v.trim())))
    // A bare program name is looked up in the service's own `PATH`.
    .filter(|(key, v)| !v.is_empty() && (*key != "kuipa-bin" || v.contains('/')))
    .map(|(_, v)| PathBuf::from(v))
    .collect()
}

/// Files the resolved settings name.
fn settings_files(settings: &ConnectSettings) -> Vec<PathBuf> {
    let kuipa = &settings.kuipa;
    let mut files: Vec<Option<PathBuf>> = vec![
        settings.identity.clone(),
        settings.client_cert.clone(),
        settings.ca_cert.clone(),
        kuipa.bin.contains('/').then(|| PathBuf::from(&kuipa.bin)),
        kuipa.passphrase_file.clone(),
        kuipa.passkey_pin_file.clone(),
        kuipa.host_keytab.clone(),
    ];
    if let Some(enroll) = &settings.kuipa_enroll {
        files.extend([
            Some(enroll.enrollment_file.clone()),
            enroll.voucher_file.clone(),
            enroll.ephemeral_key.clone(),
        ]);
    }
    files.into_iter().flatten().collect()
}

/// The first user other than root who can change what one of `files` says.
async fn controlling_user(files: Vec<PathBuf>) -> Result<Option<RunAs>, CliError> {
    for file in files {
        // Off the executor: a home directory may be on a slow network file system.
        let uid = tokio::task::spawn_blocking(move || controlling_uid(&file)).await??;
        if let Some(uid) = uid {
            return RunAs::for_uid(uid).await.map(Some);
        }
    }
    Ok(None)
}

/// The first owner other than root met on the way to `path`: of a directory, a
/// symbolic link or the file. The owner of the file alone says little, since a
/// user can put a link to a file of root in its place.
///
/// Such a user can change the answer at any time, but only to their own
/// disadvantage: `None` means that every step is root's.
fn controlling_uid(path: &Path) -> Result<Option<u32>, CliError> {
    use std::os::unix::fs::MetadataExt;
    use std::path::Component;

    let steps = |p: &Path| -> Vec<OsString> {
        p.components()
            .rev()
            .filter(|c| *c != Component::CurDir)
            .map(|c| c.as_os_str().to_owned())
            .collect()
    };
    let mut todo = steps(&std::path::absolute(path)?);
    let mut at = PathBuf::from("/");
    let mut links = 0;
    while let Some(step) = todo.pop() {
        if step == ".." {
            at.pop();
            continue;
        }
        let next = at.join(&step);
        let meta = std::fs::symlink_metadata(&next)
            .map_err(|e| format!("cannot use {}: {e}", path.display()))?;
        if meta.uid() != 0 {
            return Ok(Some(meta.uid()));
        }
        if meta.is_symlink() {
            links += 1;
            if links > 40 {
                return Err(format!("too many symbolic links in {}", path.display()).into());
            }
            // An absolute target starts over: joining "/" replaces the path.
            todo.extend(steps(&std::fs::read_link(&next)?));
            continue;
        }
        if others_can_change(meta.mode(), meta.gid(), meta.is_dir()) {
            return Err(format!(
                "{} belongs to root but others can write to it; run `chmod go-w` on it",
                next.display()
            )
            .into());
        }
        at = next;
    }
    Ok(None)
}

/// Whether someone besides root can change something that belongs to root. In a
/// sticky directory such as `/tmp` they can only add files, which are then theirs.
const fn others_can_change(mode: u32, gid: u32, is_dir: bool) -> bool {
    let writable = mode & 0o002 != 0 || (mode & 0o020 != 0 && gid != 0);
    writable && !(is_dir && mode & 0o1000 != 0)
}

fn settings_from_connection(connection: &Connection) -> Result<ConnectSettings, CliError> {
    let vpn = connection
        .get("vpn")
        .ok_or("connection has no `vpn` setting")?;
    let data = vpn_string_map(vpn, "data")?;
    let secrets = vpn_string_map(vpn, "secrets")?;
    let argv = connect_argv(&data)?;
    let parsed = ArgvParser::try_parse_from(argv).map_err(|e| e.to_string())?;
    let (mut settings, _report) = resolve_connect(parsed.args)?;
    if let Some(pw) = secrets.get("kuipa-passphrase").filter(|s| !s.is_empty()) {
        settings.kuipa.passphrase_secret = Some(pw.clone());
    }
    if let Some(pin) = secrets.get("kuipa-passkey-pin").filter(|s| !s.is_empty()) {
        settings.kuipa.passkey_pin_secret = Some(pin.clone());
    }
    Ok(settings)
}

/// A text field of the `connection` setting, or an empty string.
fn connection_field(connection: &Connection, field: &str) -> String {
    connection
        .get("connection")
        .and_then(|c| c.get(field))
        .and_then(|v| v.downcast_ref::<String>().ok())
        .unwrap_or_default()
}

/// The one user a private connection belongs to (`user:NAME:` in
/// `connection.permissions`), or `None` when it is for all users.
///
/// Anything else is an error rather than "all users": those connections may run as root.
fn private_user(connection: &Connection) -> Result<Option<String>, CliError> {
    let Some(value) = connection
        .get("connection")
        .and_then(|c| c.get("permissions"))
    else {
        return Ok(None);
    };
    let entries = Vec::<String>::try_from(value.try_clone().map_err(|e| e.to_string())?)
        .map_err(|e| format!("malformed connection.permissions: {e}"))?;
    match entries.as_slice() {
        [] => Ok(None),
        [entry] => entry
            .strip_prefix("user:")
            .map(|rest| rest.strip_suffix(':').unwrap_or(rest))
            .filter(|name| !name.is_empty() && !name.contains(':'))
            .map(|name| Some(name.to_owned()))
            .ok_or_else(|| format!("unsupported connection.permissions entry `{entry}`").into()),
        _ => Err("a private connection must belong to exactly one user".into()),
    }
}

/// A TUN device and its name.
type Tun = (std::os::fd::OwnedFd, String);

fn open_tun() -> Result<Tun, CliError> {
    pqpn_tun::open_tun("pqpn%d").map_err(|e| {
        format!("cannot create TUN device (is the service running as root?): {e}").into()
    })
}

/// Create the TUN device, then continue as `user` for good.
fn become_user(user: &RunAs) -> Result<Tun, CliError> {
    let tun = open_tun()?;
    user.become_permanently()?;
    tracing::info!(
        user = user.name(),
        "continuing as the user whose files are used"
    );
    Ok(tun)
}

/// Parsed service command line.
struct ServiceArgs {
    bus_name: String,
    session_bus: bool,
    persist: bool,
}

fn parse_service_args(args: &[OsString]) -> Result<ServiceArgs, String> {
    let mut out = ServiceArgs {
        bus_name: DEFAULT_BUS_NAME.to_owned(),
        session_bus: false,
        persist: false,
    };
    let mut it = args.iter().map(|a| a.to_string_lossy().into_owned());
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--bus-name" => out.bus_name = it.next().ok_or("--bus-name needs a value")?,
            "--persist" => out.persist = true,
            // Test hook: serve on the session bus instead of the system bus.
            "--session-bus" => out.session_bus = true,
            "--debug" => {}
            other => return Err(format!("unknown argument `{other}`")),
        }
    }
    Ok(out)
}

/// Entry point when invoked as `nm-pqpn-service`: run until `NetworkManager`
/// disconnects it or `SIGTERM` arrives.
pub fn service_main(args: &[OsString]) -> ExitCode {
    let args = match parse_service_args(args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("nm-pqpn-service: {e}");
            return ExitCode::FAILURE;
        }
    };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("nm-pqpn-service: cannot start runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(serve(args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nm-pqpn-service: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn serve(args: ServiceArgs) -> zbus::Result<()> {
    let builder = if args.session_bus {
        zbus::connection::Builder::session()?
    } else {
        zbus::connection::Builder::system()?
    };
    // The plugin needs the connection to emit signals, so build it in two steps.
    let conn = builder.name(args.bus_name.as_str())?.build().await?;
    let shared = Arc::new(Mutex::new(Inner {
        state: state::INIT,
        ..Inner::default()
    }));
    let plugin = Plugin {
        inner: Arc::clone(&shared),
        conn: conn.clone(),
        persist: args.persist,
    };
    conn.object_server().at(PLUGIN_PATH, plugin).await?;
    let info = ClientInfo {
        inner: Arc::clone(&shared),
    };
    conn.object_server().at(PLUGIN_PATH, info).await?;
    tracing::info!(bus_name = %args.bus_name, "pqpn NetworkManager service ready");

    // Wait for SIGTERM/SIGINT so teardown cancels any active tunnel cleanly.
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = async {
            if let Some(ref mut s) = sigterm {
                s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {}
    }
    if let Some(task) = shared.lock().await.task.take() {
        task.abort();
        let _ = task.await;
    }
    if let Ok(emitter) = SignalEmitter::new(&conn, PLUGIN_PATH) {
        let _ = Plugin::emit_state_changed(&emitter, state::STOPPED).await;
    }
    Ok(())
}

// ── CLI helpers (`pqpn nm ...`) ────────────────────────────────────────────

const NAME_FILE: &str = include_str!("../dist/networkmanager/nm-pqpn-service.name");
const DBUS_CONF: &str = include_str!("../dist/networkmanager/nm-pqpn-service.conf");

/// Arguments of `pqpn nm install`.
#[derive(Debug, clap::Args)]
pub struct NmInstallArgs {
    /// Install under this root directory (for packaging); default `/`.
    #[arg(long, default_value = "/")]
    root: PathBuf,
    /// The pqpn binary the plugin service links to [default: this executable].
    #[arg(long)]
    program: Option<PathBuf>,
    /// Remove the plugin files instead of installing them.
    #[arg(long)]
    uninstall: bool,
}

/// Arguments of `pqpn nm add`.
#[derive(Debug, clap::Args)]
pub struct NmAddArgs {
    /// pqpn client profile (name or path) the connection is based on [default: `client`].
    #[arg(default_value = "client")]
    profile: String,
    /// Connection name shown in the desktop [default: `pqpn <profile>`].
    #[arg(long)]
    name: Option<String>,
    /// Copy all profile fields directly into `NetworkManager`'s `vpn.data`
    /// instead of referencing `config=<path>` (handy for editing via `nmcli`).
    #[arg(long)]
    inline: bool,
    /// Make the connection available to the current user only. Adding, changing
    /// and removing it then needs no administrator, but it ends with the user's session.
    #[arg(long)]
    only_me: bool,
}

/// Arguments of `pqpn nm keyfile`.
#[derive(Debug, clap::Args)]
pub struct NmKeyfileArgs {
    /// pqpn client profile (name or path) [default: `client`].
    #[arg(default_value = "client")]
    profile: String,
    /// Connection name shown in the desktop [default: `pqpn <profile>`].
    #[arg(long)]
    name: Option<String>,
    /// Copy all profile fields inline instead of referencing `config=<path>`.
    #[arg(long)]
    inline: bool,
    /// Write the `.nmconnection` file to this path (mode 0600) instead of stdout.
    #[arg(short, long)]
    out: Option<PathBuf>,
}

/// Arguments of `pqpn nm service`.
#[derive(Debug, clap::Args)]
pub struct NmServiceArgs {
    /// D-Bus service name to claim.
    #[arg(long, default_value = DEFAULT_BUS_NAME)]
    bus_name: String,
    /// Keep running after disconnect (instead of exiting).
    #[arg(long)]
    persist: bool,
    /// Connect to the session bus instead of the system bus (for testing).
    #[arg(long)]
    session_bus: bool,
}

/// `pqpn nm ...` subcommands for Linux desktop `NetworkManager` integration.
#[derive(Debug, clap::Subcommand)]
pub enum NmCommand {
    /// Install (or `--uninstall`) the `NetworkManager` VPN plugin files. Needs root.
    Install(NmInstallArgs),
    /// Import a pqpn client profile as a `NetworkManager` VPN connection (via `nmcli`).
    Add(NmAddArgs),
    /// Generate a `.nmconnection` keyfile from a pqpn client profile.
    Keyfile(NmKeyfileArgs),
    /// List `pqpn` VPN connections registered in `NetworkManager`.
    List,
    /// Print the services shared with you over an active connection, as JSON.
    ///
    /// Asks the running connection, not the gateway, which keeps it up to date.
    /// Prints `null` if the gateway or the running plugin is too old for that, and
    /// `"reconnecting"` while the gateway cannot be reached.
    Shares {
        /// Connection name or UUID.
        connection: String,
    },
    /// Remove a `NetworkManager` VPN connection by name.
    Remove {
        /// Connection name.
        name: String,
    },
    /// Run the `NetworkManager` VPN D-Bus service directly.
    Service(NmServiceArgs),
}

fn nm_paths(root: &Path) -> [PathBuf; 4] {
    let at = |p: &str| root.join(p.trim_start_matches('/'));
    [
        at("/usr/lib/NetworkManager/VPN/nm-pqpn-service.name"),
        at("/usr/share/dbus-1/system.d/nm-pqpn-service.conf"),
        at("/usr/libexec/nm-pqpn-service"),
        at("/usr/libexec/nm-pqpn-auth-dialog"),
    ]
}

fn nm_install(args: &NmInstallArgs) -> Result<(), CliError> {
    let [name_path, conf_path, program_path, dialog_path] = nm_paths(&args.root);
    if args.uninstall {
        for p in [&name_path, &conf_path, &program_path, &dialog_path] {
            match std::fs::remove_file(p) {
                Ok(()) => println!("removed {}", p.display()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("cannot remove {}: {e}", p.display()).into()),
            }
        }
        return Ok(());
    }
    let program = match &args.program {
        Some(p) => p.clone(),
        None => std::env::current_exe()?.canonicalize()?,
    };
    let write = |path: &Path, text: &str| -> Result<(), CliError> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, text)
            .map_err(|e| format!("cannot write {} (are you root?): {e}", path.display()))?;
        println!("installed {}", path.display());
        Ok(())
    };
    write(&name_path, NAME_FILE)?;
    write(&conf_path, DBUS_CONF)?;
    if let Some(dir) = program_path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    for link in [&program_path, &dialog_path] {
        let _ = std::fs::remove_file(link);
        std::os::unix::fs::symlink(&program, link)
            .map_err(|e| format!("cannot create {}: {e}", link.display()))?;
        println!("linked    {} -> {}", link.display(), program.display());
    }
    // GNOME Settings and nm-connection-editor list a VPN type only when the
    // libnm plugin named in the .name file loads, which this command does not
    // install: it comes from the NetworkManager-pqpn packages or nm-plugin/.
    let editor_installed = ["usr/lib64/NetworkManager", "usr/lib/NetworkManager"]
        .iter()
        .any(|dir| {
            args.root
                .join(dir)
                .join("libnm-vpn-plugin-pqpn.so")
                .exists()
        });
    if !editor_installed {
        println!(
            "\nnote: libnm-vpn-plugin-pqpn.so is not installed, so GNOME Settings and \
             nm-connection-editor will not list PQPN yet. Install NetworkManager-pqpn and \
             NetworkManager-pqpn-gnome, or build and install nm-plugin/ (see the docs)."
        );
    }
    println!("\nReload D-Bus and NetworkManager to pick up the plugin:");
    println!("  sudo systemctl reload dbus && sudo systemctl restart NetworkManager");
    println!("Then import a profile:  pqpn nm add [profile]");
    Ok(())
}

/// Build the `vpn.data` entries for a validated profile.
fn vpn_data_for_profile(profile: &str, inline: bool) -> Result<Vec<(String, String)>, CliError> {
    let path = crate::config::client_profile_path(profile);
    let abs = path
        .canonicalize()
        .map_err(|e| format!("profile {} not found: {e}", path.display()))?;
    let probe = ArgvParser::try_parse_from(connect_argv(&HashMap::from([(
        "config".to_owned(),
        abs.to_string_lossy().into_owned(),
    )]))?)
    .map_err(|e| e.to_string())?;
    let (settings, _) = resolve_connect(probe.args)?;

    if !inline {
        let config = ("config".to_owned(), abs.display().to_string());
        return Ok(std::iter::once(config).chain(ask_each_time()).collect());
    }
    let mut pairs = vec![
        ("gateway".to_owned(), settings.server),
        ("sni".to_owned(), settings.sni),
        (
            "server-peer-id".to_owned(),
            settings.server_peer_id.to_string(),
        ),
    ];
    if let Some(identity) = settings.identity {
        pairs.push(("identity".to_owned(), identity.display().to_string()));
    }
    if let Some(cert) = settings.client_cert {
        pairs.push(("client-cert".to_owned(), cert.display().to_string()));
    }
    if let Some(ca) = settings.ca_cert {
        pairs.push(("ca-cert".to_owned(), ca.display().to_string()));
    }
    if let Some(keytab) = settings.kuipa.host_keytab.as_deref() {
        pairs.push(("kuipa-host-keytab".to_owned(), keytab.display().to_string()));
    }
    if settings.suite == SuiteArg::Cat5 {
        pairs.push(("suite".to_owned(), "1024".to_owned()));
    }
    if settings.shards > 1 {
        pairs.push(("shards".to_owned(), settings.shards.to_string()));
    }
    if !settings.routes.is_empty() {
        let joined = settings
            .routes
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        pairs.push(("routes".to_owned(), joined));
    }
    pairs.extend(ask_each_time());
    Ok(pairs)
}

/// Split `nmcli -t -f NAME,UUID,TYPE,DEVICE connection show` into
/// `(name, uuid, active)` for VPN connections.
fn parse_vpn_connections(out: &str) -> Vec<(String, String, bool)> {
    out.lines()
        .filter_map(|line| {
            let mut parts = line.splitn(4, ':');
            let (name, uuid, ty, dev) =
                (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
            (ty == "vpn").then(|| {
                (
                    name.to_owned(),
                    uuid.to_owned(),
                    !dev.is_empty() && dev != "--",
                )
            })
        })
        .collect()
}

/// `NetworkManager` connection name -> active, for connections using the
/// pqpn plugin. `None` when `nmcli` is missing or fails.
pub(crate) fn pqpn_connection_states() -> Option<std::collections::HashMap<String, bool>> {
    let out = std::process::Command::new("nmcli")
        .args(["-t", "-f", "NAME,UUID,TYPE,DEVICE", "connection", "show"])
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    Some(
        parse_vpn_connections(&String::from_utf8_lossy(&out.stdout))
            .into_iter()
            .filter(|(_, uuid, _)| {
                std::process::Command::new("nmcli")
                    .args(["-g", "vpn.service-type", "connection", "show", "uuid", uuid])
                    .output()
                    .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == DEFAULT_BUS_NAME)
            })
            .map(|(name, _, active)| (name, active))
            .collect(),
    )
}

/// Connection name `pqpn nm add` gives a saved profile by default.
pub(crate) fn profile_con_name(profile: &str) -> String {
    default_con_name(profile)
}

fn default_con_name(profile: &str) -> String {
    let stem = Path::new(profile)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(profile);
    format!("pqpn-{stem}")
}

/// Format a deterministic UUID-v4-shaped identifier for a `.nmconnection` file
/// from the connection name (so re-exporting is idempotent).
fn connection_uuid(name: &str) -> String {
    let hash =
        pqpn_crypto::kdf::sha256(&[b"pqpn-nm-uuid/v1", name.as_bytes()]).unwrap_or([0u8; 32]);
    let mut b = [0u8; 16];
    b.copy_from_slice(&hash[..16]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

fn render_keyfile(name: &str, data: &[(String, String)]) -> String {
    let uuid = connection_uuid(name);
    let mut out = String::new();
    let _ = writeln!(out, "[connection]");
    let _ = writeln!(out, "id={name}");
    let _ = writeln!(out, "uuid={uuid}");
    let _ = writeln!(out, "type=vpn");
    let _ = writeln!(out, "autoconnect=false");
    let _ = writeln!(out);
    let _ = writeln!(out, "[vpn]");
    let _ = writeln!(out, "service-type={DEFAULT_BUS_NAME}");
    for (k, v) in data {
        let _ = writeln!(out, "{k}={v}");
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "[ipv4]");
    let _ = writeln!(out, "method=auto");
    let _ = writeln!(out);
    let _ = writeln!(out, "[ipv6]");
    let _ = writeln!(out, "method=auto");
    out
}

/// Import `profile` (name or path) into `NetworkManager`.
pub(crate) fn add_profile(profile: &str) -> Result<(), CliError> {
    nm_add(&NmAddArgs {
        profile: profile.to_owned(),
        name: None,
        inline: false,
        only_me: false,
    })
}

fn nm_add(args: &NmAddArgs) -> Result<(), CliError> {
    let pairs = vpn_data_for_profile(&args.profile, args.inline)?;
    let name = args
        .name
        .clone()
        .unwrap_or_else(|| default_con_name(&args.profile));
    let vpn_data = pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ");
    let permissions = if args.only_me {
        let uid = pqpn_tun::effective_uid();
        let (user, ..) = crate::kuipa_shim::lookup_user(uid)
            .ok_or_else(|| format!("no passwd entry for uid {uid}"))?;
        format!("user:{user}")
    } else {
        String::new()
    };
    let status = std::process::Command::new("nmcli")
        .args([
            "connection",
            "add",
            "type",
            "vpn",
            "con-name",
            &name,
            "vpn-type",
            "pqpn",
            "connection.autoconnect",
            "no",
            "connection.permissions",
            &permissions,
            "vpn.data",
            &vpn_data,
        ])
        .status()
        .map_err(|e| format!("cannot run nmcli: {e}"))?;
    if !status.success() {
        return Err(
            "nmcli failed (is NetworkManager running and the plugin installed? try `sudo pqpn nm install`)"
                .into(),
        );
    }
    println!(
        "\nActivate with:  nmcli connection up \"{name}\"   (or from your desktop's network menu)"
    );
    Ok(())
}

fn nm_keyfile(args: &NmKeyfileArgs) -> Result<(), CliError> {
    let pairs = vpn_data_for_profile(&args.profile, args.inline)?;
    let name = args
        .name
        .clone()
        .unwrap_or_else(|| default_con_name(&args.profile));
    let content = render_keyfile(&name, &pairs);
    if let Some(path) = &args.out {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        f.write_all(content.as_bytes())?;
        println!("Wrote NetworkManager keyfile to {}", path.display());
        println!(
            "Copy it to /etc/NetworkManager/system-connections/ (owned by root, mode 0600) and run `nmcli connection reload`."
        );
    } else {
        print!("{content}");
    }
    Ok(())
}

fn nm_list() -> Result<(), CliError> {
    let out = std::process::Command::new("nmcli")
        .args(["-t", "-f", "NAME,UUID,TYPE,DEVICE", "connection", "show"])
        .output()
        .map_err(|e| format!("cannot run nmcli: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "nmcli failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )
        .into());
    }
    let mut found = 0;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.splitn(4, ':');
        let (Some(name), Some(uuid), Some(ty), Some(dev)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if ty != "vpn" {
            continue;
        }
        let svc = std::process::Command::new("nmcli")
            .args(["-g", "vpn.service-type", "connection", "show", "uuid", uuid])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_default();
        if svc == DEFAULT_BUS_NAME {
            let status = if dev.is_empty() || dev == "--" {
                "inactive"
            } else {
                dev
            };
            println!("{name:<24} {uuid}  ({status})");
            found += 1;
        }
    }
    if found == 0 {
        println!("No pqpn connections in NetworkManager. Add one with `pqpn nm add [profile]`.");
    }
    Ok(())
}

async fn nm_shares(connection: &str) -> Result<(), CliError> {
    let bus = zbus::Connection::system()
        .await
        .map_err(|e| format!("cannot reach the system bus: {e}"))?;
    let names = fdo::DBusProxy::new(&bus).await?.list_names().await?;
    // NetworkManager runs one process, with a name that starts like this, per connection.
    for name in names.iter().filter(|n| n.starts_with(DEFAULT_BUS_NAME)) {
        let call = bus.call_method(
            Some(name.as_str()),
            PLUGIN_PATH,
            Some("org.pqpn.Client1"),
            "Shares",
            &(),
        );
        // Other connections may belong to other users, or run an older plugin.
        let Ok(Ok(reply)) = tokio::time::timeout(Duration::from_secs(3), call).await else {
            continue;
        };
        let (uuid, id, json): (String, String, String) = reply.body().deserialize()?;
        if connection == uuid || connection == id {
            println!("{json}");
            return Ok(());
        }
    }
    println!("null");
    Ok(())
}

/// Run a `pqpn nm` subcommand.
pub async fn nm_command(cmd: NmCommand) -> Result<(), CliError> {
    match cmd {
        NmCommand::Install(a) => nm_install(&a),
        NmCommand::Add(a) => nm_add(&a),
        NmCommand::Keyfile(a) => nm_keyfile(&a),
        NmCommand::List => nm_list(),
        NmCommand::Shares { connection } => nm_shares(&connection).await,
        NmCommand::Remove { name } => {
            let status = std::process::Command::new("nmcli")
                .args(["connection", "delete", &name])
                .status()
                .map_err(|e| format!("cannot run nmcli: {e}"))?;
            if status.success() {
                Ok(())
            } else {
                Err("nmcli failed".into())
            }
        }
        NmCommand::Service(a) => serve(ServiceArgs {
            bus_name: a.bus_name,
            session_bus: a.session_bus,
            persist: a.persist,
        })
        .await
        .map_err(|e| format!("NetworkManager D-Bus service failed: {e}").into()),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_vpn_connections_and_activity() {
        let out =
            "pqpn-a:u1:vpn:eth0\nwired:u2:802-3-ethernet:eth0\npqpn-b:u3:vpn:--\npqpn-c:u4:vpn:\n";
        assert_eq!(
            parse_vpn_connections(out),
            vec![
                ("pqpn-a".into(), "u1".into(), true),
                ("pqpn-b".into(), "u3".into(), false),
                ("pqpn-c".into(), "u4".into(), false),
            ]
        );
    }

    use super::*;

    fn data(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn an_outage_ends_when_trying_again_is_no_use() {
        use ConnectFailure::{Final, Refused, Unreachable};
        assert_eq!(
            [0, 1, 3, 4, 40].map(|n| reconnect_delay(n).as_secs()),
            [1, 2, 8, 15, 15]
        );
        let mut outage = Outage::new();
        assert!(!outage.goes_on(Final, true));
        // Refusals count only in a row.
        for failure in [Refused, Refused, Unreachable, Refused, Refused] {
            assert!(outage.goes_on(failure, false));
        }
        assert!(!outage.goes_on(Refused, true));

        let mut outage = Outage::new();
        outage.since -= RECONNECT_FOR.checked_sub(Duration::from_secs(9)).unwrap();
        assert!(outage.goes_on(Unreachable, false));
        outage.since -= Duration::from_secs(9);
        assert!(!outage.goes_on(Unreachable, false));
        assert!(outage.goes_on(Unreachable, true), "vpn.persistent");
    }

    #[test]
    fn reconnecting_does_not_depend_on_dns() {
        let argv = connect_argv(&data(&[
            ("gateway", "gw.example:8444"),
            ("server-peer-id", &"ab".repeat(32)),
            (
                "identity",
                concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"),
            ),
        ]))
        .unwrap();
        let parsed = ArgvParser::try_parse_from(argv).unwrap();
        let (settings, _) = resolve_connect(parsed.args).unwrap();
        for (ip, server) in [
            ("192.0.2.7", "192.0.2.7:8444"),
            ("2001:db8::7", "[2001:db8::7]:8444"),
        ] {
            let first = reconnect_settings(&settings, ip.parse().unwrap(), 0);
            assert_eq!((first.server.as_str(), &first.sni), (server, &settings.sni));
            let second = reconnect_settings(&settings, ip.parse().unwrap(), 1);
            assert_eq!(second.server, "gw.example:8444");
        }
    }

    #[tokio::test]
    async fn nobody_is_asked_for_a_secret_while_reconnecting() {
        struct Notices(std::sync::Mutex<Vec<String>>);
        impl KuipaPrompter for Notices {
            fn prompt_secret<'a>(
                &'a self,
                _: &'a str,
                _: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<String, CliError>> + Send + 'a>> {
                panic!("asked the user")
            }
            fn notify(&self, message: &str) {
                self.0.lock().unwrap().push(message.into());
            }
        }
        let notices = Arc::new(Notices(std::sync::Mutex::default()));
        let asked = Arc::new(AtomicBool::new(false));
        let unattended = Unattended {
            inner: notices.clone(),
            asked: Arc::clone(&asked),
        };
        assert!(unattended.prompt_secret("PIN:", "x").await.is_err());
        assert!(asked.swap(false, Ordering::Relaxed));
        unattended.notify("Touch your security key");
        assert!(asked.load(Ordering::Relaxed));
        assert_eq!(notices.0.lock().unwrap().len(), 1);
    }

    #[test]
    fn argv_maps_known_keys_and_forces_proxy_mode() {
        let argv = connect_argv(&data(&[
            ("config", "/home/u/.config/pqpn/work.toml"),
            ("shards", "4"),
            ("routes", "10.0.0.0/8, 192.168.0.0/16"),
        ]))
        .unwrap();
        let s: Vec<_> = argv
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(s[1], "--proxy");
        assert!(
            s.windows(2)
                .any(|w| w == ["--config", "/home/u/.config/pqpn/work.toml"])
        );
        assert!(s.windows(2).any(|w| w == ["--shards", "4"]));
        assert_eq!(s.iter().filter(|a| *a == "--route").count(), 2);
        let parsed = ArgvParser::try_parse_from(argv).unwrap();
        assert_eq!(parsed.args.routes.len(), 2);
        assert!(parsed.args.mode.proxy);
    }

    #[test]
    fn whoever_controls_a_step_of_the_path_controls_the_file() {
        use std::os::unix::fs::MetadataExt as _;

        let dir = std::env::temp_dir().join(format!("pqpn-nm-owner-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let me = pqpn_tun::effective_uid();
        let mine = (me != 0).then_some(me);
        let root_uid = std::fs::symlink_metadata("/").map(|m| m.uid()).unwrap_or(0);
        let expected_local = if root_uid != 0 { Some(root_uid) } else { mine };

        let file = dir.join("work.toml");
        std::fs::write(&file, "").unwrap();
        // A file of root (when available), but the link to it can be changed.
        let link = dir.join("link.toml");
        std::os::unix::fs::symlink("/etc/passwd", &link).unwrap();
        for path in [
            &file,
            &link,
            &dir.join("../").join(dir.file_name().unwrap()),
        ] {
            assert_eq!(
                controlling_uid(path).unwrap(),
                expected_local,
                "{}",
                path.display()
            );
        }

        // System paths are owned by uid 0 on a normal host, but inside an
        // unprivileged user namespace `/` or `/etc/passwd` can map to a
        // non-zero uid (e.g. the namespace owner or overflowuid 65534).
        let sys_paths_are_root = [
            Path::new("/"),
            Path::new("/etc"),
            Path::new("/etc/passwd"),
            Path::new("/usr"),
        ]
        .iter()
        .all(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.uid() == 0));
        if sys_paths_are_root {
            assert_eq!(controlling_uid(Path::new("/etc/passwd")).unwrap(), None);
            assert_eq!(
                controlling_uid(Path::new("/usr/../etc/./passwd")).unwrap(),
                None
            );
        } else if root_uid != 0 {
            assert_eq!(
                controlling_uid(Path::new("/etc/passwd")).unwrap(),
                Some(root_uid)
            );
        }
        if root_uid == 0 {
            assert!(controlling_uid(Path::new("/nonexistent/x")).is_err());
        }
        std::fs::remove_dir_all(&dir).unwrap();

        assert!(!others_can_change(0o644, 0, false));
        assert!(!others_can_change(0o664, 0, false), "root's own group");
        assert!(others_can_change(0o664, 100, false));
        assert!(others_can_change(0o777, 0, true));
        assert!(!others_can_change(0o1777, 0, true), "/tmp");
        assert!(others_can_change(0o1666, 0, false), "sticky file");
    }

    #[test]
    fn private_user_is_exactly_one_or_an_error() {
        let with = |permissions: Value<'_>| {
            let setting =
                HashMap::from([("permissions".to_owned(), permissions.try_into().unwrap())]);
            private_user(&HashMap::from([("connection".to_owned(), setting)]))
        };
        assert_eq!(private_user(&HashMap::new()).unwrap(), None);
        assert_eq!(with(Value::from(Vec::<String>::new())).unwrap(), None);
        for ok in ["user:anna", "user:anna:"] {
            assert_eq!(
                with(Value::from(vec![ok])).unwrap().as_deref(),
                Some("anna")
            );
        }
        // Never mistaken for a connection of all users, which runs as root.
        for bad in [
            vec!["user:anna", "user:ben"],
            vec!["user:"],
            vec!["group:x"],
            vec!["user:a:b"],
            vec![""],
        ] {
            assert!(with(Value::from(bad.clone())).is_err(), "{bad:?}");
        }
        assert!(with(Value::from("user:anna")).is_err());
    }

    fn routes() -> Vec<IpNet> {
        ["0.0.0.0/0", "10.0.0.0/8", "::/0"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect()
    }

    #[test]
    fn ipv4_exit_override_changes_only_default_route() {
        let routes = routes();
        let (specific, legacy) = nm_ipv4_routes(routes.iter(), None);
        assert!(legacy);
        assert_eq!(
            specific,
            vec![vec![ne(Ipv4Addr::new(10, 0, 0, 0)), 8, 0, 0]]
        );
        assert_eq!(
            nm_ipv4_routes(routes.iter(), Some(false)),
            (specific.clone(), false)
        );
        assert_eq!(
            nm_ipv4_routes(routes[1..].iter(), Some(true)),
            (specific, true)
        );
    }

    #[test]
    fn ipv6_follows_what_the_gateway_pushes() {
        let nets =
            |list: &[&str]| -> Vec<IpNet> { list.iter().map(|s| s.parse().unwrap()).collect() };
        let mut route = RouteConfig {
            assigned_ipv6: Some("fd64:100::a64:2".parse().unwrap()),
            routes: nets(&["10.0.0.0/8", "fd64:100::/64"]),
            dns_servers: vec!["10.0.0.1".parse().unwrap(), "fd64:100::1".parse().unwrap()],
            mtu: 1400,
            ..RouteConfig::default()
        };
        let bytes = |s: &str| s.parse::<Ipv6Addr>().unwrap().octets().to_vec();
        let config = nm_ip6_config(&route, &nets(&["fd01::/48"])).unwrap();
        assert_eq!(config["address"], Value::from(bytes("fd64:100::a64:2")));
        assert_eq!(config["never-default"], Value::from(true));
        assert_eq!(config["dns"], Value::from(vec![bytes("fd64:100::1")]));
        assert_eq!(config["routes"].value_signature(), "a(ayuayu)");
        assert_eq!(
            config["routes"],
            Value::from(vec![
                (bytes("fd64:100::"), 64u32, bytes("::"), 0u32),
                (bytes("fd01::"), 48, bytes("::"), 0),
            ])
        );

        let config = nm_ip6_config(&route, &nets(&["::/0"])).unwrap();
        assert_eq!(config["never-default"], Value::from(false));

        route.mtu = 1200;
        assert!(nm_ip6_config(&route, &[]).is_none());
        route.mtu = 1400;
        route.assigned_ipv6 = None;
        assert!(nm_ip6_config(&route, &[]).is_none());
    }

    #[tokio::test]
    async fn a_gateway_may_have_only_an_ipv6_address() {
        let ip = resolve_gateway("[2001:db8::7]:443").await.unwrap();
        assert_eq!(ip, "2001:db8::7".parse::<IpAddr>().unwrap());
        assert_eq!(nm_address(ip).value_signature(), "ay");
        assert!(default_route_probe(ip).is_ipv6());
        assert_eq!(
            nm_address("10.0.0.1".parse().unwrap()).value_signature(),
            "u"
        );
    }

    #[test]
    fn exit_node_override_preserves_legacy_and_validates_values() {
        assert_eq!(exit_node_override(&data(&[])).unwrap(), None);
        assert_eq!(
            exit_node_override(&data(&[("exit-node", "yes")])).unwrap(),
            Some(true)
        );
        assert_eq!(
            exit_node_override(&data(&[("exit-node", "no")])).unwrap(),
            Some(false)
        );
        assert!(exit_node_override(&data(&[("exit-node", "maybe")])).is_err());
    }

    #[test]
    fn unknown_keys_are_rejected() {
        assert!(connect_argv(&data(&[("gatway", "x")])).is_err());
    }

    #[test]
    fn network_byte_order_addresses() {
        assert_eq!(
            ne(Ipv4Addr::new(10, 100, 0, 2)).to_ne_bytes(),
            [10, 100, 0, 2]
        );
    }

    #[test]
    fn service_args_parse() {
        let a =
            parse_service_args(&["--bus-name".into(), "x.y".into(), "--persist".into()]).unwrap();
        assert_eq!(a.bus_name, "x.y");
        assert!(a.persist && !a.session_bus);
        assert!(parse_service_args(&["--bogus".into()]).is_err());
    }

    #[test]
    fn keyfile_and_install_roundtrip() {
        let kf = render_keyfile(
            "pqpn-work",
            &[("config".into(), "/home/u/.config/pqpn/work.toml".into())],
        );
        assert!(kf.contains("id=pqpn-work\n"));
        assert!(kf.contains("service-type=org.freedesktop.NetworkManager.pqpn\n"));
        assert!(kf.contains("config=/home/u/.config/pqpn/work.toml\n"));
        assert_eq!(connection_uuid("pqpn-work"), connection_uuid("pqpn-work"));
        assert_ne!(connection_uuid("pqpn-work"), connection_uuid("pqpn-home"));

        let root = std::env::temp_dir().join(format!("pqpn-nm-inst-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let args = NmInstallArgs {
            root: root.clone(),
            program: Some(PathBuf::from("/usr/bin/pqpn")),
            uninstall: false,
        };
        nm_install(&args).unwrap();
        for p in nm_paths(&root) {
            assert!(p.exists() || p.is_symlink(), "missing {}", p.display());
        }
        nm_install(&NmInstallArgs {
            uninstall: true,
            ..args
        })
        .unwrap();
        for p in nm_paths(&root) {
            assert!(
                !p.exists() && !p.is_symlink(),
                "left behind {}",
                p.display()
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
