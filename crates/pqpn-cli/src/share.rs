//! `pqpn share`: publish one local TCP service to chosen devices on the VPN.
//!
//! The service is exposed by a small forwarder bound to this device's VPN
//! address, never to a wildcard address. The gateway anti-spoofs source
//! addresses (see "L3 peer-to-peer routing"), so a connection's source IP
//! identifies the device that sent it, and the forwarder only accepts the
//! audience the owner named. The share ends at its expiry, on Ctrl-C or
//! SIGTERM, and all connections end with it.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use clap::Args;
use pqpn_proto::IpNet;
use serde_json::{Map, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::config::CliError;
use crate::mgmt_cli::{DirectoryArgs, MgmtLink};

const REFRESH: Duration = Duration::from_secs(30);
const MAX_EXPIRY: Duration = Duration::from_secs(30 * 86_400);

/// Arguments of `pqpn share`.
#[derive(Debug, Args)]
pub(crate) struct ShareArgs {
    /// Local TCP port of the service to publish.
    port: u16,
    /// Name shown in the output (the audience reaches the share by address and port).
    #[arg(long)]
    name: String,
    /// Who may connect: a device name or peer-ID prefix from `pqpn manage devices`
    /// (resolved to its current VPN address and re-checked every 30 s), an IP
    /// address, or a CIDR. Repeat for several. At least one is required.
    #[arg(long = "to", required = true, value_name = "DEVICE|IP|CIDR")]
    to: Vec<String>,
    /// This device's VPN address to listen on (see `pqpn status`). Wildcard
    /// addresses are refused so the share is never reachable outside the VPN.
    #[arg(long, value_name = "IP")]
    bind: IpAddr,
    /// Port to listen on [default: the service's port].
    #[arg(long, value_name = "PORT")]
    listen_port: Option<u16>,
    /// Host the service runs on.
    #[arg(long, default_value = "127.0.0.1")]
    target: String,
    /// How long the share lasts: `90s`, `30m`, `2h` or `1d` (at most 30d).
    #[arg(long, default_value = "1h", value_parser = parse_duration)]
    expires: Duration,
    #[command(flatten)]
    dir: DirectoryArgs,
}

pub(crate) fn parse_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: u64 = num
        .parse()
        .map_err(|_| format!("`{s}`: expected e.g. 90s, 30m, 2h, 1d"))?;
    let secs = match unit {
        "s" => n,
        "m" => n.saturating_mul(60),
        "h" => n.saturating_mul(3600),
        "d" => n.saturating_mul(86_400),
        _ => return Err(format!("`{s}`: expected e.g. 90s, 30m, 2h, 1d")),
    };
    let d = Duration::from_secs(secs);
    if d.is_zero() || d > MAX_EXPIRY {
        return Err(format!("`{s}`: must be between 1s and 30d"));
    }
    Ok(d)
}

/// Who may connect: fixed networks plus devices tracked by name.
#[derive(Debug, Default)]
struct Audience {
    fixed: Vec<IpNet>,
    /// `(name, addresses it currently has)`.
    named: Vec<(String, Vec<IpNet>)>,
}

impl Audience {
    fn allows(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 @ IpAddr::V4(_) => v4,
        };
        self.fixed
            .iter()
            .chain(self.named.iter().flat_map(|(_, nets)| nets))
            .any(|n| n.contains(ip))
    }

    fn describe(&self) -> String {
        let mut parts: Vec<String> = self.fixed.iter().map(ToString::to_string).collect();
        for (name, nets) in &self.named {
            let nets = nets
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            parts.push(if nets.is_empty() {
                format!("{name} (offline)")
            } else {
                format!("{name} ({nets})")
            });
        }
        parts.join(", ")
    }
}

fn parse_net(s: &str) -> Option<IpNet> {
    s.parse::<IpNet>()
        .ok()
        .or_else(|| s.parse::<IpAddr>().ok().map(IpNet::host))
}

/// The address of the one device `name` matches in a `directory.list` reply.
/// `Ok(None)`: it exists but has no address now (offline).
fn device_net(list: &Value, name: &str) -> Result<Option<IpNet>, String> {
    let needle = name.to_lowercase();
    let devices = list.as_array().map_or(&[][..], Vec::as_slice);
    let field = |d: &Value, k: &str| {
        d.get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_lowercase()
    };
    let mut hits: Vec<&Value> = devices
        .iter()
        .filter(|d| field(d, "name") == needle)
        .collect();
    if hits.is_empty() {
        hits = devices
            .iter()
            .filter(|d| field(d, "peer_id").starts_with(&needle))
            .collect();
    }
    match hits.as_slice() {
        [] => Err(format!(
            "no device `{name}` (it does not exist, or you may not see it)"
        )),
        [d] => Ok(d
            .get("assigned_ipv4")
            .and_then(Value::as_str)
            .and_then(|a| a.parse::<IpAddr>().ok())
            .map(IpNet::host)),
        _ => Err(format!(
            "`{name}` matches several devices; use a longer peer-ID prefix"
        )),
    }
}

fn refresh_named(audience: &mut Audience, list: &Value) {
    for (name, nets) in &mut audience.named {
        // Unknown or ambiguous now: keep the last known address rather than guess.
        if let Ok(found) = device_net(list, name) {
            *nets = found.into_iter().collect();
        }
    }
}

/// Accept loop. Returns why the share ended.
async fn serve(
    listener: TcpListener,
    target: String,
    audience: Arc<RwLock<Audience>>,
    deadline: Instant,
    mut stop: impl std::future::Future<Output = ()> + Unpin,
) -> &'static str {
    let mut conns: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            () = tokio::time::sleep_until(deadline) => return "expired",
            () = &mut stop => return "stopped",
            Some(_) = conns.join_next() => {}
            accepted = listener.accept() => {
                let Ok((stream, peer)) = accepted else { continue };
                let allowed = audience.read().is_ok_and(|a| a.allows(peer.ip()));
                if !allowed {
                    eprintln!("refused connection from {} (not in the audience)", peer.ip());
                    continue;
                }
                let target = target.clone();
                conns.spawn(async move {
                    let mut stream = stream;
                    if let Ok(mut up) = TcpStream::connect(&target).await {
                        let _ = tokio::io::copy_bidirectional(&mut stream, &mut up).await;
                    }
                });
            }
        }
    }
    // Dropping `conns` aborts every open connection.
}

pub(crate) async fn run_share(args: ShareArgs) -> Result<(), CliError> {
    if args.bind.is_unspecified() {
        return Err("--bind must be this device's VPN address, not a wildcard address".into());
    }
    let mut link = MgmtLink::new(&args.dir)?;
    let mut audience = Audience::default();
    for item in &args.to {
        match parse_net(item) {
            Some(net) => audience.fixed.push(net),
            None => audience.named.push((item.clone(), Vec::new())),
        }
    }
    if !audience.named.is_empty() {
        let list = link.call("directory.list", &Map::new()).await?;
        for (name, _) in &audience.named {
            device_net(&list, name)?;
        }
        refresh_named(&mut audience, &list);
    }
    let devices: Vec<String> = audience.named.iter().map(|(n, _)| n.clone()).collect();
    let link = Arc::new(tokio::sync::Mutex::new(link));
    let tracked = !devices.is_empty();
    let audience = Arc::new(RwLock::new(audience));

    let listen_port = args.listen_port.unwrap_or(args.port);
    let listener = TcpListener::bind(SocketAddr::new(args.bind, listen_port))
        .await
        .map_err(|e| format!("cannot listen on {}:{listen_port}: {e}", args.bind))?;
    let target = format!("{}:{}", args.target, args.port);
    let deadline = Instant::now() + args.expires;
    println!(
        "Sharing `{}` ({target}) at {}:{listen_port} for {}.\nAudience: {}\nNothing is listening outside this VPN address. Ctrl-C ends the share and its connections.",
        args.name,
        args.bind,
        humanize(args.expires),
        audience.read().map(|a| a.describe()).unwrap_or_default(),
    );

    let refresher = tracked.then(|| {
        let audience = Arc::clone(&audience);
        let link = Arc::clone(&link);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(REFRESH);
            tick.tick().await;
            loop {
                tick.tick().await;
                let list = link.lock().await.call("directory.list", &Map::new()).await;
                if let Ok(list) = list
                    && let Ok(mut a) = audience.write()
                {
                    refresh_named(&mut a, &list);
                }
            }
        })
    });
    // Advertise to the named devices so they can find it (`pqpn manage shares`).
    // Fixed IP/CIDR audiences are not advertised; the forwarder still enforces all of them.
    let published = if devices.is_empty() {
        false
    } else {
        let mut p = Map::new();
        p.insert("name".into(), Value::String(args.name.clone()));
        p.insert("address".into(), Value::String(args.bind.to_string()));
        p.insert("port".into(), Value::String(listen_port.to_string()));
        p.insert("to".into(), Value::String(devices.join(",")));
        p.insert(
            "expires_secs".into(),
            Value::String(args.expires.as_secs().to_string()),
        );
        match link.lock().await.call("shares.publish", &p).await {
            Ok(_) => {
                println!(
                    "Published to {} device(s); they can run `pqpn manage shares`.",
                    devices.len()
                );
                true
            }
            Err(e) => {
                eprintln!("warning: not advertised ({e}); the share still works by address");
                false
            }
        }
    };
    let stop = Box::pin(wait_for_signal());
    let why = serve(listener, target, audience, deadline, stop).await;
    if let Some(r) = refresher {
        r.abort();
    }
    if published {
        let mut p = Map::new();
        p.insert("name".into(), Value::String(args.name.clone()));
        let _ = link.lock().await.call("shares.withdraw", &p).await;
    }
    println!("Share `{}` {why}; its connections are closed.", args.name);
    Ok(())
}

async fn wait_for_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let Ok(mut term) = signal(SignalKind::terminate()) else {
        let _ = tokio::signal::ctrl_c().await;
        return;
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

fn humanize(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..=119 => format!("{s}s"),
        120..=7199 => format!("{}m", s / 60),
        7200..=172_799 => format!("{}h", s / 3600),
        _ => format!("{}d", s / 86_400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn durations_parse_and_are_bounded() {
        assert_eq!(parse_duration("90s").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_duration("2h").unwrap(), Duration::from_secs(7200));
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("31d").is_err());
        assert!(parse_duration("1w").is_err());
        assert!(parse_duration("h").is_err());
    }

    #[test]
    fn named_audience_follows_the_device_address() {
        let mut a = Audience::default();
        a.named.push(("Phone".into(), Vec::new()));
        let ip: IpAddr = "10.8.0.5".parse().unwrap();
        assert!(!a.allows(ip), "offline device is allowed nowhere");
        let list = serde_json::json!([
            {"peer_id": "aa11", "name": "phone", "assigned_ipv4": "10.8.0.5"},
            {"peer_id": "bb22", "name": "tv", "assigned_ipv4": "10.8.0.6"},
        ]);
        refresh_named(&mut a, &list);
        assert!(a.allows(ip));
        assert!(!a.allows("10.8.0.6".parse().unwrap()));
        let moved =
            serde_json::json!([{"peer_id": "aa11", "name": "phone", "assigned_ipv4": "10.8.0.9"}]);
        refresh_named(&mut a, &moved);
        assert!(!a.allows(ip) && a.allows("10.8.0.9".parse().unwrap()));
        // A listing that no longer shows the device keeps the last address.
        refresh_named(&mut a, &serde_json::json!([]));
        assert!(a.allows("10.8.0.9".parse().unwrap()));
        assert!(device_net(&list, "zzz").is_err());
    }

    async fn echo_server() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        port
    }

    async fn try_echo(addr: SocketAddr) -> bool {
        let Ok(mut c) = TcpStream::connect(addr).await else {
            return false;
        };
        let _ = c.write_all(b"hi").await;
        let mut buf = [0u8; 2];
        c.read_exact(&mut buf).await.is_ok() && &buf == b"hi"
    }

    fn audience(net: &str) -> Arc<RwLock<Audience>> {
        Arc::new(RwLock::new(Audience {
            fixed: vec![net.parse().unwrap()],
            named: Vec::new(),
        }))
    }

    #[tokio::test]
    async fn only_the_audience_connects_and_the_share_expires() {
        let port = echo_server().await;
        for (net, expect) in [("127.0.0.0/8", true), ("10.0.0.0/8", false)] {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            let deadline = Instant::now() + Duration::from_millis(600);
            let share = tokio::spawn(serve(
                l,
                format!("127.0.0.1:{port}"),
                audience(net),
                deadline,
                Box::pin(std::future::pending()),
            ));
            assert_eq!(try_echo(addr).await, expect, "audience {net}");
            assert_eq!(share.await.unwrap(), "expired");
            assert!(
                TcpStream::connect(addr).await.is_err(),
                "listener is gone after expiry"
            );
        }
    }

    #[tokio::test]
    async fn stop_ends_open_connections() {
        let port = echo_server().await;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let share = tokio::spawn(serve(
            l,
            format!("127.0.0.1:{port}"),
            audience("127.0.0.0/8"),
            Instant::now() + Duration::from_secs(60),
            Box::pin(async move {
                let _ = rx.await;
            }),
        ));
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(b"hi").await.unwrap();
        let mut buf = [0u8; 2];
        c.read_exact(&mut buf).await.unwrap();
        tx.send(()).unwrap();
        assert_eq!(share.await.unwrap(), "stopped");
        assert_eq!(
            c.read(&mut buf).await.unwrap_or(0),
            0,
            "connection closed by revocation"
        );
    }
}
