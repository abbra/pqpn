//! Gateway management and observability CLI (`pqpn manage`).
//!
//! Opens an authenticated `pqpn/v1` tunnel to the gateway, opens a virtual
//! `TcpOpen` stream targeting [`pqpn_transport::MGMT_TARGET`] (`@pqpn-mgmt`),
//! and exchanges `pqpn-mgmt/v1` newline-delimited JSON-RPC messages.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Subcommand};
use pqpn_crypto::{CipherSuite, IdentityKeyPair, PeerId, pem_certs_to_der};
use pqpn_transport::{Liveness, MGMT_TARGET, TunnelMux};
use serde_json::{Map, Value};

use crate::config::{self, CliError, ClientFile, SuiteArg};
use crate::kuipa_shim::{self, KuipaClientOptions};
use crate::{file_problem, missing, pick, read_secret_file, require_file};

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Query or administer a running gateway over `@pqpn-mgmt`.
#[derive(Debug, Args)]
pub(crate) struct MgmtArgs {
    /// Profile name (`~/.config/pqpn/<name>.toml`) or path to a config file
    /// [default: `client` if present].
    #[arg(short, long)]
    profile: Option<String>,
    /// Config file (TOML); same as giving a path as `--profile`.
    #[arg(short, long, conflicts_with = "profile")]
    config: Option<PathBuf>,
    /// Gateway `host:port` address.
    #[arg(long)]
    server: Option<String>,
    /// TLS SNI / HTTP/2 authority [default: host part of --server].
    #[arg(long)]
    sni: Option<String>,
    /// Pinned gateway ML-DSA `PeerId`.
    #[arg(long)]
    server_peer_id: Option<PeerId>,
    /// Path to client ML-DSA `identity.json` (or PKCS#8 PEM key, or `.sealed`).
    #[arg(long)]
    identity: Option<PathBuf>,
    /// Optional PEM X.509 client certificate chain.
    #[arg(long)]
    client_cert: Option<PathBuf>,
    /// PEM CA bundle for outer TLS verification.
    #[arg(long)]
    ca_cert: Option<PathBuf>,
    /// Post-quantum cipher suite strength [default: 768].
    #[arg(long, value_enum)]
    suite: Option<SuiteArg>,
    /// Management RPC timeout in seconds (1-300) [default: 10].
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=300))]
    timeout: u64,
    /// Output raw pretty-printed JSON from the gateway.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: MgmtCommand,
}

#[derive(Debug, Subcommand)]
enum MgmtCommand {
    /// Show gateway overview, role, uptime, and configuration.
    Info,
    /// Inspect or disconnect active client sessions.
    Sessions {
        #[command(subcommand)]
        command: SessionsCommand,
    },
    /// Inspect or modify the gateway peer allowlist.
    Peers {
        #[command(subcommand)]
        command: PeersCommand,
    },
    /// Show L3 router pool and lease status.
    Router,
    /// Inspect, mint, or revoke browser-proxy bearer tokens.
    #[command(alias = "browser-tokens")]
    Tokens {
        #[command(subcommand)]
        command: TokensCommand,
    },
    /// Send a raw `pqpn-mgmt/v1` RPC method with optional `KEY=VALUE` params.
    Raw {
        /// RPC method name (e.g. `gateway.info`).
        method: String,
        /// Optional `KEY=VALUE` string parameters.
        params: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum SessionsCommand {
    /// List active authenticated sessions.
    List,
    /// Disconnect active session(s) by session ID or peer ID.
    Kick(KickArgs),
}

#[derive(Debug, Args)]
#[command(group(
    clap::ArgGroup::new("kick_target")
        .required(true)
        .multiple(false)
        .args(["session_id", "peer_id"])
))]
struct KickArgs {
    /// 32-character hex session ID to disconnect.
    #[arg(long)]
    session_id: Option<String>,
    /// Peer ID whose active session(s) should be disconnected.
    #[arg(long)]
    peer_id: Option<PeerId>,
}

#[derive(Debug, Subcommand)]
enum PeersCommand {
    /// List peer allowlist mode, authorized peers, and per-peer routes.
    List,
    /// Add a peer ID to the gateway's dynamic allowlist.
    Add {
        /// Peer ID to authorize.
        peer_id: PeerId,
    },
    /// Remove a peer ID from the gateway's dynamic allowlist.
    Remove {
        /// Peer ID to revoke.
        peer_id: PeerId,
    },
}

#[derive(Debug, Subcommand)]
enum TokensCommand {
    /// List registered browser-proxy token SHA-256 digests.
    List,
    /// Mint a new browser-proxy bearer token on the running gateway.
    Create,
    /// Revoke a browser-proxy token by its SHA-256 digest.
    Revoke {
        /// 64-hex SHA-256 digest (optional `sha256:` prefix).
        digest: String,
    },
}

struct MgmtSettings {
    server: String,
    sni: String,
    server_peer_id: PeerId,
    identity: PathBuf,
    client_cert: Option<PathBuf>,
    ca_cert: Option<PathBuf>,
    suite: SuiteArg,
    kuipa: KuipaClientOptions,
}

struct MgmtIdentity<'a> {
    identity: &'a Path,
    kuipa: &'a KuipaClientOptions,
}

impl pqpn_client::IdentitySource for MgmtIdentity<'_> {
    async fn identity(
        &self,
        h2: &pqpn_transport::H2Connection,
    ) -> Result<IdentityKeyPair, pqpn_client::BoxError> {
        if kuipa_shim::is_sealed_identity(self.identity) {
            kuipa_shim::unlock_sealed_identity(h2, self.identity, self.kuipa).await
        } else {
            Ok(IdentityKeyPair::from_key_bytes(&read_secret_file(
                self.identity,
            )?)?)
        }
    }
}

pub(crate) async fn run_mgmt(args: MgmtArgs) -> Result<(), CliError> {
    let settings = resolve_mgmt_settings(&args)?;
    let timeout = Duration::from_secs(args.timeout);
    let mux = open_mgmt_mux(&settings).await?;
    let res = dispatch_command(&mux, &args.command, args.json, timeout).await;
    drop(mux);
    let output = res?;
    println!("{output}");
    Ok(())
}

fn load_mgmt_profile(args: &MgmtArgs) -> Result<ClientFile, CliError> {
    let explicit = args
        .config
        .clone()
        .or_else(|| args.profile.as_deref().map(config::client_profile_path));
    let cfg_path = match explicit {
        Some(p) => match file_problem(&p) {
            None => Some(p),
            Some(why) => {
                return Err(format!(
                    "profile {}: {why}\nCreate it with `pqpn init client ...` or pass a valid path.",
                    p.display()
                )
                .into());
            }
        },
        None => Some(config::client_profile_path("client")).filter(|p| file_problem(p).is_none()),
    };
    Ok(match &cfg_path {
        Some(p) => config::load(p)?,
        None => ClientFile::default(),
    })
}

fn resolve_mgmt_settings(args: &MgmtArgs) -> Result<MgmtSettings, CliError> {
    let hint = "Pass --server, --server-peer-id, and --identity, or use `--profile <NAME>`.";
    let file = load_mgmt_profile(args)?;
    let (server, _) = pick(args.server.clone(), file.server, None)
        .ok_or_else(|| missing("server", "--server", hint))?;
    let (sni, _) = pick(
        args.sni.clone(),
        file.sni,
        Some(config::host_of(&server).to_owned()),
    )
    .unwrap();
    let server_peer_id = match (args.server_peer_id, file.server_peer_id.as_deref()) {
        (Some(id), _) => id,
        (None, Some(t)) => config::parse_peer(t, "server_peer_id")?,
        (None, None) => return Err(missing("server_peer_id", "--server-peer-id", hint)),
    };
    let (identity, _) = pick(args.identity.clone(), file.identity, None)
        .ok_or_else(|| missing("identity", "--identity", hint))?;
    require_file("identity", &identity)?;

    let client_cert = args.client_cert.clone().or(file.client_cert);
    if let Some(p) = &client_cert {
        require_file("client_cert", p)?;
    }
    let ca_cert = args.ca_cert.clone().or(file.ca_cert);
    if let Some(p) = &ca_cert {
        require_file("ca_cert", p)?;
    }
    if let Some(p) = &file.kuipa_passphrase_file {
        require_file("kuipa_passphrase_file", p)?;
    }
    if let Some(p) = &file.kuipa_passkey_pin_file {
        require_file("kuipa_passkey_pin_file", p)?;
    }
    if let Some(p) = &file.kuipa_host_keytab {
        require_file("kuipa_host_keytab", p)?;
    }
    let suite = match (args.suite, file.suite.as_deref()) {
        (Some(s), _) => s,
        (None, Some("768") | None) => SuiteArg::Cat3,
        (None, Some("1024")) => SuiteArg::Cat5,
        (None, Some(other)) => {
            return Err(format!("suite `{other}` is not valid; use 768 or 1024").into());
        }
    };

    Ok(MgmtSettings {
        server,
        sni,
        server_peer_id,
        identity,
        client_cert,
        ca_cert,
        suite,
        kuipa: KuipaClientOptions {
            bin: file.kuipa_bin.unwrap_or_else(|| "kuipa".to_owned()),
            passphrase_file: file.kuipa_passphrase_file,
            passphrase_secret: None,
            passkey_pin_file: file.kuipa_passkey_pin_file,
            passkey_pin_secret: None,
            request: file.kuipa_request,
            prompter: None,
            run_as: None,
            host_keytab: file.kuipa_host_keytab,
        },
    })
}

async fn open_mgmt_mux(settings: &MgmtSettings) -> Result<TunnelMux, CliError> {
    let suite: CipherSuite = settings.suite.into();
    let params = pqpn_client::SessionParams {
        gateways: vec![(settings.server.clone(), settings.sni.clone())],
        server_peer_id: settings.server_peer_id,
        suite,
        ca_pem: settings.ca_cert.as_ref().map(fs::read).transpose()?,
        client_cert_chain: match &settings.client_cert {
            Some(path) => {
                let pem =
                    fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
                pem_certs_to_der(&pem)?
            }
            None => Vec::new(),
        },
        shards: 1,
        socket_hook: None,
        liveness: Liveness::DEFAULT,
    };
    let est = pqpn_client::open_session(
        &params,
        &MgmtIdentity {
            identity: &settings.identity,
            kuipa: &settings.kuipa,
        },
    )
    .await?
    .into_state();
    tracing::debug!(
        gateway = %est.peer_id,
        session = %est.session_id,
        "opened management tunnel"
    );
    Ok(est.mux)
}

async fn dispatch_command(
    mux: &TunnelMux,
    command: &MgmtCommand,
    json_output: bool,
    timeout: Duration,
) -> Result<String, CliError> {
    type Formatter = fn(&Value) -> String;
    let (method, params, formatter): (&str, Map<String, Value>, Formatter) = match command {
        MgmtCommand::Info => ("gateway.info", Map::new(), format_info),
        MgmtCommand::Sessions { command } => match command {
            SessionsCommand::List => ("sessions.list", Map::new(), format_sessions),
            SessionsCommand::Kick(kick) => {
                let mut p = Map::new();
                if let Some(sid) = &kick.session_id {
                    p.insert("session_id".into(), Value::String(sid.clone()));
                } else if let Some(pid) = kick.peer_id {
                    p.insert("peer_id".into(), Value::String(pid.to_string()));
                }
                ("sessions.kick", p, format_kick)
            }
        },
        MgmtCommand::Peers { command } => match command {
            PeersCommand::List => ("peers.list", Map::new(), format_peers),
            PeersCommand::Add { peer_id } => {
                let mut p = Map::new();
                p.insert("peer_id".into(), Value::String(peer_id.to_string()));
                ("peers.add", p, format_peer_add)
            }
            PeersCommand::Remove { peer_id } => {
                let mut p = Map::new();
                p.insert("peer_id".into(), Value::String(peer_id.to_string()));
                ("peers.remove", p, format_peer_remove)
            }
        },
        MgmtCommand::Router => ("router.status", Map::new(), format_router),
        MgmtCommand::Tokens { command } => match command {
            TokensCommand::List => ("browser_tokens.list", Map::new(), format_tokens_list),
            TokensCommand::Create => ("browser_tokens.create", Map::new(), format_token_create),
            TokensCommand::Revoke { digest } => {
                let norm = normalize_digest(digest)?;
                let mut p = Map::new();
                p.insert("digest".into(), Value::String(norm));
                ("browser_tokens.revoke", p, format_token_revoke)
            }
        },
        MgmtCommand::Raw { method, params } => {
            let p = parse_kv_params(params)?;
            let val = mgmt_rpc_call(mux, method, &p, timeout).await?;
            return Ok(serde_json::to_string_pretty(&val)
                .map_err(|e| format!("JSON formatting error: {e}"))?);
        }
    };

    let val = mgmt_rpc_call(mux, method, &params, timeout).await?;
    if json_output {
        Ok(
            serde_json::to_string_pretty(&val)
                .map_err(|e| format!("JSON formatting error: {e}"))?,
        )
    } else {
        Ok(formatter(&val))
    }
}

pub(crate) async fn mgmt_rpc_call(
    mux: &TunnelMux,
    method: &str,
    params: &Map<String, Value>,
    timeout: Duration,
) -> Result<Value, CliError> {
    let (sid, mut rx) = mux.open_tcp_stream(MGMT_TARGET).await?;
    let mut payload = serde_json::json!({
        "id": 1,
        "method": method,
        "params": params,
    })
    .to_string();
    payload.push('\n');

    let send_res = mux.send_tcp_data(sid, payload.into_bytes()).await;
    if let Err(err) = send_res {
        mux.close_tcp_stream(sid).await;
        return Err(err.into());
    }

    let read_res = tokio::time::timeout(timeout, async {
        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = rx.recv().await {
            buf.extend_from_slice(&chunk);
            if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
                return Ok(buf[..nl].to_vec());
            }
            if buf.len() > MAX_RESPONSE_BYTES {
                return Err(CliError::from(
                    "management RPC response exceeded 1 MiB limit",
                ));
            }
        }
        Err(CliError::from(
            "gateway refused or closed @pqpn-mgmt stream (check observer_peers / admin_peers on the gateway)",
        ))
    })
    .await;

    mux.close_tcp_stream(sid).await;

    let line_bytes = match read_res {
        Ok(res) => res?,
        Err(_) => {
            return Err(format!(
                "management RPC '{method}' timed out after {}s",
                timeout.as_secs()
            )
            .into());
        }
    };
    let line = std::str::from_utf8(&line_bytes)
        .map_err(|e| format!("invalid UTF-8 in management response: {e}"))?
        .trim();
    let resp: Value = serde_json::from_str(line)
        .map_err(|e| format!("invalid JSON in management response: {e}"))?;
    if resp.get("ok").and_then(Value::as_bool) != Some(true) {
        let msg = resp
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("unknown management error");
        return Err(format!("gateway management error: {msg}").into());
    }
    Ok(resp.get("result").cloned().unwrap_or(Value::Null))
}

fn parse_kv_params(pairs: &[String]) -> Result<Map<String, Value>, CliError> {
    let mut map = Map::new();
    for pair in pairs {
        let Some((k, v)) = pair.split_once('=') else {
            return Err(format!("invalid param `{pair}`: expected KEY=VALUE").into());
        };
        if k.is_empty() {
            return Err(format!("invalid param `{pair}`: empty key").into());
        }
        map.insert(k.to_owned(), Value::String(v.to_owned()));
    }
    Ok(map)
}

fn normalize_digest(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid token digest `{raw}`: expected 64 hex characters (optional `sha256:` prefix)"
        )
        .into());
    }
    Ok(hex_part.to_ascii_lowercase())
}

fn format_uptime(secs: u64) -> String {
    let d = secs / 86_400;
    let h = (secs % 86_400) / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if d > 0 {
        format!("{d}d {h}h {m}m")
    } else if h > 0 {
        format!("{h}h {m}m {s}s")
    } else if m > 0 {
        format!("{m}m {s}s")
    } else {
        format!("{s}s")
    }
}

fn str_field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("-")
}

fn str_array(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn format_info(v: &Value) -> String {
    let uptime = v
        .get("uptime_secs")
        .and_then(Value::as_u64)
        .map_or_else(|| "-".to_owned(), format_uptime);
    let active_sessions = v
        .get("active_sessions")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mtu = v.get("mtu").and_then(Value::as_u64).unwrap_or(0);
    let timeout = v
        .get("dead_peer_timeout_secs")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let routes = str_array(v, "pushed_routes");
    let dns = str_array(v, "dns_servers");
    let mut features = Vec::new();
    if v.get("proxy_protocol").and_then(Value::as_bool) == Some(true) {
        features.push("proxy-protocol");
    }
    if v.get("browser_proxy_enabled").and_then(Value::as_bool) == Some(true) {
        features.push("browser-proxy");
    }
    if v.get("kuipa_relay_enabled").and_then(Value::as_bool) == Some(true) {
        features.push("kuipa-relay");
    }
    if v.get("join_enabled").and_then(Value::as_bool) == Some(true) {
        features.push("join");
    }

    let mut out = String::new();
    let _ = writeln!(out, "Gateway PeerId:    {}", str_field(v, "peer_id"));
    let _ = writeln!(out, "Role:              {}", str_field(v, "role"));
    let _ = writeln!(out, "Version:           {}", str_field(v, "version"));
    let _ = writeln!(out, "Uptime:            {uptime}");
    let _ = writeln!(out, "Active sessions:   {active_sessions}");
    let _ = writeln!(out, "MTU:               {mtu}");
    let _ = writeln!(out, "Subnet:            {}", str_field(v, "subnet"));
    let _ = writeln!(out, "IPv6 subnet:       {}", str_field(v, "ipv6_subnet"));
    let _ = writeln!(
        out,
        "Pushed routes:     {}",
        if routes.is_empty() {
            "-".to_owned()
        } else {
            routes.join(", ")
        }
    );
    let _ = writeln!(
        out,
        "DNS servers:       {}",
        if dns.is_empty() {
            "-".to_owned()
        } else {
            dns.join(", ")
        }
    );
    let _ = writeln!(out, "Dead-peer timeout: {timeout}s");
    let _ = write!(
        out,
        "Features:          {}",
        if features.is_empty() {
            "none".to_owned()
        } else {
            features.join(", ")
        }
    );
    out
}

fn format_sessions(v: &Value) -> String {
    let Some(arr) = v.as_array() else {
        return "(invalid sessions payload)".to_owned();
    };
    if arr.is_empty() {
        return "(no active sessions)".to_owned();
    }
    let mut out = format!(
        "{:<32}  {:<64}  {:<15}  {:<39}  {:<5}  {}",
        "SESSION", "PEER", "IPV4", "IPV6", "EPOCH", "UPTIME"
    );
    for item in arr {
        let sid = str_field(item, "session_id");
        let peer = str_field(item, "peer_id");
        let v4 = str_field(item, "assigned_ipv4");
        let v6 = str_field(item, "assigned_ipv6");
        let epoch = item.get("epoch").and_then(Value::as_u64).unwrap_or(0);
        let up = item
            .get("connected_secs")
            .and_then(Value::as_u64)
            .map_or_else(|| "-".to_owned(), format_uptime);
        let _ = write!(
            out,
            "\n{sid:<32}  {peer:<64}  {v4:<15}  {v6:<39}  {epoch:<5}  {up}"
        );
    }
    out
}

fn format_kick(v: &Value) -> String {
    let kicked = v.get("kicked").and_then(Value::as_u64).unwrap_or(0);
    format!("Kicked {kicked} session(s).")
}

fn format_peers(v: &Value) -> String {
    let mode = str_field(v, "mode");
    let peers = str_array(v, "peers");
    let unverifiable = str_array(v, "unverifiable_peers");
    let mut out = format!("Allowlist mode: {mode} ({} peer(s))", peers.len());
    for peer in &peers {
        let _ = write!(out, "\n  {peer}");
    }
    if !unverifiable.is_empty() {
        let _ = write!(out, "\nUnverifiable peers ({}):", unverifiable.len());
        for peer in &unverifiable {
            let _ = write!(out, "\n  {peer}");
        }
    }
    if let Some(map) = v.get("peer_routes").and_then(Value::as_object)
        && !map.is_empty()
    {
        out.push_str("\nPer-peer routes:");
        for (peer, nets) in map {
            let list: Vec<&str> = nets
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let _ = write!(out, "\n  {peer}: {}", list.join(", "));
        }
    }
    out
}

fn format_peer_add(v: &Value) -> String {
    let added = v.get("added").and_then(Value::as_bool) == Some(true);
    let peer = str_field(v, "peer_id");
    if added {
        format!("Added peer {peer}.")
    } else {
        format!("Peer {peer} was already authorized.")
    }
}

fn format_peer_remove(v: &Value) -> String {
    let removed = v.get("removed").and_then(Value::as_bool) == Some(true);
    let peer = str_field(v, "peer_id");
    if removed {
        format!("Removed peer {peer}.")
    } else {
        format!("Peer {peer} was not in the dynamic allowlist.")
    }
}

fn format_router(v: &Value) -> String {
    let leases = v.get("active_leases").and_then(Value::as_u64).unwrap_or(0);
    let routes = str_array(v, "pushed_routes");
    let mut out = String::new();
    let _ = writeln!(out, "Subnet:        {}", str_field(v, "subnet"));
    let _ = writeln!(out, "IPv6 subnet:   {}", str_field(v, "ipv6_subnet"));
    let _ = writeln!(out, "Active leases: {leases}");
    let _ = write!(
        out,
        "Pushed routes: {}",
        if routes.is_empty() {
            "-".to_owned()
        } else {
            routes.join(", ")
        }
    );
    out
}

fn format_tokens_list(v: &Value) -> String {
    let enabled = v.get("enabled").and_then(Value::as_bool) == Some(true);
    let count = v.get("count").and_then(Value::as_u64).unwrap_or(0);
    let digests = str_array(v, "digests");
    let mut out = format!(
        "Browser proxy: {} ({count} token(s))",
        if enabled { "enabled" } else { "disabled" }
    );
    for d in &digests {
        let _ = write!(out, "\n  sha256:{d}");
    }
    out
}

fn format_token_create(v: &Value) -> String {
    format!(
        "Token (one-time): {}\nDigest:           sha256:{}",
        str_field(v, "token"),
        str_field(v, "digest")
    )
}

fn format_token_revoke(v: &Value) -> String {
    let revoked = v.get("revoked").and_then(Value::as_bool) == Some(true);
    let digest = str_field(v, "digest");
    if revoked {
        format!("Revoked token sha256:{digest}.")
    } else {
        format!("Token sha256:{digest} not found.")
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::{Arc, RwLock};

    use pqpn_crypto::{CipherSuite, IdentityKeyPair, KemKeyPair};
    use pqpn_transport::{
        BrowserProxyConfig, Gateway, GatewayConfig, MgmtConfig, PeerAllowlist, Tunnel,
    };

    use super::*;

    #[test]
    fn normalize_digest_accepts_prefixed_and_raw_hex() {
        let hex = "A".repeat(64);
        assert_eq!(normalize_digest(&hex).unwrap(), "a".repeat(64));
        assert_eq!(
            normalize_digest(&format!("sha256:{hex}")).unwrap(),
            "a".repeat(64)
        );
        assert_eq!(
            normalize_digest(&format!("SHA256:{hex}")).unwrap(),
            "a".repeat(64)
        );
        assert!(normalize_digest("sha256:abcd").is_err());
        assert!(normalize_digest(&"z".repeat(64)).is_err());
    }

    #[test]
    fn parse_kv_params_validates_pairs() {
        let map = parse_kv_params(&["foo=bar".to_owned(), "a=b=c".to_owned()]).unwrap();
        assert_eq!(map.get("foo").and_then(Value::as_str), Some("bar"));
        assert_eq!(map.get("a").and_then(Value::as_str), Some("b=c"));
        assert!(parse_kv_params(&["missing_eq".to_owned()]).is_err());
        assert!(parse_kv_params(&["=val".to_owned()]).is_err());
    }

    #[test]
    fn format_uptime_renders_expected_units() {
        assert_eq!(format_uptime(0), "0s");
        assert_eq!(format_uptime(59), "59s");
        assert_eq!(format_uptime(65), "1m 5s");
        assert_eq!(format_uptime(3661), "1h 1m 1s");
        assert_eq!(format_uptime(90_061), "1d 1h 1m");
    }

    #[tokio::test]
    async fn mgmt_cli_rpc_and_formatters_work_end_to_end() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let gw_id = IdentityKeyPair::generate(suite.sig()).expect("gw id");
        let gw_kem = KemKeyPair::generate(suite.kem()).expect("gw kem");
        let gw_peer = gw_id.peer_id();

        let admin_id = IdentityKeyPair::generate(suite.sig()).expect("admin id");
        let observer_id = IdentityKeyPair::generate(suite.sig()).expect("observer id");
        let plain_id = IdentityKeyPair::generate(suite.sig()).expect("plain id");
        let extra_id = IdentityKeyPair::generate(suite.sig()).expect("extra id");

        let admin_peer = admin_id.peer_id();
        let observer_peer = observer_id.peer_id();
        let plain_peer = plain_id.peer_id();
        let extra_peer = extra_id.peer_id();

        let dyn_peers = Arc::new(RwLock::new(
            [admin_peer, observer_peer, plain_peer]
                .into_iter()
                .collect::<HashSet<_>>(),
        ));
        let gateway = Arc::new(
            Gateway::try_with_config(
                gw_id,
                gw_kem,
                PeerAllowlist::Dynamic(dyn_peers),
                GatewayConfig {
                    browser_proxy: Some(BrowserProxyConfig::from_hashes(Vec::new())),
                    mgmt: MgmtConfig {
                        admin_peers: [admin_peer].into(),
                        observer_peers: [observer_peer].into(),
                        allow_any_admin: false,
                        allow_any_observer: false,
                    },
                    ..GatewayConfig::default()
                },
            )
            .expect("gateway"),
        );

        let connect_mux = |client_id: IdentityKeyPair| {
            let gw = Arc::clone(&gateway);
            async move {
                let (c_stream, s_stream) = tokio::io::duplex(65_536);
                let srv = tokio::spawn(gw.serve_h2_io(s_stream));
                let mux = Tunnel::new()
                    .connect_over_io(c_stream, "gw.test")
                    .await
                    .expect("h2")
                    .handshake(suite, &client_id, gw_peer)
                    .await
                    .expect("hs")
                    .into_multiplexed();
                (mux, srv)
            }
        };

        let (plain_mux, plain_srv) = connect_mux(plain_id).await;
        let (obs_mux, obs_srv) = connect_mux(observer_id).await;
        let (admin_mux, admin_srv) = connect_mux(admin_id).await;

        let timeout = Duration::from_secs(5);

        // Unauthorized peer is refused.
        let unauth = mgmt_rpc_call(&plain_mux, "gateway.info", &Map::new(), timeout).await;
        assert!(unauth.is_err(), "unauthorized peer must fail");

        // Observer can read observability endpoints, but is forbidden from mutations.
        let obs_info = dispatch_command(&obs_mux, &MgmtCommand::Info, false, timeout)
            .await
            .expect("obs info");
        assert!(
            obs_info.contains("Role:              observer"),
            "{obs_info}"
        );

        let obs_kick = dispatch_command(
            &obs_mux,
            &MgmtCommand::Sessions {
                command: SessionsCommand::Kick(KickArgs {
                    session_id: None,
                    peer_id: Some(plain_peer),
                }),
            },
            false,
            timeout,
        )
        .await;
        assert!(obs_kick.is_err());

        // Admin can mint/list/revoke browser tokens, add/remove peers, and kick sessions.
        let created = dispatch_command(
            &admin_mux,
            &MgmtCommand::Tokens {
                command: TokensCommand::Create,
            },
            true,
            timeout,
        )
        .await
        .expect("token create");
        let created_val: Value = serde_json::from_str(&created).expect("json");
        let digest = created_val["digest"].as_str().expect("digest").to_owned();

        let listed = dispatch_command(
            &admin_mux,
            &MgmtCommand::Tokens {
                command: TokensCommand::List,
            },
            false,
            timeout,
        )
        .await
        .expect("tokens list");
        assert!(listed.contains(&format!("sha256:{digest}")), "{listed}");

        let revoked = dispatch_command(
            &admin_mux,
            &MgmtCommand::Tokens {
                command: TokensCommand::Revoke {
                    digest: format!("sha256:{digest}"),
                },
            },
            false,
            timeout,
        )
        .await
        .expect("token revoke");
        assert!(revoked.contains("Revoked token"), "{revoked}");

        let added = dispatch_command(
            &admin_mux,
            &MgmtCommand::Peers {
                command: PeersCommand::Add {
                    peer_id: extra_peer,
                },
            },
            false,
            timeout,
        )
        .await
        .expect("peers add");
        assert!(added.contains("Added peer"), "{added}");

        let removed = dispatch_command(
            &admin_mux,
            &MgmtCommand::Peers {
                command: PeersCommand::Remove {
                    peer_id: extra_peer,
                },
            },
            false,
            timeout,
        )
        .await
        .expect("peers remove");
        assert!(removed.contains("Removed peer"), "{removed}");

        let kicked = dispatch_command(
            &admin_mux,
            &MgmtCommand::Sessions {
                command: SessionsCommand::Kick(KickArgs {
                    session_id: None,
                    peer_id: Some(plain_peer),
                }),
            },
            false,
            timeout,
        )
        .await
        .expect("kick");
        assert_eq!(kicked, "Kicked 1 session(s).");

        drop(plain_mux);
        drop(obs_mux);
        drop(admin_mux);
        plain_srv.abort();
        obs_srv.abort();
        admin_srv.abort();
    }
}
