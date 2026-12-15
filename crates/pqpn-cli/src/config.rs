//! TOML configuration files for `pqpn server` and `pqpn connect`.
//!
//! Every setting can come from the command line, a config file, or a built-in
//! default, with precedence **command line > config file > default**. List
//! settings (peers, routes, DNS, ...) are *concatenated*: config file first,
//! then command-line additions. Relative paths inside a config file are
//! resolved against that file's directory and `~/` expands to `$HOME`.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use pqpn_crypto::PeerId;
use pqpn_proto::IpNet;
use serde::{Deserialize, Deserializer};

/// Boxed error with a human-readable message.
pub type CliError = Box<dyn std::error::Error + Send + Sync>;

/// Post-quantum suite choice shared by CLI commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum SuiteArg {
    /// ML-KEM-768 + ML-DSA-65 + AES-256-GCM (NIST category 3, default).
    #[value(name = "768")]
    Cat3,
    /// ML-KEM-1024 + ML-DSA-87 + AES-256-GCM (NIST category 5, CNSA 2.0).
    #[value(name = "1024")]
    Cat5,
}

impl From<SuiteArg> for pqpn_crypto::CipherSuite {
    fn from(arg: SuiteArg) -> Self {
        match arg {
            SuiteArg::Cat3 => Self::MlKem768MlDsa65Aes256Gcm,
            SuiteArg::Cat5 => Self::MlKem1024MlDsa87Aes256Gcm,
        }
    }
}

/// Directory holding per-user configuration (`$XDG_CONFIG_HOME/pqpn`).
pub fn config_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME").filter(|d| !d.is_empty()) {
        return PathBuf::from(dir).join("pqpn");
    }
    home_dir().join(".config").join("pqpn")
}

fn home_dir() -> PathBuf {
    std::env::var_os("HOME").map_or_else(|| PathBuf::from("."), PathBuf::from)
}

/// Expand a leading `~/` and make relative paths relative to `base`.
pub fn resolve_path(path: &Path, base: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if text == "~" {
        return home_dir();
    }
    if let Some(rest) = text.strip_prefix("~/") {
        return home_dir().join(rest);
    }
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

/// Accept `suite = "768"` as well as `suite = 768`.
fn string_or_int<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum V {
        S(String),
        I(i64),
    }
    Ok(Option::<V>::deserialize(d)?.map(|v| match v {
        V::S(s) => s,
        V::I(i) => i.to_string(),
    }))
}

/// Contents of `server.toml`. Unknown keys are rejected to catch typos.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ServerFile {
    /// Listen address (`host:port`).
    pub listen: Option<String>,
    /// Server ML-DSA identity key file.
    pub identity: Option<PathBuf>,
    /// Server ML-KEM key file.
    pub kem: Option<PathBuf>,
    /// TLS certificate chain (PEM).
    pub tls_cert: Option<PathBuf>,
    /// TLS private key (PEM).
    pub tls_key: Option<PathBuf>,
    /// Authorized client peer IDs.
    pub allow_peers: Vec<String>,
    /// File with one authorized peer ID per line (`#` comments allowed).
    pub allow_peers_file: Option<PathBuf>,
    /// Accept any valid ML-DSA identity (development only).
    pub allow_any: bool,
    /// Virtual IPv4 pool.
    pub subnet: Option<IpNet>,
    /// Routes pushed to clients.
    pub push_routes: Vec<IpNet>,
    /// DNS servers pushed to clients.
    pub dns: Vec<IpAddr>,
    /// Tunnel MTU pushed to clients.
    pub mtu: Option<u16>,
    /// Extra egress destinations to deny.
    pub deny_cidrs: Vec<IpNet>,
    /// Egress destinations to allow despite the anti-SSRF defaults.
    pub allow_cidrs: Vec<IpNet>,
}

/// Contents of a client profile (`client.toml`, `<name>.toml`).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ClientFile {
    /// Gateway `host:port`.
    pub server: Option<String>,
    /// TLS SNI / HTTP/2 authority (defaults to the host part of `server`).
    pub sni: Option<String>,
    /// Pinned gateway peer ID.
    pub server_peer_id: Option<String>,
    /// Client ML-DSA identity key file.
    pub identity: Option<PathBuf>,
    /// CA bundle verifying the gateway's TLS certificate.
    pub ca_cert: Option<PathBuf>,
    /// `"768"` or `"1024"`.
    #[serde(deserialize_with = "string_or_int")]
    pub suite: Option<String>,
    /// Local SOCKS5 / HTTP CONNECT proxy bind address.
    pub proxy_listen: Option<String>,
    /// Extra CIDRs to route through the tunnel.
    pub routes: Vec<IpNet>,
    /// CIDRs that bypass the tunnel (proxy mode only).
    pub exclude_routes: Vec<IpNet>,
    /// Use the rootless L3 namespace mode instead of the proxy.
    pub netns: bool,
    /// Parallel tunnel connections (`netns` mode).
    pub shards: Option<u8>,
    /// TUN interface name (`netns` mode).
    pub ifname: Option<String>,
    /// Command to run in the namespace (`netns` mode; default `$SHELL`).
    pub command: Vec<String>,
}

/// Rebase file-relative paths of a config against the file's directory.
pub trait Rebase {
    /// Make every contained path absolute relative to `base`.
    fn rebase(&mut self, base: &Path);
}

fn rebase_opt(p: &mut Option<PathBuf>, base: &Path) {
    if let Some(path) = p {
        *path = resolve_path(path, base);
    }
}

impl Rebase for ServerFile {
    fn rebase(&mut self, base: &Path) {
        for p in [
            &mut self.identity,
            &mut self.kem,
            &mut self.tls_cert,
            &mut self.tls_key,
            &mut self.allow_peers_file,
        ] {
            rebase_opt(p, base);
        }
    }
}

impl Rebase for ClientFile {
    fn rebase(&mut self, base: &Path) {
        rebase_opt(&mut self.identity, base);
        rebase_opt(&mut self.ca_cert, base);
    }
}

/// Parse and rebase a config file.
pub fn load<T>(path: &Path) -> Result<T, CliError>
where
    T: for<'de> Deserialize<'de> + Rebase,
{
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read config {}: {e}", path.display()))?;
    let mut cfg: T =
        toml::from_str(&text).map_err(|e| format!("invalid config {}:\n{e}", path.display()))?;
    let base = path
        .canonicalize()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    cfg.rebase(&base);
    Ok(cfg)
}

/// First existing file among `candidates`.
pub fn first_existing(candidates: &[PathBuf]) -> Option<PathBuf> {
    candidates.iter().find(|p| p.is_file()).cloned()
}

/// Locations searched for the server config when `--config` is not given.
pub fn server_config_candidates() -> Vec<PathBuf> {
    vec![
        config_dir().join("server.toml"),
        PathBuf::from("/etc/pqpn/server.toml"),
    ]
}

/// Resolve a client profile argument: a path (contains `/` or ends in
/// `.toml`) or a bare profile name looked up in [`config_dir`].
pub fn client_profile_path(profile: &str) -> PathBuf {
    let is_toml = Path::new(profile)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"));
    if profile.contains('/') || is_toml {
        PathBuf::from(profile)
    } else {
        config_dir().join(format!("{profile}.toml"))
    }
}

/// Parse a peer-ID, naming where it came from on failure.
pub fn parse_peer(text: &str, origin: &str) -> Result<PeerId, CliError> {
    text.trim()
        .parse::<PeerId>()
        .map_err(|e| format!("{origin}: invalid peer ID `{}`: {e}", text.trim()).into())
}

/// Read an authorized-peers file: one peer ID per line, `#` starts a comment.
pub fn read_peers_file(path: &Path) -> Result<Vec<PeerId>, CliError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read allow_peers_file {}: {e}", path.display()))?;
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if let Some(token) = line.split_whitespace().next() {
            out.push(parse_peer(token, &format!("{}:{}", path.display(), n + 1))?);
        }
    }
    Ok(out)
}

/// Concatenate config-file and command-line list values, dropping duplicates
/// while keeping order.
pub fn merge_lists<T: Clone + Eq + std::hash::Hash>(file: &[T], cli: &[T]) -> Vec<T> {
    let mut seen = HashSet::new();
    file.iter()
        .chain(cli)
        .filter(|v| seen.insert((*v).clone()))
        .cloned()
        .collect()
}

/// Host part of `host:port` (handles `[v6]:port`).
pub fn host_of(addr: &str) -> &str {
    if let Some(rest) = addr.strip_prefix('[')
        && let Some((host, _)) = rest.split_once(']')
    {
        return host;
    }
    addr.rsplit_once(':').map_or(addr, |(h, _)| h)
}

/// Render `key = value` lines for `--check` output.
pub struct Report(String);

impl Report {
    /// Start a report with a heading.
    pub fn new(title: &str) -> Self {
        Self(format!("{title}\n"))
    }

    /// Add a setting and where it came from.
    pub fn line(&mut self, key: &str, value: impl std::fmt::Display, origin: &str) {
        let _ = writeln!(self.0, "  {key:<18} {value}  [{origin}]");
    }

    /// Print the report.
    pub fn print(&self) {
        print!("{}", self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_file_parses_and_rejects_unknown_keys() {
        let ok: ServerFile = toml::from_str(
            r#"
            listen = "0.0.0.0:8443"
            mtu = 9000
            push_routes = ["10.100.0.0/16"]
            dns = ["10.100.0.1"]
            "#,
        )
        .unwrap();
        assert_eq!(ok.mtu, Some(9000));
        assert_eq!(ok.push_routes.len(), 1);
        let err = toml::from_str::<ServerFile>("lisen = \"x\"").unwrap_err();
        assert!(err.to_string().contains("lisen"), "{err}");
    }

    #[test]
    fn suite_accepts_string_or_integer() {
        let a: ClientFile = toml::from_str("suite = 1024").unwrap();
        let b: ClientFile = toml::from_str("suite = \"1024\"").unwrap();
        assert_eq!(a.suite.as_deref(), Some("1024"));
        assert_eq!(b.suite, a.suite);
    }

    #[test]
    fn paths_resolve_against_config_dir() {
        let base = Path::new("/etc/pqpn");
        assert_eq!(
            resolve_path(Path::new("key.pem"), base),
            Path::new("/etc/pqpn/key.pem")
        );
        assert_eq!(
            resolve_path(Path::new("/abs/key.pem"), base),
            Path::new("/abs/key.pem")
        );
    }

    #[test]
    fn list_merge_dedups_and_keeps_order() {
        assert_eq!(merge_lists(&[1, 2], &[2, 3]), vec![1, 2, 3]);
    }

    #[test]
    fn host_extraction() {
        assert_eq!(host_of("vpn.example.com:8443"), "vpn.example.com");
        assert_eq!(host_of("[::1]:8443"), "::1");
        assert_eq!(host_of("vpn.example.com"), "vpn.example.com");
    }

    #[test]
    fn profile_name_vs_path() {
        assert!(client_profile_path("work").ends_with("pqpn/work.toml"));
        assert_eq!(client_profile_path("./x.toml"), PathBuf::from("./x.toml"));
    }
}
