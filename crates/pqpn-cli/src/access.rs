//! Named resources and group-based access rules (`[access]` in `server.toml`),
//! and the offline `pqpn access check` decision preview.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;

use pqpn_crypto::PeerId;
use pqpn_proto::{DestinationAcl, IpNet, RouteAction};
use pqpn_transport::{
    AccessGroup, AccessRules, ClipboardPolicy, FileTransferPolicy, Grant, Identity, Limits,
    PeerPolicy, PortRange, ScreenshareCaps, ScreenshareConfig, ScreenshareResource, Traffic,
    Verdict,
};
use serde::Deserialize;

use crate::config::{self, AuthorizedPeerEntry, CliError};

/// What a device in no group may reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DefaultAccess {
    Allow,
    Deny,
}

/// `["10.0.5.0/24"]`, or `{ nets = ["10.0.5.0/24"], ports = ["tcp/5432"] }`.
#[derive(Debug, Clone, Deserialize)]
#[serde(
    untagged,
    expecting = "expected a list of networks, or { nets = [\"10.0.5.0/24\"], ports = [\"tcp/5432\"] }"
)]
pub enum ResourceFile {
    Nets(Vec<IpNet>),
    Ports(PortResource),
}

/// Networks of which only some ports may be reached.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortResource {
    nets: Vec<IpNet>,
    ports: Vec<String>,
}

impl ResourceFile {
    fn nets(&self) -> &[IpNet] {
        match self {
            Self::Nets(nets) => nets,
            Self::Ports(resource) => &resource.nets,
        }
    }

    /// The ports; none means every port.
    fn ports(&self) -> Result<Vec<PortRange>, String> {
        match self {
            Self::Nets(_) => Ok(Vec::new()),
            Self::Ports(r) if r.ports.is_empty() => {
                Err("ports is empty; leave it out to allow every port".to_owned())
            }
            Self::Ports(r) => r.ports.iter().map(|p| p.parse()).collect(),
        }
    }
}

/// One `[access.screenshare.<name>]` resource entry in `server.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScreenshareResourceFile {
    /// Host selectors: host label, peer-ID prefix, `"*"`, or `"group:<name>"`.
    pub hosts: Vec<String>,
    /// Profile patterns (e.g. `["desktop", "app:*"]`). Empty allows any profile.
    #[serde(default)]
    pub profiles: Vec<String>,
    /// Restrict viewer to view-only mode (default `false`).
    #[serde(default)]
    pub view_only: bool,
    /// Allowed clipboard direction (`"disabled"`, `"to-host"`, `"from-host"`, `"bidirectional"`).
    #[serde(default)]
    pub clipboard: Option<String>,
    /// Allow audio redirection (default `false`).
    #[serde(default)]
    pub audio: bool,
    /// Allowed file transfer direction (`"disabled"`, `"to-host"`, `"from-host"`, `"bidirectional"`).
    #[serde(default)]
    pub file_transfer: Option<String>,
    /// Hard maximum session duration in seconds.
    #[serde(default)]
    pub max_session_secs: Option<u64>,
}

/// One `[access.file_transfer.<name>]` resource entry in `server.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTransferResourceFile {
    /// Target device selectors: device label, peer-ID hex, or `"*"`.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Target device access group names.
    #[serde(default)]
    pub host_groups: Vec<String>,
    /// Optional maximum single-file size in MiB for this grant.
    #[serde(default)]
    pub max_file_mb: Option<u64>,
}

/// `[access]`: which groups of people may reach which named resources.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AccessFile {
    /// For devices in no group; `deny` if unset and there are rules.
    pub default: Option<DefaultAccess>,
    /// Resource name -> networks and ports.
    pub resources: HashMap<String, ResourceFile>,
    /// Screenshare resource name -> host/profile/capability bounds.
    pub screenshare: HashMap<String, ScreenshareResourceFile>,
    /// Standalone file-transfer resource name -> target device/size bounds.
    pub file_transfer: HashMap<String, FileTransferResourceFile>,
    /// Group name -> members: principals (`alice@CORP.EXAMPLE`) or names in client certificates.
    pub groups: HashMap<String, Vec<String>>,
    /// Group name -> resources its members may reach (`<name>`, `screenshare:<name>`, or `file_transfer:<name>`).
    pub allow: HashMap<String, Vec<String>>,
}

impl AccessFile {
    /// Reject rules that name an unknown group or resource (a typo would
    /// otherwise silently grant nothing, or leave a device unrestricted).
    pub fn validate(&self) -> Result<(), CliError> {
        for (group, resources) in &self.allow {
            if !self.groups.contains_key(group) {
                return Err(format!("access.allow: unknown group `{group}`").into());
            }
            for r in resources {
                if let Some(ss_name) = r.strip_prefix("screenshare:") {
                    if !self.screenshare.contains_key(ss_name) {
                        return Err(format!(
                            "access.allow.{group}: unknown screenshare resource `{ss_name}`"
                        )
                        .into());
                    }
                } else if let Some(ft_name) = r.strip_prefix("file_transfer:") {
                    if !self.file_transfer.contains_key(ft_name) {
                        return Err(format!(
                            "access.allow.{group}: unknown file_transfer resource `{ft_name}`"
                        )
                        .into());
                    }
                } else if !self.resources.contains_key(r) {
                    return Err(format!("access.allow.{group}: unknown resource `{r}`").into());
                }
            }
        }
        for (name, resource) in &self.resources {
            if name.contains(':') {
                return Err(
                    format!("access.resources.{name}: resource names may not contain `:`").into(),
                );
            }
            if resource.nets().is_empty() {
                return Err(format!("access.resources.{name}: no networks").into());
            }
            resource
                .ports()
                .map_err(|e| format!("access.resources.{name}: {e}"))?;
        }
        for (name, ss) in &self.screenshare {
            if ss.hosts.is_empty() {
                return Err(format!("access.screenshare.{name}: no hosts").into());
            }
            if let Some(cb) = &ss.clipboard {
                cb.parse::<ClipboardPolicy>()
                    .map_err(|e| format!("access.screenshare.{name}: {e}"))?;
            }
            if let Some(ft) = &ss.file_transfer {
                ft.parse::<FileTransferPolicy>()
                    .map_err(|e| format!("access.screenshare.{name}: {e}"))?;
            }
        }
        for (name, ft) in &self.file_transfer {
            if ft.hosts.is_empty() && ft.host_groups.is_empty() {
                return Err(format!("access.file_transfer.{name}: no hosts or host_groups").into());
            }
        }
        Ok(())
    }

    /// Build the gateway [`pqpn_transport::FileDropConfig`] by combining `[file_transfer]`
    /// with `[access.file_transfer]` and `[access.allow]` grants.
    pub fn file_drop_config(
        &self,
        ft: &config::FileTransferServerFile,
    ) -> Result<pqpn_transport::FileDropConfig, CliError> {
        let has_receiver_allowlist =
            !ft.receiver_peers.is_empty() || !ft.receiver_groups.is_empty();
        if ft.allow_any_receiver == Some(true) && has_receiver_allowlist {
            return Err(
                "file_transfer: cannot combine allow_any_receiver = true with receiver_peers or receiver_groups"
                    .into(),
            );
        }
        let mut cfg = pqpn_transport::FileDropConfig {
            enabled: ft.enabled,
            allow_any_receiver: ft.allow_any_receiver.unwrap_or(!has_receiver_allowlist),
            allow_cross_owner: ft.allow_cross_owner,
            receiver_groups: ft.receiver_groups.clone(),
            ..pqpn_transport::FileDropConfig::default()
        };
        if let Some(mb) = ft.max_file_mb {
            let bytes = mb
                .checked_mul(1024 * 1024)
                .filter(|&b| b > 0)
                .ok_or("file_transfer.max_file_mb must be a positive integer")?;
            cfg.max_file_bytes = bytes;
        }
        if let Some(v) = ft.max_concurrent_transfers_per_peer {
            cfg.max_concurrent_transfers_per_peer = v.max(1);
        }
        if let Some(v) = ft.max_session_secs {
            cfg.max_session_secs = v.clamp(60, 30 * 86_400);
        }
        for raw in &ft.receiver_peers {
            cfg.receiver_peers
                .insert(config::parse_peer(raw, "file_transfer.receiver_peers")?);
        }
        for (name, res) in &self.file_transfer {
            cfg.resources.insert(
                name.clone(),
                pqpn_transport::FileDropResource {
                    hosts: res.hosts.clone(),
                    host_groups: res.host_groups.clone(),
                    max_file_bytes: res
                        .max_file_mb
                        .map(|mb| mb.max(1).saturating_mul(1024 * 1024)),
                },
            );
        }
        for (group, grants) in &self.allow {
            let ft_grants: Vec<String> = grants
                .iter()
                .filter_map(|r| r.strip_prefix("file_transfer:").map(ToOwned::to_owned))
                .collect();
            if !ft_grants.is_empty() {
                cfg.group_grants.insert(group.clone(), ft_grants);
            }
        }
        Ok(cfg)
    }

    /// Build the gateway [`ScreenshareConfig`] by combining `[screenshare]`
    /// with `[access.screenshare]` and `[access.allow]` grants.
    pub fn screenshare_config(
        &self,
        ss: &config::ScreenshareServerFile,
    ) -> Result<ScreenshareConfig, CliError> {
        let mut cfg = ScreenshareConfig {
            enabled: ss.enabled,
            host_groups: ss.host_groups.clone(),
            allow_any_host: ss.allow_any_host,
            allow_shadowing: ss.allow_shadowing,
            ..ScreenshareConfig::default()
        };
        if let Some(v) = ss.max_sessions_total {
            cfg.max_sessions_total = v.max(1);
        }
        if let Some(v) = ss.max_sessions_per_host {
            cfg.max_sessions_per_host = v.max(1);
        }
        if let Some(v) = ss.max_sessions_per_user {
            cfg.max_sessions_per_user = v.max(1);
        }
        if let Some(v) = ss.default_idle_timeout_secs {
            cfg.default_idle_timeout_secs = v.max(1);
        }
        if let Some(ft) = &ss.file_transfer {
            cfg.default_file_transfer = ft
                .parse::<FileTransferPolicy>()
                .map_err(|e| format!("screenshare.file_transfer: {e}"))?;
        }
        for raw in &ss.host_peers {
            cfg.host_peers
                .insert(config::parse_peer(raw, "screenshare.host_peers")?);
        }
        for raw in &ss.host_seals {
            cfg.host_seals.insert(
                pqpn_screenshare::parse_seal_id(raw)
                    .map_err(|e| format!("screenshare.host_seals: {e}"))?,
            );
        }
        for (name, res) in &self.screenshare {
            let clipboard = match &res.clipboard {
                Some(s) => s
                    .parse::<ClipboardPolicy>()
                    .map_err(|e| format!("access.screenshare.{name}: {e}"))?,
                None => ClipboardPolicy::Disabled,
            };
            let file_transfer = match &res.file_transfer {
                Some(s) => s
                    .parse::<FileTransferPolicy>()
                    .map_err(|e| format!("access.screenshare.{name}: {e}"))?,
                None => FileTransferPolicy::Disabled,
            };
            cfg.resources.insert(
                name.clone(),
                ScreenshareResource {
                    name: name.clone(),
                    hosts: res.hosts.clone(),
                    profiles: res.profiles.clone(),
                    caps: ScreenshareCaps {
                        view_only: res.view_only,
                        clipboard,
                        audio: res.audio,
                        file_transfer,
                        max_session_secs: res
                            .max_session_secs
                            .unwrap_or(pqpn_transport::DEFAULT_MAX_SESSION_SECS),
                    },
                },
            );
        }
        for (group, grants) in &self.allow {
            let ss_grants: Vec<String> = grants
                .iter()
                .filter_map(|r| r.strip_prefix("screenshare:").map(ToOwned::to_owned))
                .collect();
            if !ss_grants.is_empty() {
                cfg.group_grants.insert(group.clone(), ss_grants);
            }
        }
        Ok(cfg)
    }

    /// Whether a device in no group may reach everything. Rules without
    /// `default` deny, so that a forgotten device is noticed.
    pub fn default_allow(&self) -> bool {
        match self.default {
            Some(default) => default == DefaultAccess::Allow,
            None => self.groups.is_empty() && self.allow.is_empty(),
        }
    }

    /// The rules in the form the gateway uses. Call [`validate`](Self::validate) first.
    pub fn rules(&self) -> AccessRules {
        let group = |(name, members): (&String, &Vec<String>)| {
            let mut resources: Vec<&String> = self.allow.get(name).into_iter().flatten().collect();
            resources.sort();
            let mut allow = Vec::new();
            for resource in resources {
                if resource.starts_with("screenshare:") || resource.starts_with("file_transfer:") {
                    continue;
                }
                // Both were validated; an invalid resource grants nothing.
                let Some(file) = self.resources.get(resource) else {
                    continue;
                };
                let Ok(ports) = file.ports() else { continue };
                allow.extend(file.nets().iter().map(|net| Grant {
                    group: name.clone(),
                    resource: resource.clone(),
                    net: *net,
                    ports: ports.clone(),
                }));
            }
            let group = AccessGroup {
                members: members.clone(),
                allow,
            };
            (name.clone(), group)
        };
        AccessRules {
            groups: self.groups.iter().map(group).collect(),
            default_allow: self.default_allow(),
        }
    }

    /// Groups whose members reach nothing.
    pub fn groups_without_rules(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self
            .groups
            .keys()
            .filter(|g| self.allow.get(*g).is_none_or(Vec::is_empty))
            .map(String::as_str)
            .collect();
        names.sort_unstable();
        names
    }
}

/// Arguments of `pqpn access`.
#[derive(Debug, clap::Args)]
pub struct AccessArgs {
    #[command(subcommand)]
    command: AccessCommand,
}

#[derive(Debug, clap::Subcommand)]
enum AccessCommand {
    /// Preview whether a device or person may reach a destination, and why.
    Check(CheckArgs),
}

#[derive(Debug, clap::Args)]
struct CheckArgs {
    /// Device: its name, peer ID or the start of its peer ID.
    #[arg(long, value_name = "DEVICE")]
    peer: Option<String>,
    /// Person or host, e.g. `alice@CORP.EXAMPLE`, or the common name of a certificate.
    #[arg(
        long,
        conflicts_with = "peer",
        required_unless_present_any = ["peer", "group"]
    )]
    principal: Option<String>,
    /// Group, e.g. of a browser token. Repeat for several.
    #[arg(long, conflicts_with_all = ["peer", "principal"])]
    group: Vec<String>,
    /// Destination address to test.
    #[arg(long, required_unless_present = "screenshare")]
    dest: Option<IpAddr>,
    /// Port to test, e.g. `5432` (TCP) or `udp/53`. Without it, says which ports are allowed.
    #[arg(long, value_name = "PORT", value_parser = parse_port)]
    port: Option<Traffic>,
    /// Screenshare host name or peer ID to test against `[access.screenshare]`.
    #[arg(long, conflicts_with = "dest", value_name = "HOST")]
    screenshare: Option<String>,
    /// Screenshare profile to test with `--screenshare` (e.g. `desktop` or `app:firefox`).
    #[arg(long, requires = "screenshare", value_name = "PROFILE")]
    profile: Option<String>,
    /// Server config (default: the first existing server.toml).
    #[arg(short, long)]
    config: Option<PathBuf>,
}

fn parse_port(s: &str) -> Result<Traffic, String> {
    let (protocol, port) = s.split_once('/').unwrap_or(("tcp", s));
    let port = port.parse().ok().filter(|p| *p != 0);
    match (protocol, port) {
        ("tcp", Some(port)) => Ok(Traffic::Tcp(port)),
        ("udp", Some(port)) => Ok(Traffic::Udp(port)),
        _ => Err("write 5432, tcp/5432 or udp/53".to_owned()),
    }
}

/// `pqpn access`.
pub fn run(args: &AccessArgs) -> Result<(), CliError> {
    let AccessCommand::Check(a) = &args.command;
    let cfg_path = match &a.config {
        Some(c) => c.clone(),
        None => config::first_existing(&config::server_config_candidates())
            .ok_or("no server config found; pass --config <server.toml>")?,
    };
    let cfg: config::ServerFile = config::load(&cfg_path)?;
    cfg.access.validate()?;
    let rules = cfg.access.rules();
    let (who, viewer_peer_id, viewer_policy, limits) = if let Some(device) = &a.peer {
        let (name, peer_id, policy) = find_device(&cfg, device)?;
        let identity = Identity {
            principals: policy.principal.iter().cloned().collect(),
            cert: None,
        };
        let limits = rules.device_limits(&policy, &identity);
        (name, Some(peer_id), Some(policy), limits)
    } else if let Some(principal) = &a.principal {
        // The bare name of a certificate matches as a principal would.
        let identity = Identity::principal(principal.clone());
        let limits = rules.device_limits(&PeerPolicy::default(), &identity);
        (principal.clone(), None, None, limits)
    } else {
        if let Some(unknown) = a.group.iter().find(|g| !rules.groups.contains_key(*g)) {
            return Err(format!("unknown group `{unknown}`").into());
        }
        (
            a.group.join(", "),
            None,
            None,
            rules.group_limits(a.group.clone()),
        )
    };
    if let Some(host_sel) = &a.screenshare {
        let ss_cfg = cfg.access.screenshare_config(&cfg.screenshare)?;
        let viewer_owner = a
            .principal
            .clone()
            .or_else(|| viewer_policy.and_then(|p| p.principal));
        let viewer_is_admin = viewer_peer_id.is_some_and(|pid| {
            cfg.admin_peers
                .iter()
                .filter_map(|p| p.parse::<PeerId>().ok())
                .any(|admin| admin == pid)
        });
        let (host_peer_id, host_owner, host_groups) = match find_device(&cfg, host_sel) {
            Ok((_, pid, policy)) => {
                let id = Identity {
                    principals: policy.principal.iter().cloned().collect(),
                    cert: None,
                };
                let host_limits = rules.device_limits(&policy, &id);
                (pid, policy.principal, host_limits.groups().to_vec())
            }
            Err(_) => (PeerId::from_bytes([0xffu8; 32]), None, Vec::new()),
        };
        let verdict = ss_cfg.check_access(&pqpn_transport::ScreenshareAccessQuery {
            viewer_peer_id: viewer_peer_id.unwrap_or_else(|| PeerId::from_bytes([0u8; 32])),
            viewer_owner: viewer_owner.as_deref(),
            viewer_groups: limits.groups(),
            viewer_is_admin,
            access_default_allow: cfg.access.default_allow(),
            host_peer_id,
            host_label: Some(host_sel),
            host_owner: host_owner.as_deref(),
            host_groups: &host_groups,
            profile: a.profile.as_deref(),
        });
        match verdict {
            pqpn_transport::ScreenshareVerdict::Allowed { caps, reason } => {
                println!(
                    "ALLOWED: {who} may use screenshare host `{host_sel}` ({reason}; view_only={}, clipboard={}, audio={}, max={}s)",
                    caps.view_only, caps.clipboard, caps.audio, caps.max_session_secs
                );
            }
            pqpn_transport::ScreenshareVerdict::Denied(reason) => {
                println!("DENIED: {who} may not use screenshare host `{host_sel}` ({reason})");
            }
        }
        return Ok(());
    }
    let dest = a.dest.ok_or("pass --dest <IP> or --screenshare <HOST>")?;
    let acl = crate::build_destination_acl(cfg.deny_cidrs, cfg.allow_cidrs);
    println!("{}", explain(&who, &acl, &limits, dest, a.port));
    Ok(())
}

/// The one device that `wanted` names, its peer ID, and its policy.
fn find_device(
    cfg: &config::ServerFile,
    wanted: &str,
) -> Result<(String, PeerId, PeerPolicy), CliError> {
    let mut entries: Vec<AuthorizedPeerEntry> = Vec::new();
    let joined = cfg.join_dir.as_deref().map(crate::join::peers_file);
    for file in cfg.allow_peers_file.iter().chain(joined.iter()) {
        if file.exists() {
            entries.extend(config::read_peers_file_entries(file)?);
        }
    }
    // The gateway labels devices that used an invite "joined NAME".
    let names = |label: &str| label == wanted || label.strip_prefix("joined ") == Some(wanted);
    let mut found: BTreeSet<PeerId> = entries
        .iter()
        .filter(|e| e.label.as_deref().is_some_and(names))
        .map(|e| e.peer_id)
        .collect();
    if found.is_empty() {
        let id = wanted.to_ascii_lowercase();
        let listed = cfg.allow_peers.iter().filter_map(|p| p.parse().ok());
        found = entries
            .iter()
            .map(|e| e.peer_id)
            .chain(listed)
            .filter(|p| p.to_string().starts_with(&id))
            .collect();
    }
    let peer = match (found.pop_first(), found.len()) {
        (Some(peer), 0) => peer,
        (Some(_), more) => {
            return Err(format!("`{wanted}` names {} devices; use the peer ID", more + 1).into());
        }
        (None, _) => return Err(format!("the gateway lists no device `{wanted}`").into()),
    };
    let policy = config::merge_policies(&entries).remove(&peer);
    Ok((wanted.to_owned(), peer, policy.unwrap_or_default()))
}

/// The decision for `dest` and the rule behind it.
fn explain(
    who: &str,
    acl: &DestinationAcl,
    limits: &Limits,
    dest: IpAddr,
    port: Option<Traffic>,
) -> String {
    if acl.check(dest, None) == RouteAction::Deny {
        return format!("DENIED: the gateway lets no device reach {dest}");
    }
    // Without a port, ask whether there is any: ICMP needs no particular one.
    let verdict = limits.check(dest, port.unwrap_or(Traffic::Icmp));
    let mut word = if verdict.allowed() {
        "ALLOWED".to_owned()
    } else {
        "DENIED".to_owned()
    };
    if port.is_none()
        && matches!(verdict, Verdict::Granted(_))
        && limits.grants_for(dest).all(|g| !g.ports.is_empty())
    {
        let ports: Vec<String> = limits
            .grants_for(dest)
            .flat_map(|g| g.ports.iter().map(ToString::to_string))
            .collect();
        word = format!("ALLOWED on {} and for ping", ports.join(", "));
    }
    let target = match port {
        Some(Traffic::Tcp(port)) => format!("{dest} tcp/{port}"),
        Some(Traffic::Udp(port)) => format!("{dest} udp/{port}"),
        _ => dest.to_string(),
    };
    let why = match verdict {
        Verdict::Unlimited => format!("no rule limits {who}"),
        Verdict::DeviceAllows(net) => format!("{dest} is in the allow_cidrs {net} of {who}"),
        Verdict::Granted(g) => {
            let ports: Vec<String> = g.ports.iter().map(ToString::to_string).collect();
            let what = format!("{} {}", g.net, ports.join(", "));
            format!(
                "group {} may reach {} ({})",
                g.group,
                g.resource,
                what.trim_end()
            )
        }
        Verdict::DeviceDenies(net) => format!("{dest} is in the deny_cidrs {net} of {who}"),
        Verdict::OutsideDevice => format!("{dest} is outside the allow_cidrs of {who}"),
        Verdict::NotGranted([]) => {
            format!("{who} is in no group, and by default nothing may be reached")
        }
        Verdict::NotGranted(groups) => {
            format!(
                "{who} is in {}, which may not reach {target}",
                groups.join(", ")
            )
        }
    };
    format!("{word}: {why}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(default: &str) -> AccessFile {
        let text = format!(
            r#"
            {default}
            [resources]
            db = ["10.0.5.0/24"]
            sql = {{ nets = ["10.0.8.0/24"], ports = ["tcp/5432", "udp/10-20"] }}
            [groups]
            dba = ["alice@X"]
            empty = ["dave@X"]
            [allow]
            dba = ["db", "sql"]
            "#
        );
        let file: AccessFile = toml::from_str(&text).unwrap();
        file.validate().unwrap();
        file
    }

    fn preview(file: &AccessFile, who: &str, dest: &str) -> String {
        let limits = file
            .rules()
            .device_limits(&PeerPolicy::default(), &Identity::principal(who));
        let acl = DestinationAcl::default_secure();
        let (dest, port) = dest.split_once(' ').unwrap_or((dest, ""));
        let port = (!port.is_empty()).then(|| parse_port(port).unwrap());
        explain(who, &acl, &limits, dest.parse().unwrap(), port)
    }

    #[test]
    fn rules_deny_by_default_unless_told_otherwise() {
        assert!(AccessFile::default().default_allow());
        assert!(!rules("").default_allow());
        assert!(rules("default = \"allow\"").default_allow());
        let deny: AccessFile = toml::from_str("default = \"deny\"").unwrap();
        assert!(!deny.default_allow());
        assert!(toml::from_str::<AccessFile>("default = \"maybe\"").is_err());
    }

    #[test]
    fn typos_are_rejected_and_empty_groups_are_named() {
        let bad: AccessFile = toml::from_str("[groups]\ng=[]\n[allow]\ng=[\"nope\"]").unwrap();
        assert!(bad.validate().is_err());
        assert_eq!(rules("").groups_without_rules(), ["empty"]);
        for (resource, expected) in [
            ("[]", "no networks"),
            ("{ nets = [\"10.0.0.0/8\"], ports = [] }", "ports is empty"),
            (
                "{ nets = [\"10.0.0.0/8\"], ports = [\"5432\"] }",
                "write tcp/5432",
            ),
            (
                "{ nets = [\"10.0.0.0/8\"], port = [\"tcp/1\"] }",
                "expected a list of networks",
            ),
        ] {
            let text = format!("[resources]\nr = {resource}");
            let error = match toml::from_str::<AccessFile>(&text) {
                Ok(file) => file.validate().unwrap_err().to_string(),
                Err(e) => e.to_string(),
            };
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn a_device_is_found_by_name_or_id_and_its_lines_are_combined() {
        let dir = std::env::temp_dir().join(format!("pqpn-acc-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("join")).unwrap();
        let (a, b, c) = ("aa".repeat(32), "ab".repeat(32), "cc".repeat(32));
        let peers = format!("{a} principal=alice@X # desk\n{b} # desk\n");
        std::fs::write(dir.join("peers"), peers).unwrap();
        let joined = format!("{a} deny_cidrs=10.0.5.9/32 # joined laptop\n");
        std::fs::write(crate::join::peers_file(&dir.join("join")), joined).unwrap();
        let cfg = config::ServerFile {
            allow_peers: vec![c.clone()],
            allow_peers_file: Some(dir.join("peers")),
            join_dir: Some(dir.join("join")),
            ..Default::default()
        };
        for wanted in ["laptop", "joined laptop", "aaa", a.as_str()] {
            let (_, _, policy) = find_device(&cfg, wanted).unwrap();
            assert_eq!(policy.principal.as_deref(), Some("alice@X"), "{wanted}");
            assert_eq!(policy.deny_cidrs.len(), 1, "{wanted}");
        }
        assert_eq!(find_device(&cfg, "cc").unwrap().2, PeerPolicy::default());
        for wanted in ["desk", "a", "nobody"] {
            assert!(find_device(&cfg, wanted).is_err(), "{wanted}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_preview_names_the_deciding_rule() {
        let file = rules("default = \"allow\"");
        for (who, dest, expected) in [
            (
                "alice@X",
                "10.0.5.7",
                "ALLOWED: group dba may reach db (10.0.5.0/24)",
            ),
            (
                "alice@X",
                "10.0.6.7",
                "DENIED: alice@X is in dba, which may not reach 10.0.6.7",
            ),
            (
                "alice@X",
                "127.0.0.1",
                "DENIED: the gateway lets no device reach 127.0.0.1",
            ),
            (
                "dave@X",
                "10.0.5.7",
                "DENIED: dave@X is in empty, which may not reach 10.0.5.7",
            ),
            ("eve@X", "10.0.5.7", "ALLOWED: no rule limits eve@X"),
            (
                "alice@X",
                "10.0.8.7 5432",
                "ALLOWED: group dba may reach sql (10.0.8.0/24 tcp/5432, udp/10-20)",
            ),
            (
                "alice@X",
                "10.0.8.7 udp/5432",
                "DENIED: alice@X is in dba, which may not reach 10.0.8.7 udp/5432",
            ),
            (
                "alice@X",
                "10.0.8.7",
                "ALLOWED on tcp/5432, udp/10-20 and for ping: \
                 group dba may reach sql (10.0.8.0/24 tcp/5432, udp/10-20)",
            ),
        ] {
            assert_eq!(preview(&file, who, dest), expected);
        }
        assert_eq!(
            preview(&rules(""), "eve@X", "10.0.5.7"),
            "DENIED: eve@X is in no group, and by default nothing may be reached"
        );
    }

    #[test]
    fn file_transfer_and_screenshare_access_config_validates_fail_closed() {
        let peer_hex = "aa".repeat(32);

        let text = r#"
            [resources]
            db = ["10.0.5.0/24"]
            [groups]
            eng = ["alice@X"]
            [allow]
            eng = ["db", "screenshare:dev", "file_transfer:drop"]
            [screenshare.dev]
            hosts = ["ws-*"]
            file_transfer = "bidirectional"
            [file_transfer.drop]
            hosts = ["group:workstations"]
            max_file_mb = 32
        "#;
        let file: AccessFile = toml::from_str(text).unwrap();
        file.validate().unwrap();

        // When receiver_peers is set without allow_any_receiver, allow_any_receiver defaults to false (H4).
        let ft_server = config::FileTransferServerFile {
            enabled: true,
            allow_any_receiver: None,
            receiver_peers: vec![peer_hex.clone()],
            max_file_mb: Some(64),
            max_session_secs: Some(999_999_999),
            ..config::FileTransferServerFile::default()
        };
        let fd_cfg = file.file_drop_config(&ft_server).unwrap();
        assert!(fd_cfg.enabled);
        assert!(!fd_cfg.allow_any_receiver);
        assert_eq!(fd_cfg.max_file_bytes, 64 * 1024 * 1024);
        assert_eq!(fd_cfg.max_session_secs, 30 * 86_400);
        assert!(fd_cfg.resources.contains_key("drop"));
        // Network rules skip screenshare:/file_transfer: prefixes cleanly (L5).
        assert_eq!(
            preview(&file, "alice@X", "10.0.5.7"),
            "ALLOWED: group eng may reach db (10.0.5.0/24)"
        );

        // Conflicting allow_any_receiver = true with receiver_peers must be rejected (H4).
        let bad_conflict = config::FileTransferServerFile {
            enabled: true,
            allow_any_receiver: Some(true),
            receiver_peers: vec![peer_hex],
            ..config::FileTransferServerFile::default()
        };
        assert!(file.file_drop_config(&bad_conflict).is_err());

        // max_file_mb = 0 must be rejected (M17).
        let bad_zero = config::FileTransferServerFile {
            enabled: true,
            max_file_mb: Some(0),
            ..config::FileTransferServerFile::default()
        };
        assert!(file.file_drop_config(&bad_zero).is_err());

        // Resource names containing ':' must be rejected.
        let bad_colon: AccessFile = toml::from_str(
            r#"
            [resources]
            "file_transfer:evil" = ["10.0.5.0/24"]
            "#,
        )
        .unwrap();
        assert!(bad_colon.validate().is_err());
    }
}
