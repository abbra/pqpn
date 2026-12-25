//! Named resources and group-based access rules (`[access]` in `server.toml`),
//! and the offline `pqpn access check` decision preview.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;

use pqpn_crypto::PeerId;
use pqpn_proto::{DestinationAcl, IpNet, RouteAction};
use pqpn_transport::{AccessGroup, AccessRules, Identity, Limits, PeerPolicy, Verdict};
use serde::Deserialize;

use crate::config::{self, AuthorizedPeerEntry, CliError};

/// What a device in no group may reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DefaultAccess {
    Allow,
    Deny,
}

/// `[access]`: which groups of people may reach which named resources.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AccessFile {
    /// For devices in no group; `deny` if unset and there are rules.
    pub default: Option<DefaultAccess>,
    /// Resource name -> destination CIDRs, e.g. `db = ["10.0.5.0/24"]`.
    pub resources: HashMap<String, Vec<IpNet>>,
    /// Group name -> members: principals (`alice@CORP.EXAMPLE`) or names in client certificates.
    pub groups: HashMap<String, Vec<String>>,
    /// Group name -> resources its members may reach.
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
                if !self.resources.contains_key(r) {
                    return Err(format!("access.allow.{group}: unknown resource `{r}`").into());
                }
            }
        }
        for (name, cidrs) in &self.resources {
            if cidrs.is_empty() {
                return Err(format!("access.resources.{name}: no CIDRs").into());
            }
        }
        Ok(())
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
            let nets = |r: &String| {
                let nets = self.resources.get(r).cloned().unwrap_or_default();
                let name = r.clone();
                nets.into_iter().map(move |net| (name.clone(), net))
            };
            let group = AccessGroup {
                members: members.clone(),
                allow: resources.into_iter().flat_map(nets).collect(),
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
    #[arg(long)]
    dest: IpAddr,
    /// Server config (default: the first existing server.toml).
    #[arg(short, long)]
    config: Option<PathBuf>,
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
    let (who, limits) = if let Some(device) = &a.peer {
        let (name, policy) = find_device(&cfg, device)?;
        let identity = Identity {
            principals: policy.principal.iter().cloned().collect(),
            cert: None,
        };
        (name, rules.device_limits(&policy, &identity))
    } else if let Some(principal) = &a.principal {
        // The bare name of a certificate matches as a principal would.
        let identity = Identity::principal(principal.clone());
        let limits = rules.device_limits(&PeerPolicy::default(), &identity);
        (principal.clone(), limits)
    } else {
        if let Some(unknown) = a.group.iter().find(|g| !rules.groups.contains_key(*g)) {
            return Err(format!("unknown group `{unknown}`").into());
        }
        (a.group.join(", "), rules.group_limits(a.group.clone()))
    };
    let acl = crate::build_destination_acl(cfg.deny_cidrs, cfg.allow_cidrs);
    println!("{}", explain(&who, &acl, &limits, a.dest));
    Ok(())
}

/// The one device that `wanted` names, and its policy.
fn find_device(cfg: &config::ServerFile, wanted: &str) -> Result<(String, PeerPolicy), CliError> {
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
    Ok((wanted.to_owned(), policy.unwrap_or_default()))
}

/// The decision for `dest` and the rule behind it.
fn explain(who: &str, acl: &DestinationAcl, limits: &Limits, dest: IpAddr) -> String {
    if acl.check(dest, None) == RouteAction::Deny {
        return format!("DENIED: the gateway lets no device reach {dest}");
    }
    let verdict = limits.check(dest);
    let word = if verdict.allowed() {
        "ALLOWED"
    } else {
        "DENIED"
    };
    let why = match verdict {
        Verdict::Unlimited => format!("no rule limits {who}"),
        Verdict::DeviceAllows(net) => format!("{dest} is in the allow_cidrs {net} of {who}"),
        Verdict::Granted(g) => format!("group {} may reach {} ({})", g.group, g.resource, g.net),
        Verdict::DeviceDenies(net) => format!("{dest} is in the deny_cidrs {net} of {who}"),
        Verdict::OutsideDevice => format!("{dest} is outside the allow_cidrs of {who}"),
        Verdict::NotGranted([]) => {
            format!("{who} is in no group, and by default nothing may be reached")
        }
        Verdict::NotGranted(groups) => {
            format!(
                "{who} is in {}, which may not reach {dest}",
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
            [groups]
            dba = ["alice@X"]
            empty = ["dave@X"]
            [allow]
            dba = ["db"]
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
        explain(who, &acl, &limits, dest.parse().unwrap())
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
            let (_, policy) = find_device(&cfg, wanted).unwrap();
            assert_eq!(policy.principal.as_deref(), Some("alice@X"), "{wanted}");
            assert_eq!(policy.deny_cidrs.len(), 1, "{wanted}");
        }
        assert_eq!(find_device(&cfg, "cc").unwrap().1, PeerPolicy::default());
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
        ] {
            assert_eq!(preview(&file, who, dest), expected);
        }
        assert_eq!(
            preview(&rules(""), "eve@X", "10.0.5.7"),
            "DENIED: eve@X is in no group, and by default nothing may be reached"
        );
    }
}
