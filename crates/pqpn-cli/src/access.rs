//! Named resources and group-based access rules (`[access]` in `server.toml`),
//! compiled into the per-peer destination limits the gateway already enforces,
//! plus the offline `pqpn access check` decision preview.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;

use pqpn_crypto::PeerId;
use pqpn_proto::IpNet;
use pqpn_transport::PeerPolicy;
use serde::Deserialize;

use crate::config::{self, CliError};

/// `[access]`: which groups of people may reach which named resources.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AccessFile {
    /// Resource name -> destination CIDRs, e.g. `db = ["10.0.5.0/24"]`.
    pub resources: HashMap<String, Vec<IpNet>>,
    /// Group name -> member principals (`alice@CORP.EXAMPLE`).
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

    /// `(group, resource)` grants for `principal`, sorted.
    fn grants(&self, principal: &str) -> BTreeSet<(&str, &str)> {
        let mut out = BTreeSet::new();
        for (group, members) in &self.groups {
            if members.iter().any(|m| m == principal) {
                for r in self.allow.get(group).into_iter().flatten() {
                    out.insert((group.as_str(), r.as_str()));
                }
            }
        }
        out
    }

    /// Restrict every device whose principal is granted something to the
    /// union of its resources. A device with its own `allow_cidrs`, or whose
    /// principal no rule mentions, is left as it is.
    pub fn apply(
        &self,
        principals: &HashMap<PeerId, String>,
        policies: &mut HashMap<PeerId, PeerPolicy>,
    ) {
        for (peer, principal) in principals {
            let cidrs = self.cidrs_for(principal);
            if cidrs.is_empty() {
                continue;
            }
            let p = policies.entry(*peer).or_default();
            if p.allow_cidrs.is_empty() {
                p.allow_cidrs = cidrs;
            }
        }
    }

    fn cidrs_for(&self, principal: &str) -> Vec<IpNet> {
        let mut out: Vec<IpNet> = Vec::new();
        for (_, r) in self.grants(principal) {
            for n in &self.resources[r] {
                if !out.contains(n) {
                    out.push(*n);
                }
            }
        }
        out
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
    /// Device peer ID (looked up in `allow_peers_file`).
    #[arg(
        long,
        conflicts_with = "principal",
        required_unless_present = "principal"
    )]
    peer: Option<PeerId>,
    /// Principal to evaluate, e.g. `alice@CORP.EXAMPLE`.
    #[arg(long)]
    principal: Option<String>,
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
    let mut principal = a.principal.clone();
    let mut policy = PeerPolicy::default();
    if let Some(peer) = a.peer {
        let file = cfg
            .allow_peers_file
            .as_ref()
            .ok_or("server config has no allow_peers_file")?;
        let entry = config::read_peers_file_entries(file)?
            .into_iter()
            .find(|e| e.peer_id == peer)
            .ok_or_else(|| format!("{peer} is not in {}", file.display()))?;
        principal = entry.principal;
        policy = entry.policy;
    }
    print!(
        "{}",
        explain(&cfg.access, principal.as_deref(), &policy, a.dest)
    );
    Ok(())
}

/// Human-readable decision for `dest`. The gateway-wide ACL is not evaluated.
fn explain(access: &AccessFile, principal: Option<&str>, own: &PeerPolicy, dest: IpAddr) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let mut policy = own.clone();
    let grants = principal.map(|p| access.grants(p)).unwrap_or_default();
    if let Some(p) = principal {
        if grants.is_empty() {
            let _ = writeln!(out, "{p}: no access rule applies");
        }
        for (g, r) in &grants {
            let _ = writeln!(out, "{p}: group {g} may reach {r}");
        }
        let mut one = HashMap::new();
        let mut pol = HashMap::new();
        let id: PeerId = "00".repeat(32).parse().unwrap();
        one.insert(id, p.to_owned());
        pol.insert(id, policy);
        access.apply(&one, &mut pol);
        policy = pol.remove(&id).unwrap_or_default();
    }
    let verdict = if let Some(n) = policy.deny_cidrs.iter().find(|n| n.contains(dest)) {
        format!("DENIED: {dest} is in deny_cidrs {n}")
    } else if policy.allow_cidrs.is_empty() {
        format!("ALLOWED: {dest} (nothing restricts this device)")
    } else if let Some(n) = policy.allow_cidrs.iter().find(|n| n.contains(dest)) {
        let via = access
            .resources
            .iter()
            .filter(|(name, nets)| nets.contains(n) && grants.iter().any(|(_, r)| r == name))
            .map(|(name, _)| name.as_str())
            .collect::<BTreeSet<_>>();
        if via.is_empty() {
            format!("ALLOWED: {dest} is in the device's allow_cidrs {n}")
        } else {
            format!(
                "ALLOWED: {dest} is in {n} (resource {})",
                via.into_iter().collect::<Vec<_>>().join(", ")
            )
        }
    } else {
        format!("DENIED: {dest} is outside every allowed network")
    };
    out + &verdict + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pid(n: u8) -> PeerId {
        format!("{n:02x}").repeat(32).parse().unwrap()
    }

    fn rules() -> AccessFile {
        toml::from_str(
            r#"
            [resources]
            db = ["10.0.5.0/24"]
            web = ["10.0.6.0/24"]
            [groups]
            dba = ["alice@X"]
            [allow]
            dba = ["db"]
            "#,
        )
        .unwrap()
    }

    #[test]
    fn group_members_are_limited_to_their_resources() {
        let a = rules();
        a.validate().unwrap();
        let peer = pid(1);
        let other = pid(2);
        let principals = HashMap::from([(peer, "alice@X".to_owned()), (other, "bob@X".to_owned())]);
        let mut policies = HashMap::new();
        a.apply(&principals, &mut policies);
        assert_eq!(
            policies[&peer].allow_cidrs,
            vec!["10.0.5.0/24".parse().unwrap()]
        );
        assert!(!policies.contains_key(&other));
    }

    #[test]
    fn explicit_allow_cidrs_win_and_typos_are_rejected() {
        let a = rules();
        let peer = pid(1);
        let own = PeerPolicy {
            allow_cidrs: vec!["10.9.0.0/16".parse().unwrap()],
            ..Default::default()
        };
        let mut policies = HashMap::from([(peer, own.clone())]);
        a.apply(
            &HashMap::from([(peer, "alice@X".to_owned())]),
            &mut policies,
        );
        assert_eq!(policies[&peer], own);

        let bad: AccessFile = toml::from_str("[groups]\ng=[]\n[allow]\ng=[\"nope\"]").unwrap();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn preview_names_the_deciding_rule() {
        let a = rules();
        let p = PeerPolicy::default();
        let yes = explain(&a, Some("alice@X"), &p, "10.0.5.7".parse().unwrap());
        assert!(
            yes.contains("ALLOWED") && yes.contains("resource db"),
            "{yes}"
        );
        let no = explain(&a, Some("alice@X"), &p, "10.0.6.7".parse().unwrap());
        assert!(no.contains("DENIED"), "{no}");
        assert!(explain(&a, Some("bob@X"), &p, "10.0.6.7".parse().unwrap()).contains("ALLOWED"));
    }
}
