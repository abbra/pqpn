//! Which destinations a device or browser token may reach: its own limits and
//! the group rules of `[access]`. The router, the browser proxy and
//! `pqpn access check` all decide with [`Limits::check`].

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

use pqpn_crypto::VerifiedClientCert;
use pqpn_proto::{DestinationAcl, DirectionalPolicy, IpNet, PolicyRule};
pub use pqpn_proto::{PortRange, Traffic};

use crate::router::PeerPolicy;

/// Names that were verified when a session was admitted.
#[derive(Debug, Clone, Default)]
pub struct Identity {
    /// Kerberos principals: of a `kuipa` unlock, a host enrollment, or the
    /// `principal=` of an allowlisted device.
    pub principals: Vec<String>,
    /// The client certificate.
    pub cert: Option<VerifiedClientCert>,
}

impl Identity {
    /// An identity known by one principal.
    #[must_use]
    pub fn principal(principal: impl Into<String>) -> Self {
        Self {
            principals: vec![principal.into()],
            cert: None,
        }
    }

    /// A name for the log.
    pub(crate) fn name(&self) -> Option<&str> {
        let cert = self.cert.as_ref();
        self.principals
            .first()
            .or_else(|| cert.and_then(|c| c.emails.first()))
            .or_else(|| cert.and_then(|c| c.dns_names.first()))
            .or_else(|| cert.and_then(|c| c.subject_cn.as_ref()))
            .map(String::as_str)
    }

    /// Whether `member`, as written in a group, names this identity.
    ///
    /// A certificate matches by its email address, by `host/NAME@REALM` for its
    /// DNS names, or by its bare common name. It does not say which realm a common
    /// name belongs to, so `alice` matches `CN=alice` but `alice@REALM` does not.
    fn is(&self, member: &str) -> bool {
        if self.principals.iter().any(|p| p == member) {
            return true;
        }
        let Some(cert) = &self.cert else {
            return false;
        };
        let (local, realm) = member
            .split_once('@')
            .map_or((member, None), |(l, r)| (l, Some(r)));
        if let Some(host) = local.strip_prefix("host/") {
            return cert.dns_names.iter().any(|d| d.eq_ignore_ascii_case(host));
        }
        match realm {
            Some(_) => cert.emails.iter().any(|e| e.eq_ignore_ascii_case(member)),
            None => cert
                .subject_cn
                .as_deref()
                .is_some_and(|cn| cn.eq_ignore_ascii_case(member)),
        }
    }
}

/// One network that a group may reach.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The group.
    pub group: String,
    /// The resource the network belongs to.
    pub resource: String,
    /// The network.
    pub net: IpNet,
    /// Its ports; every protocol and port if empty.
    pub ports: Vec<PortRange>,
}

impl Grant {
    fn covers(&self, dst: IpAddr, traffic: Traffic) -> bool {
        self.net.contains(dst)
            && (self.ports.is_empty() || self.ports.iter().any(|p| p.contains(traffic)))
    }
}

/// A group of `[access.groups]` with what `[access.allow]` gives it.
#[derive(Debug, Clone, Default)]
pub struct AccessGroup {
    /// Principals or certificate names.
    pub members: Vec<String>,
    /// What the group may reach.
    pub allow: Vec<Grant>,
}

/// The rules of `[access]`.
#[derive(Debug, Clone)]
pub struct AccessRules {
    /// Groups by name.
    pub groups: BTreeMap<String, AccessGroup>,
    /// Whether a device in no group may reach everything (or nothing).
    pub default_allow: bool,
}

impl Default for AccessRules {
    /// No rules: nothing is limited.
    fn default() -> Self {
        Self {
            groups: BTreeMap::new(),
            default_allow: true,
        }
    }
}

impl AccessRules {
    /// What a device with `policy` may reach when `identity` uses it. Its own
    /// `allow_cidrs` replace the group rules.
    #[must_use]
    pub fn device_limits(&self, policy: &PeerPolicy, identity: &Identity) -> Limits {
        let groups: Vec<String> = self
            .groups
            .iter()
            .filter(|(_, g)| g.members.iter().any(|m| identity.is(m)))
            .map(|(name, _)| name.clone())
            .collect();
        let mut limits = self.group_limits(groups);
        limits.deny.clone_from(&policy.deny_cidrs);
        if !policy.allow_cidrs.is_empty() {
            limits.scope = Scope::Device(policy.allow_cidrs.clone());
        }
        limits
    }

    /// What members of `groups` may reach. Being in a group that is granted
    /// nothing, or that does not exist, gives no access.
    #[must_use]
    pub fn group_limits(&self, groups: Vec<String>) -> Limits {
        let scope = if groups.is_empty() && self.default_allow {
            Scope::Everything
        } else {
            let known = groups.iter().filter_map(|name| self.groups.get(name));
            Scope::Grants(known.flat_map(|g| g.allow.iter().cloned()).collect())
        };
        Limits {
            deny: Vec::new(),
            groups,
            scope,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Scope {
    Everything,
    Device(Vec<IpNet>),
    Grants(Vec<Grant>),
}

/// What one session or browser token may reach, besides the gateway-wide ACL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    deny: Vec<IpNet>,
    groups: Vec<String>,
    scope: Scope,
}

/// A decision of [`Limits::check`] and what it rests on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict<'a> {
    /// Allowed: nothing limits this device.
    Unlimited,
    /// Allowed by the device's own `allow_cidrs`.
    DeviceAllows(IpNet),
    /// Allowed by a group rule.
    Granted(&'a Grant),
    /// Denied by the device's own `deny_cidrs`.
    DeviceDenies(IpNet),
    /// Denied: outside the device's own `allow_cidrs`.
    OutsideDevice,
    /// Denied: no rule of these groups covers it.
    NotGranted(&'a [String]),
}

impl Verdict<'_> {
    /// Whether the destination may be reached.
    #[must_use]
    pub const fn allowed(&self) -> bool {
        matches!(
            self,
            Self::Unlimited | Self::DeviceAllows(_) | Self::Granted(_)
        )
    }
}

impl fmt::Display for Verdict<'_> {
    /// The rule that decided, without the name of the device.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unlimited => f.write_str("nothing limits the device"),
            Self::DeviceAllows(net) => write!(f, "allow_cidrs {net} of the device"),
            Self::Granted(g) => write!(f, "group {} may reach {}", g.group, g.resource),
            Self::DeviceDenies(net) => write!(f, "deny_cidrs {net} of the device"),
            Self::OutsideDevice => f.write_str("outside the allow_cidrs of the device"),
            Self::NotGranted([]) => f.write_str("in no access group, and access.default is deny"),
            Self::NotGranted(groups) => {
                write!(f, "not allowed for access group {}", groups.join(", "))
            }
        }
    }
}

impl Limits {
    /// Decide about `traffic` to `dst`.
    #[must_use]
    pub fn check(&self, dst: IpAddr, traffic: Traffic) -> Verdict<'_> {
        let dst = dst.to_canonical();
        if let Some(net) = self.deny.iter().find(|n| n.contains(dst)) {
            return Verdict::DeviceDenies(*net);
        }
        match &self.scope {
            Scope::Everything => Verdict::Unlimited,
            Scope::Device(nets) => nets
                .iter()
                .find(|n| n.contains(dst))
                .map_or(Verdict::OutsideDevice, |n| Verdict::DeviceAllows(*n)),
            Scope::Grants(grants) => grants
                .iter()
                .find(|g| g.covers(dst, traffic))
                .map_or(Verdict::NotGranted(&self.groups), Verdict::Granted),
        }
    }

    /// Whether nothing but the gateway-wide ACL limits this device.
    #[must_use]
    pub const fn unlimited(&self) -> bool {
        matches!(self.scope, Scope::Everything) && self.deny.is_empty()
    }

    /// The group rules that cover some port of `dst`.
    pub fn grants_for(&self, dst: IpAddr) -> impl Iterator<Item = &Grant> {
        let grants = match &self.scope {
            Scope::Grants(grants) => grants.as_slice(),
            _ => &[],
        };
        let dst = dst.to_canonical();
        grants.iter().filter(move |g| g.net.contains(dst))
    }

    /// The groups that were found.
    #[must_use]
    pub fn groups(&self) -> &[String] {
        &self.groups
    }

    /// Project these limits and `acl` onto `targets`, producing a minimal
    /// [`DirectionalPolicy`] that matches `L3Router` for every destination
    /// inside `targets` without revealing rules for unrelated networks.
    #[must_use]
    pub fn project_onto(&self, targets: &[IpNet], acl: &DestinationAcl) -> DirectionalPolicy {
        let acl_rules = acl.project_onto(targets);
        let acl_default = acl.default_action();

        let mut deny = Vec::new();
        for &d in &self.deny {
            for &t in targets {
                if let Some(net) = d.intersect(t)
                    && !deny.contains(&net)
                {
                    deny.push(net);
                }
            }
        }

        let mut allow = Vec::new();
        match &self.scope {
            Scope::Everything => {
                for &t in targets {
                    allow.push(PolicyRule {
                        net: t,
                        ports: Vec::new(),
                    });
                }
            }
            Scope::Device(nets) => {
                for &n in nets {
                    for &t in targets {
                        if let Some(net) = n.intersect(t) {
                            let rule = PolicyRule {
                                net,
                                ports: Vec::new(),
                            };
                            if !allow.contains(&rule) {
                                allow.push(rule);
                            }
                        }
                    }
                }
            }
            Scope::Grants(grants) => {
                for g in grants {
                    for &t in targets {
                        if let Some(net) = g.net.intersect(t) {
                            let rule = PolicyRule {
                                net,
                                ports: g.ports.clone(),
                            };
                            if !allow.contains(&rule) {
                                allow.push(rule);
                            }
                        }
                    }
                }
            }
        }

        DirectionalPolicy {
            acl_rules,
            acl_default,
            deny,
            allow,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(default_allow: bool) -> AccessRules {
        let group = |members: &[&str], allow: &[(&str, &str)]| AccessGroup {
            members: members.iter().map(ToString::to_string).collect(),
            allow: allow
                .iter()
                .map(|(resource, net)| Grant {
                    group: String::new(),
                    resource: (*resource).to_owned(),
                    net: net.parse().unwrap(),
                    ports: Vec::new(),
                })
                .collect(),
        };
        AccessRules {
            groups: BTreeMap::from([
                (
                    "dba".to_owned(),
                    group(&["alice@X", "bob"], &[("db", "10.0.5.0/24")]),
                ),
                (
                    "web".to_owned(),
                    group(
                        &["alice@X", "host/kiosk.x@X", "carol@mail.x"],
                        &[("www", "10.0.6.0/24")],
                    ),
                ),
                ("empty".to_owned(), group(&["dave@X"], &[])),
            ]),
            default_allow,
        }
    }

    fn reaches(limits: &Limits, dst: &str) -> bool {
        limits.check(dst.parse().unwrap(), Traffic::Other).allowed()
    }

    #[test]
    fn groups_add_up_and_a_member_is_never_unlimited() {
        let own = PeerPolicy::default();
        for default_allow in [true, false] {
            let rules = rules(default_allow);
            let alice = rules.device_limits(&own, &Identity::principal("alice@X"));
            assert_eq!(alice.groups(), ["dba", "web"]);
            assert!(reaches(&alice, "10.0.5.1") && reaches(&alice, "::ffff:10.0.6.1"));
            assert!(!reaches(&alice, "10.0.7.1"));
            // No rule for the group: nothing, whatever the default.
            let dave = rules.device_limits(&own, &Identity::principal("dave@X"));
            assert!(!reaches(&dave, "10.0.5.1"));
            let stranger = rules.device_limits(&own, &Identity::principal("eve@X"));
            assert_eq!(reaches(&stranger, "10.0.5.1"), default_allow);
            // A token whose group was deleted.
            assert!(!reaches(
                &rules.group_limits(vec!["gone".into()]),
                "10.0.5.1"
            ));
        }
        let none = AccessRules::default();
        assert!(reaches(
            &none.device_limits(&own, &Identity::default()),
            "10.0.5.1"
        ));
    }

    #[test]
    fn the_limits_of_a_device_replace_its_groups() {
        let own = PeerPolicy {
            allow_cidrs: vec!["10.9.0.0/16".parse().unwrap()],
            deny_cidrs: vec!["10.9.9.0/24".parse().unwrap()],
            ..Default::default()
        };
        let alice = rules(false).device_limits(&own, &Identity::principal("alice@X"));
        assert!(reaches(&alice, "10.9.0.1"));
        assert!(!reaches(&alice, "10.9.9.1") && !reaches(&alice, "10.0.5.1"));
        let denied = PeerPolicy {
            deny_cidrs: vec!["10.0.5.9/32".parse().unwrap()],
            ..Default::default()
        };
        let alice = rules(false).device_limits(&denied, &Identity::principal("alice@X"));
        assert!(reaches(&alice, "10.0.5.1") && !reaches(&alice, "10.0.5.9"));
    }

    #[test]
    fn ports_limit_tcp_and_udp_but_not_ping() {
        let mut rules = rules(false);
        let ports = ["tcp/5432", "udp/10-20"].map(|p| p.parse().unwrap());
        rules.groups.get_mut("dba").unwrap().allow[0].ports = ports.to_vec();
        let limits = rules.device_limits(&PeerPolicy::default(), &Identity::principal("alice@X"));
        let allowed = |dst: &str, t| limits.check(dst.parse().unwrap(), t).allowed();
        for traffic in [
            Traffic::Tcp(5432),
            Traffic::Udp(10),
            Traffic::Udp(20),
            Traffic::Icmp,
        ] {
            assert!(allowed("10.0.5.1", traffic), "{traffic:?}");
        }
        for traffic in [
            Traffic::Tcp(5433),
            Traffic::Tcp(10),
            Traffic::Udp(5432),
            Traffic::Udp(21),
            Traffic::Other,
        ] {
            assert!(!allowed("10.0.5.1", traffic), "{traffic:?}");
            assert!(allowed("10.0.6.1", traffic), "a resource without ports");
        }
    }

    #[test]
    fn port_ranges_are_written_as_they_are_read() {
        for text in ["tcp/5432", "udp/10000-20000", "tcp/1-65535"] {
            assert_eq!(text.parse::<PortRange>().unwrap().to_string(), text);
        }
        for text in [
            "5432",
            "tcp",
            "tcp/",
            "tcp/0",
            "tcp/9-8",
            "tcp/70000",
            "icmp/1",
            "TCP/1",
        ] {
            assert!(text.parse::<PortRange>().is_err(), "{text}");
        }
    }

    #[test]
    fn a_certificate_matches_only_names_it_proves() {
        let cert = |cn: &str, dns: &[&str], emails: &[&str]| Identity {
            principals: Vec::new(),
            cert: Some(VerifiedClientCert {
                subject_cn: Some(cn.to_owned()),
                dns_names: dns.iter().map(ToString::to_string).collect(),
                emails: emails.iter().map(ToString::to_string).collect(),
            }),
        };
        let groups = |id: &Identity| {
            let limits = rules(false).device_limits(&PeerPolicy::default(), id);
            limits.groups().to_vec()
        };
        assert_eq!(groups(&cert("bob", &[], &[])), ["dba"]);
        assert_eq!(groups(&cert("x", &["kiosk.x"], &[])), ["web"]);
        assert_eq!(groups(&cert("x", &[], &["carol@mail.x"])), ["web"]);
        let nobody: [&str; 0] = [];
        // CN=alice does not say that it is alice of realm X.
        assert_eq!(groups(&cert("alice", &[], &[])), nobody);
        assert_eq!(groups(&cert("alice@X", &[], &[])), nobody);
        assert_eq!(groups(&cert("kiosk.x", &["evil.kiosk.x"], &[])), nobody);
        // Bare names are for certificates; a principal is compared in full.
        assert_eq!(groups(&Identity::principal("bob@Y")), nobody);
    }
}
