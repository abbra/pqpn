//! Fail-closed address-space verification for browser egress destinations.
//!
//! Browser traffic must never reach the local host, link-local, or
//! cloud-metadata address spaces even when a gateway ACL would allow them.
//! [`AddressSpaceVerifier`] layers those browser-egress rules on top of a
//! [`DestinationAcl`] and fails closed: anything not explicitly allowed is
//! blocked.

use std::net::IpAddr;

use pqpn_proto::{DestinationAcl, RouteAction};

/// Why a browser destination was blocked by address-space verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockReason {
    /// Loopback address (`127.0.0.0/8`, `::1`).
    Loopback,
    /// Link-local or cloud-metadata address (`169.254.0.0/16`, `fe80::/10`).
    LinkLocal,
    /// Unspecified address (`0.0.0.0`, `::`).
    Unspecified,
    /// The underlying destination ACL denied the target.
    AclDenied,
}

/// Verdict of address-space verification for a single destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Destination is allowed; carries the canonical IP the browser should
    /// treat as the connected peer.
    Allowed {
        /// Canonicalized destination IP.
        ip: IpAddr,
    },
    /// Destination is blocked.
    Blocked(BlockReason),
}

impl Verdict {
    /// Whether the destination is allowed.
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed { .. })
    }

    /// The allowed canonical IP, or `None` when blocked.
    #[must_use]
    pub const fn allowed_ip(&self) -> Option<IpAddr> {
        match self {
            Self::Allowed { ip } => Some(*ip),
            Self::Blocked(_) => None,
        }
    }

    /// The block reason, or `None` when allowed.
    #[must_use]
    pub const fn block_reason(&self) -> Option<BlockReason> {
        match self {
            Self::Allowed { .. } => None,
            Self::Blocked(reason) => Some(*reason),
        }
    }
}

/// Fail-closed browser address-space verifier.
///
/// Wraps a [`DestinationAcl`] and enforces browser-egress rules that block
/// loopback, link-local / cloud-metadata and unspecified destinations even if a
/// custom ACL would allow them. Anything not explicitly allowed is blocked.
#[derive(Debug, Clone)]
pub struct AddressSpaceVerifier {
    acl: DestinationAcl,
}

impl AddressSpaceVerifier {
    /// Verifier with the secure default ACL (blocks loopback, unspecified,
    /// NAT64, link-local and cloud-metadata ranges).
    #[must_use]
    pub fn secure_default() -> Self {
        Self {
            acl: DestinationAcl::default_secure(),
        }
    }

    /// Verifier with a caller-supplied ACL. Browser-egress rules (loopback,
    /// link-local, unspecified) are still enforced on top of the ACL.
    #[must_use]
    pub const fn with_acl(acl: DestinationAcl) -> Self {
        Self { acl }
    }

    /// The underlying destination ACL.
    #[must_use]
    pub const fn acl(&self) -> &DestinationAcl {
        &self.acl
    }

    /// Verify a resolved destination IP and port. Fail closed: anything not
    /// explicitly allowed is blocked.
    #[must_use]
    pub fn verify_ip(&self, ip: IpAddr, port: u16) -> Verdict {
        let ip = canonical(ip);
        if ip.is_loopback() {
            return Verdict::Blocked(BlockReason::Loopback);
        }
        if is_link_local(ip) {
            return Verdict::Blocked(BlockReason::LinkLocal);
        }
        if ip.is_unspecified() {
            return Verdict::Blocked(BlockReason::Unspecified);
        }
        match self.acl.check(ip, Some(port)) {
            RouteAction::Allow => Verdict::Allowed { ip },
            RouteAction::Deny => Verdict::Blocked(BlockReason::AclDenied),
        }
    }
}

/// Canonicalize IPv4-mapped IPv6 (`::ffff:a.b.c.d`) onto IPv4 so IPv4 rules
/// cannot be bypassed via mapped literals.
fn canonical(ip: IpAddr) -> IpAddr {
    if let IpAddr::V6(v6) = ip
        && let Some(v4) = v6.to_ipv4_mapped()
    {
        return IpAddr::V4(v4);
    }
    ip
}

/// Whether `ip` is in a link-local / cloud-metadata range: `169.254.0.0/16`
/// for IPv4 (covers the EC2 metadata endpoint) or `fe80::/10` for IPv6.
fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 169 && o[1] == 254
        }
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use pqpn_proto::{AclRule, IpNet};

    use super::*;

    #[test]
    fn blocks_loopback() {
        let v = AddressSpaceVerifier::secure_default();
        assert_eq!(
            v.verify_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            Verdict::Blocked(BlockReason::Loopback)
        );
        assert_eq!(
            v.verify_ip(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 443),
            Verdict::Blocked(BlockReason::Loopback)
        );
    }

    #[test]
    fn blocks_link_local_and_metadata() {
        let v = AddressSpaceVerifier::secure_default();
        assert_eq!(
            v.verify_ip("169.254.169.254".parse().unwrap(), 80),
            Verdict::Blocked(BlockReason::LinkLocal)
        );
        assert_eq!(
            v.verify_ip("fe80::1".parse().unwrap(), 443),
            Verdict::Blocked(BlockReason::LinkLocal)
        );
    }

    #[test]
    fn blocks_unspecified() {
        let v = AddressSpaceVerifier::secure_default();
        assert_eq!(
            v.verify_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 443),
            Verdict::Blocked(BlockReason::Unspecified)
        );
    }

    #[test]
    fn canonicalizes_ipv4_mapped_ipv6() {
        let v = AddressSpaceVerifier::secure_default();
        // ::ffff:127.0.0.1 must be caught as loopback, not slip through as IPv6.
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(
            v.verify_ip(mapped, 443),
            Verdict::Blocked(BlockReason::Loopback)
        );
        let allowed = v.verify_ip("::ffff:8.8.8.8".parse().unwrap(), 443);
        assert_eq!(
            allowed.allowed_ip(),
            Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
        );
    }

    #[test]
    fn allows_public_destinations() {
        let v = AddressSpaceVerifier::secure_default();
        assert!(v.verify_ip("8.8.8.8".parse().unwrap(), 443).is_allowed());
        assert!(
            v.verify_ip("2606:4700::1111".parse().unwrap(), 443)
                .is_allowed()
        );
    }

    #[test]
    fn honors_custom_acl_deny() {
        let mut acl = DestinationAcl::allow_all();
        acl.add_rule(AclRule {
            net: IpNet::V4 {
                network: Ipv4Addr::new(10, 0, 0, 0),
                prefix_len: 8,
            },
            port_range: None,
            action: RouteAction::Deny,
        });
        let v = AddressSpaceVerifier::with_acl(acl);
        assert_eq!(
            v.verify_ip(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)), 443),
            Verdict::Blocked(BlockReason::AclDenied)
        );
        assert!(
            v.verify_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443)
                .is_allowed()
        );
    }
}
