//! Explain client policy without claiming to observe kernel routing.

use std::net::IpAddr;

use clap::Subcommand;
use pqpn_proto::IpNet;

use crate::config::CliError;
use crate::status::{self, ClientStatus};

#[derive(Debug, Subcommand)]
pub(crate) enum RouteCommand {
    /// Resolve a host and explain the predicted route for each address.
    Get {
        /// Hostname or IP address to inspect.
        host_or_ip: String,
        /// Select an active client when several sessions exist.
        #[arg(long)]
        pid: Option<u32>,
    },
}

#[derive(Debug, PartialEq, Eq)]
struct Decision {
    action: &'static str,
    rule: String,
    source: &'static str,
}

fn decision(action: &'static str, rule: impl Into<String>, source: &'static str) -> Decision {
    Decision {
        action,
        rule: rule.into(),
        source,
    }
}

fn explain(status: &ClientStatus, ip: IpAddr, hostname: bool) -> Result<Decision, CliError> {
    if status.mode == "proxy" && hostname {
        return Ok(decision(
            "tunnel",
            "hostname target",
            "proxy hostname policy",
        ));
    }
    let (Some(gateway), Some(local), Some(excluded)) = (
        &status.gateway_routes,
        &status.local_routes,
        &status.exclude_routes,
    ) else {
        return Ok(decision("unknown", "unavailable", "older session snapshot"));
    };
    if !matches!(status.mode.as_str(), "proxy" | "tun" | "netns") {
        return Ok(decision("unknown", "unavailable", "unknown client mode"));
    }

    let mut routes = Vec::new();
    for (list, source) in [(gateway, "gateway-pushed route"), (local, "local route")] {
        for raw in list {
            let net: IpNet = raw
                .parse()
                .map_err(|e| format!("invalid {source} `{raw}` in session snapshot: {e}"))?;
            if status.mode == "proxy" || net.network().is_ipv4() || status.assigned_ipv6.is_some() {
                routes.push((net, "tunnel", source));
            }
        }
    }
    if status.exit_node {
        if status.mode == "tun" {
            routes.push(("0.0.0.0/1".parse()?, "tunnel", "exit-node setting"));
            routes.push(("128.0.0.0/1".parse()?, "tunnel", "exit-node setting"));
        } else {
            routes.push(("0.0.0.0/0".parse()?, "tunnel", "exit-node setting"));
        }
    }
    let namespace_default = status.mode == "netns" && routes.is_empty();
    if status.mode == "proxy" {
        for raw in excluded {
            let net: IpNet = raw
                .parse()
                .map_err(|e| format!("invalid exclusion `{raw}` in session snapshot: {e}"))?;
            routes.push((net, "direct", "local exclusion"));
        }
    }
    if status.mode == "netns" && ip.is_ipv6() && status.assigned_ipv6.is_none() {
        return Ok(decision(
            "blocked",
            "no IPv6 address",
            "namespace configuration",
        ));
    }
    if let Some((net, action, source)) = routes
        .iter()
        .filter(|(net, _, _)| net.contains(ip))
        .max_by_key(|(net, _, _)| net.prefix_len())
    {
        return Ok(decision(action, net.to_string(), source));
    }
    Ok(match status.mode.as_str() {
        "proxy" if gateway.is_empty() && local.is_empty() && !status.exit_node => {
            decision("tunnel", "default", "proxy policy")
        }
        "proxy" => decision("direct", "default", "proxy policy"),
        "netns" if namespace_default => decision("tunnel", "default", "namespace configuration"),
        "netns" => decision("blocked", "no matching route", "isolated namespace"),
        _ => decision("direct", "no matching PQPN route", "host TUN configuration"),
    })
}

pub(crate) async fn run(command: RouteCommand) -> Result<(), CliError> {
    let RouteCommand::Get { host_or_ip, pid } = command;
    let clients = status::active_clients();
    let selected = match pid {
        Some(pid) => clients
            .iter()
            .find(|client| client.pid == pid)
            .ok_or_else(|| format!("no active PQPN client with PID {pid}"))?,
        None if clients.len() == 1 => &clients[0],
        None if clients.is_empty() => {
            return Err("no active PQPN client session; connect first".into());
        }
        None => return Err("multiple active PQPN clients; select one with --pid".into()),
    };
    let literal = host_or_ip.parse::<IpAddr>().ok();
    let addresses: Vec<IpAddr> = if let Some(ip) = literal {
        vec![ip]
    } else {
        eprintln!(
            "Resolving {host_or_ip} with the host system resolver; this may disclose the name."
        );
        let mut addresses: Vec<_> = tokio::net::lookup_host((host_or_ip.as_str(), 0))
            .await
            .map_err(|e| format!("host system resolver failed for `{host_or_ip}`: {e}"))?
            .map(|addr| addr.ip())
            .collect();
        addresses.sort_unstable();
        addresses.dedup();
        if addresses.is_empty() {
            return Err(
                format!("host system resolver returned no addresses for `{host_or_ip}`").into(),
            );
        }
        addresses
    };
    println!("Session: PID {} ({})", selected.pid, selected.mode);
    println!(
        "Resolver: {}",
        if literal.is_some() {
            "not used (IP literal)"
        } else {
            "host system resolver"
        }
    );
    println!("Predicted client policy only; observed OS routing and gateway ACLs are not checked.");
    if selected.mode == "proxy" && literal.is_none() {
        println!(
            "Proxy hostname requests tunnel the name; gateway DNS may return different addresses."
        );
    }
    if selected.mode == "netns" && literal.is_none() {
        println!("The namespace may use a different resolver.");
    }
    if selected.mode == "tun" && selected.exit_node {
        println!("Gateway bypass routes and other OS routes are not included.");
    }
    for ip in addresses {
        let result = explain(selected, ip, literal.is_none())?;
        println!(
            "{ip}: {} | rule: {} | source: {}",
            result.action, result.rule, result.source
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(mode: &str, gateway: &[&str], local: &[&str], excluded: &[&str]) -> ClientStatus {
        serde_json::from_value(serde_json::json!({
            "pid": 1, "server": "gateway", "gateway_peer_id": "id", "gateway_fingerprint": "fp",
            "session_id": "session", "suite": "suite", "mode": mode, "ifname": "tun",
            "assigned_ipv4": "10.0.0.2", "assigned_ipv6": null, "mtu": 1380, "shards": 1,
            "exit_node": false, "started_at_unix": 0, "routes": [],
            "gateway_routes": gateway, "local_routes": local, "exclude_routes": excluded
        }))
        .expect("valid session")
    }

    #[test]
    fn proxy_longest_prefix_and_exclusion_ties() {
        let s = status("proxy", &["10.0.0.0/8"], &["10.1.0.0/16"], &["10.1.0.0/16"]);
        assert_eq!(
            explain(&s, "10.1.2.3".parse().unwrap(), false).unwrap(),
            decision("direct", "10.1.0.0/16", "local exclusion")
        );
        assert_eq!(
            explain(&s, "10.2.0.1".parse().unwrap(), false)
                .unwrap()
                .source,
            "gateway-pushed route"
        );
        assert_eq!(
            explain(&s, "192.0.2.1".parse().unwrap(), false)
                .unwrap()
                .action,
            "direct"
        );
        assert_eq!(
            explain(&s, "10.1.2.3".parse().unwrap(), true)
                .unwrap()
                .source,
            "proxy hostname policy"
        );
    }

    #[test]
    fn proxy_local_routes_and_empty_route_default() {
        let s = status("proxy", &["10.0.0.0/8"], &["10.1.0.0/16"], &[]);
        let ip = "10.1.2.3".parse().unwrap();
        assert_eq!(
            explain(&s, ip, false).unwrap(),
            decision("tunnel", "10.1.0.0/16", "local route")
        );
        let excluded = status("proxy", &[], &[], &["10.0.0.0/8"]);
        assert_eq!(explain(&excluded, ip, false).unwrap().action, "direct");
        assert_eq!(
            explain(&excluded, "192.0.2.1".parse().unwrap(), false)
                .unwrap()
                .action,
            "tunnel"
        );
    }

    #[test]
    fn ipv6_policy_respects_assigned_address() {
        let mut s = status("tun", &["2001:db8::/32"], &[], &[]);
        let ip = "2001:db8::1".parse().unwrap();
        assert_eq!(explain(&s, ip, false).unwrap().action, "direct");
        s.assigned_ipv6 = Some("2001:db8::2".into());
        assert_eq!(
            explain(&s, ip, false).unwrap().source,
            "gateway-pushed route"
        );
    }

    #[test]
    fn namespace_unmatched_is_blocked_but_empty_routes_default_to_tunnel() {
        let ip = "192.0.2.1".parse().unwrap();
        assert_eq!(
            explain(&status("netns", &["10.0.0.0/8"], &[], &[]), ip, false)
                .unwrap()
                .action,
            "blocked"
        );
        assert_eq!(
            explain(&status("netns", &[], &[], &[]), ip, false)
                .unwrap()
                .action,
            "tunnel"
        );
        assert_eq!(
            explain(
                &status("netns", &[], &[], &[]),
                "2001:db8::1".parse().unwrap(),
                false
            )
            .unwrap()
            .action,
            "blocked"
        );
    }

    #[test]
    fn legacy_snapshot_is_unknown_and_exit_node_only_routes_ipv4() {
        let ip = "192.0.2.1".parse().unwrap();
        let mut s = status("tun", &[], &[], &[]);
        s.gateway_routes = None;
        assert_eq!(explain(&s, ip, false).unwrap().action, "unknown");
        s.gateway_routes = Some(vec![]);
        s.exit_node = true;
        assert_eq!(explain(&s, ip, false).unwrap().source, "exit-node setting");
        assert_eq!(
            explain(&s, "2001:db8::1".parse().unwrap(), false)
                .unwrap()
                .action,
            "direct"
        );
    }
}
