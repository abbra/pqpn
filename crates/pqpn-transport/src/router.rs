//! Virtual IP address pool and L3 longest-prefix-match peer-to-peer router.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;

use pqpn_crypto::PeerId;
use pqpn_proto::{DestinationAcl, IpNet, RouteAction, RoutingTable, SessionId, inspect_ip_packet};
use tokio::sync::{RwLock, mpsc};

/// Thread-safe virtual IPv4 address pool backed by a CIDR subnet.
///
/// Reserves the network address (`.0`), gateway address (`.1`), and broadcast
/// address of the configured subnet.
#[derive(Debug)]
pub struct IpPool {
    subnet: IpNet,
    first_host: u32,
    last_host: u32,
    state: Mutex<PoolState>,
}

#[derive(Debug)]
struct PoolState {
    next: u32,
    in_use: HashSet<u32>,
}

impl IpPool {
    /// Create a virtual IPv4 pool for `subnet` (must be an IPv4 CIDR with
    /// prefix length `<= 29`).
    ///
    /// # Panics
    ///
    /// Panics if `subnet` is not an IPv4 CIDR with at least 4 usable host
    /// addresses (prefix length `<= 29`).
    #[must_use]
    pub fn new_v4(subnet: IpNet) -> Self {
        let IpNet::V4 {
            network,
            prefix_len,
        } = subnet
        else {
            panic!("IpPool::new_v4 requires an IPv4 CIDR, got {subnet}");
        };
        assert!(
            prefix_len <= 29,
            "IPv4 pool subnet {subnet} must have prefix_len <= 29"
        );
        let base = network.to_bits();
        let host_mask = if prefix_len == 0 {
            u32::MAX
        } else {
            (1u32 << (32 - prefix_len)) - 1
        };
        // Reserve .0 (network), .1 (gateway), and broadcast.
        let first_host = base + 2;
        let last_host = (base | host_mask) - 1;
        Self {
            subnet,
            first_host,
            last_host,
            state: Mutex::new(PoolState {
                next: first_host,
                in_use: HashSet::new(),
            }),
        }
    }

    /// Default virtual subnet (`10.100.0.0/16`).
    #[must_use]
    pub fn default_subnet() -> IpNet {
        IpNet::V4 {
            network: Ipv4Addr::new(10, 100, 0, 0),
            prefix_len: 16,
        }
    }

    /// Configured subnet CIDR.
    #[must_use]
    pub const fn subnet(&self) -> IpNet {
        self.subnet
    }

    /// Gateway's own virtual IP (`.1` inside the subnet).
    #[must_use]
    pub const fn gateway_ip(&self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.first_host - 1)
    }

    /// Allocate the next available virtual IPv4 address, or `None` if exhausted.
    ///
    /// # Panics
    ///
    /// Panics if the internal pool mutex is poisoned.
    #[must_use]
    pub fn allocate(&self) -> Option<Ipv4Addr> {
        let mut guard = self.state.lock().expect("ip pool lock poisoned");
        let total = self.last_host.saturating_sub(self.first_host) + 1;
        for _ in 0..total {
            let candidate = guard.next;
            guard.next = if candidate >= self.last_host {
                self.first_host
            } else {
                candidate + 1
            };
            if guard.in_use.insert(candidate) {
                return Some(Ipv4Addr::from_bits(candidate));
            }
        }
        None
    }

    /// Return a previously allocated virtual IPv4 address to the pool.
    ///
    /// # Panics
    ///
    /// Panics if the internal pool mutex is poisoned.
    pub fn release(&self, ip: Ipv4Addr) {
        let mut guard = self.state.lock().expect("ip pool lock poisoned");
        let _ = guard.in_use.remove(&ip.to_bits());
    }
}

/// Active peer registration in [`L3Router`].
#[derive(Debug, Clone)]
pub struct PeerRouteHandle {
    /// Peer's session identifier.
    pub session_id: SessionId,
    /// Peer's ML-DSA identity thumbprint.
    pub peer_id: PeerId,
    /// Assigned virtual IPv4 address.
    pub assigned_ip: Ipv4Addr,
    /// Channel delivering plaintext L3 packets to be encrypted and sent to this peer.
    pub packet_tx: mpsc::Sender<Vec<u8>>,
}

/// Outcome of routing an L3 IP packet through [`L3Router`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteOutcome {
    /// Delivered to another connected peer's session.
    DeliveredToPeer(SessionId),
    /// Packet header was malformed.
    Malformed,
    /// Packet source IP did not match the sender's assigned virtual IP.
    SpoofedSource,
    /// Destination IP was rejected by the gateway [`DestinationAcl`].
    DeniedByAcl,
    /// No matching route exists in the routing table.
    NoRoute,
}

/// Gateway L3 router managing virtual IP allocation, anti-spoofing, ACL
/// checks, and longest-prefix-match peer-to-peer packet forwarding.
pub struct L3Router {
    pool: IpPool,
    acl: DestinationAcl,
    table: RwLock<RoutingTable<PeerRouteHandle>>,
}

impl L3Router {
    /// Create a new L3 router backed by `subnet` and `acl`.
    #[must_use]
    pub fn new(subnet: IpNet, acl: DestinationAcl) -> Self {
        Self {
            pool: IpPool::new_v4(subnet),
            acl,
            table: RwLock::new(RoutingTable::new()),
        }
    }

    /// The virtual IP pool's CIDR subnet.
    #[must_use]
    pub const fn subnet(&self) -> IpNet {
        self.pool.subnet()
    }

    /// The gateway's own virtual IP (`.1` in the subnet).
    #[must_use]
    pub const fn gateway_ip(&self) -> Ipv4Addr {
        self.pool.gateway_ip()
    }

    /// Borrow the gateway destination ACL.
    #[must_use]
    pub const fn acl(&self) -> &DestinationAcl {
        &self.acl
    }

    /// Allocate a virtual IP for a newly authenticated peer and install its
    /// `/32` host route in the routing table.
    pub async fn register_peer(
        &self,
        session_id: SessionId,
        peer_id: PeerId,
        packet_tx: mpsc::Sender<Vec<u8>>,
    ) -> Option<Ipv4Addr> {
        let assigned_ip = self.pool.allocate()?;
        let handle = PeerRouteHandle {
            session_id,
            peer_id,
            assigned_ip,
            packet_tx,
        };
        let mut table = self.table.write().await;
        table.insert(IpNet::host(IpAddr::V4(assigned_ip)), handle);
        Some(assigned_ip)
    }

    /// Remove a disconnecting peer's route and release its virtual IP.
    pub async fn unregister_peer(&self, assigned_ip: Ipv4Addr) {
        {
            let mut table = self.table.write().await;
            let _ = table.remove(IpNet::host(IpAddr::V4(assigned_ip)));
        }
        self.pool.release(assigned_ip);
    }

    /// Validate and forward a plaintext L3 IP packet originating from `sender_ip`.
    pub async fn route_packet(&self, sender_ip: Ipv4Addr, raw_packet: Vec<u8>) -> RouteOutcome {
        let Ok(meta) = inspect_ip_packet(&raw_packet) else {
            return RouteOutcome::Malformed;
        };
        if meta.src != IpAddr::V4(sender_ip) {
            return RouteOutcome::SpoofedSource;
        }
        if self.acl.check(meta.dst, None) == RouteAction::Deny {
            return RouteOutcome::DeniedByAcl;
        }

        let target = {
            let table = self.table.read().await;
            table
                .lookup(meta.dst)
                .map(|(_, h)| (h.session_id, h.packet_tx.clone()))
        };

        if let Some((dst_session, tx)) = target {
            if tx.try_send(raw_packet).is_ok() {
                RouteOutcome::DeliveredToPeer(dst_session)
            } else {
                RouteOutcome::NoRoute
            }
        } else {
            RouteOutcome::NoRoute
        }
    }
}
