//! Cost of deciding about and forwarding a batch of packets in the gateway.

use std::collections::HashMap;
use std::hint::black_box;
use std::net::Ipv4Addr;

use bytes::Bytes;
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use pqpn_crypto::PeerId;
use pqpn_proto::{DestinationAcl, SessionId};
use pqpn_transport::{IpPool, L3Packets, L3Router, PeerPolicy};
use tokio::sync::mpsc;

const BATCH: usize = 64;
const PACKET: usize = 1300;

fn tcp(src: Ipv4Addr, dst: Ipv4Addr, source_port: u16) -> Vec<u8> {
    let mut p = vec![0u8; PACKET];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&u16::try_from(PACKET).unwrap().to_be_bytes());
    p[9] = 6;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p[20..22].copy_from_slice(&source_port.to_be_bytes());
    p[22..24].copy_from_slice(&5201u16.to_be_bytes());
    p[32] = 0x50;
    p[33] = 0x10; // ACK
    p
}

/// Packets of `flows` connections from one device to another, with the given
/// limits on each device.
fn device_to_device(c: &mut Criterion, name: &str, flows: u16, from: PeerPolicy, to: PeerPolicy) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    let (a, b) = (PeerId::from_bytes([1; 32]), PeerId::from_bytes([2; 32]));
    let session = SessionId::from_bytes([1; 16]);
    let router = L3Router::new(IpPool::default_subnet(), DestinationAcl::default_secure());
    router.set_peer_policies(HashMap::from([(a, from), (b, to)]));
    let (a_tx, _a_rx) = mpsc::channel(1);
    let (b_tx, mut b_rx) = mpsc::channel(BATCH);
    let (a_ip, b_ip) = rt.block_on(async {
        let a_ip = router.register_peer(session, a, a_tx).await.expect("a");
        let b_id = SessionId::from_bytes([2; 16]);
        (a_ip, router.register_peer(b_id, b, b_tx).await.expect("b"))
    });
    let backing = Bytes::from(
        (0..BATCH)
            .zip((0..flows).cycle())
            .flat_map(|(_, n)| tcp(a_ip, b_ip, 40_000 + n))
            .collect::<Vec<u8>>(),
    );
    let packets: Vec<&[u8]> = backing.chunks(PACKET).collect();
    let mut group = c.benchmark_group("route_batch");
    group.throughput(Throughput::Elements(BATCH as u64));
    group.bench_function(name, |bencher| {
        bencher.iter(|| {
            let issues =
                rt.block_on(router.route_batch(session, a_ip, black_box(&backing), &packets));
            assert_eq!(issues, []);
            while b_rx.try_recv().is_ok() {}
        });
    });
    group.finish();
}

/// A gateway with `count` devices, and a queue for each.
struct Fleet {
    rt: tokio::runtime::Runtime,
    router: L3Router,
    sender: SessionId,
    devices: Vec<(Ipv4Addr, mpsc::Receiver<L3Packets>)>,
}

impl Fleet {
    fn new(count: u32) -> Self {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        let router = L3Router::new(IpPool::default_subnet(), DestinationAcl::default_secure());
        let session = |n: u32| {
            let mut id = [0; 16];
            id[..4].copy_from_slice(&n.to_be_bytes());
            SessionId::from_bytes(id)
        };
        let devices = (0..count)
            .map(|n| {
                let mut peer = [0; 32];
                peer[..4].copy_from_slice(&n.to_be_bytes());
                let (tx, rx) = mpsc::channel(BATCH);
                let added = router.register_peer(session(n), PeerId::from_bytes(peer), tx);
                (rt.block_on(added).expect("address"), rx)
            })
            .collect();
        Self {
            rt,
            router,
            sender: session(0),
            devices,
        }
    }

    /// One packet from `src` to each of the last devices, or all to the last one.
    fn packets(&self, src: Ipv4Addr, spread: bool) -> Bytes {
        let last = self.devices.iter().rev();
        let to = last
            .cycle()
            .step_by(if spread { 1 } else { self.devices.len() });
        to.take(BATCH)
            .zip(40_000..)
            .flat_map(|((dst, _), port)| tcp(src, *dst, if spread { port } else { 40_000 }))
            .collect::<Vec<u8>>()
            .into()
    }

    fn drain(&mut self) {
        for (_, rx) in self.devices.iter_mut().rev().take(BATCH) {
            while rx.try_recv().is_ok() {}
        }
    }
}

/// Packets between devices, and from the network behind the gateway, with many
/// devices online.
fn many_devices(c: &mut Criterion) {
    let mut group = c.benchmark_group("many_devices");
    group.throughput(Throughput::Elements(BATCH as u64));
    for count in [100, 5000] {
        let mut fleet = Fleet::new(count);
        let outside = Ipv4Addr::new(192, 0, 2, 9);
        let own = fleet.devices[0].0;
        for (to, spread) in [("one", false), ("64", true)] {
            let data = fleet.packets(own, spread);
            let slices: Vec<&[u8]> = data.chunks(PACKET).collect();
            group.bench_function(format!("device_to_{to}_of_{count}"), |bencher| {
                bencher.iter(|| {
                    let routed =
                        fleet
                            .router
                            .route_batch(fleet.sender, own, black_box(&data), &slices);
                    assert_eq!(fleet.rt.block_on(routed), []);
                    fleet.drain();
                });
            });
            let data = fleet.packets(outside, spread);
            let places: Vec<_> = (0..BATCH).map(|n| n * PACKET..(n + 1) * PACKET).collect();
            group.bench_function(format!("egress_to_{to}_of_{count}"), |bencher| {
                bencher.iter(|| {
                    let delivered = fleet
                        .router
                        .deliver_batch_from_egress(black_box(&data), &places);
                    assert_eq!(fleet.rt.block_on(delivered), []);
                    fleet.drain();
                });
            });
        }
    }
    group.finish();
}

fn benches(c: &mut Criterion) {
    let limited = |net: &str| PeerPolicy {
        allow_cidrs: vec![net.parse().expect("net")],
        ..Default::default()
    };
    let free = PeerPolicy::default;
    device_to_device(c, "unlimited", 1, free(), free());
    device_to_device(c, "limited_sender", 1, limited("10.100.0.0/16"), free());
    // The receiver may not open connections to the sender, only answer.
    device_to_device(c, "limited_receiver", 1, free(), limited("192.0.2.0/24"));
    let many = 64;
    device_to_device(c, "unlimited_64_flows", many, free(), free());
    device_to_device(
        c,
        "limited_receiver_64_flows",
        many,
        free(),
        limited("192.0.2.0/24"),
    );
}

criterion_group!(router, benches, many_devices);
criterion_main!(router);
