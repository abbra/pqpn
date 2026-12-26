//! Cost of deciding about and forwarding a batch of packets in the gateway.

use std::collections::HashMap;
use std::hint::black_box;
use std::net::Ipv4Addr;

use bytes::Bytes;
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use pqpn_crypto::PeerId;
use pqpn_proto::{DestinationAcl, SessionId};
use pqpn_transport::{IpPool, L3Router, PeerPolicy};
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

criterion_group!(router, benches);
criterion_main!(router);
