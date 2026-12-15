//! Benchmarks for `pqpn-proto`: post-quantum handshakes, epoch rekeying, and
//! AEAD data-plane frame throughput.

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use pqpn_crypto::{CipherSuite, IdentityKeyPair, KemKeyPair};
use pqpn_proto::{
    Client, ClientFinish, ClientHello, EncryptedFrame, Established, FrameKind, PlainFrame, Server,
    ServerHello, Session,
};

fn establish_pair(
    suite: CipherSuite,
) -> (Session<Client, Established>, Session<Server, Established>) {
    let server_id = IdentityKeyPair::generate(suite.sig()).expect("server id");
    let server_kem = KemKeyPair::generate(suite.kem()).expect("server kem");
    let client_id = IdentityKeyPair::generate(suite.sig()).expect("client id");
    let allowed = client_id.peer_id();

    let (c_sent, ch) = Session::new_client()
        .start_handshake(suite, &client_id, server_id.peer_id())
        .expect("start");
    let (s_await, sh) = Session::new_server()
        .accept_client_hello(&server_id, &server_kem, &|p| p == allowed, &ch)
        .expect("accept");
    let (c_est, cf) = c_sent
        .handle_server_hello(&client_id, &sh)
        .expect("server hello");
    let s_est = s_await
        .handle_client_finish(&server_kem, &cf)
        .expect("finish");
    (c_est, s_est)
}

fn bench_handshake(c: &mut Criterion) {
    let mut group = c.benchmark_group("handshake");
    for (name, suite) in [
        (
            "ml-kem-768_ml-dsa-65",
            CipherSuite::MlKem768MlDsa65Aes256Gcm,
        ),
        (
            "ml-kem-1024_ml-dsa-87",
            CipherSuite::MlKem1024MlDsa87Aes256Gcm,
        ),
    ] {
        let server_id = IdentityKeyPair::generate(suite.sig()).expect("server id");
        let server_kem = KemKeyPair::generate(suite.kem()).expect("server kem");
        let client_id = IdentityKeyPair::generate(suite.sig()).expect("client id");
        let allowed = client_id.peer_id();
        let pinned = server_id.peer_id();

        group.bench_function(BenchmarkId::new("full_3msg_with_wire", name), |b| {
            b.iter(|| {
                let (c_sent, ch) = Session::new_client()
                    .start_handshake(suite, &client_id, pinned)
                    .expect("start");
                let hello_wire = ch.to_bytes().expect("hello wire");
                let hello_dec = ClientHello::from_bytes(&hello_wire).expect("hello dec");

                let (s_await, sh) = Session::new_server()
                    .accept_client_hello(&server_id, &server_kem, &|p| p == allowed, &hello_dec)
                    .expect("accept");
                let server_wire = sh.to_bytes().expect("server wire");
                let server_dec = ServerHello::from_bytes(&server_wire).expect("server dec");

                let (c_est, cf) = c_sent
                    .handle_server_hello(&client_id, &server_dec)
                    .expect("server hello");
                let finish_wire = cf.to_bytes().expect("finish wire");
                let finish_dec = ClientFinish::from_bytes(&finish_wire, suite).expect("finish dec");

                let s_est = s_await
                    .handle_client_finish(&server_kem, &finish_dec)
                    .expect("finish");
                black_box((c_est.session_id(), s_est.session_id()))
            });
        });
    }
    group.finish();
}

fn bench_rekey(c: &mut Criterion) {
    let mut group = c.benchmark_group("rekey");
    for (name, suite) in [
        ("ml-kem-768", CipherSuite::MlKem768MlDsa65Aes256Gcm),
        ("ml-kem-1024", CipherSuite::MlKem1024MlDsa87Aes256Gcm),
    ] {
        let (client, mut server) = establish_pair(suite);
        let mut client = Some(client);
        group.bench_function(BenchmarkId::new("in_band_epoch_rotation", name), |b| {
            b.iter(|| {
                let c = client.take().expect("client session present");
                let (mut rekeying, init_enc) = c.initiate_rekey().expect("init");
                let init_plain = server.open_frame(&init_enc).expect("open init");
                let ack_enc = server.respond_rekey(&init_plain.payload).expect("respond");
                let ack_plain = rekeying.open_frame(&ack_enc).expect("open ack");
                let next = rekeying
                    .complete_rekey(&ack_plain.payload)
                    .expect("complete");
                let epoch = next.epoch();
                client = Some(next);
                black_box(epoch)
            });
        });
    }
    group.finish();
}

fn bench_data_plane(c: &mut Criterion) {
    let mut group = c.benchmark_group("data_plane_roundtrip");
    let (mut client, mut server) = establish_pair(CipherSuite::MlKem768MlDsa65Aes256Gcm);

    for size in [64usize, 1400, 16_384, 65_536] {
        let frame = PlainFrame {
            kind: FrameKind::IpPacket,
            stream_id: 1,
            payload: vec![0xAB; size],
        };
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &frame, |b, frame| {
            b.iter(|| {
                let enc = client.seal_frame(black_box(frame)).expect("seal");
                let wire = enc.to_bytes().expect("wire");
                let dec = EncryptedFrame::from_bytes(&wire).expect("dec");
                let plain = server.open_frame(&dec).expect("open");
                black_box(plain.payload.len())
            });
        });
    }
    group.finish();
}

criterion_group!(benches, bench_handshake, bench_rekey, bench_data_plane);
criterion_main!(benches);
