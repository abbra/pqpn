//! End-to-end async HTTPS/2 + unprivileged proxy throughput benchmarks for `pqpn-transport`.

use std::collections::HashSet;
use std::hint::black_box;
use std::sync::Arc;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use pqpn_crypto::{CipherSuite, IdentityKeyPair, KemKeyPair};
use pqpn_proto::DestinationAcl;
use pqpn_transport::{Gateway, GatewayConfig, PeerAllowlist, ProxyServer, Tunnel};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;

fn bench_h2_proxy_throughput(c: &mut Criterion) {
    let rt = Runtime::new().expect("tokio runtime");
    let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
    let server_identity = IdentityKeyPair::generate(suite.sig()).expect("server id");
    let server_kem = KemKeyPair::generate(suite.kem()).expect("server kem");
    let client_identity = IdentityKeyPair::generate(suite.sig()).expect("client id");

    let mut allowed = HashSet::new();
    allowed.insert(client_identity.peer_id());
    let gateway_peer_id = server_identity.peer_id();
    let gw_cfg = GatewayConfig {
        acl: DestinationAcl::allow_all(),
        ..GatewayConfig::default()
    };
    let gateway = Arc::new(Gateway::with_config(
        server_identity,
        server_kem,
        PeerAllowlist::AllowSet(allowed),
        gw_cfg,
    ));

    let (proxy_addr, echo_addr) = rt.block_on(async {
        let (client_stream, server_stream) = tokio::io::duplex(262_144);
        let gw = Arc::clone(&gateway);
        tokio::spawn(async move {
            let _ = gw.serve_h2_io(server_stream).await;
        });

        let active = Tunnel::new()
            .connect_over_io(client_stream, "bench.example.test")
            .await
            .expect("h2 connect")
            .handshake(suite, &client_identity, gateway_peer_id)
            .await
            .expect("handshake");

        let proxy = ProxyServer::bind("127.0.0.1:0", active.into_multiplexed())
            .await
            .expect("proxy bind");
        let proxy_addr = proxy.local_addr().expect("proxy addr");
        tokio::spawn(async move {
            let _ = proxy.serve().await;
        });

        // Persistent echo server accepting connections for the benchmark
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
        let echo_addr = echo_listener.local_addr().expect("echo addr");
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = echo_listener.accept().await {
                let _ = sock.set_nodelay(true);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65_536];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        (proxy_addr, echo_addr)
    });

    // Establish a single persistent proxied TCP stream through the PQPN HTTP/2 tunnel
    let mut stream = rt.block_on(async {
        let mut s = TcpStream::connect(proxy_addr).await.expect("connect proxy");
        let _ = s.set_nodelay(true);
        let req = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n");
        s.write_all(req.as_bytes()).await.expect("CONNECT");
        let mut resp = [0u8; 64];
        let n = s.read(&mut resp).await.expect("resp");
        assert!(resp[..n].starts_with(b"HTTP/1.1 200"));
        s
    });

    let mut group = c.benchmark_group("e2e_h2_proxy_echo");
    for total_bytes in [65_536usize, 1_048_576] {
        let payload = vec![0x5Au8; total_bytes];
        let mut recv_buf = vec![0u8; total_bytes];
        // Count both directions (send + echo back = 2x encrypted bytes through the tunnel)
        group.throughput(Throughput::Bytes((total_bytes * 2) as u64));
        group.bench_with_input(
            BenchmarkId::new("roundtrip_bytes", total_bytes),
            &payload,
            |b, data| {
                b.iter(|| {
                    rt.block_on(async {
                        let (mut rd, mut wr) = stream.split();
                        let send_fut = wr.write_all(black_box(data));
                        let recv_fut = rd.read_exact(&mut recv_buf);
                        let (w_res, r_res) = tokio::join!(send_fut, recv_fut);
                        w_res.expect("write");
                        r_res.expect("read");
                        black_box(recv_buf[0])
                    })
                });
            },
        );
    }
    group.finish();
}

criterion_group!(benches, bench_h2_proxy_throughput);
criterion_main!(benches);
