//! Async HTTPS/2 transport, typestate [`Tunnel`], scalable [`Gateway`], and
//! unprivileged SOCKS5 / HTTP `CONNECT` proxy for PQPN.

mod dataplane;
mod error;
mod framing;
mod gateway;
mod router;
pub mod tls;
mod tunnel;

pub use dataplane::{PacketDevice, ProxyServer};
pub use error::{Error, Result};
pub use gateway::{Gateway, GatewayConfig, PeerAllowlist, SessionInfo, SessionTable};
pub use router::{IpPool, L3Router, PeerRouteHandle, RouteOutcome};
pub use tls::TlsCertPolicy;
pub use tunnel::{
    Active, ActiveTunnelState, Closed, Disconnected, H2Ready, TUNNEL_PATH, Tunnel, TunnelMux,
    TunnelState,
};

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use pqpn_crypto::{CipherSuite, IdentityKeyPair, KemKeyPair};
    use pqpn_proto::{
        DestinationAcl, FrameKind, IpNet, PlainFrame, RouteConfig, SplitTunnelPolicy,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    async fn assert_http_connect_echo(proxy_addr: SocketAddr) {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
        let echo_addr = echo_listener.local_addr().expect("echo addr");
        let echo_task = tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.expect("accept echo");
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.expect("read echo");
            sock.write_all(&buf[..n]).await.expect("write echo");
        });

        let mut client = TcpStream::connect(proxy_addr).await.expect("connect proxy");
        let connect_req = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n");
        client
            .write_all(connect_req.as_bytes())
            .await
            .expect("write CONNECT");

        let mut resp_buf = [0u8; 128];
        let n = client.read(&mut resp_buf).await.expect("read CONNECT resp");
        let resp_str = std::str::from_utf8(&resp_buf[..n]).expect("utf8");
        assert!(
            resp_str.starts_with("HTTP/1.1 200"),
            "unexpected proxy response: {resp_str}"
        );

        client
            .write_all(b"post-quantum-vpn-echo")
            .await
            .expect("send payload");
        let mut echoed = [0u8; 21];
        client.read_exact(&mut echoed).await.expect("read echo");
        assert_eq!(&echoed, b"post-quantum-vpn-echo");
        echo_task.await.expect("echo task");
    }

    async fn assert_socks5_echo(proxy_addr: SocketAddr) {
        let s5_echo = TcpListener::bind("127.0.0.1:0").await.expect("s5 echo");
        let s5_addr = s5_echo.local_addr().expect("s5 addr");
        let s5_task = tokio::spawn(async move {
            let (mut sock, _) = s5_echo.accept().await.expect("accept s5 echo");
            let mut buf = [0u8; 32];
            let n = sock.read(&mut buf).await.expect("read s5");
            sock.write_all(&buf[..n]).await.expect("write s5");
        });

        let mut s5_client = TcpStream::connect(proxy_addr)
            .await
            .expect("connect proxy for socks5");
        s5_client
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .expect("greet");
        let mut greet_resp = [0u8; 2];
        s5_client
            .read_exact(&mut greet_resp)
            .await
            .expect("greet resp");
        assert_eq!(greet_resp, [0x05, 0x00]);

        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&s5_addr.port().to_be_bytes());
        s5_client.write_all(&req).await.expect("socks5 connect");
        let mut s5_reply = [0u8; 10];
        s5_client.read_exact(&mut s5_reply).await.expect("s5 reply");
        assert_eq!(&s5_reply[..2], &[0x05, 0x00]);

        s5_client.write_all(b"socks5-pq-ok").await.expect("s5 send");
        let mut s5_out = [0u8; 12];
        s5_client.read_exact(&mut s5_out).await.expect("s5 recv");
        assert_eq!(&s5_out, b"socks5-pq-ok");
        s5_task.await.expect("s5 task");
    }

    #[tokio::test]
    async fn end_to_end_h2_tunnel_rekey_and_unprivileged_proxy() {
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

        let (client_stream, server_stream) = tokio::io::duplex(65_536);
        let gw_task = tokio::spawn({
            let gw = Arc::clone(&gateway);
            async move { gw.serve_h2_io(server_stream).await }
        });

        let mut active = Tunnel::new()
            .connect_over_io(client_stream, "vpn.example.test")
            .await
            .expect("h2 connect")
            .handshake(suite, &client_identity, gateway_peer_id)
            .await
            .expect("pq handshake");
        assert_eq!(active.epoch(), 0);

        // Gateway immediately pushes RouteConfig after handshake.
        let cfg_frame = active
            .recv_frame()
            .await
            .expect("recv route config")
            .expect("frame");
        assert_eq!(cfg_frame.kind, FrameKind::RouteConfig);
        let pushed = RouteConfig::from_bytes(&cfg_frame.payload).expect("decode route config");
        assert_eq!(pushed.assigned_ipv4, Some(Ipv4Addr::new(10, 100, 0, 2)));

        active
            .send_frame(&PlainFrame {
                kind: FrameKind::Keepalive,
                stream_id: 0,
                payload: Vec::new(),
            })
            .await
            .expect("send keepalive");
        let pong = active
            .recv_frame()
            .await
            .expect("recv pong")
            .expect("frame");
        assert_eq!(pong.kind, FrameKind::Keepalive);

        let active = active.rekey().await.expect("rekey");
        assert_eq!(active.epoch(), 1);

        let proxy = ProxyServer::bind("127.0.0.1:0", active.into_multiplexed())
            .await
            .expect("proxy bind");
        let proxy_addr = proxy.local_addr().expect("proxy addr");
        let proxy_task = tokio::spawn(async move { proxy.serve().await });

        assert_http_connect_echo(proxy_addr).await;
        assert_socks5_echo(proxy_addr).await;

        proxy_task.abort();
        gw_task.abort();
    }

    fn build_ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        let total_len = u16::try_from(20 + payload.len()).expect("len");
        let mut pkt = vec![0u8; usize::from(total_len)];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..].copy_from_slice(payload);
        pkt
    }

    #[tokio::test]
    async fn l3_peer_to_peer_routing_and_anti_spoofing() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let server_identity = IdentityKeyPair::generate(suite.sig()).expect("server id");
        let server_kem = KemKeyPair::generate(suite.kem()).expect("server kem");
        let peer_a = IdentityKeyPair::generate(suite.sig()).expect("peer a");
        let peer_b = IdentityKeyPair::generate(suite.sig()).expect("peer b");
        let gw_peer_id = server_identity.peer_id();

        let gateway = Arc::new(Gateway::new(
            server_identity,
            server_kem,
            PeerAllowlist::AllowAny,
        ));

        let (a_client, a_server) = tokio::io::duplex(65_536);
        let (b_client, b_server) = tokio::io::duplex(65_536);
        let gw_a = tokio::spawn({
            let gw = Arc::clone(&gateway);
            async move { gw.serve_h2_io(a_server).await }
        });
        let gw_b = tokio::spawn({
            let gw = Arc::clone(&gateway);
            async move { gw.serve_h2_io(b_server).await }
        });

        let mut mux_a = Tunnel::new()
            .connect_over_io(a_client, "gw.test")
            .await
            .expect("h2 a")
            .handshake(suite, &peer_a, gw_peer_id)
            .await
            .expect("hs a")
            .into_multiplexed();
        let mut mux_b = Tunnel::new()
            .connect_over_io(b_client, "gw.test")
            .await
            .expect("h2 b")
            .handshake(suite, &peer_b, gw_peer_id)
            .await
            .expect("hs b")
            .into_multiplexed();

        let ip_a = mux_a
            .wait_route_config()
            .await
            .expect("cfg a")
            .assigned_ipv4
            .expect("ipv4 a");
        let ip_b = mux_b
            .wait_route_config()
            .await
            .expect("cfg b")
            .assigned_ipv4
            .expect("ipv4 b");
        assert_ne!(ip_a, ip_b);

        let mut rx_b = mux_b.take_ip_receiver().await.expect("ip rx b");

        // Spoofed source packet from A must be dropped by gateway anti-spoofing
        let spoofed = build_ipv4_packet(Ipv4Addr::new(10, 100, 9, 9), ip_b, b"spoof");
        mux_a.send_ip_packet(spoofed).await.expect("send spoof");

        // Legitimate packet from A -> B must be routed and delivered to B
        let valid = build_ipv4_packet(ip_a, ip_b, b"hello-peer-b");
        mux_a
            .send_ip_packet(valid.clone())
            .await
            .expect("send valid");

        let received = rx_b.recv().await.expect("peer B receives L3 packet");
        assert_eq!(received, valid);

        gw_a.abort();
        gw_b.abort();
    }

    #[tokio::test]
    async fn gateway_default_acl_blocks_loopback_and_split_tunnel_bypasses() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let server_identity = IdentityKeyPair::generate(suite.sig()).expect("server id");
        let server_kem = KemKeyPair::generate(suite.kem()).expect("server kem");
        let client_identity = IdentityKeyPair::generate(suite.sig()).expect("client id");
        let gw_peer_id = server_identity.peer_id();

        // Default gateway uses DestinationAcl::default_secure() (blocks 127.0.0.0/8!)
        let gateway = Arc::new(Gateway::new(
            server_identity,
            server_kem,
            PeerAllowlist::AllowAny,
        ));
        let (c_stream, s_stream) = tokio::io::duplex(65_536);
        let gw_task = tokio::spawn({
            let gw = Arc::clone(&gateway);
            async move { gw.serve_h2_io(s_stream).await }
        });

        let mux = Tunnel::new()
            .connect_over_io(c_stream, "gw.test")
            .await
            .expect("h2")
            .handshake(suite, &client_identity, gw_peer_id)
            .await
            .expect("hs")
            .into_multiplexed();

        // 1. Direct through tunnel to 127.0.0.1 is blocked by Gateway's anti-SSRF ACL
        let echo = TcpListener::bind("127.0.0.1:0").await.expect("echo");
        let echo_addr = echo.local_addr().expect("addr");
        let (_sid, mut rx) = mux
            .open_tcp_stream(&echo_addr.to_string())
            .await
            .expect("open");
        assert!(
            rx.recv().await.is_none(),
            "gateway anti-SSRF ACL must close loopback TcpOpen"
        );

        // 2. Client split-tunnel excluding 127.0.0.0/8 routes directly and succeeds
        let policy = SplitTunnelPolicy::from_routes(
            &["0.0.0.0/0".parse::<IpNet>().expect("default")],
            &["127.0.0.0/8".parse::<IpNet>().expect("loopback")],
        );
        let proxy = ProxyServer::bind_with_policy("127.0.0.1:0", mux, policy)
            .await
            .expect("proxy");
        let proxy_addr = proxy.local_addr().expect("proxy addr");
        let proxy_task = tokio::spawn(async move { proxy.serve().await });

        assert_http_connect_echo(proxy_addr).await;

        proxy_task.abort();
        gw_task.abort();
    }
}
