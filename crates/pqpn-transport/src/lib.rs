//! Async HTTPS/2 transport, typestate [`Tunnel`], scalable [`Gateway`], and
//! unprivileged SOCKS5 / HTTP `CONNECT` proxy for PQPN.

mod access;
mod blocklist;
mod browser_proxy;
mod buffers;
mod dataplane;
mod denial;
mod direct;
mod directory;
mod dns;
mod error;
mod events;
mod file_drop;
mod flow;
mod framing;
mod gateway;
mod join;
mod kuipa_relay;
mod mgmt;
mod options;
mod proxy_protocol;
mod router;
mod screenshare;
mod shares;
pub mod tls;
mod tunnel;
mod worker;
mod ws;

pub use access::{AccessGroup, AccessRules, Grant, Identity, Limits, PortRange, Traffic, Verdict};
pub use browser_proxy::{
    BrowserProxyConfig, DEFAULT_MAX_BROWSER_PROXY_STREAMS, PROXY_STATUS_PATH, cert_der_sha256,
    hash_browser_proxy_token, parse_token_or_hash,
};
pub use dataplane::{PacketBatch, PacketDevice, ProxyServer};
pub use direct::{
    Active as DirectActive, ActiveDirectGrantInfo, Closed as DirectClosed,
    DEFAULT_DIRECT_GRANT_TTL_SECS, DEFAULT_DIRECT_TRIGGER_BYTES, DirectBrokerConfig,
    DirectFlowTable, DirectOverlay, DirectOverlayConfig, DirectPath, DirectPathBroker,
    DirectPathState, DirectRecvOutcome, DirectRevocations, FlowPath, GatewayLinkState,
    Handshaking as DirectHandshaking, Initiator as DirectInitiator,
    Negotiating as DirectNegotiating, OfferedPath, PathRole as DirectPathRole, RendezvousStream,
    Responder as DirectResponder,
};
pub use directory::NameConfig;
pub use dns::DnsConfig;
pub use error::{Error, Result};
pub use events::Event;
pub use file_drop::{
    DEFAULT_FILE_DROP_MAX_BYTES, DEFAULT_FILE_DROP_MAX_CONCURRENT,
    DEFAULT_FILE_DROP_MAX_SESSION_SECS, FILE_DROP_CONNECT_PREFIX, FILE_DROP_HOST_TARGET,
    FILE_DROP_SPLICE_PREFIX, FileDropAccessQuery, FileDropConfig, FileDropResource,
    FileDropVerdict,
};
pub use gateway::{
    ClientCertPolicy, DEFAULT_DEAD_PEER_TIMEOUT, Gateway, GatewayConfig, PeerAllowlist,
    SessionInfo, SessionTable,
};
pub use join::{
    CA_PEM_PATH, CreatedInvite, JOIN_PATH, JoinAuthority, JoinEvent, JoinOutcome, JoinRefusal,
    JoinScope, PendingEnrollment, PendingInvite, SCOPE_PATH, has_default_route,
};
pub use kuipa_relay::{KUIPA_RELAY_PREFIX, KuipaRelayConfig};
pub use mgmt::{MEMBER_MAX_INVITE_TTL_SECS, MGMT_TARGET, MgmtConfig};
pub use options::{Liveness, SocketHook};
pub use router::{
    IpPool, L3Packets, L3Router, PairDirectPolicy, PeerPolicy, PeerRouteHandle, RegisterError,
    RouteOutcome,
};
pub use screenshare::{
    ClipboardPolicy, DEFAULT_IDLE_TIMEOUT_SECS, DEFAULT_MAX_SESSION_SECS, FileTransferPolicy,
    ParseClipboardPolicyError, ParseFileTransferPolicyError, SCREENSHARE_CONNECT_PREFIX,
    SCREENSHARE_HOST_TARGET, SCREENSHARE_SPLICE_PREFIX, ScreenshareAccessQuery, ScreenshareCaps,
    ScreenshareConfig, ScreenshareResource, ScreenshareVerdict,
};
pub use tls::TlsCertPolicy;
pub use tunnel::{
    Active, ActiveTunnelState, Closed, Disconnected, H2Connection, H2Ready, PushedShares,
    TUNNEL_PATH, TcpProbe, Tunnel, TunnelMux, TunnelState,
};
pub use worker::WorkerPool;
pub use ws::WS_TUNNEL_PATH;

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use pqpn_crypto::{CipherSuite, IdentityKeyPair, KemKeyPair, PeerId};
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
        // The list of shared services comes right after the start of the session.
        let mut kinds = Vec::new();
        for _ in 0..2 {
            let frame = active.recv_frame().await.expect("recv").expect("frame");
            if frame.kind == FrameKind::Shares {
                assert_eq!(frame.payload, b"[]");
            }
            kinds.push(frame.kind);
        }
        assert!(
            kinds.contains(&FrameKind::Keepalive) && kinds.contains(&FrameKind::Shares),
            "{kinds:?}"
        );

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

    fn dns_query_packet(src: Ipv4Addr, dst: Ipv4Addr, name: &str) -> Vec<u8> {
        let mut dns = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            dns.push(u8::try_from(label.len()).expect("label"));
            dns.extend_from_slice(label.as_bytes());
        }
        dns.extend_from_slice(&[0, 0, 1, 0, 1]);
        let mut udp = Vec::new();
        udp.extend_from_slice(&40000u16.to_be_bytes());
        udp.extend_from_slice(&53u16.to_be_bytes());
        udp.extend_from_slice(&u16::try_from(8 + dns.len()).expect("len").to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(&dns);
        build_ipv4_packet(src, dst, &udp)
    }

    #[tokio::test]
    async fn dns_stub_answers_device_and_alias_names_inside_the_tunnel() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let server_identity = IdentityKeyPair::generate(suite.sig()).expect("server id");
        let server_kem = KemKeyPair::generate(suite.kem()).expect("server kem");
        let client = IdentityKeyPair::generate(suite.sig()).expect("client");
        let client_id = client.peer_id();
        let gw_peer_id = server_identity.peer_id();
        let gateway = Arc::new(Gateway::with_config(
            server_identity,
            server_kem,
            PeerAllowlist::AllowAny,
            GatewayConfig {
                names: NameConfig {
                    suffix: Some("pqpn.internal".into()),
                    aliases: [("db".to_owned(), "10.0.0.5".to_owned())].into(),
                },
                dns: DnsConfig {
                    stub: true,
                    ..DnsConfig::default()
                },
                ..GatewayConfig::default()
            },
        ));
        gateway.reload_peer_labels([(client_id, "My Laptop".to_owned())].into());
        let (c_stream, s_stream) = tokio::io::duplex(65_536);
        let gw_task = tokio::spawn({
            let gw = Arc::clone(&gateway);
            async move { gw.serve_h2_io(s_stream).await }
        });
        let mut mux = Tunnel::new()
            .connect_over_io(c_stream, "gw.test")
            .await
            .expect("h2")
            .handshake(suite, &client, gw_peer_id)
            .await
            .expect("hs")
            .into_multiplexed();
        let cfg = mux.wait_route_config().await.expect("cfg");
        let ip = cfg.assigned_ipv4.expect("ipv4");
        let stub = Ipv4Addr::new(10, 100, 0, 1);
        assert_eq!(
            cfg.dns_servers,
            vec![IpAddr::V4(stub)],
            "stub is the only resolver"
        );
        assert_eq!(
            cfg.dns_domains,
            vec!["pqpn.internal".to_owned()],
            "split DNS without upstream"
        );
        let mut rx = mux.take_ip_receiver().await.expect("ip rx");

        let mut ask = async |name: &str| {
            mux.send_ip_packet(dns_query_packet(ip, stub, name))
                .await
                .expect("send query");
            let pkt = rx.recv().await.expect("reply");
            assert_eq!(
                (pkt[12..16].to_vec(), pkt[16..20].to_vec()),
                (stub.octets().to_vec(), ip.octets().to_vec())
            );
            assert_eq!(u16::from_be_bytes([pkt[20], pkt[21]]), 53);
            assert_eq!(u16::from_be_bytes([pkt[22], pkt[23]]), 40000);
            pkt[28..].to_vec()
        };
        let alias = ask("db.pqpn.internal").await;
        assert_eq!(&alias[..2], &[0x12, 0x34]);
        assert_eq!(alias[3] & 0x0f, 0);
        assert_eq!(&alias[alias.len() - 4..], &[10, 0, 0, 5]);
        let device = ask("my-laptop.pqpn.internal").await;
        assert_eq!(&device[device.len() - 4..], &ip.octets());
        let nobody = ask("nobody.pqpn.internal").await;
        assert_eq!(nobody[3] & 0x0f, 3, "NXDOMAIN");
        let outside = ask("example.com").await;
        assert_eq!(outside[3] & 0x0f, 5, "REFUSED without upstream");

        gw_task.abort();
    }

    #[tokio::test]
    async fn probe_tcp_distinguishes_connected_from_refused() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let server_identity = IdentityKeyPair::generate(suite.sig()).expect("server id");
        let server_kem = KemKeyPair::generate(suite.kem()).expect("server kem");
        let client_identity = IdentityKeyPair::generate(suite.sig()).expect("client id");
        let gw_peer_id = server_identity.peer_id();
        let gateway = Arc::new(Gateway::with_config(
            server_identity,
            server_kem,
            PeerAllowlist::AllowAny,
            GatewayConfig {
                acl: DestinationAcl::allow_all(),
                ..GatewayConfig::default()
            },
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
        let wait = std::time::Duration::from_secs(5);
        // Silent listener: success is only visible through the acknowledgement.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let open = listener.local_addr().expect("addr");
        assert_eq!(
            mux.probe_tcp(&open.to_string(), wait).await.expect("probe"),
            TcpProbe::Connected
        );
        let closed = {
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            l.local_addr().expect("addr")
        };
        assert_eq!(
            mux.probe_tcp(&closed.to_string(), wait)
                .await
                .expect("probe"),
            TcpProbe::Refused(Some(pqpn_proto::OpenFailure::ConnectFailed))
        );
        assert_eq!(
            mux.probe_tcp("nosuch.invalid:443", wait)
                .await
                .expect("probe"),
            TcpProbe::Refused(Some(pqpn_proto::OpenFailure::ResolveFailed))
        );
        gw_task.abort();
    }

    #[tokio::test]
    async fn probe_tcp_reports_acl_denial() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let server_identity = IdentityKeyPair::generate(suite.sig()).expect("server id");
        let server_kem = KemKeyPair::generate(suite.kem()).expect("server kem");
        let client_identity = IdentityKeyPair::generate(suite.sig()).expect("client id");
        let gw_peer_id = server_identity.peer_id();
        // The default ACL blocks loopback.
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
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let target = listener.local_addr().expect("addr").to_string();
        assert_eq!(
            mux.probe_tcp(&target, std::time::Duration::from_secs(5))
                .await
                .expect("probe"),
            TcpProbe::Refused(Some(pqpn_proto::OpenFailure::Denied))
        );
        gw_task.abort();
    }

    #[tokio::test]
    async fn tcp_data_sent_right_after_open_is_not_lost() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let server_identity = IdentityKeyPair::generate(suite.sig()).expect("server id");
        let server_kem = KemKeyPair::generate(suite.kem()).expect("server kem");
        let client_identity = IdentityKeyPair::generate(suite.sig()).expect("client id");
        let gw_peer_id = server_identity.peer_id();
        let gateway = Arc::new(Gateway::with_config(
            server_identity,
            server_kem,
            PeerAllowlist::AllowAny,
            GatewayConfig {
                acl: DestinationAcl::allow_all(),
                ..GatewayConfig::default()
            },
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

        // Client-speaks-first target: it never sends a banner.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.expect("request");
            s.write_all(&buf).await.expect("reply");
        });

        // Data goes out immediately after the open, before the gateway has dialed.
        let (sid, mut rx) = mux.open_tcp_stream(&addr.to_string()).await.expect("open");
        mux.send_tcp_data(sid, b"ping".to_vec())
            .await
            .expect("send");

        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .expect("reply before timeout")
            .expect("stream open");
        assert_eq!(reply, b"ping");
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let (sent, received, _) = mux.telemetry();
                if (sent, received) == (4, 4) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("data payload totals reach four bytes in each direction");

        server.await.expect("server");
        gw_task.abort();
    }

    #[tokio::test]
    async fn telemetry_counts_packets_sent_on_each_shard() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let server_identity = IdentityKeyPair::generate(suite.sig()).expect("server id");
        let server_kem = KemKeyPair::generate(suite.kem()).expect("server kem");
        let client_identity = IdentityKeyPair::generate(suite.sig()).expect("client id");
        let peer = server_identity.peer_id();
        let gateway = Arc::new(Gateway::new(
            server_identity,
            server_kem,
            PeerAllowlist::AllowAny,
        ));

        let (client, server) = tokio::io::duplex(65_536);
        tokio::spawn(Arc::clone(&gateway).serve_h2_io(server));
        let mut mux = Tunnel::new()
            .connect_over_io(client, "gw.test")
            .await
            .expect("primary h2")
            .handshake(suite, &client_identity, peer)
            .await
            .expect("primary handshake")
            .into_multiplexed();
        mux.wait_route_config().await.expect("primary route");

        let (client, server) = tokio::io::duplex(65_536);
        tokio::spawn(Arc::clone(&gateway).serve_h2_io(server));
        let shard = Tunnel::new()
            .connect_over_io(client, "gw.test")
            .await
            .expect("shard h2")
            .handshake(suite, &client_identity, peer)
            .await
            .expect("shard handshake");
        mux.attach_shard(shard).await.expect("attach shard");

        let mut packets: [Option<Vec<u8>>; 2] = [None, None];
        for destination in 1..=255 {
            let mut packet = vec![0u8; 20];
            packet[0] = 0x45;
            packet[3] = 20;
            packet[8] = 64;
            packet[9] = 1;
            packet[12..16].copy_from_slice(&[10, 100, 0, 2]);
            packet[16..20].copy_from_slice(&[10, 1, 0, destination]);
            let shard = pqpn_proto::flow_hash(&packet) as usize % 2;
            packets[shard] = Some(packet);
            if packets.iter().all(Option::is_some) {
                break;
            }
        }
        for packet in packets {
            mux.send_ip_packet(packet.expect("flow for each shard"))
                .await
                .expect("send packet");
        }
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while mux.telemetry().0 != 40 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("both shards contribute to sent payload total");
    }

    #[tokio::test]
    async fn principal_binding_added_by_reload_without_relay_refuses_the_peer() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let server_identity = IdentityKeyPair::generate(suite.sig()).expect("server id");
        let server_kem = KemKeyPair::generate(suite.kem()).expect("server kem");
        let gw_peer_id = server_identity.peer_id();
        let client = IdentityKeyPair::generate(suite.sig()).expect("client id");
        let allowed: HashSet<_> = [client.peer_id()].into();
        let gateway = Arc::new(
            Gateway::try_with_config(
                server_identity,
                server_kem,
                PeerAllowlist::Dynamic(Arc::new(std::sync::RwLock::new(allowed.clone()))),
                GatewayConfig::default(),
            )
            .expect("gateway"),
        );
        gateway.reload_peers(
            allowed,
            [(client.peer_id(), "alice@IPA.TEST".to_string())].into(),
        );
        let (c_stream, s_stream) = tokio::io::duplex(65_536);
        tokio::spawn(Arc::clone(&gateway).serve_h2_io(s_stream));
        let res = Tunnel::new()
            .connect_over_io(c_stream, "localhost")
            .await
            .expect("h2")
            .handshake(suite, &client, gw_peer_id)
            .await;
        assert!(res.is_err(), "bound peer must be refused without a relay");
    }

    /// Relay `client <-> gateway` bytes; while `mute` is set the gateway's
    /// output is swallowed, simulating a path that silently died.
    fn blackholable(
        gw_io: tokio::io::DuplexStream,
        mute: Arc<std::sync::atomic::AtomicBool>,
    ) -> tokio::io::DuplexStream {
        use std::sync::atomic::Ordering;
        let (client, proxy_c) = tokio::io::duplex(65_536);
        let (mut c_rd, mut c_wr) = tokio::io::split(proxy_c);
        let (mut g_rd, mut g_wr) = tokio::io::split(gw_io);
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut c_rd, &mut g_wr).await;
        });
        tokio::spawn(async move {
            let mut buf = [0u8; 16_384];
            while let Ok(n) = g_rd.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if !mute.load(Ordering::SeqCst) && c_wr.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        client
    }

    #[tokio::test]
    async fn silent_gateway_closes_the_tunnel_but_a_live_one_stays_open() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let server_identity = IdentityKeyPair::generate(suite.sig()).expect("server id");
        let server_kem = KemKeyPair::generate(suite.kem()).expect("server kem");
        let client_identity = IdentityKeyPair::generate(suite.sig()).expect("client id");
        let gw_peer_id = server_identity.peer_id();
        let gateway = Arc::new(Gateway::new(
            server_identity,
            server_kem,
            PeerAllowlist::AllowAny,
        ));
        let (gw_io, s_stream) = tokio::io::duplex(65_536);
        tokio::spawn(Arc::clone(&gateway).serve_h2_io(s_stream));
        let mute = Arc::new(AtomicBool::new(false));
        let c_stream = blackholable(gw_io, Arc::clone(&mute));
        let liveness = Liveness::new(Duration::from_millis(100), Duration::from_millis(400))
            .expect("valid liveness");
        let mux = Tunnel::new()
            .connect_over_io(c_stream, "gw.test")
            .await
            .expect("h2")
            .handshake(suite, &client_identity, gw_peer_id)
            .await
            .expect("hs")
            .into_multiplexed_with(liveness);

        // Idle for several dead-peer windows: probes are echoed, so it lives.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(
            !mux.is_closed(),
            "echoed probes must keep an idle tunnel open"
        );
        let (sent, received, latency) = mux.telemetry();
        assert_eq!(
            (sent, received),
            (0, 0),
            "keepalives are not traffic payload"
        );
        assert!(latency.is_some(), "echoed probes produce an RTT sample");

        mute.store(true, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(3), mux.closed())
            .await
            .expect("silent gateway must close the tunnel");
        assert!(mux.is_closed());
        let (reason, at) = mux.termination().expect("timeout recorded");
        assert_eq!(reason, "gateway_timeout");
        assert!(at > 0);
    }

    #[tokio::test]
    async fn dropping_the_last_handle_ends_the_session() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let server_identity = IdentityKeyPair::generate(suite.sig()).expect("server id");
        let client_identity = IdentityKeyPair::generate(suite.sig()).expect("client id");
        let gw_peer_id = server_identity.peer_id();
        let gateway = Arc::new(Gateway::new(
            server_identity,
            KemKeyPair::generate(suite.kem()).expect("server kem"),
            PeerAllowlist::AllowAny,
        ));
        let (c_stream, s_stream) = tokio::io::duplex(65_536);
        let served = tokio::spawn(Arc::clone(&gateway).serve_h2_io(s_stream));
        let mut mux = Tunnel::new()
            .connect_over_io(c_stream, "gw.test")
            .await
            .expect("h2")
            .handshake(suite, &client_identity, gw_peer_id)
            .await
            .expect("hs")
            .into_multiplexed();
        mux.wait_route_config().await.expect("route config");
        assert!(!served.is_finished());
        drop(mux);
        tokio::time::timeout(std::time::Duration::from_secs(5), served)
            .await
            .expect("the gateway must see the connection end")
            .expect("serve task")
            .expect("clean end");
    }

    #[derive(Debug)]
    struct OneToken(std::sync::Mutex<Option<PeerId>>);

    impl JoinAuthority for OneToken {
        fn redeem(
            &self,
            token: &str,
            peer: PeerId,
        ) -> std::result::Result<JoinOutcome, JoinRefusal> {
            let mut slot = self.0.lock().unwrap();
            if token == "good" && slot.is_none() {
                *slot = Some(peer);
                Ok(JoinOutcome::Admitted { retired: None })
            } else {
                Err(JoinRefusal::Rejected)
            }
        }
    }

    async fn join_conn(join: Option<Arc<dyn JoinAuthority>>) -> H2Connection {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let gateway = Arc::new(Gateway::with_config(
            IdentityKeyPair::generate(suite.sig()).expect("id"),
            KemKeyPair::generate(suite.kem()).expect("kem"),
            PeerAllowlist::AllowSet(HashSet::new()),
            GatewayConfig {
                join,
                ..GatewayConfig::default()
            },
        ));
        let (c, s) = tokio::io::duplex(65_536);
        tokio::spawn(gateway.serve_h2_io(s));
        H2Connection::connect_over_io(c, "gw.test")
            .await
            .expect("h2")
    }

    #[tokio::test]
    async fn join_redeems_a_token_once_and_404s_when_disabled() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let me = IdentityKeyPair::generate(suite.sig())
            .expect("id")
            .peer_id();
        let auth = Arc::new(OneToken(std::sync::Mutex::new(None)));
        let conn = join_conn(Some(Arc::clone(&auth) as Arc<dyn JoinAuthority>)).await;

        let err = conn.join("bad", me).await.expect_err("wrong token");
        assert!(
            err.to_string().contains("invalid, expired or already used"),
            "{err}"
        );
        assert!(auth.0.lock().unwrap().is_none());
        assert_eq!(
            conn.join("good", me).await.expect("good token"),
            JoinOutcome::Admitted { retired: None }
        );
        assert_eq!(*auth.0.lock().unwrap(), Some(me));
        conn.join("good", me)
            .await
            .expect_err("tokens are single use");

        let off = join_conn(None).await;
        let err = off.join("good", me).await.expect_err("disabled");
        assert!(err.to_string().contains("does not accept invites"), "{err}");
    }

    #[derive(Debug)]
    struct Holds;

    impl JoinAuthority for Holds {
        fn redeem(&self, _: &str, _: PeerId) -> std::result::Result<JoinOutcome, JoinRefusal> {
            Ok(JoinOutcome::Pending)
        }
    }

    #[tokio::test]
    async fn join_reports_a_device_held_for_approval() {
        let conn = join_conn(Some(Arc::new(Holds))).await;
        let me = PeerId::from_bytes([7; 32]);
        assert_eq!(
            conn.join("any", me).await.expect("held, not refused"),
            JoinOutcome::Pending
        );
    }

    #[tokio::test]
    async fn join_scope_is_signed_by_the_invited_gateway_only() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let id = IdentityKeyPair::generate(suite.sig()).expect("id");
        let gw_id = id.peer_id();
        let gateway = Arc::new(Gateway::with_config(
            id,
            KemKeyPair::generate(suite.kem()).expect("kem"),
            PeerAllowlist::AllowSet(HashSet::new()),
            GatewayConfig {
                join: Some(Arc::new(OneToken(std::sync::Mutex::new(None)))),
                pushed_routes: vec!["0.0.0.0/0".parse().unwrap()],
                ..GatewayConfig::default()
            },
        ));
        let (c, s) = tokio::io::duplex(65_536);
        tokio::spawn(gateway.serve_h2_io(s));
        let conn = H2Connection::connect_over_io(c, "gw.test")
            .await
            .expect("h2");
        let scope = conn.join_scope(gw_id).await.expect("scope");
        assert!(scope.has_default_route());
        let other = IdentityKeyPair::generate(suite.sig())
            .expect("id")
            .peer_id();
        conn.join_scope(other).await.expect_err("wrong identity");
        let off = join_conn(None).await;
        off.join_scope(gw_id).await.expect_err("disabled");
    }

    struct OnePacket(std::sync::Mutex<Option<Vec<u8>>>);

    impl PacketDevice for OnePacket {
        async fn read_packet(&self, buf: &mut [u8]) -> Result<usize> {
            let p = self.0.lock().unwrap().take();
            if let Some(p) = p {
                buf[..p.len()].copy_from_slice(&p);
                return Ok(p.len());
            }
            std::future::pending().await
        }

        fn write_packet(&self, _: &[u8]) -> impl std::future::Future<Output = Result<()>> {
            std::future::ready(Ok(()))
        }
    }

    struct EndingDevice(bool);

    impl PacketDevice for EndingDevice {
        fn read_packet(&self, _: &mut [u8]) -> impl std::future::Future<Output = Result<usize>> {
            std::future::ready(if self.0 { Err(Error::Closed) } else { Ok(0) })
        }

        fn write_packet(&self, _: &[u8]) -> impl std::future::Future<Output = Result<()>> {
            std::future::ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn bridge_records_device_failure_and_normal_end() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        for (fails, expected) in [
            (true, "packet_device_read_failed"),
            (false, "packet_device_eof"),
        ] {
            let server_identity = IdentityKeyPair::generate(suite.sig()).expect("server id");
            let server_kem = KemKeyPair::generate(suite.kem()).expect("server kem");
            let client = IdentityKeyPair::generate(suite.sig()).expect("client id");
            let peer = server_identity.peer_id();
            let gateway = Arc::new(Gateway::new(
                server_identity,
                server_kem,
                PeerAllowlist::AllowAny,
            ));
            let (client_io, server_io) = tokio::io::duplex(65_536);
            let task = tokio::spawn(gateway.serve_h2_io(server_io));
            let mux = Tunnel::new()
                .connect_over_io(client_io, "gw.test")
                .await
                .expect("h2")
                .handshake(suite, &client, peer)
                .await
                .expect("handshake")
                .into_multiplexed();
            let bridge = mux
                .bridge_packet_device(Arc::new(EndingDevice(fails)))
                .await
                .expect("bridge");
            tokio::time::timeout(std::time::Duration::from_secs(5), bridge)
                .await
                .expect("bridge completes")
                .expect("bridge task");
            let (reason, at) = mux.termination().expect("device end recorded");
            assert_eq!(reason, expected);
            assert!(at > 0);
            task.abort();
        }
    }

    #[tokio::test]
    async fn bridge_returns_packets_read_after_the_tunnel_died() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let server_identity = IdentityKeyPair::generate(suite.sig()).expect("server id");
        let server_kem = KemKeyPair::generate(suite.kem()).expect("server kem");
        let client_identity = IdentityKeyPair::generate(suite.sig()).expect("client id");
        let gw_peer_id = server_identity.peer_id();
        let gateway = Arc::new(Gateway::with_config(
            server_identity,
            server_kem,
            PeerAllowlist::AllowAny,
            GatewayConfig::default(),
        ));
        let (c_stream, s_stream) = tokio::io::duplex(65_536);
        let gw_task = tokio::spawn(Arc::clone(&gateway).serve_h2_io(s_stream));
        let mux = Tunnel::new()
            .connect_over_io(c_stream, "gw.test")
            .await
            .expect("h2")
            .handshake(suite, &client_identity, gw_peer_id)
            .await
            .expect("hs")
            .into_multiplexed();

        gw_task.abort();
        let _ = gw_task.await;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !mux.is_closed() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("client notices the dead gateway");

        let packet = vec![0x45, 0, 0, 20];
        let bridge = mux
            .bridge_packet_device(Arc::new(OnePacket(std::sync::Mutex::new(Some(
                packet.clone(),
            )))))
            .await
            .expect("bridge");
        let unsent = tokio::time::timeout(std::time::Duration::from_secs(5), bridge)
            .await
            .expect("bridge ends")
            .expect("join");
        assert_eq!(unsent, vec![packet]);
    }

    #[tokio::test]
    async fn gateway_keepalive_probes_keep_an_idle_live_client_connected() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let server_identity = IdentityKeyPair::generate(suite.sig()).expect("server id");
        let server_kem = KemKeyPair::generate(suite.kem()).expect("server kem");
        let gw_peer_id = server_identity.peer_id();
        let client = IdentityKeyPair::generate(suite.sig()).expect("client id");
        let allowed: HashSet<_> = [client.peer_id()].into();
        let gateway = Arc::new(
            Gateway::try_with_config(
                server_identity,
                server_kem,
                PeerAllowlist::Dynamic(Arc::new(std::sync::RwLock::new(allowed))),
                GatewayConfig {
                    dead_peer_timeout: std::time::Duration::from_millis(600),
                    ..GatewayConfig::default()
                },
            )
            .expect("gateway"),
        );
        let (c_stream, s_stream) = tokio::io::duplex(65_536);
        let server = tokio::spawn(Arc::clone(&gateway).serve_h2_io(s_stream));
        let mux = Tunnel::new()
            .connect_over_io(c_stream, "gw.test")
            .await
            .expect("h2")
            .handshake(suite, &client, gw_peer_id)
            .await
            .expect("hs")
            .into_multiplexed();

        // Idle for 3x the dead-peer timeout: only the probe/answer exchange
        // keeps the gateway from dropping this client.
        tokio::time::sleep(std::time::Duration::from_millis(1800)).await;
        assert!(
            mux.send_ip_packet(vec![0x45]).await.is_ok(),
            "live idle client must not be dropped"
        );
        server.abort();
    }

    #[tokio::test]
    async fn reload_closes_tunnels_of_revoked_peers_only() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let server_identity = IdentityKeyPair::generate(suite.sig()).expect("server id");
        let server_kem = KemKeyPair::generate(suite.kem()).expect("server kem");
        let gw_peer_id = server_identity.peer_id();
        let keep = IdentityKeyPair::generate(suite.sig()).expect("keep id");
        let revoke = IdentityKeyPair::generate(suite.sig()).expect("revoke id");
        let allowed: HashSet<_> = [keep.peer_id(), revoke.peer_id()].into();
        let gateway = Arc::new(Gateway::new(
            server_identity,
            server_kem,
            PeerAllowlist::Dynamic(Arc::new(std::sync::RwLock::new(allowed))),
        ));

        let mut tasks = Vec::new();
        let mut muxes = Vec::new();
        for id in [&keep, &revoke] {
            let (c_stream, s_stream) = tokio::io::duplex(65_536);
            tasks.push(tokio::spawn({
                let gw = Arc::clone(&gateway);
                async move { gw.serve_h2_io(s_stream).await }
            }));
            muxes.push(
                Tunnel::new()
                    .connect_over_io(c_stream, "gw.test")
                    .await
                    .expect("h2")
                    .handshake(suite, id, gw_peer_id)
                    .await
                    .expect("hs")
                    .into_multiplexed(),
            );
        }

        gateway.reload_peers([keep.peer_id()].into(), HashMap::new());

        // A closed tunnel makes sends fail once the client's session tasks end.
        let closed = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while muxes[1].send_ip_packet(vec![0x45]).await.is_ok() {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await;
        assert!(closed.is_ok(), "revoked tunnel must close");
        assert!(
            muxes[0].send_ip_packet(vec![0x45]).await.is_ok(),
            "remaining peer's tunnel must stay open"
        );

        for t in tasks {
            t.abort();
        }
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

    #[tokio::test]
    async fn kuipa_relay_and_fresh_unlock_binding() {
        use std::collections::HashMap;

        // Start a mock kuipad that validates the path and returns a synthetic recovery answer.
        let mock_kuipad = TcpListener::bind("127.0.0.1:0").await.expect("kuipad");
        let kuipad_addr = mock_kuipad.local_addr().expect("kuipad addr");
        let kuipad_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = mock_kuipad.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let resp = if first.starts_with("POST /ipa/ku/rec/kid123 ") {
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/vnd.ipa-ku.rec-rsp\r\nContent-Length: 9\r\nConnection: close\r\n\r\nIPVA-MOCK".to_vec()
                    } else if first.starts_with("GET /ipa/ku/adv ") {
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"adv\":123}".to_vec()
                    } else {
                        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    };
                    let _ = s.write_all(&resp).await;
                    let _ = s.shutdown().await;
                });
            }
        });

        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let gw_id = IdentityKeyPair::generate(suite.sig()).expect("gw id");
        let gw_kem = KemKeyPair::generate(suite.kem()).expect("gw kem");
        let client_id = IdentityKeyPair::generate(suite.sig()).expect("cli id");

        let mut allowed = HashSet::new();
        allowed.insert(client_id.peer_id());
        let mut servers = HashMap::new();
        servers.insert(
            "ipa1.corp.example".to_owned(),
            format!("http://{kuipad_addr}"),
        );
        let mut peer_principals = HashMap::new();
        peer_principals.insert(client_id.peer_id(), "alice@CORP.EXAMPLE".to_owned());
        let gw = Arc::new(
            Gateway::try_with_config(
                gw_id,
                gw_kem,
                PeerAllowlist::AllowSet(allowed),
                GatewayConfig {
                    kuipa_relay: Some(KuipaRelayConfig {
                        servers,
                        require_fresh_unlock: true,
                        peer_principals,
                        max_requests_per_min: 10,
                        ..KuipaRelayConfig::default()
                    }),
                    ..GatewayConfig::default()
                },
            )
            .expect("gateway with relay"),
        );

        assert_fresh_unlock_is_required(&gw, suite, &client_id).await;
        assert_relay_unlock_allows_same_connection_tunnel(&gw, suite, &client_id).await;
        kuipad_task.abort();
    }

    async fn assert_fresh_unlock_is_required(
        gw: &Arc<Gateway>,
        suite: CipherSuite,
        client_id: &IdentityKeyPair,
    ) {
        let (c, s) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn({
            let gw = Arc::clone(gw);
            async move { gw.serve_h2_io(s).await }
        });
        let conn = H2Connection::connect_over_io(c, "gw.test")
            .await
            .expect("h2 1");
        let err = conn
            .open_tunnel()
            .await
            .expect("open")
            .handshake(suite, client_id, gw.peer_id())
            .await
            .expect_err("must reject without fresh kuipa unlock");
        assert!(
            matches!(err, Error::H2(_) | Error::Protocol(_) | Error::Proto(_)),
            "unexpected error: {err}"
        );
        server.abort();
    }

    async fn assert_relay_unlock_allows_same_connection_tunnel(
        gw: &Arc<Gateway>,
        suite: CipherSuite,
        client_id: &IdentityKeyPair,
    ) {
        use http::{Method, StatusCode};
        use pqpn_proto::encode_test_escrow_request;

        let (c, s) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn({
            let gw = Arc::clone(gw);
            async move { gw.serve_h2_io(s).await }
        });
        let conn = H2Connection::connect_over_io(c, "gw.test")
            .await
            .expect("h2 2");

        let (st, _, _) = conn
            .relay_kuipa(Method::GET, "evil.example", "adv", Vec::new())
            .await
            .expect("unknown");
        assert_eq!(st, StatusCode::NOT_FOUND);
        let (st, _, _) = conn
            .relay_kuipa(
                Method::POST,
                "ipa1.corp.example",
                "peer/sync",
                b"x".to_vec(),
            )
            .await
            .expect("forbidden");
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _, _) = conn
            .relay_kuipa(
                Method::POST,
                "ipa1.corp.example",
                "rec/kid123",
                b"not-ipeq".to_vec(),
            )
            .await
            .expect("malformed");
        assert_eq!(st, StatusCode::BAD_REQUEST);

        let (st, _, adv) = conn
            .relay_kuipa(Method::GET, "ipa1.corp.example", "adv", Vec::new())
            .await
            .expect("adv");
        assert_eq!(st, StatusCode::OK);
        assert_eq!(adv, b"{\"adv\":123}");

        let req = encode_test_escrow_request("alice@CORP.EXAMPLE", [7; 16], b"kem-ct", None);
        let (st, ct, rsp) = conn
            .relay_kuipa(Method::POST, "ipa1.corp.example", "rec/kid123", req)
            .await
            .expect("rec");
        assert_eq!(st, StatusCode::OK);
        assert_eq!(ct.as_deref(), Some("application/vnd.ipa-ku.rec-rsp"));
        assert_eq!(rsp, b"IPVA-MOCK");

        let active = conn
            .open_tunnel()
            .await
            .expect("open tunnel")
            .handshake(suite, client_id, gw.peer_id())
            .await
            .expect("handshake after fresh unlock");
        assert_eq!(active.peer_id(), gw.peer_id());
        server.abort();
    }

    #[tokio::test]
    async fn dynamic_peer_reload_and_kuipa_seal_admission() {
        use std::collections::HashMap;
        use std::sync::RwLock;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let gw_id = IdentityKeyPair::generate(suite.sig()).expect("gw id");
        let gw_kem = KemKeyPair::generate(suite.kem()).expect("gw kem");
        let client_id = IdentityKeyPair::generate(suite.sig()).expect("cli id");
        let dynamic_client_id = IdentityKeyPair::generate(suite.sig()).expect("dyn cli id");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let kuipad_addr = listener.local_addr().expect("addr");
        let kuipad_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                        )
                        .await;
                });
            }
        });

        let vpn_seal = [0x42u8; 16];
        let mut servers = HashMap::new();
        servers.insert("ipa1.test".to_owned(), format!("http://{kuipad_addr}"));
        let dyn_peers = Arc::new(RwLock::new(HashSet::new()));
        let gw = Arc::new(
            Gateway::try_with_config(
                gw_id,
                gw_kem,
                PeerAllowlist::Dynamic(Arc::clone(&dyn_peers)),
                GatewayConfig {
                    kuipa_relay: Some(KuipaRelayConfig {
                        servers,
                        allow_seals: vec![vpn_seal],
                        allow_realms: vec!["IPA.TEST".to_owned()],
                        require_device: true,
                        ..KuipaRelayConfig::default()
                    }),
                    access: only("alice@IPA.TEST"),
                    ..GatewayConfig::default()
                },
            )
            .expect("gw"),
        );

        assert_dynamic_peer_reload(&gw, suite, &client_id).await;
        assert_kuipa_seal_admission(&gw, suite, &dynamic_client_id, vpn_seal).await;
        kuipad_task.abort();
    }

    async fn assert_dynamic_peer_reload(
        gw: &Arc<Gateway>,
        suite: CipherSuite,
        client_id: &IdentityKeyPair,
    ) {
        use std::collections::HashMap;

        let (c1, s1) = tokio::io::duplex(64 * 1024);
        let t1 = tokio::spawn({
            let gw = Arc::clone(gw);
            async move { gw.serve_h2_io(s1).await }
        });
        let conn1 = H2Connection::connect_over_io(c1, "gw.test")
            .await
            .expect("h2");
        assert!(
            conn1
                .open_tunnel()
                .await
                .expect("open")
                .handshake(suite, client_id, gw.peer_id())
                .await
                .is_err()
        );
        t1.abort();

        let mut next = HashSet::new();
        next.insert(client_id.peer_id());
        gw.reload_peers(next, HashMap::new());

        let (c2, s2) = tokio::io::duplex(64 * 1024);
        let t2 = tokio::spawn({
            let gw = Arc::clone(gw);
            async move { gw.serve_h2_io(s2).await }
        });
        let conn2 = H2Connection::connect_over_io(c2, "gw.test")
            .await
            .expect("h2");
        let active = conn2
            .open_tunnel()
            .await
            .expect("open")
            .handshake(suite, client_id, gw.peer_id())
            .await
            .expect("accepted after live reload");
        assert_eq!(active.peer_id(), gw.peer_id());
        t2.abort();
    }

    /// Only `member` may reach anything, and only `192.0.2.0/24`.
    fn only(member: &str) -> AccessRules {
        let group = AccessGroup {
            members: vec![member.to_owned()],
            allow: vec![Grant {
                group: "group".to_owned(),
                resource: "lab".to_owned(),
                net: "192.0.2.0/24".parse().unwrap(),
                ports: Vec::new(),
            }],
        };
        AccessRules {
            groups: [("group".to_owned(), group)].into(),
            default_allow: false,
        }
    }

    /// The rules of [`only`] recognised `peer`.
    async fn assert_in_group(gw: &Gateway, peer: PeerId) {
        let reach = |ip: &str| gw.router().peer_reaches(peer, ip.parse().unwrap());
        // The gateway registers the session just after the handshake.
        for _ in 0..200 {
            if reach("192.0.2.1") {
                assert!(!reach("198.51.100.1"));
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("the peer was not recognised as a member");
    }

    async fn assert_kuipa_seal_admission(
        gw: &Arc<Gateway>,
        suite: CipherSuite,
        dynamic_client_id: &IdentityKeyPair,
        vpn_seal: [u8; 16],
    ) {
        use http::{Method, StatusCode};
        use pqpn_proto::encode_test_escrow_request;

        let (c, s) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn({
            let gw = Arc::clone(gw);
            async move { gw.serve_h2_io(s).await }
        });
        let conn = H2Connection::connect_over_io(c, "gw.test")
            .await
            .expect("h2");

        let wrong_seal =
            encode_test_escrow_request("alice@IPA.TEST", [0x99; 16], b"ct", Some([1; 32]));
        let (st, _, _) = conn
            .relay_kuipa(Method::POST, "ipa1.test", "rec/k1", wrong_seal)
            .await
            .expect("relay");
        assert_eq!(st, StatusCode::OK);
        assert!(
            conn.open_tunnel()
                .await
                .expect("open")
                .handshake(suite, dynamic_client_id, gw.peer_id())
                .await
                .is_err()
        );

        let good_seal =
            encode_test_escrow_request("alice@IPA.TEST", vpn_seal, b"ct", Some([2; 32]));
        let (st, _, _) = conn
            .relay_kuipa(Method::POST, "ipa1.test", "rec/k1", good_seal)
            .await
            .expect("relay");
        assert_eq!(st, StatusCode::OK);
        let dyn_active = conn
            .open_tunnel()
            .await
            .expect("open")
            .handshake(suite, dynamic_client_id, gw.peer_id())
            .await
            .expect("admitted via matching kuipa seal + realm + device");
        assert_eq!(dyn_active.peer_id(), gw.peer_id());
        assert_in_group(gw, dynamic_client_id.peer_id()).await;
        server.abort();
    }

    /// Mock kuipad that reads each whole request and answers 200 OK.
    async fn spawn_mock_kuipad() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut tmp = [0u8; 1024];
                    let mut header_end = None;
                    let mut content_len = 0usize;
                    while let Ok(n) = sock.read(&mut tmp).await {
                        if n == 0 {
                            break;
                        }
                        req.extend_from_slice(&tmp[..n]);
                        if header_end.is_none()
                            && let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            header_end = Some(pos + 4);
                            let hdr = String::from_utf8_lossy(&req[..pos]);
                            for line in hdr.lines() {
                                if let Some((k, v)) = line.split_once(':')
                                    && k.eq_ignore_ascii_case("content-length")
                                {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                        if let Some(end) = header_end
                            && req.len() >= end + content_len
                        {
                            break;
                        }
                    }
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                        )
                        .await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (addr, task)
    }

    #[tokio::test]
    async fn kuipa_enrollment_bootstrap_admission() {
        use http::{Method, StatusCode};
        use pqpn_proto::{JoinAuthType, encode_test_join_request};
        use std::collections::HashMap;

        let suite = CipherSuite::default();
        let gw_id = IdentityKeyPair::generate(suite.sig()).expect("gw id");
        let gw_kem = KemKeyPair::generate(suite.kem()).expect("gw kem");
        let unenrolled_id = IdentityKeyPair::generate(suite.sig()).expect("ephemeral client");

        let (kuipad_addr, kuipad_task) = spawn_mock_kuipad().await;
        let mut servers = HashMap::new();
        servers.insert("ipa1.test".to_owned(), format!("http://{kuipad_addr}"));
        let gw = Arc::new(
            Gateway::try_with_config(
                gw_id,
                gw_kem,
                PeerAllowlist::AllowSet(HashSet::new()),
                GatewayConfig {
                    kuipa_relay: Some(KuipaRelayConfig {
                        servers,
                        allow_enrollment_realms: vec!["IPA.TEST".to_owned()],
                        allow_enrollment_suffixes: vec![".ipa.test".to_owned()],
                        ..KuipaRelayConfig::default()
                    }),
                    access: only("host/client3.ipa.test@IPA.TEST"),
                    ..GatewayConfig::default()
                },
            )
            .expect("gw"),
        );
        let gw_peer_id = gw.peer_id();

        let (c, s) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn({
            let gw = Arc::clone(&gw);
            async move { gw.serve_h2_io(s).await }
        });
        let conn = H2Connection::connect_over_io(c, "gw.test")
            .await
            .expect("h2");

        // 1. Before enrollment: rejected.
        assert!(
            conn.open_tunnel()
                .await
                .expect("open")
                .handshake(suite, &unenrolled_id, gw_peer_id)
                .await
                .is_err()
        );

        // 2. Advertisement with query string works through `_default` alias.
        let (st, _, _) = conn
            .relay_kuipa(Method::GET, "_default", "adv?anchor=abc123", Vec::new())
            .await
            .expect("adv");
        assert_eq!(st, StatusCode::OK);

        // 3. Wrong FQDN suffix does not admit.
        let bad_fqdn = encode_test_join_request("IPA.TEST", "rogue.other.test", JoinAuthType::Otp);
        let (st, _, _) = conn
            .relay_kuipa(Method::POST, "_default", "join/k1", bad_fqdn)
            .await
            .expect("join bad");
        assert_eq!(st, StatusCode::OK);
        assert!(
            conn.open_tunnel()
                .await
                .expect("open")
                .handshake(suite, &unenrolled_id, gw_peer_id)
                .await
                .is_err()
        );

        // 4. Matching realm + suffix + OTP admits on the same H2 connection!
        let good = encode_test_join_request("IPA.TEST", "client3.ipa.test", JoinAuthType::Otp);
        let (st, _, _) = conn
            .relay_kuipa(Method::POST, "_default", "join/k1", good)
            .await
            .expect("join good");
        assert_eq!(st, StatusCode::OK);
        let active = conn
            .open_tunnel()
            .await
            .expect("open")
            .handshake(suite, &unenrolled_id, gw_peer_id)
            .await
            .expect("admitted via kuipa enrollment");
        assert_in_group(&gw, unenrolled_id.peer_id()).await;
        assert_eq!(active.peer_id(), gw_peer_id);

        srv.abort();
        kuipad_task.abort();
    }

    #[tokio::test]
    async fn browser_invite_redeems_once_and_enables_proxy_authentication() {
        #[derive(Debug)]
        struct Authority(std::sync::Mutex<bool>);
        impl JoinAuthority for Authority {
            fn redeem(&self, _: &str, _: PeerId) -> std::result::Result<JoinOutcome, JoinRefusal> {
                Err(JoinRefusal::Rejected)
            }
            fn redeem_browser(
                &self,
                token: &str,
                _: [u8; 32],
            ) -> std::result::Result<(), JoinRefusal> {
                let mut used = self.0.lock().unwrap();
                if token != "browser-test" || *used {
                    return Err(JoinRefusal::Rejected);
                }
                *used = true;
                Ok(())
            }
        }
        let cfg = GatewayConfig {
            join: Some(Arc::new(Authority(std::sync::Mutex::new(false)))),
            browser_proxy: Some(BrowserProxyConfig::from_hashes(Vec::new())),
            ..GatewayConfig::default()
        };
        let gw = Arc::new(Gateway::with_config(
            IdentityKeyPair::generate(pqpn_crypto::SigAlg::MlDsa65).unwrap(),
            KemKeyPair::generate(pqpn_crypto::KemAlg::MlKem768).unwrap(),
            PeerAllowlist::AllowAny,
            cfg,
        ));
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(gw.serve_h2_io(server_io));
        let (mut client, conn) = h2::client::handshake(client_io).await.unwrap();
        let connection = tokio::spawn(conn);
        let token = "ab".repeat(32);
        for expected in [http::StatusCode::NO_CONTENT, http::StatusCode::FORBIDDEN] {
            let req = http::Request::builder()
                .method("POST")
                .uri(join::BROWSER_JOIN_PATH)
                .body(())
                .unwrap();
            let (response, mut body) = client.send_request(req, false).unwrap();
            body.send_data(bytes::Bytes::from(format!("browser-test\n{token}")), true)
                .unwrap();
            assert_eq!(response.await.unwrap().status(), expected);
        }
        let req = http::Request::builder()
            .method("GET")
            .uri(PROXY_STATUS_PATH)
            .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
            .body(())
            .unwrap();
        let (response, _) = client.send_request(req, true).unwrap();
        assert_eq!(response.await.unwrap().status(), http::StatusCode::OK);
        srv.abort();
        connection.abort();
    }

    #[tokio::test]
    async fn browser_proxy_disabled_rejects_connect_and_status() {
        let gw_id = IdentityKeyPair::generate(pqpn_crypto::SigAlg::MlDsa65).expect("id");
        let gw_kem = KemKeyPair::generate(pqpn_crypto::KemAlg::MlKem768).expect("kem");
        let gw = Arc::new(Gateway::new(gw_id, gw_kem, PeerAllowlist::AllowAny));

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(Arc::clone(&gw).serve_h2_io(server_io));
        let (mut send_req, conn) = h2::client::handshake(client_io).await.expect("h2");
        let h2_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let status_req = http::Request::builder()
            .method(http::Method::GET)
            .uri(PROXY_STATUS_PATH)
            .body(())
            .unwrap();
        let (resp, _) = send_req.send_request(status_req, true).unwrap();
        let resp = resp.await.unwrap();
        assert_eq!(resp.status(), http::StatusCode::NOT_FOUND);

        let connect_req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("127.0.0.1:443")
            .body(())
            .unwrap();
        let (resp, _) = send_req.send_request(connect_req, true).unwrap();
        let resp = resp.await.unwrap();
        assert_eq!(resp.status(), http::StatusCode::METHOD_NOT_ALLOWED);

        drop(send_req);
        srv.abort();
        h2_task.abort();
    }

    #[tokio::test]
    async fn browser_proxy_status_and_connect_enforce_auth_acl_and_relay() {
        let gw_id = IdentityKeyPair::generate(pqpn_crypto::SigAlg::MlDsa65).expect("id");
        let gw_peer_id = gw_id.peer_id();
        let gw_kem = KemKeyPair::generate(pqpn_crypto::KemAlg::MlKem768).expect("kem");

        let echo_listener = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
        let echo_addr = echo_listener.local_addr().expect("echo addr");
        let echo_task = tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.expect("accept echo");
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.expect("read echo");
            sock.write_all(&buf[..n]).await.expect("write echo");
        });

        // Allow only the echo port in loopback for the positive CONNECT test,
        // and verify another loopback port is blocked with 403.
        let mut acl = DestinationAcl::default_secure();
        acl.add_rule(pqpn_proto::AclRule {
            net: IpNet::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 32).unwrap(),
            port_range: Some((echo_addr.port(), echo_addr.port())),
            action: pqpn_proto::RouteAction::Allow,
        });
        let mut bp = BrowserProxyConfig::from_tokens(&["test-browser-token"]).expect("bp");
        bp.tls_cert_sha256 = Some([0xab; 32]);
        let cfg = GatewayConfig {
            acl,
            browser_proxy: Some(bp),
            ..GatewayConfig::default()
        };
        let gw = Arc::new(Gateway::with_config(
            gw_id,
            gw_kem,
            PeerAllowlist::AllowAny,
            cfg,
        ));

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(Arc::clone(&gw).serve_h2_io(server_io));
        let (mut send_req, conn) = h2::client::handshake(client_io).await.expect("h2");
        let h2_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        // 1. Unauthenticated status -> 401.
        let unauth_status = http::Request::builder()
            .method(http::Method::GET)
            .uri(PROXY_STATUS_PATH)
            .body(())
            .unwrap();
        let (resp, _) = send_req.send_request(unauth_status, true).unwrap();
        assert_eq!(resp.await.unwrap().status(), http::StatusCode::UNAUTHORIZED);

        // 2. Authenticated status -> 200 JSON with gateway_peer_id and cert hash.
        let auth_status = http::Request::builder()
            .method(http::Method::GET)
            .uri(PROXY_STATUS_PATH)
            .header(http::header::AUTHORIZATION, "Bearer test-browser-token")
            .body(())
            .unwrap();
        let (resp, _) = send_req.send_request(auth_status, true).unwrap();
        let resp = resp.await.unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);
        let mut body_stream = resp.into_body();
        let mut body = Vec::new();
        while let Some(chunk) = body_stream.data().await {
            body.extend_from_slice(&chunk.unwrap());
        }
        let body_str = String::from_utf8(body).unwrap();
        assert!(body_str.contains(&gw_peer_id.to_string()));
        assert!(body_str.contains(&"ab".repeat(32)));

        // 3. Unauthenticated CONNECT -> 407 Proxy-Authenticate: Basic.
        let unauth_connect = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(echo_addr.to_string())
            .body(())
            .unwrap();
        let (resp, _) = send_req.send_request(unauth_connect, true).unwrap();
        let resp = resp.await.unwrap();
        assert_eq!(
            resp.status(),
            http::StatusCode::PROXY_AUTHENTICATION_REQUIRED
        );
        assert!(
            resp.headers()
                .contains_key(http::header::PROXY_AUTHENTICATE)
        );

        // 4. Authenticated CONNECT with Bearer token -> 200 and bidirectional echo.
        let connect_req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(echo_addr.to_string())
            .header(
                http::header::PROXY_AUTHORIZATION,
                "Bearer test-browser-token",
            )
            .body(())
            .unwrap();
        let (resp, mut tx) = send_req.send_request(connect_req, false).unwrap();
        let resp = resp.await.unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);
        tx.send_data(bytes::Bytes::from_static(b"hello-pqpn-browser"), true)
            .unwrap();
        let mut rx = resp.into_body();
        let mut echoed = Vec::new();
        while let Some(chunk) = rx.data().await {
            echoed.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(echoed, b"hello-pqpn-browser");

        drop(send_req);
        srv.abort();
        h2_task.abort();
        echo_task.abort();
    }

    #[tokio::test]
    async fn a_browser_token_reaches_what_its_groups_may_reach() {
        let echo = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let target = echo.local_addr().expect("addr").to_string();
        let mut rules = only("nobody");
        let lab = rules.groups.get_mut("group").unwrap();
        lab.allow[0].net = "127.0.0.1/32".parse().unwrap();
        lab.allow[0].ports = vec![
            format!("tcp/{}", echo.local_addr().unwrap().port())
                .parse()
                .unwrap(),
        ];
        let digest = hash_browser_proxy_token("member").unwrap();
        let bp = BrowserProxyConfig::from_tokens(&["member", "stranger"])
            .expect("bp")
            .with_groups([(digest, vec!["group".to_owned()])].into());
        let suite = CipherSuite::default();
        let gw = Arc::new(Gateway::with_config(
            IdentityKeyPair::generate(suite.sig()).expect("id"),
            KemKeyPair::generate(suite.kem()).expect("kem"),
            PeerAllowlist::AllowAny,
            GatewayConfig {
                acl: DestinationAcl::allow_all(),
                browser_proxy: Some(bp),
                access: rules,
                ..GatewayConfig::default()
            },
        ));
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(Arc::clone(&gw).serve_h2_io(server_io));
        let (mut send_req, conn) = h2::client::handshake(client_io).await.expect("h2");
        let h2_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        for (token, expected) in [
            ("member", http::StatusCode::OK),
            ("stranger", http::StatusCode::FORBIDDEN),
        ] {
            let request = http::Request::builder()
                .method(http::Method::CONNECT)
                .uri(target.as_str())
                .header(http::header::PROXY_AUTHORIZATION, format!("Bearer {token}"))
                .body(())
                .unwrap();
            let (resp, _) = send_req.send_request(request, true).unwrap();
            assert_eq!(resp.await.unwrap().status(), expected, "{token}");
        }
        srv.abort();
        h2_task.abort();
    }

    #[tokio::test]
    async fn browser_proxy_connect_enforces_default_acl() {
        let gw_id = IdentityKeyPair::generate(pqpn_crypto::SigAlg::MlDsa65).expect("id");
        let gw_kem = KemKeyPair::generate(pqpn_crypto::KemAlg::MlKem768).expect("kem");
        let bp = BrowserProxyConfig::from_tokens(&["tok"]).expect("bp");
        let cfg = GatewayConfig {
            browser_proxy: Some(bp),
            ..GatewayConfig::default()
        };
        let gw = Arc::new(Gateway::with_config(
            gw_id,
            gw_kem,
            PeerAllowlist::AllowAny,
            cfg,
        ));

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(Arc::clone(&gw).serve_h2_io(server_io));
        let (mut send_req, conn) = h2::client::handshake(client_io).await.expect("h2");
        let h2_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let connect_req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("127.0.0.1:443")
            .header(http::header::PROXY_AUTHORIZATION, "Bearer tok")
            .body(())
            .unwrap();
        let (resp, _) = send_req.send_request(connect_req, true).unwrap();
        assert_eq!(resp.await.unwrap().status(), http::StatusCode::FORBIDDEN);

        drop(send_req);
        srv.abort();
        h2_task.abort();
    }

    #[tokio::test]
    async fn websocket_rfc8441_tunnel_completes_pqpn_handshake_and_keepalive() {
        let gw_id = IdentityKeyPair::generate(pqpn_crypto::SigAlg::MlDsa65).expect("id");
        let gw_peer_id = gw_id.peer_id();
        let gw_kem = KemKeyPair::generate(pqpn_crypto::KemAlg::MlKem768).expect("kem");
        let peer_key = IdentityKeyPair::generate(pqpn_crypto::SigAlg::MlDsa65).expect("cid");
        let gw = Arc::new(Gateway::new(gw_id, gw_kem, PeerAllowlist::AllowAny));

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(Arc::clone(&gw).serve_h2_io(server_io));
        let (mut send_req, conn) = h2::client::handshake(client_io).await.expect("h2");
        let h2_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(format!("https://localhost{WS_TUNNEL_PATH}"))
            .body(())
            .unwrap();
        req.extensions_mut()
            .insert(h2::ext::Protocol::from_static("websocket"));
        let (resp, mut tx) = send_req.send_request(req, false).unwrap();
        let resp = resp.await.unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);
        let mut rx = resp.into_body();

        let (init, client_hello) = pqpn_proto::Session::new_client()
            .start_handshake(CipherSuite::MlKem768MlDsa65Aes256Gcm, &peer_key, gw_peer_id)
            .expect("start_handshake");
        let mask = [0xaa, 0xbb, 0xcc, 0xdd];
        let hello_ws =
            crate::ws::encode_client_masked(0x2, &client_hello.to_bytes().unwrap(), mask);
        tx.send_data(bytes::Bytes::from(hello_ws), false).unwrap();

        let mut buf = bytes::BytesMut::new();
        let sh_bytes = loop {
            if buf.len() >= 2 {
                let len7 = buf[1] & 0x7f;
                let (hlen, plen) = if len7 <= 125 {
                    (2usize, usize::from(len7))
                } else {
                    (4usize, usize::from(u16::from_be_bytes([buf[2], buf[3]])))
                };
                if buf.len() >= hlen + plen {
                    let _ = buf.split_to(hlen);
                    break buf.split_to(plen).freeze();
                }
            }
            let chunk = rx.data().await.unwrap().unwrap();
            let _ = rx.flow_control().release_capacity(chunk.len());
            buf.extend_from_slice(&chunk);
        };
        let sh = pqpn_proto::ServerHello::from_bytes(&sh_bytes).expect("sh");
        let (session, finish) = init.handle_server_hello(&peer_key, &sh).expect("finish");
        let finish_ws = crate::ws::encode_client_masked(0x2, &finish.to_bytes().unwrap(), mask);
        tx.send_data(bytes::Bytes::from(finish_ws), false).unwrap();

        let keepalive = session
            .seal_frame_wire(&PlainFrame {
                kind: FrameKind::Keepalive,
                stream_id: 0,
                payload: Vec::new(),
            })
            .unwrap();
        let ka_ws = crate::ws::encode_client_masked(0x2, &keepalive, mask);
        tx.send_data(bytes::Bytes::from(ka_ws), true).unwrap();

        drop(send_req);
        srv.abort();
        h2_task.abort();
    }

    async fn mgmt_rpc_call(
        mux: &TunnelMux,
        req_line: &str,
    ) -> std::result::Result<String, &'static str> {
        let (stream_id, mut rx) = mux.open_tcp_stream(MGMT_TARGET).await.expect("open mgmt");
        mux.send_tcp_data(stream_id, req_line.as_bytes().to_vec())
            .await
            .expect("send mgmt req");
        // A reply may span several frames; it ends at the newline.
        let reply = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let mut buf = Vec::new();
            while let Some(chunk) = rx.recv().await {
                buf.extend_from_slice(&chunk);
                if buf.ends_with(b"\n") {
                    break;
                }
            }
            buf
        })
        .await
        .expect("mgmt reply timeout");
        mux.close_tcp_stream(stream_id).await;
        if reply.is_empty() {
            Err("closed")
        } else {
            Ok(String::from_utf8(reply).expect("utf8"))
        }
    }

    const SUITE: CipherSuite = CipherSuite::MlKem768MlDsa65Aes256Gcm;

    /// A gateway whose allow-list is `allowed`, plus its peer id.
    fn mgmt_gateway(
        allowed: &[PeerId],
        mgmt: MgmtConfig,
        browser_proxy: Option<BrowserProxyConfig>,
    ) -> (
        Arc<Gateway>,
        PeerId,
        Arc<std::sync::RwLock<HashSet<PeerId>>>,
    ) {
        let gw_id = IdentityKeyPair::generate(SUITE.sig()).expect("gw id");
        let gw_kem = KemKeyPair::generate(SUITE.kem()).expect("gw kem");
        let gw_peer = gw_id.peer_id();
        let allow = Arc::new(std::sync::RwLock::new(
            allowed.iter().copied().collect::<HashSet<_>>(),
        ));
        let gateway = Gateway::try_with_config(
            gw_id,
            gw_kem,
            PeerAllowlist::Dynamic(Arc::clone(&allow)),
            GatewayConfig {
                browser_proxy,
                mgmt,
                ..GatewayConfig::default()
            },
        )
        .expect("gateway");
        (Arc::new(gateway), gw_peer, allow)
    }

    async fn connect_mux(
        gw: &Arc<Gateway>,
        gw_peer: PeerId,
        id: &IdentityKeyPair,
    ) -> (TunnelMux, tokio::task::JoinHandle<Result<()>>) {
        let (c_stream, s_stream) = tokio::io::duplex(65_536);
        let srv = tokio::spawn(Arc::clone(gw).serve_h2_io(s_stream));
        let mux = Tunnel::new()
            .connect_over_io(c_stream, "gw.test")
            .await
            .expect("h2")
            .handshake(SUITE, id, gw_peer)
            .await
            .expect("hs")
            .into_multiplexed();
        (mux, srv)
    }

    #[tokio::test]
    async fn published_shares_are_discoverable_only_by_their_audience() {
        let owner = IdentityKeyPair::generate(SUITE.sig()).expect("owner");
        let friend = IdentityKeyPair::generate(SUITE.sig()).expect("friend");
        let other = IdentityKeyPair::generate(SUITE.sig()).expect("other");
        let (owner_peer, friend_peer) = (owner.peer_id(), friend.peer_id());
        let mgmt = MgmtConfig {
            observer_peers: [owner_peer].into(),
            ..MgmtConfig::default()
        };
        let (gateway, gw_peer, _) =
            mgmt_gateway(&[owner_peer, friend_peer, other.peer_id()], mgmt, None);
        let (owner_mux, _o) = connect_mux(&gateway, gw_peer, &owner).await;
        let (friend_mux, _f) = connect_mux(&gateway, gw_peer, &friend).await;
        let (other_mux, _x) = connect_mux(&gateway, gw_peer, &other).await;

        // The owner (an observer, so it can see every device) shares with `friend`.
        let dir = mgmt_rpc_call(&owner_mux, "{\"id\":9,\"method\":\"directory.list\"}\n")
            .await
            .expect("directory");
        let from_owner = &dir[dir.find(&owner_peer.to_string()).expect("owner listed")..];
        let marker = "\"assigned_ipv4\":\"";
        let start = from_owner.find(marker).expect("owner address") + marker.len();
        let owner_ip = &from_owner[start..start + from_owner[start..].find('"').unwrap()];
        let spoof = mgmt_rpc_call(
            &owner_mux,
            &format!(
                "{{\"id\":8,\"method\":\"shares.publish\",\"params\":{{\"name\":\"demo\",\"address\":\"10.200.0.9\",\"port\":\"8080\",\"to\":\"{friend_peer}\",\"expires_secs\":\"600\"}}}}\n"
            ),
        )
        .await
        .expect("spoof");
        assert!(spoof.contains("not a VPN address"), "{spoof}");
        let publish = mgmt_rpc_call(
            &owner_mux,
            &format!(
                "{{\"id\":1,\"method\":\"shares.publish\",\"params\":{{\"name\":\"demo\",\"address\":\"{owner_ip}\",\"port\":\"8080\",\"to\":\"{friend_peer}\",\"expires_secs\":\"600\"}}}}\n"
            ),
        )
        .await
        .expect("publish");
        assert!(publish.contains("\"published\":true"), "{publish}");
        let list = r#"{"id":2,"method":"shares.list"}"#.to_owned() + "\n";
        let seen = mgmt_rpc_call(&friend_mux, &list)
            .await
            .expect("friend list");
        assert!(
            seen.contains("\"name\":\"demo\"")
                && seen.contains(&owner_peer.to_string())
                && seen.contains("\"port\":8080")
                && seen.contains(&format!("\"address\":\"{owner_ip}\"")),
            "{seen}"
        );
        let unseen = mgmt_rpc_call(&other_mux, &list).await.expect("other list");
        assert!(unseen.contains("\"result\":[]"), "{unseen}");
        // An ordinary device cannot name devices it may not see as the audience.
        let bad = mgmt_rpc_call(
            &other_mux,
            &format!(
                "{{\"id\":3,\"method\":\"shares.publish\",\"params\":{{\"name\":\"x\",\"address\":\"10.42.0.1\",\"port\":\"1\",\"to\":\"{friend_peer}\",\"expires_secs\":\"60\"}}}}\n"
            ),
        )
        .await
        .expect("bad publish");
        assert!(
            bad.contains("\"ok\":false") && bad.contains("no device"),
            "{bad}"
        );
        // Only the owner withdraws.
        let withdraw =
            r#"{"id":4,"method":"shares.withdraw","params":{"name":"demo"}}"#.to_owned() + "\n";
        let not_mine = mgmt_rpc_call(&friend_mux, &withdraw)
            .await
            .expect("withdraw");
        assert!(not_mine.contains("\"withdrawn\":false"), "{not_mine}");
        let mine = mgmt_rpc_call(&owner_mux, &withdraw)
            .await
            .expect("withdraw");
        assert!(mine.contains("\"withdrawn\":true"), "{mine}");
        let gone = mgmt_rpc_call(&friend_mux, &list).await.expect("list");
        assert!(gone.contains("\"result\":[]"), "{gone}");
    }

    /// Wait for a pushed share list for which `want` holds.
    async fn pushed_shares(mux: &TunnelMux, want: impl Fn(&str) -> bool) -> String {
        let shares = mux.shares();
        for _ in 0..200 {
            if let Some((json, _)) = shares.latest()
                && want(&json)
            {
                return json;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("no such list; last: {:?}", shares.latest());
    }

    #[tokio::test]
    async fn share_changes_follow_the_next_frame_to_the_audience() {
        let owner = IdentityKeyPair::generate(SUITE.sig()).expect("owner");
        let friend = IdentityKeyPair::generate(SUITE.sig()).expect("friend");
        let other = IdentityKeyPair::generate(SUITE.sig()).expect("other");
        let (owner_peer, friend_peer) = (owner.peer_id(), friend.peer_id());
        let mgmt = MgmtConfig {
            admin_peers: [owner_peer].into(),
            ..MgmtConfig::default()
        };
        let (gateway, gw_peer, _) =
            mgmt_gateway(&[owner_peer, friend_peer, other.peer_id()], mgmt, None);
        let (mut owner_mux, owner_srv) = connect_mux(&gateway, gw_peer, &owner).await;
        let (friend_mux, _f) = connect_mux(&gateway, gw_peer, &friend).await;
        let (other_mux, _x) = connect_mux(&gateway, gw_peer, &other).await;
        // The first list needs no traffic.
        pushed_shares(&friend_mux, |l| l == "[]").await;
        pushed_shares(&other_mux, |l| l == "[]").await;

        let ip = owner_mux.wait_route_config().await.expect("route");
        let ip = ip.assigned_ipv4.expect("address");
        let publish = mgmt_rpc_call(
            &owner_mux,
            &format!(
                "{{\"id\":1,\"method\":\"shares.publish\",\"params\":{{\"name\":\"demo\",\"address\":\"{ip}\",\"port\":\"8080\",\"to\":\"{friend_peer}\",\"expires_secs\":\"600\"}}}}\n"
            ),
        )
        .await
        .expect("publish");
        assert!(publish.contains("\"published\":true"), "{publish}");

        // Nothing is sent to an idle peer; the list follows the next frame to it.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let idle = friend_mux.shares().latest().expect("first list").0;
        assert_eq!(idle, "[]");
        let ask = "{\"id\":2,\"method\":\"whoami\"}\n";
        mgmt_rpc_call(&friend_mux, ask).await.expect("traffic");
        let list = pushed_shares(&friend_mux, |l| l.contains("demo")).await;
        assert!(list.contains(&format!("\"address\":\"{ip}\"")), "{list}");

        // Others learn nothing.
        mgmt_rpc_call(&other_mux, ask).await.expect("traffic");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(other_mux.shares().latest().expect("list").0, "[]");

        // The share goes away with its owner's session.
        let kick = format!(
            "{{\"id\":3,\"method\":\"sessions.kick\",\"params\":{{\"peer_id\":\"{owner_peer}\"}}}}\n"
        );
        let _ = mgmt_rpc_call(&owner_mux, &kick).await;
        tokio::time::timeout(std::time::Duration::from_secs(5), owner_srv)
            .await
            .expect("owner session ends")
            .expect("join")
            .ok();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        mgmt_rpc_call(&friend_mux, ask).await.expect("traffic");
        pushed_shares(&friend_mux, |l| l == "[]").await;
    }

    #[tokio::test]
    async fn revocation_beats_the_allowlist_and_outlives_a_restart() {
        let file = std::env::temp_dir().join(format!("pqpn-revoked-{}", std::process::id()));
        let _ = std::fs::remove_file(&file);
        let admin_id = IdentityKeyPair::generate(SUITE.sig()).expect("admin id");
        let lost_id = IdentityKeyPair::generate(SUITE.sig()).expect("lost id");
        let (admin_peer, lost_peer) = (admin_id.peer_id(), lost_id.peer_id());
        let start = |revoked_file| {
            let gw_id = IdentityKeyPair::generate(SUITE.sig()).expect("gw id");
            let gw_peer = gw_id.peer_id();
            let allow = Arc::new(std::sync::RwLock::new(HashSet::from([
                admin_peer, lost_peer,
            ])));
            let config = GatewayConfig {
                mgmt: MgmtConfig {
                    admin_peers: [admin_peer].into(),
                    ..MgmtConfig::default()
                },
                revoked_file,
                ..GatewayConfig::default()
            };
            let kem = KemKeyPair::generate(SUITE.kem()).expect("gw kem");
            Gateway::try_with_config(gw_id, kem, PeerAllowlist::Dynamic(allow), config)
                .map(|g| (Arc::new(g), gw_peer))
        };
        let connects = |gateway: Arc<Gateway>, gw_peer| {
            let lost_id = &lost_id;
            async move {
                let (c_stream, s_stream) = tokio::io::duplex(65_536);
                let srv = tokio::spawn(gateway.serve_h2_io(s_stream));
                let res = Tunnel::new()
                    .connect_over_io(c_stream, "gw.test")
                    .await
                    .expect("h2")
                    .handshake(SUITE, lost_id, gw_peer)
                    .await;
                srv.abort();
                res.is_ok()
            }
        };
        let call = |method: &str, peer: PeerId| {
            format!("{{\"id\":5,\"method\":\"{method}\",\"params\":{{\"peer_id\":\"{peer}\"}}}}\n")
        };

        // Without a file a restart would undo it, so it is refused.
        let (gateway, gw_peer) = start(None).expect("gateway");
        let (mux, srv) = connect_mux(&gateway, gw_peer, &admin_id).await;
        let res = mgmt_rpc_call(&mux, &call("peers.revoke", lost_peer)).await;
        assert!(res.expect("rpc").contains("revoked_file"));
        assert!(connects(Arc::clone(&gateway), gw_peer).await);
        srv.abort();

        let (gateway, gw_peer) = start(Some(file.clone())).expect("gateway");
        let (mux, srv) = connect_mux(&gateway, gw_peer, &admin_id).await;
        let (lost_mux, lost_srv) = connect_mux(&gateway, gw_peer, &lost_id).await;
        let own = mgmt_rpc_call(&mux, &call("peers.revoke", admin_peer)).await;
        assert!(own.expect("rpc").contains("\"ok\":false"));
        let res = mgmt_rpc_call(&mux, &call("peers.revoke", lost_peer))
            .await
            .expect("rpc");
        assert!(
            res.contains("\"revoked\":true")
                && res.contains("\"sessions_closed\":1")
                && res.contains("\"state\":\"revoked\"")
                && res.contains("\"may_reconnect\":false"),
            "{res}"
        );
        for method in ["peers.add", "peers.resume", "peers.suspend"] {
            let res = mgmt_rpc_call(&mux, &call(method, lost_peer)).await;
            assert!(res.expect("rpc").contains("was revoked"), "{method}");
        }
        // As when `authorized_peers` still lists it.
        gateway.reload_peers([admin_peer, lost_peer].into(), HashMap::new());
        assert!(!connects(Arc::clone(&gateway), gw_peer).await);
        let listed = mgmt_rpc_call(&mux, "{\"id\":6,\"method\":\"peers.list\"}\n").await;
        assert!(
            listed
                .expect("rpc")
                .contains(&format!("\"revoked_peers\":[{{\"peer_id\":\"{lost_peer}\""))
        );
        drop(lost_mux);
        lost_srv.abort();
        srv.abort();

        let (gateway, gw_peer) = start(Some(file.clone())).expect("gateway");
        assert!(!connects(gateway, gw_peer).await, "still revoked");
        std::fs::write(&file, "garbage\n").expect("write");
        assert!(start(Some(file.clone())).is_err(), "must not start open");
        std::fs::remove_file(&file).expect("remove");
    }

    #[tokio::test]
    async fn suspension_refuses_the_handshake_and_is_logged() {
        let admin_id = IdentityKeyPair::generate(SUITE.sig()).expect("admin id");
        let extra_id = IdentityKeyPair::generate(SUITE.sig()).expect("extra id");
        let (admin_peer, extra_peer) = (admin_id.peer_id(), extra_id.peer_id());
        let mgmt = MgmtConfig {
            admin_peers: [admin_peer].into(),
            ..MgmtConfig::default()
        };
        let (gateway, gw_peer, _) = mgmt_gateway(&[admin_peer, extra_peer], mgmt, None);
        let (admin_mux, admin_srv) = connect_mux(&gateway, gw_peer, &admin_id).await;

        // Suspension refuses the device at the handshake until it is resumed.
        let try_connect = || async {
            let (c_stream, s_stream) = tokio::io::duplex(65_536);
            let srv = tokio::spawn(Arc::clone(&gateway).serve_h2_io(s_stream));
            let res = Tunnel::new()
                .connect_over_io(c_stream, "gw.test")
                .await
                .expect("h2")
                .handshake(SUITE, &extra_id, gw_peer)
                .await;
            srv.abort();
            res.is_ok()
        };
        assert!(try_connect().await, "listed device connects");
        let susp = mgmt_rpc_call(
            &admin_mux,
            &format!("{{\"id\":5,\"method\":\"peers.suspend\",\"params\":{{\"peer_id\":\"{extra_peer}\"}}}}\n"),
        )
        .await
        .expect("peers.suspend");
        assert!(
            susp.contains("\"suspended\":true")
                && susp.contains("\"state\":\"suspended\"")
                && susp.contains("\"may_reconnect\":false")
                && susp.contains("\"persistent\":false"),
            "{susp}"
        );
        assert!(!try_connect().await, "suspended device must be refused");
        let listed = mgmt_rpc_call(&admin_mux, "{\"id\":6,\"method\":\"peers.list\"}\n")
            .await
            .expect("peers.list");
        assert!(listed.contains("\"suspended_peers\":[\""), "{listed}");
        let own = mgmt_rpc_call(
            &admin_mux,
            &format!("{{\"id\":7,\"method\":\"peers.suspend\",\"params\":{{\"peer_id\":\"{admin_peer}\"}}}}\n"),
        )
        .await
        .expect("self suspend");
        assert!(own.contains("\"ok\":false"), "{own}");
        let resumed = mgmt_rpc_call(
            &admin_mux,
            &format!("{{\"id\":8,\"method\":\"peers.resume\",\"params\":{{\"peer_id\":\"{extra_peer}\"}}}}\n"),
        )
        .await
        .expect("peers.resume");
        assert!(resumed.contains("\"resumed\":true"), "{resumed}");
        assert!(try_connect().await, "resumed device connects again");

        // The administrative actions above are in the event log, newest first.
        let events = mgmt_rpc_call(
            &admin_mux,
            "{\"id\":9,\"method\":\"events.list\",\"params\":{\"limit\":\"5\"}}\n",
        )
        .await
        .expect("events.list");
        let resume_at = events.find("peers.resume").expect(&events);
        let suspend_at = events.find("\"action\":\"peers.suspend\"").expect(&events);
        assert!(resume_at < suspend_at, "{events}");
        assert!(
            events.contains("\"ok\":false"),
            "failed self-suspend: {events}"
        );
        for method in ["routes.list", "usage.list"] {
            let r = mgmt_rpc_call(
                &admin_mux,
                &format!("{{\"id\":10,\"method\":\"{method}\"}}\n"),
            )
            .await
            .expect(method);
            assert!(r.contains("\"ok\":true"), "{method}: {r}");
        }

        let metrics = gateway.metrics_text().await;
        assert!(metrics.contains("pqpn_handshakes_ok_total "), "{metrics}");
        assert!(metrics.contains("pqpn_device_online{peer=\""), "{metrics}");

        admin_srv.abort();
    }

    #[tokio::test]
    async fn perf_payload_is_open_to_any_device_within_its_cap() {
        let plain_id = IdentityKeyPair::generate(SUITE.sig()).expect("plain id");
        let (gateway, gw_peer, _) =
            mgmt_gateway(&[plain_id.peer_id()], MgmtConfig::default(), None);
        let (plain_mux, plain_srv) = connect_mux(&gateway, gw_peer, &plain_id).await;
        // Any authenticated device may run the throughput probe, within its cap.
        let perf = mgmt_rpc_call(
            &plain_mux,
            "{\"id\":20,\"method\":\"perf.payload\",\"params\":{\"bytes\":\"1000\"}}\n",
        )
        .await
        .expect("perf.payload");
        assert!(perf.contains("\"bytes\":1000"), "{perf}");
        assert!(perf.len() > 1000, "payload present");
        let big = mgmt_rpc_call(
            &plain_mux,
            "{\"id\":22,\"method\":\"perf.payload\",\"params\":{\"bytes\":\"300000\"}}\n",
        )
        .await
        .expect("multi-frame reply");
        assert!(
            big.len() > 300_000 && big.contains("\"bytes\":300000"),
            "multi-frame reply arrives whole"
        );
        let too_big = mgmt_rpc_call(
            &plain_mux,
            "{\"id\":21,\"method\":\"perf.payload\",\"params\":{\"bytes\":\"99999999\"}}\n",
        )
        .await
        .expect("perf.payload cap");
        assert!(too_big.contains("\"ok\":false"), "{too_big}");
        plain_srv.abort();
    }

    #[tokio::test]
    async fn mgmt_protocol_enforces_observer_and_admin_gates() {
        let admin_id = IdentityKeyPair::generate(SUITE.sig()).expect("admin id");
        let observer_id = IdentityKeyPair::generate(SUITE.sig()).expect("observer id");
        let plain_id = IdentityKeyPair::generate(SUITE.sig()).expect("plain id");
        let extra_id = IdentityKeyPair::generate(SUITE.sig()).expect("extra id");
        let (admin_peer, observer_peer) = (admin_id.peer_id(), observer_id.peer_id());
        let (plain_peer, extra_peer) = (plain_id.peer_id(), extra_id.peer_id());
        let mgmt = MgmtConfig {
            admin_peers: [admin_peer].into(),
            observer_peers: [observer_peer].into(),
            ..MgmtConfig::default()
        };
        let (gateway, gw_peer, dyn_peers) = mgmt_gateway(
            &[admin_peer, observer_peer, plain_peer],
            mgmt,
            Some(BrowserProxyConfig::from_hashes(Vec::new())),
        );
        let (plain_mux, plain_srv) = connect_mux(&gateway, gw_peer, &plain_id).await;
        let (obs_mux, obs_srv) = connect_mux(&gateway, gw_peer, &observer_id).await;
        let (admin_mux, admin_srv) = connect_mux(&gateway, gw_peer, &admin_id).await;

        // 1. An ordinary peer may only call whoami / directory.list and sees
        //    only its own device.
        let plain_info = mgmt_rpc_call(&plain_mux, "{\"id\":1,\"method\":\"gateway.info\"}\n")
            .await
            .expect("plain info");
        assert!(
            plain_info.contains("\"ok\":false") && plain_info.contains("forbidden"),
            "{plain_info}"
        );
        let plain_dir = mgmt_rpc_call(&plain_mux, "{\"id\":2,\"method\":\"directory.list\"}\n")
            .await
            .expect("plain directory");
        assert!(
            plain_dir.contains(&plain_peer.to_string())
                && !plain_dir.contains(&observer_peer.to_string())
                && plain_dir.contains("\"online\":true"),
            "{plain_dir}"
        );
        let obs_dir = mgmt_rpc_call(&obs_mux, "{\"id\":3,\"method\":\"directory.list\"}\n")
            .await
            .expect("observer directory");
        assert!(obs_dir.contains(&plain_peer.to_string()), "{obs_dir}");

        // 2. Observer can read gateway.info / sessions.list / peers.list / router.status / browser_tokens.list
        //    but is forbidden from mutations.
        let obs_info = mgmt_rpc_call(&obs_mux, "{\"id\":1,\"method\":\"gateway.info\"}\n")
            .await
            .expect("obs info");
        assert!(obs_info.contains("\"ok\":true"), "{obs_info}");
        assert!(obs_info.contains("\"role\":\"observer\""), "{obs_info}");

        let obs_kick = mgmt_rpc_call(
            &obs_mux,
            &format!("{{\"id\":2,\"method\":\"sessions.kick\",\"params\":{{\"peer_id\":\"{plain_peer}\"}}}}\n"),
        )
        .await
        .expect("obs kick");
        assert!(
            obs_kick.contains("\"ok\":false") && obs_kick.contains("forbidden"),
            "{obs_kick}"
        );

        // 3. Admin can inspect, mint/revoke browser tokens, add/remove peers, and kick sessions.
        let admin_info = mgmt_rpc_call(&admin_mux, "{\"id\":1,\"method\":\"gateway.info\"}\n")
            .await
            .expect("admin info");
        assert!(admin_info.contains("\"role\":\"admin\""), "{admin_info}");

        let tok_res = mgmt_rpc_call(
            &admin_mux,
            "{\"id\":2,\"method\":\"browser_tokens.create\"}\n",
        )
        .await
        .expect("create token");
        assert!(
            tok_res.contains("\"ok\":true") && tok_res.contains("\"digest\":\""),
            "{tok_res}"
        );

        let add_res = mgmt_rpc_call(
            &admin_mux,
            &format!("{{\"id\":3,\"method\":\"peers.add\",\"params\":{{\"peer_id\":\"{extra_peer}\"}}}}\n"),
        )
        .await
        .expect("peers.add");
        assert!(add_res.contains("\"added\":true"), "{add_res}");
        assert!(dyn_peers.read().unwrap().contains(&extra_peer));

        let kick_res = mgmt_rpc_call(
            &admin_mux,
            &format!("{{\"id\":4,\"method\":\"sessions.kick\",\"params\":{{\"peer_id\":\"{plain_peer}\"}}}}\n"),
        )
        .await
        .expect("sessions.kick");
        assert!(kick_res.contains("\"kicked\":1"), "{kick_res}");
        assert!(
            kick_res.contains("\"state\":\"allowlist\"")
                && kick_res.contains("\"may_reconnect\":true"),
            "a kick leaves admission untouched: {kick_res}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            plain_mux.send_ip_packet(vec![0x45]).await.is_err(),
            "kicked session must close"
        );

        plain_srv.abort();
        obs_srv.abort();
        admin_srv.abort();
    }

    fn json_extract_str<'a>(json: &'a str, key: &str) -> Option<&'a str> {
        let needle = format!("\"{key}\":\"");
        let rest = json.split_once(&needle)?.1;
        let end = rest.find('"')?;
        Some(&rest[..end])
    }

    const SCREENSHARE_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

    /// A gateway with a screenshare host, a viewer of the same owner, and an admin.
    struct ScreenshareRig {
        host: TunnelMux,
        viewer: TunnelMux,
        admin: TunnelMux,
        /// Connections, and the host's control stream handler.
        tasks: tokio::task::JoinSet<()>,
    }

    async fn screenshare_rig() -> ScreenshareRig {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let gw_id = IdentityKeyPair::generate(suite.sig()).expect("gw id");
        let gw_kem = KemKeyPair::generate(suite.kem()).expect("gw kem");
        let gw_peer = gw_id.peer_id();

        let host_id = IdentityKeyPair::generate(suite.sig()).expect("host id");
        let host_peer = host_id.peer_id();
        let viewer_id = IdentityKeyPair::generate(suite.sig()).expect("viewer id");
        let viewer_peer = viewer_id.peer_id();
        let admin_id = IdentityKeyPair::generate(suite.sig()).expect("admin id");
        let admin_peer = admin_id.peer_id();

        let mut ss_cfg = ScreenshareConfig {
            enabled: true,
            ..ScreenshareConfig::default()
        };
        ss_cfg.host_peers.insert(host_peer);
        let mut mgmt_cfg = MgmtConfig::default();
        mgmt_cfg.admin_peers.insert(admin_peer);

        let gateway = Arc::new(Gateway::with_config(
            gw_id,
            gw_kem,
            PeerAllowlist::AllowAny,
            GatewayConfig {
                mgmt: mgmt_cfg,
                screenshare: ss_cfg,
                ..GatewayConfig::default()
            },
        ));
        gateway.reload_peer_labels(HashMap::from([
            (host_peer, "gw-sandbox".to_owned()),
            (viewer_peer, "laptop".to_owned()),
        ]));
        gateway.reload_peer_owners(HashMap::from([
            (host_peer, "alice@IPA.TEST".to_owned()),
            (viewer_peer, "alice@IPA.TEST".to_owned()),
        ]));

        let mut tasks = tokio::task::JoinSet::new();
        let mut muxes = Vec::new();
        for id in [&host_id, &viewer_id, &admin_id] {
            let (c, s) = tokio::io::duplex(131_072);
            let served = Arc::clone(&gateway).serve_h2_io(s);
            tasks.spawn(async move {
                let _ = served.await;
            });
            let mut mux = Tunnel::new()
                .connect_over_io(c, "gw.test")
                .await
                .expect("h2")
                .handshake(suite, id, gw_peer)
                .await
                .expect("hs")
                .into_multiplexed();
            mux.wait_route_config().await.expect("route");
            muxes.push(mux);
        }
        let [host, viewer, admin] = muxes.try_into().expect("three peers");
        ScreenshareRig {
            host,
            viewer,
            admin,
            tasks,
        }
    }

    /// Opens the host's control stream and registers a persistent RDP profile.
    async fn register_screenshare_host(
        host: &TunnelMux,
    ) -> (u32, tokio::sync::mpsc::Receiver<Vec<u8>>) {
        let (ctrl_sid, mut ctrl_rx) = host
            .open_tcp_stream_checked(SCREENSHARE_HOST_TARGET, SCREENSHARE_WAIT)
            .await
            .expect("host opens control stream");
        let reg_req = r#"{"id":1,"method":"host.register","params":{"os":"linux","arch":"x86_64","max_sessions":4,"backends":["rdp"],"profiles":[{"name":"desktop","mode":"container","backend":"rdp","persistent":true}]}}"#;
        host.send_tcp_data(ctrl_sid, format!("{reg_req}\n").into_bytes())
            .await
            .expect("send register");
        let reg_reply = String::from_utf8(
            tokio::time::timeout(SCREENSHARE_WAIT, ctrl_rx.recv())
                .await
                .expect("reg reply timeout")
                .expect("reg reply"),
        )
        .expect("utf8");
        assert!(reg_reply.contains("\"ok\":true"), "{reg_reply}");
        (ctrl_sid, ctrl_rx)
    }

    /// Answers `session.create` and `session.attach` on the host's control stream,
    /// and echoes what arrives on its half of each splice.
    async fn echo_screenshare_sessions(
        host: TunnelMux,
        ctrl_sid: u32,
        mut ctrl_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    ) {
        let mut buf = Vec::new();
        let mut echoes = tokio::task::JoinSet::new();
        while let Some(chunk) = ctrl_rx.recv().await {
            buf.extend_from_slice(&chunk);
            while let Some(nl) = buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = buf.drain(..=nl).collect();
                let text = std::str::from_utf8(&line).expect("utf8");
                if !text.contains("\"session.create\"") && !text.contains("\"session.attach\"") {
                    continue;
                }
                let sid = json_extract_str(text, "session_id").expect("sid");
                let tok = json_extract_str(text, "splice_token").expect("tok");
                let ready = format!(
                    "{{\"method\":\"session.ready\",\"params\":{{\"session_id\":\"{sid}\",\"backend\":\"rdp\",\"persistent\":true}}}}\n"
                );
                host.send_tcp_data(ctrl_sid, ready.into_bytes())
                    .await
                    .expect("send ready");
                let target = format!("{SCREENSHARE_SPLICE_PREFIX}{tok}");
                let (sp_sid, mut sp_rx) = host
                    .open_tcp_stream_checked(&target, SCREENSHARE_WAIT)
                    .await
                    .expect("host splice open");
                let host = host.clone();
                echoes.spawn(async move {
                    while let Some(data) = sp_rx.recv().await {
                        if host.send_tcp_data(sp_sid, data).await.is_err() {
                            break;
                        }
                    }
                });
            }
        }
    }

    /// Opens the viewer's half of the splice named in a management reply, and checks
    /// that the host echoes data on it.
    async fn open_echoing_splice(
        viewer: &TunnelMux,
        reply: &str,
    ) -> tokio::sync::mpsc::Receiver<Vec<u8>> {
        let target = json_extract_str(reply, "connect_target").expect("connect_target");
        let (sid, mut rx) = viewer
            .open_tcp_stream_checked(target, SCREENSHARE_WAIT)
            .await
            .expect("viewer splice open");
        viewer
            .send_tcp_data(sid, b"rdp-e2e-payload".to_vec())
            .await
            .expect("viewer send");
        let echoed = tokio::time::timeout(SCREENSHARE_WAIT, rx.recv())
            .await
            .expect("echo timeout")
            .expect("echo data");
        assert_eq!(echoed, b"rdp-e2e-payload");
        rx
    }

    #[tokio::test]
    async fn only_screenshare_hosts_can_register_and_viewers_see_them() {
        let rig = screenshare_rig().await;
        assert!(
            rig.viewer
                .open_tcp_stream_checked(SCREENSHARE_HOST_TARGET, SCREENSHARE_WAIT)
                .await
                .is_err(),
            "non-host peer must be denied @pqpn-screenshare-host"
        );

        let _ctrl = register_screenshare_host(&rig.host).await;
        let list = mgmt_rpc_call(&rig.viewer, "{\"id\":1,\"method\":\"screenshare.list\"}\n")
            .await
            .expect("screenshare.list");
        assert!(
            list.contains("\"enabled\":true") && list.contains("\"name\":\"gw-sandbox\""),
            "{list}"
        );
    }

    #[tokio::test]
    async fn screenshare_broker_splices_enforces_single_viewer_and_kicks_live_stream() {
        let wait = SCREENSHARE_WAIT;
        let mut rig = screenshare_rig().await;
        let (ctrl_sid, ctrl_rx) = register_screenshare_host(&rig.host).await;
        rig.tasks.spawn(echo_screenshare_sessions(
            rig.host.clone(),
            ctrl_sid,
            ctrl_rx,
        ));
        let (viewer_mux, admin_mux) = (&rig.viewer, &rig.admin);

        // 1. Viewer starts session and opens its splice half.
        let start_res = mgmt_rpc_call(
            viewer_mux,
            "{\"id\":2,\"method\":\"screenshare.start\",\"params\":{\"host\":\"gw-sandbox\",\"profile\":\"desktop\"}}\n",
        )
        .await
        .expect("screenshare.start");
        assert!(start_res.contains("\"ok\":true"), "{start_res}");
        let session_id = json_extract_str(&start_res, "session_id")
            .expect("session_id")
            .to_owned();
        let mut v_rx = open_echoing_splice(viewer_mux, &start_res).await;

        // 2. Single-viewer enforcement: attach without takeover fails while active.
        let conflict = mgmt_rpc_call(
            viewer_mux,
            &format!("{{\"id\":3,\"method\":\"screenshare.attach\",\"params\":{{\"session_id\":\"{session_id}\"}}}}\n"),
        )
        .await
        .expect("attach conflict");
        assert!(
            conflict.contains("\"ok\":false") && conflict.contains("already attached"),
            "{conflict}"
        );

        // 3. Owner takeover replaces the active splice and closes the previous viewer stream.
        let takeover = mgmt_rpc_call(
            viewer_mux,
            &format!("{{\"id\":4,\"method\":\"screenshare.attach\",\"params\":{{\"session_id\":\"{session_id}\",\"takeover\":\"true\"}}}}\n"),
        )
        .await
        .expect("attach takeover");
        assert!(takeover.contains("\"ok\":true"), "{takeover}");
        assert!(
            tokio::time::timeout(wait, v_rx.recv())
                .await
                .expect("old viewer closes")
                .is_none(),
            "previous viewer splice must close on takeover"
        );
        let mut v_rx2 = open_echoing_splice(viewer_mux, &takeover).await;

        // 4. Admin screenshare.kick immediately tears down the active splice and logs an event.
        let kick = mgmt_rpc_call(
            admin_mux,
            &format!("{{\"id\":5,\"method\":\"screenshare.kick\",\"params\":{{\"session_id\":\"{session_id}\"}}}}\n"),
        )
        .await
        .expect("screenshare.kick");
        assert!(kick.contains("\"kicked\":true"), "{kick}");
        assert!(
            tokio::time::timeout(wait, v_rx2.recv())
                .await
                .expect("kicked viewer closes")
                .is_none(),
            "kicked splice must close immediately"
        );
        let events = mgmt_rpc_call(admin_mux, "{\"id\":6,\"method\":\"events.list\"}\n")
            .await
            .expect("events.list");
        assert!(
            events.contains("\"action\":\"screenshare.kick\"")
                && events.contains("\"action\":\"screenshare.start\""),
            "{events}"
        );
    }

    struct DirectTestRig {
        suite: CipherSuite,
        gateway: Arc<Gateway>,
        gw_pk: pqpn_crypto::IdentityPublicKey,
        key_a: Arc<IdentityKeyPair>,
        key_b: Arc<IdentityKeyPair>,
        kem_a: Arc<KemKeyPair>,
        kem_b: Arc<KemKeyPair>,
        mux_a: TunnelMux,
        mux_b: TunnelMux,
        ip_a: Ipv4Addr,
        ip_b: Ipv4Addr,
        /// Makes the connection of A stop reading.
        stop_a: Arc<std::sync::atomic::AtomicBool>,
        srv_a: tokio::task::JoinHandle<Result<()>>,
        srv_b: tokio::task::JoinHandle<Result<()>>,
    }

    impl Drop for DirectTestRig {
        fn drop(&mut self) {
            self.srv_a.abort();
            self.srv_b.abort();
        }
    }

    impl DirectTestRig {
        async fn spawn(trigger_bytes: u64) -> Self {
            Self::spawn_with_ttl(trigger_bytes, 60).await
        }

        async fn spawn_with_ttl(trigger_bytes: u64, ttl: u32) -> Self {
            use pqpn_proto::{DirectScope, GrantTtl};
            use std::time::Duration;

            let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
            let gw_id = IdentityKeyPair::generate(suite.sig()).expect("gw id");
            let gw_pk = gw_id.public().clone();
            let gw_peer_id = gw_id.peer_id();
            let gw_kem = KemKeyPair::generate(suite.kem()).expect("gw kem");

            let sign_a = Arc::new(IdentityKeyPair::generate(suite.sig()).expect("sign a"));
            let sign_b = Arc::new(IdentityKeyPair::generate(suite.sig()).expect("sign b"));
            let kem_a = Arc::new(KemKeyPair::generate(suite.kem()).expect("kem a"));
            let kem_b = Arc::new(KemKeyPair::generate(suite.kem()).expect("kem b"));

            let allowed: HashSet<PeerId> =
                [sign_a.peer_id(), sign_b.peer_id()].into_iter().collect();
            let gateway = Arc::new(Gateway::with_config(
                gw_id,
                gw_kem,
                PeerAllowlist::AllowSet(allowed),
                GatewayConfig {
                    acl: DestinationAcl::allow_all(),
                    direct_paths: DirectBrokerConfig {
                        scope: Some(DirectScope::Any),
                        grant_ttl: GrantTtl::try_new(ttl).expect("ttl"),
                        trigger_bytes: std::num::NonZeroU64::new(trigger_bytes),
                        ..DirectBrokerConfig::default()
                    },
                    ..GatewayConfig::default()
                },
            ));

            let (c_a, s_a) = tokio::io::duplex(65_536);
            let (c_b, s_b) = tokio::io::duplex(65_536);
            let srv_a = tokio::spawn({
                let gw = Arc::clone(&gateway);
                async move { gw.serve_h2_io(s_a).await }
            });
            let srv_b = tokio::spawn({
                let gw = Arc::clone(&gateway);
                async move { gw.serve_h2_io(s_b).await }
            });

            let stop_a = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let c_a = Gated {
                io: c_a,
                stopped: Arc::clone(&stop_a),
            };
            let mut mux_a = Tunnel::new()
                .connect_over_io(c_a, "vpn.example.test")
                .await
                .expect("h2 a")
                .handshake(suite, &sign_a, gw_peer_id)
                .await
                .expect("pq a")
                .into_multiplexed();
            let mut mux_b = Tunnel::new()
                .connect_over_io(c_b, "vpn.example.test")
                .await
                .expect("h2 b")
                .handshake(suite, &sign_b, gw_peer_id)
                .await
                .expect("pq b")
                .into_multiplexed();

            let wait = Duration::from_secs(5);
            let ip_a = tokio::time::timeout(wait, mux_a.wait_route_config())
                .await
                .expect("cfg a")
                .expect("cfg a")
                .assigned_ipv4
                .expect("ip a");
            let ip_b = tokio::time::timeout(wait, mux_b.wait_route_config())
                .await
                .expect("cfg b")
                .expect("cfg b")
                .assigned_ipv4
                .expect("ip b");

            Self {
                suite,
                gateway,
                gw_pk,
                key_a: sign_a,
                key_b: sign_b,
                kem_a,
                kem_b,
                mux_a,
                mux_b,
                ip_a,
                ip_b,
                stop_a,
                srv_a,
                srv_b,
            }
        }

        async fn start_overlays(
            &self,
        ) -> (
            Arc<DirectOverlay>,
            Arc<DirectOverlay>,
            tokio::sync::mpsc::Receiver<Vec<u8>>,
            tokio::sync::mpsc::Receiver<Vec<u8>>,
        ) {
            use pqpn_proto::DirectScope;
            use std::time::Duration;

            let (tx_a, rx_a) = tokio::sync::mpsc::channel(64);
            let (tx_b, rx_b) = tokio::sync::mpsc::channel(64);
            let cfg = || DirectOverlayConfig {
                scope: DirectScope::Any,
                listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
                advertised_ips: Vec::new(),
                connect_timeout: Duration::from_secs(2),
            };
            let ov_a = Arc::new(
                DirectOverlay::start(
                    self.suite,
                    Arc::clone(&self.key_a),
                    Arc::clone(&self.kem_a),
                    self.gw_pk.clone(),
                    self.mux_a.clone(),
                    cfg(),
                    tx_a,
                )
                .await
                .expect("overlay a"),
            );
            let ov_b = Arc::new(
                DirectOverlay::start(
                    self.suite,
                    Arc::clone(&self.key_b),
                    Arc::clone(&self.kem_b),
                    self.gw_pk.clone(),
                    self.mux_b.clone(),
                    cfg(),
                    tx_b,
                )
                .await
                .expect("overlay b"),
            );
            (ov_a, ov_b, rx_a, rx_b)
        }

        async fn exchange_manual_offers(
            &self,
            addr_a: SocketAddr,
            addr_b: SocketAddr,
        ) -> (pqpn_proto::DirectControl, pqpn_proto::DirectControl) {
            use pqpn_proto::{DirectControl, DirectScope, DirectTransport};
            use std::time::Duration;

            let wait = Duration::from_secs(5);
            let mut rx_a = self.mux_a.take_direct_control_rx().await.expect("rx a");
            let mut rx_b = self.mux_b.take_direct_control_rx().await.expect("rx b");
            self.mux_a
                .send_direct_control(&DirectControl::Caps {
                    scope: DirectScope::Any,
                    transports: vec![DirectTransport::TcpDirect],
                    endpoints: vec![addr_a],
                })
                .await
                .expect("caps a");
            self.mux_b
                .send_direct_control(&DirectControl::Caps {
                    scope: DirectScope::Any,
                    transports: vec![DirectTransport::TcpDirect],
                    endpoints: vec![addr_b],
                })
                .await
                .expect("caps b");
            let mut offered = false;
            for _ in 0..50 {
                if self
                    .gateway
                    .offer_direct_pair(self.mux_a.session_id(), self.mux_b.session_id())
                    .expect("offer_direct_pair")
                {
                    offered = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(offered, "gateway should issue DirectOffer");
            let offer_a = tokio::time::timeout(wait, rx_a.recv())
                .await
                .expect("offer a")
                .expect("offer a");
            let offer_b = tokio::time::timeout(wait, rx_b.recv())
                .await
                .expect("offer b")
                .expect("offer b");
            (offer_a, offer_b)
        }
    }

    fn make_direct_tcp_v4(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = 0x02;
        pkt
    }

    async fn wait_overlay_count(ov_a: &DirectOverlay, ov_b: &DirectOverlay, want: usize) {
        use std::time::Duration;
        for _ in 0..100 {
            if ov_a.active_path_count() == want && ov_b.active_path_count() == want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(ov_a.active_path_count(), want);
        assert_eq!(ov_b.active_path_count(), want);
    }

    #[tokio::test]
    async fn end_to_end_gateway_and_tunnel_direct_path_offer_and_revocation() {
        use pqpn_proto::{DirectCloseReason, DirectControl, VerifiedDirectGrant};
        use std::time::{Duration, Instant};

        let rig = DirectTestRig::spawn(DEFAULT_DIRECT_TRIGGER_BYTES.get()).await;
        let wait = Duration::from_secs(5);
        let listener_a = TcpListener::bind("127.0.0.1:0").await.expect("bind a");
        let listener_b = TcpListener::bind("127.0.0.1:0").await.expect("bind b");
        let (offer_a, offer_b) = rig
            .exchange_manual_offers(
                listener_a.local_addr().expect("addr a"),
                listener_b.local_addr().expect("addr b"),
            )
            .await;

        let DirectControl::Offer {
            grant: grant_a,
            rendezvous_token: tok_a,
            role: role_a,
        } = offer_a
        else {
            panic!("expected Offer for A");
        };
        let DirectControl::Offer {
            grant: grant_b,
            rendezvous_token: tok_b,
            role: role_b,
        } = offer_b
        else {
            panic!("expected Offer for B");
        };

        let now = Instant::now();
        let va = VerifiedDirectGrant::verify(&grant_a, &rig.gw_pk, rig.key_a.peer_id(), now)
            .expect("verify grant a");
        let vb = VerifiedDirectGrant::verify(&grant_b, &rig.gw_pk, rig.key_b.peer_id(), now)
            .expect("verify grant b");
        let offered_a = OfferedPath::new(va, tok_a, role_a, rig.mux_a.gateway_link_watch());
        let offered_b = OfferedPath::new(vb, tok_b, role_b, rig.mux_b.gateway_link_watch());

        let (mut path_a, mut path_b) = match (offered_a, offered_b) {
            (OfferedPath::Initiator(a), OfferedPath::Responder(b)) => tokio::try_join!(
                a.connect(rig.suite, &rig.key_a, wait),
                b.accept(&rig.key_b, &rig.kem_b, &listener_b, wait),
            )
            .expect("direct handshake"),
            (OfferedPath::Responder(a), OfferedPath::Initiator(b)) => tokio::try_join!(
                a.accept(&rig.key_a, &rig.kem_a, &listener_a, wait),
                b.connect(rig.suite, &rig.key_b, wait),
            )
            .expect("direct handshake"),
            _ => panic!("roles must be complementary"),
        };

        let pkt = make_direct_tcp_v4(rig.ip_a, rig.ip_b, 44444, 8443);
        path_a.send_packet(&pkt).await.expect("direct send");
        assert_eq!(
            path_b.recv_packet().await.expect("direct recv"),
            DirectRecvOutcome::Packet(pkt)
        );

        rig.gateway.reload_peer_policies(HashMap::new());
        assert_eq!(
            tokio::time::timeout(wait, path_b.recv_packet())
                .await
                .expect("revoke wakeup timeout")
                .expect("revoke outcome"),
            DirectRecvOutcome::MustClose(DirectCloseReason::Revoked)
        );
    }

    #[tokio::test]
    async fn gateway_lazy_volume_trigger_auto_offers_direct_path() {
        use pqpn_proto::{DirectControl, DirectScope, DirectTransport};
        use std::time::Duration;

        let rig = DirectTestRig::spawn(80).await;
        let wait = Duration::from_secs(5);
        let mut direct_rx_a = rig.mux_a.take_direct_control_rx().await.expect("rx a");
        let mut direct_rx_b = rig.mux_b.take_direct_control_rx().await.expect("rx b");

        rig.mux_a
            .send_direct_control(&DirectControl::Caps {
                scope: DirectScope::Any,
                transports: vec![DirectTransport::TcpDirect],
                endpoints: vec!["127.0.0.1:41001".parse().unwrap()],
            })
            .await
            .expect("caps a");
        rig.mux_b
            .send_direct_control(&DirectControl::Caps {
                scope: DirectScope::Any,
                transports: vec![DirectTransport::TcpDirect],
                endpoints: vec!["127.0.0.1:41002".parse().unwrap()],
            })
            .await
            .expect("caps b");
        tokio::time::sleep(Duration::from_millis(50)).await;

        let pkt = make_direct_tcp_v4(rig.ip_a, rig.ip_b, 45000, 443);
        // Send as a single IpPacketBatch to verify batched traffic triggers lazy offer too.
        rig.mux_a
            .send_ip_packets(vec![pkt.clone(), pkt])
            .await
            .expect("batched pkts");

        let offer_a = tokio::time::timeout(wait, direct_rx_a.recv())
            .await
            .expect("auto offer a")
            .expect("auto offer a");
        let offer_b = tokio::time::timeout(wait, direct_rx_b.recv())
            .await
            .expect("auto offer b")
            .expect("auto offer b");
        assert!(matches!(offer_a, DirectControl::Offer { .. }));
        assert!(matches!(offer_b, DirectControl::Offer { .. }));
        assert_eq!(rig.gateway.direct_broker().list_grants().len(), 1);
    }

    #[tokio::test]
    async fn direct_overlay_auto_upgrades_and_falls_back_on_revocation() {
        use std::time::Duration;

        let rig = DirectTestRig::spawn(80).await;
        let wait = Duration::from_secs(5);
        let (overlay_a, overlay_b, _in_rx_a, mut in_rx_b) = rig.start_overlays().await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let flow1 = make_direct_tcp_v4(rig.ip_a, rig.ip_b, 45001, 443);
        assert!(overlay_a.route_outbound(&flow1).is_none());
        rig.mux_a
            .send_ip_packet(flow1.clone())
            .await
            .expect("pkt 1");
        rig.mux_a
            .send_ip_packet(flow1.clone())
            .await
            .expect("pkt 2");

        wait_overlay_count(&overlay_a, &overlay_b, 1).await;
        assert!(overlay_a.route_outbound(&flow1).is_none());

        let flow2 = make_direct_tcp_v4(rig.ip_a, rig.ip_b, 45002, 443);
        let direct_tx = overlay_a
            .route_outbound(&flow2)
            .expect("new flow should use direct path");
        direct_tx.send(flow2.clone()).await.expect("direct send");
        assert_eq!(
            tokio::time::timeout(wait, in_rx_b.recv())
                .await
                .expect("direct recv timeout")
                .expect("direct recv"),
            flow2
        );

        rig.gateway.reload_peer_policies(HashMap::new());
        wait_overlay_count(&overlay_a, &overlay_b, 0).await;
        assert!(overlay_a.route_outbound(&flow2).is_none());
    }

    /// A client connection that stops reading when told to.
    struct Gated {
        io: tokio::io::DuplexStream,
        stopped: Arc<std::sync::atomic::AtomicBool>,
    }

    impl tokio::io::AsyncRead for Gated {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if self.stopped.load(std::sync::atomic::Ordering::Acquire) {
                return std::task::Poll::Pending;
            }
            std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for Gated {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.io).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn kicking_a_peer_that_does_not_read_revokes_its_direct_paths_at_once() {
        use pqpn_proto::{DirectControl, DirectRevokeReason};
        use std::time::Duration;

        let rig = DirectTestRig::spawn(u64::MAX).await;
        let mut rx_b = rig.mux_b.take_direct_control_rx().await.expect("rx b");
        let rx_a = rig.mux_a.take_direct_control_rx().await.expect("rx a");
        for (mux, port) in [(&rig.mux_a, 41001), (&rig.mux_b, 41002)] {
            mux.send_direct_control(&DirectControl::Caps {
                scope: pqpn_proto::DirectScope::Any,
                transports: vec![pqpn_proto::DirectTransport::TcpDirect],
                endpoints: vec![SocketAddr::from(([127, 0, 0, 1], port))],
            })
            .await
            .expect("caps");
        }
        let (a, b) = (rig.mux_a.session_id(), rig.mux_b.session_id());
        while !rig.gateway.offer_direct_pair(a, b).expect("offer") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let wait = Duration::from_secs(5);
        let offer = tokio::time::timeout(wait, rx_b.recv()).await;
        assert!(matches!(offer, Ok(Some(DirectControl::Offer { .. }))));
        drop(rx_a);

        // Fill everything between the gateway and A.
        rig.stop_a.store(true, std::sync::atomic::Ordering::Release);
        let mut packet = make_direct_tcp_v4(rig.ip_b, rig.ip_a, 1, 2);
        packet.resize(1400, 0);
        packet[2..4].copy_from_slice(&1400u16.to_be_bytes());
        for _ in 0..400 {
            let burst = vec![packet.clone(); 32];
            rig.mux_b.send_ip_packets(burst).await.expect("send");
        }
        tokio::time::sleep(Duration::from_millis(300)).await;

        assert!(rig.gateway.sessions().kick_session(a).await);
        let revoke = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .expect("at once")
            .expect("revoke");
        assert!(matches!(
            revoke,
            DirectControl::Revoke {
                reason: DirectRevokeReason::PeerDisconnected,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn a_renewed_path_outlives_its_first_grant() {
        let rig = DirectTestRig::spawn_with_ttl(1, 2).await;
        let (overlay_a, overlay_b, _rx_a, _rx_b) = rig.start_overlays().await;
        let packet = make_direct_tcp_v4(rig.ip_a, rig.ip_b, 40_000, 443);
        while overlay_a.active_path_count() == 0 {
            let burst = vec![packet.clone()];
            rig.mux_a.send_ip_packets(burst).await.expect("send");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        wait_overlay_count(&overlay_a, &overlay_b, 1).await;
        let grants = || rig.gateway.direct_broker().list_grants();
        let first = grants()[0].grant_id;
        for _ in 0..50 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            assert_eq!(overlay_a.active_path_count(), 1);
            assert_eq!(overlay_b.active_path_count(), 1);
        }
        assert_eq!(grants()[0].grant_id, first, "the same path");
    }

    #[tokio::test]
    async fn a_path_that_cannot_be_established_is_reported_and_offered_again() {
        use pqpn_proto::{DirectControl, DirectScope, DirectTransport};
        use std::time::Duration;

        let rig = DirectTestRig::spawn(u64::MAX).await;
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let config = DirectOverlayConfig {
            scope: DirectScope::Any,
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised_ips: Vec::new(),
            connect_timeout: Duration::from_millis(100),
        };
        let (id, kem) = (Arc::clone(&rig.key_b), Arc::clone(&rig.kem_b));
        let mux = rig.mux_b.clone();
        let _overlay = DirectOverlay::start(rig.suite, id, kem, rig.gw_pk.clone(), mux, config, tx)
            .await
            .expect("overlay");
        // A opts in without endpoints, so it must connect to B, but never does.
        rig.mux_a
            .send_direct_control(&DirectControl::Caps {
                scope: DirectScope::Any,
                transports: vec![DirectTransport::TcpDirect],
                endpoints: Vec::new(),
            })
            .await
            .expect("caps");
        let (a, b) = (rig.mux_a.session_id(), rig.mux_b.session_id());
        let offer = async || {
            while !rig.gateway.offer_direct_pair(a, b).expect("offer") {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        offer().await;
        tokio::time::timeout(Duration::from_secs(10), offer())
            .await
            .expect("offered again long before the grant expires");
    }

    #[tokio::test]
    async fn a_responder_waits_for_an_initiator_that_is_slower() {
        use pqpn_proto::{DirectControl, DirectScope, DirectTransport, VerifiedDirectGrant};
        use std::time::{Duration, Instant};

        let rig = DirectTestRig::spawn(u64::MAX).await;
        let mut rx_a = rig.mux_a.take_direct_control_rx().await.expect("rx a");
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let config = DirectOverlayConfig {
            scope: DirectScope::Any,
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised_ips: Vec::new(),
            connect_timeout: Duration::from_millis(100),
        };
        let (id, kem) = (Arc::clone(&rig.key_b), Arc::clone(&rig.kem_b));
        let mux = rig.mux_b.clone();
        let _overlay = DirectOverlay::start(rig.suite, id, kem, rig.gw_pk.clone(), mux, config, tx)
            .await
            .expect("overlay");
        rig.mux_a
            .send_direct_control(&DirectControl::Caps {
                scope: DirectScope::Any,
                transports: vec![DirectTransport::TcpDirect],
                endpoints: Vec::new(),
            })
            .await
            .expect("caps");
        let (a, b) = (rig.mux_a.session_id(), rig.mux_b.session_id());
        while !rig.gateway.offer_direct_pair(a, b).expect("offer") {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let Some(DirectControl::Offer {
            grant,
            rendezvous_token,
            role,
        }) = rx_a.recv().await
        else {
            panic!("expected an offer");
        };
        let now = Instant::now();
        let grant = VerifiedDirectGrant::verify(&grant, &rig.gw_pk, rig.key_a.peer_id(), now)
            .expect("grant");
        let watch = rig.mux_a.gateway_link_watch();
        let OfferedPath::Initiator(path) = OfferedPath::new(grant, rendezvous_token, role, watch)
        else {
            panic!("only B has an endpoint");
        };
        tokio::time::sleep(Duration::from_millis(600)).await;
        path.connect(rig.suite, &rig.key_a, Duration::from_secs(1))
            .await
            .expect("still waiting");
    }

    #[tokio::test]
    async fn a_packet_that_the_grant_does_not_allow_leaves_the_path_open() {
        use std::time::Duration;

        let rig = DirectTestRig::spawn(80).await;
        let (overlay_a, overlay_b, _in_rx_a, mut in_rx_b) = rig.start_overlays().await;
        let old_flow = make_direct_tcp_v4(rig.ip_a, rig.ip_b, 45001, 443);
        while overlay_a.active_path_count() == 0 {
            rig.mux_a
                .send_ip_packets(vec![old_flow.clone(), old_flow.clone()])
                .await
                .expect("trigger");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        wait_overlay_count(&overlay_a, &overlay_b, 1).await;

        let gateway_bytes = rig.mux_a.telemetry().0;
        let foreign = make_direct_tcp_v4(Ipv4Addr::new(192, 168, 9, 9), rig.ip_b, 45002, 443);
        let allowed = make_direct_tcp_v4(rig.ip_a, rig.ip_b, 45003, 443);
        for packet in [&foreign, &allowed] {
            let tx = overlay_a.route_outbound(packet).expect("direct");
            tx.send(packet.clone()).await.expect("queue");
        }
        let got = tokio::time::timeout(Duration::from_secs(5), in_rx_b.recv()).await;
        assert_eq!(got.expect("path works"), Some(allowed));
        assert_eq!(overlay_a.active_path_count(), 1);
        // The gateway decides about it, and about the rest of its flow.
        assert!(overlay_a.route_outbound(&foreign).is_none());
        let sent = async {
            while rig.mux_a.telemetry().0 == gateway_bytes {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), sent)
            .await
            .expect("sent to the gateway");
    }

    /// Passes GSO packets on as they are when asked to, like a TUN.
    struct GsoDevice(MemPacketDevice);

    impl PacketDevice for GsoDevice {
        async fn read_packet(&self, buf: &mut [u8]) -> Result<usize> {
            self.0.read_packet(buf).await
        }

        async fn write_packet(&self, packet: &[u8]) -> Result<()> {
            self.0.write_packet(packet).await
        }

        fn supports_vnet_hdr(&self) -> bool {
            true
        }

        async fn read_packets_with_gso(&self, batch: &mut PacketBatch, gso: bool) -> Result<()> {
            self.read_packets(batch).await?;
            if gso {
                let (_, packets) = batch.buffer();
                for range in std::mem::take(packets) {
                    batch.push_gso([0; 10], range);
                }
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn gso_traffic_triggers_a_direct_path_and_then_uses_it() {
        use std::time::Duration;

        let rig = DirectTestRig::spawn(4000).await;
        let wait = Duration::from_secs(5);
        let (overlay_a, overlay_b, dir_rx_a, dir_rx_b) = rig.start_overlays().await;
        let mut ends = Vec::new();
        for (mux, overlay, rx) in [
            (&rig.mux_a, &overlay_a, dir_rx_a),
            (&rig.mux_b, &overlay_b, dir_rx_b),
        ] {
            let (tun_in, tun_rx) = tokio::sync::mpsc::channel(64);
            let (tun_out, tun_got) = tokio::sync::mpsc::channel(64);
            let device = Arc::new(GsoDevice(MemPacketDevice {
                rx: tokio::sync::Mutex::new(tun_rx),
                tx: tun_out,
            }));
            let direct = Some((Arc::clone(overlay), rx));
            let bridge = mux.bridge_packet_devices_with_direct(vec![device], direct);
            ends.push((tun_in, tun_got, bridge.await.expect("bridge")));
        }
        let agreed = async {
            while !rig.mux_a.peer_supports_gso() || !rig.mux_b.peer_supports_gso() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(wait, agreed).await.expect("gso");

        let bulk = |port| {
            let mut packet = make_direct_tcp_v4(rig.ip_a, rig.ip_b, port, 443);
            packet.resize(3000, 0);
            packet[2..4].copy_from_slice(&3000u16.to_be_bytes());
            packet
        };
        // The device's first read was asked for before GSO was agreed on, so
        // only the second is GSO.
        ends[0].0.send(bulk(1)).await.expect("read");
        let got = tokio::time::timeout(wait, ends[1].1.recv()).await;
        assert_eq!(got.expect("delivered"), Some(bulk(1)));
        ends[0].0.send(bulk(3)).await.expect("read");
        wait_overlay_count(&overlay_a, &overlay_b, 1).await;
        assert!(
            overlay_a.route_outbound(&bulk(3)).is_none(),
            "a flow that began on the gateway stays there"
        );

        // This read was asked for before the path was active.
        ends[0].0.send(bulk(3)).await.expect("read");
        for _ in 0..2 {
            let got = tokio::time::timeout(wait, ends[1].1.recv()).await;
            assert_eq!(got.expect("delivered"), Some(bulk(3)));
        }
        let gateway_bytes = rig.mux_a.telemetry().0;
        ends[0].0.send(bulk(2)).await.expect("read");
        let got = tokio::time::timeout(wait, ends[1].1.recv()).await;
        assert_eq!(got.expect("delivered"), Some(bulk(2)));
        assert_eq!(rig.mux_a.telemetry().0, gateway_bytes, "not direct");
    }

    #[tokio::test]
    async fn a_bridge_with_direct_paths_ends_when_its_device_fails() {
        use std::time::Duration;

        let rig = DirectTestRig::spawn(u64::MAX).await;
        let (_overlay_a, overlay_b, _dir_rx_a, dir_rx_b) = rig.start_overlays().await;
        let (_tun_in, tun_rx) = tokio::sync::mpsc::channel(1);
        let (tun_out, _) = tokio::sync::mpsc::channel(1);
        let device = Arc::new(MemPacketDevice {
            rx: tokio::sync::Mutex::new(tun_rx),
            tx: tun_out,
        });
        let bridge = rig
            .mux_b
            .bridge_packet_devices_with_direct(vec![device], Some((overlay_b, dir_rx_b)))
            .await
            .expect("bridge");
        let packet = make_direct_tcp_v4(rig.ip_a, rig.ip_b, 1, 2);
        rig.mux_a.send_ip_packet(packet).await.expect("send");
        tokio::time::timeout(Duration::from_secs(5), bridge)
            .await
            .expect("ends")
            .expect("bridge");
    }

    struct MemPacketDevice {
        rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
        tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    }

    impl PacketDevice for MemPacketDevice {
        async fn read_packet(&self, buf: &mut [u8]) -> Result<usize> {
            let Some(pkt) = self.rx.lock().await.recv().await else {
                return Ok(0);
            };
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok(n)
        }

        async fn write_packet(&self, packet: &[u8]) -> Result<()> {
            self.tx
                .send(packet.to_vec())
                .await
                .map_err(|_| Error::Closed)
        }
    }

    #[tokio::test]
    async fn bridge_packet_devices_with_direct_offloads_new_flows_and_falls_back() {
        use std::time::Duration;

        let rig = DirectTestRig::spawn(80).await;
        let wait = Duration::from_secs(5);
        let (overlay_a, overlay_b, dir_rx_a, dir_rx_b) = rig.start_overlays().await;

        let (tun_in_a, tun_rx_a) = tokio::sync::mpsc::channel(64);
        let (tun_out_a, _tun_got_a) = tokio::sync::mpsc::channel(64);
        let (_tun_in_b, tun_rx_b) = tokio::sync::mpsc::channel(64);
        let (tun_out_b, mut tun_got_b) = tokio::sync::mpsc::channel(64);

        let dev_a = Arc::new(MemPacketDevice {
            rx: tokio::sync::Mutex::new(tun_rx_a),
            tx: tun_out_a,
        });
        let dev_b = Arc::new(MemPacketDevice {
            rx: tokio::sync::Mutex::new(tun_rx_b),
            tx: tun_out_b,
        });

        let bridge_a = rig
            .mux_a
            .bridge_packet_devices_with_direct(
                vec![dev_a],
                Some((Arc::clone(&overlay_a), dir_rx_a)),
            )
            .await
            .expect("bridge a");
        let bridge_b = rig
            .mux_b
            .bridge_packet_devices_with_direct(
                vec![dev_b],
                Some((Arc::clone(&overlay_b), dir_rx_b)),
            )
            .await
            .expect("bridge b");
        tokio::time::sleep(Duration::from_millis(50)).await;

        let flow1 = make_direct_tcp_v4(rig.ip_a, rig.ip_b, 46001, 443);
        tun_in_a.send(flow1.clone()).await.expect("send 1");
        tun_in_a.send(flow1.clone()).await.expect("send 2");
        for _ in 0..2 {
            assert_eq!(
                tokio::time::timeout(wait, tun_got_b.recv())
                    .await
                    .expect("b recv")
                    .expect("b pkt"),
                flow1
            );
        }
        wait_overlay_count(&overlay_a, &overlay_b, 1).await;

        let gw_tx_before = rig.mux_a.telemetry().0;
        let flow2 = make_direct_tcp_v4(rig.ip_a, rig.ip_b, 46002, 443);
        tun_in_a.send(flow2.clone()).await.expect("send flow2");
        assert_eq!(
            tokio::time::timeout(wait, tun_got_b.recv())
                .await
                .expect("b recv flow2")
                .expect("b pkt flow2"),
            flow2
        );
        assert_eq!(
            rig.mux_a.telemetry().0,
            gw_tx_before,
            "direct flow must bypass gateway data plane"
        );

        rig.gateway.reload_peer_policies(HashMap::new());
        wait_overlay_count(&overlay_a, &overlay_b, 0).await;

        tun_in_a.send(flow2.clone()).await.expect("send fallback");
        assert_eq!(
            tokio::time::timeout(wait, tun_got_b.recv())
                .await
                .expect("b recv fallback")
                .expect("b pkt fallback"),
            flow2
        );
        assert!(
            rig.mux_a.telemetry().0 > gw_tx_before,
            "post-revocation traffic must fall back through gateway"
        );

        bridge_a.abort();
        bridge_b.abort();
    }
}
