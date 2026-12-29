//! I/O-free post-quantum VPN protocol state machine using typestate traits.
//!
//! This crate has zero networking or async runtime dependencies so it can be
//! embedded identically in the Linux CLI, Android (`VpnService`), iOS
//! (`NEPacketTunnelProvider`), Windows, and macOS clients.

pub mod direct;
mod error;
mod frame;
pub mod kuipa;
pub mod routing;
mod session;
pub mod state;
mod wire;

pub use direct::{
    DIRECT_GRANT_CONTEXT, DIRECT_GRANT_VERSION, DirectCloseReason, DirectControl, DirectCounters,
    DirectPathGrant, DirectPathGrantBody, DirectRevokeReason, DirectRevokeTarget, DirectRole,
    DirectScope, DirectTransport, DirectionalPolicy, GrantId, GrantTtl, MAX_GRANT_TTL_SECS,
    PolicyRule, PortRange, RendezvousToken, Traffic, VerifiedDirectGrant,
};
pub use error::{Error, Result};
pub use frame::{
    ClientFinish, ClientHello, EncryptedFrame, FRAME_HEADER_LEN, FRAME_MAGIC, FrameHeader,
    FrameKind, MAX_FRAME_PAYLOAD, OpenFailure, PROTOCOL_VERSION, PlainFrame, ServerHello,
    SessionId, pack_ip_batch, pack_ip_batch_into, unpack_ip_batch,
};
pub use kuipa::{
    EnrollmentStringMeta, EscrowRequestMeta, JoinAuthType, JoinRequestMeta, KUIPA_ESCROW_REQ_MAGIC,
    KUIPA_JOIN_REQ_MAGIC, KUIPA_OFFLINE_FILE_MAGIC, KUIPA_SEALED_FILE_MAGIC, MAX_KUIPA_REQUEST_LEN,
    SealedFileMeta, encode_test_escrow_request, encode_test_join_request, encode_test_sealed_file,
    inspect_enrollment_string, inspect_escrow_request, inspect_join_request, inspect_sealed_file,
    is_plausible_principal, is_safe_segment,
};
pub use routing::{
    AclRule, DEFAULT_MTU, DestinationAcl, IpNet, IpPacketMeta, RouteAction, RouteConfig,
    RoutingTable, SplitAction, SplitTunnelPolicy, flow_hash, inspect_ip_packet, valid_dns_domain,
};
pub use session::{PeerAuthorizer, Session};
pub use state::{
    AuthenticatedState, AwaitingFinish, Client, Closed, Established, HelloSent, Init,
    RekeyableState, Rekeying, Role, Server, SessionState, TrafficState,
};

#[cfg(test)]
mod tests {
    use pqpn_crypto::{CipherSuite, IdentityKeyPair, KemKeyPair};

    use super::*;

    fn run_handshake(
        suite: CipherSuite,
    ) -> (Session<Client, Established>, Session<Server, Established>) {
        let server_id = IdentityKeyPair::generate(suite.sig()).expect("server id");
        let server_kem = KemKeyPair::generate(suite.kem()).expect("server kem");
        let client_id = IdentityKeyPair::generate(suite.sig()).expect("client id");
        let allowed_client = client_id.peer_id();

        let (c_hello_sent, client_hello) = Session::new_client()
            .start_handshake(suite, &client_id, server_id.peer_id())
            .expect("start handshake");
        let client_hello_wire = client_hello.to_bytes().expect("encode ClientHello");
        let client_hello_dec =
            ClientHello::from_bytes(&client_hello_wire).expect("decode ClientHello");

        let (s_awaiting, server_hello) = Session::new_server()
            .accept_client_hello(
                &server_id,
                &server_kem,
                &|pid| pid == allowed_client,
                &client_hello_dec,
            )
            .expect("accept ClientHello");
        let server_hello_wire = server_hello.to_bytes().expect("encode ServerHello");
        let server_hello_dec =
            ServerHello::from_bytes(&server_hello_wire).expect("decode ServerHello");

        let (c_est, client_finish) = c_hello_sent
            .handle_server_hello(&client_id, &server_hello_dec)
            .expect("handle ServerHello");
        let finish_wire = client_finish.to_bytes().expect("encode ClientFinish");
        let finish_dec = ClientFinish::from_bytes(&finish_wire, suite).expect("decode finish");

        let s_est = s_awaiting
            .handle_client_finish(&server_kem, &finish_dec)
            .expect("handle ClientFinish");

        assert_eq!(c_est.session_id(), s_est.session_id());
        assert_eq!(c_est.peer_id(), server_id.peer_id());
        assert_eq!(s_est.peer_id(), client_id.peer_id());
        (c_est, s_est)
    }

    #[test]
    fn full_handshake_data_plane_replay_and_rekey() {
        let (client, mut server) = run_handshake(CipherSuite::MlKem768MlDsa65Aes256Gcm);

        // Client -> Server frame
        let msg = PlainFrame {
            kind: FrameKind::TcpData,
            stream_id: 7,
            payload: b"hello quantum-safe vpn".to_vec(),
        };
        let wire = client
            .seal_frame(&msg)
            .expect("seal")
            .to_bytes()
            .expect("wire");
        let decoded = EncryptedFrame::from_bytes(&wire).expect("decode frame");
        let opened = server.open_frame(&decoded).expect("open");
        assert_eq!(opened, msg);

        // Replay must be rejected
        assert!(server.open_frame(&decoded).is_err());

        // Server -> Client frame
        let reply = PlainFrame {
            kind: FrameKind::IpPacket,
            stream_id: 0,
            payload: vec![0x45, 0x00, 0x00, 0x14],
        };
        let enc_reply = server.seal_frame(&reply).expect("seal reply");
        assert_eq!(client.open_frame(&enc_reply).expect("open reply"), reply);

        // In-band ML-KEM epoch rekey (typestate Established -> Rekeying -> Established)
        let (client_rekeying, rekey_init_enc) = client.initiate_rekey().expect("init rekey");
        assert_eq!(client_rekeying.state_name(), "Rekeying");

        // In-flight data sent before peer switches epoch still works
        let inflight = client_rekeying
            .seal_frame(&PlainFrame {
                kind: FrameKind::Keepalive,
                stream_id: 0,
                payload: vec![],
            })
            .expect("inflight");

        let rekey_init_plain = server.open_frame(&rekey_init_enc).expect("open rekey init");
        assert_eq!(rekey_init_plain.kind, FrameKind::RekeyInit);
        let rekey_ack_enc = server
            .respond_rekey(&rekey_init_plain.payload)
            .expect("respond rekey");
        assert_eq!(server.epoch(), 1);

        // Server still decrypts the in-flight epoch-0 frame via grace window!
        assert_eq!(
            server.open_frame(&inflight).expect("grace decrypt").kind,
            FrameKind::Keepalive
        );

        let rekey_ack_plain = client_rekeying
            .open_frame(&rekey_ack_enc)
            .expect("open rekey ack");
        let client_v1 = client_rekeying
            .complete_rekey(&rekey_ack_plain.payload)
            .expect("complete rekey");
        assert_eq!(client_v1.epoch(), 1);

        // Post-rekey epoch-1 traffic
        let epoch1_msg = PlainFrame {
            kind: FrameKind::TcpData,
            stream_id: 9,
            payload: b"post-rekey forward secret payload".to_vec(),
        };
        let enc1 = client_v1.seal_frame(&epoch1_msg).expect("seal epoch 1");
        assert_eq!(enc1.epoch, 1);
        assert_eq!(server.open_frame(&enc1).expect("open epoch 1"), epoch1_msg);

        // Graceful close consumes session
        let closed = client_v1.close();
        assert_eq!(closed.state().final_epoch(), 1);
    }

    #[test]
    fn wire_seal_open_matches_frame_api() {
        let (client, server) = run_handshake(CipherSuite::MlKem768MlDsa65Aes256Gcm);
        let msg = PlainFrame {
            kind: FrameKind::IpPacketBatch,
            stream_id: 0,
            payload: vec![0xAB; 9000],
        };
        // seal_frame_wire output is byte-identical in structure to seal_frame().to_bytes()
        let wire = client.seal_frame_wire(&msg).expect("seal wire");
        let decoded = EncryptedFrame::from_bytes(&wire).expect("legacy decode");
        assert_eq!(decoded.kind, FrameKind::IpPacketBatch);
        assert_eq!(decoded.to_bytes().expect("re-encode"), wire);
        // open_wire accepts it, and rejects a replay and a tampered copy.
        assert_eq!(server.open_wire(&wire).expect("open wire"), msg);
        assert!(server.open_wire(&wire).is_err());
        let mut forged = client.seal_frame_wire(&msg).expect("seal 2");
        let last = forged.len() - 1;
        forged[last] ^= 1;
        assert!(server.open_wire(&forged).is_err());
        // Frames sealed by the legacy API open through open_wire as well.
        let legacy = client
            .seal_frame(&msg)
            .expect("legacy seal")
            .to_bytes()
            .unwrap();
        assert_eq!(server.open_wire(&legacy).expect("open legacy"), msg);
    }

    #[test]
    fn unauthorized_client_is_rejected() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let server_id = IdentityKeyPair::generate(suite.sig()).expect("server id");
        let server_kem = KemKeyPair::generate(suite.kem()).expect("server kem");
        let rogue_client = IdentityKeyPair::generate(suite.sig()).expect("rogue id");

        let (_c, hello) = Session::new_client()
            .start_handshake(suite, &rogue_client, server_id.peer_id())
            .expect("start");
        let err = Session::new_server()
            .accept_client_hello(&server_id, &server_kem, &|_| false, &hello)
            .expect_err("must reject unauthorized peer");
        assert!(matches!(err, Error::UnauthorizedPeer(_)));
    }

    #[test]
    fn client_rejects_a_gateway_with_another_identity() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let server_id = IdentityKeyPair::generate(suite.sig()).expect("server id");
        let server_kem = KemKeyPair::generate(suite.kem()).expect("server kem");
        let client_id = IdentityKeyPair::generate(suite.sig()).expect("client id");
        let expected = IdentityKeyPair::generate(suite.sig()).expect("expected gateway id");

        let (client, hello) = Session::new_client()
            .start_handshake(suite, &client_id, expected.peer_id())
            .expect("start");
        let (_s, server_hello) = Session::new_server()
            .accept_client_hello(&server_id, &server_kem, &|_| true, &hello)
            .expect("accept");
        let err = client
            .handle_server_hello(&client_id, &server_hello)
            .expect_err("must reject the wrong gateway");
        assert!(matches!(&err, Error::WrongGateway(id) if *id == server_id.peer_id()));
        assert!(!err.to_string().contains("unauthorized"), "{err}");
    }
}
