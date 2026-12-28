//! Interactive remote graphics host agent, mandatory nested E2E `pqpn/v1`
//! channel, shared `kuipa` fleet seal attestation, TOFU trust store, and RDP
//! viewer bridge (`pqpn screenshare`).

pub mod attest;
pub mod backend;
pub mod desktop_bridge;
pub mod e2e;
pub mod error;
pub mod file_drop;
pub mod file_transfer;
pub mod host;
pub mod ironrdp_audio;
pub mod ironrdp_clip;
pub mod ironrdp_dvc;
pub mod ironrdp_host;
pub mod ironrdp_viewer;
pub mod macos_bridge;
pub mod rdp_filter;
pub mod trust;
pub mod types;
pub mod viewer;

pub use attest::{
    FLEET_ATTEST_CONTEXT, FleetAttestation, TrustedFleetSeal, format_seal_id, parse_seal_id,
    sign_fleet_attestation, verify_fleet_attestation,
};
pub use backend::{
    BackendTarget, ExternalEndpoint, HostCheckReport, PodmanHostPlatform, PodmanMachineInfo,
    ProfileConfig, RunningBackend, check_host_readiness, connect_external_endpoint,
    detect_podman_machines, parse_podman_machine_list, select_podman_connection,
};
#[cfg(target_os = "linux")]
pub use desktop_bridge::MutterDesktopBridge;
pub use desktop_bridge::{
    AudioCapture, CallbackInputSink, DecodedHostInput, DesktopBridge, DesktopBridgeConfig,
    DesktopBridgeFactory, DesktopBridgeSessionInfo, DesktopCaptureTarget, RdpScancode,
    StartedDesktopBridge, decode_fast_path_input, spawn_host_clipboard_tasks, start_desktop_bridge,
};
pub use e2e::{
    AwaitingConfirm, AwaitingHandoff, E2eChannel, E2eHandoff, E2eState, E2eViewerConfirm, Ready,
};
pub use error::{Error, Result};
pub use file_drop::{
    AutoAcceptConsent, FileDropConsentHook, FileDropListReply, FileDropOutboundItem,
    FileDropReceiveEvent, FileDropReceiverAgent, FileDropReceiverConfig, FileDropReceiverInfo,
    FileDropSendReport, FileDropStartReply, IncomingFileDropOffer, SendFilesParams,
    list_file_drop_receivers, send_files_e2e,
};
pub use file_transfer::{
    ActiveFileTransferPolicy, DEFAULT_CHUNK_BYTES, DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_SESSION_BYTES, DEFAULT_WINDOW_CHUNKS, FILE_TRANSFER_DVC_NAME,
    FILE_TRANSFER_PROTO_VERSION, FileTransferCommand, FileTransferDestination,
    FileTransferDvcClient, FileTransferDvcServer, FileTransferDvcState, FileTransferEvent,
    FileTransferSession, FileTransferSource, MAX_CHUNK_BYTES, MAX_CONCURRENT_TRANSFERS,
    MAX_IN_MEMORY_FILE_BYTES, SanitizedFileName, StagedFileWriter, TransferFrame, TransferLimits,
    TransferRole, read_stream_frame, run_file_transfer_over_stream, write_stream_frame,
};
pub use host::{FleetAttestSigner, HostAgent, HostConfig, HostConsentHook};
pub use ironrdp_audio::{
    AudioChunk, AudioSink, AudioSource, NoopAudioSink, RDPSND_BITS_PER_SAMPLE, RDPSND_CHANNELS,
    RDPSND_SAMPLE_RATE, RecordingAudioSink, SilenceAudioSource, SineToneAudioSource,
    pcm_44100_stereo_format,
};
pub use ironrdp_clip::ActiveClipboardPolicy;
pub use ironrdp_dvc::{AudioCodec, AudioPacket, EgfxCodecSupport, EgfxEvent, PreparedEgfxFrame};
pub use ironrdp_host::{
    DisplayFrame, DisplaySource, HostFileTransferConfig, InputSink, LiveSessionStreams,
    NoopInputSink, RecordingInputSink, SharedFramebuffer, TestPatternDisplay, VideoFrame,
    default_host_transfer_dir, serve_ironrdp_live_session, serve_ironrdp_session,
    serve_ironrdp_session_with_audio,
};
pub use ironrdp_input::MouseButton;
pub use ironrdp_viewer::{
    DecodedFrame, EmbeddedRdpViewer, PressState, ScrollAxis, ViewerAudioConfig, ViewerCommand,
    ViewerConnectOptions, ViewerEvent, ViewerInputMode, ViewerSessionControl,
};
pub use macos_bridge::{
    MacOsDesktopBridge, MacOsH264EncoderKind, format_macos_input_commands,
    gst_macos_h264_capture_args, gst_macos_opus_capture_args, parse_display_dims_line,
    parse_macos_display_index, rdp_scancode_to_macos_vk,
};
pub use rdp_filter::{
    FilterDecision, FilterStats, RdpPolicyFilter, needs_rdp_policy_filter, pump_rdp_with_policy,
};
pub use trust::{
    HostTrustIdentity, HostTrustMode, HostTrustPolicy, KnownHost, KnownHostSource, KnownHostStore,
    TofuBackend, TofuDecision, TrustOutcome, verify_host_trust,
};
pub use types::{
    DisplayBackend, E2eSessionBinding, FrameDimensions, LoopbackSocketAddr, MAX_FRAME_HEIGHT,
    MAX_FRAME_WIDTH, PodmanConnection, ProfileMode, RdpTransportMode, ScreenshareSessionId, SealId,
    Sha256Pin, WestonShell,
};
pub use viewer::{
    ConnectParams, SessionStartReply, VerifiedViewerSession, connect_and_verify, freerdp_args,
    mgmt_call,
};

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;

    use pqpn_crypto::{CipherSuite, IdentityKeyPair, KemKeyPair, PeerId};
    use pqpn_transport::{
        Gateway, GatewayConfig, PeerAllowlist, ScreenshareConfig, Tunnel, TunnelMux,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::task::JoinHandle;

    use super::*;

    const TEST_SUITE: CipherSuite = CipherSuite::MlKem768MlDsa65Aes256Gcm;

    async fn connect_test_mux(
        gw_peer: PeerId,
        id: &IdentityKeyPair,
        gw: Arc<Gateway>,
    ) -> (TunnelMux, JoinHandle<pqpn_transport::Result<()>>) {
        let (c, s) = tokio::io::duplex(131_072);
        let task = tokio::spawn(gw.serve_h2_io(s));
        let mut mux = Tunnel::new()
            .connect_over_io(c, "gw.test")
            .await
            .expect("h2")
            .handshake(TEST_SUITE, id, gw_peer)
            .await
            .expect("hs")
            .into_multiplexed();
        mux.wait_route_config().await.expect("route");
        (mux, task)
    }

    struct TestCluster {
        gateway: Arc<Gateway>,
        gw_peer: PeerId,
        host_peer: PeerId,
        trusted_seals: Vec<TrustedFleetSeal>,
        stop_tx: tokio::sync::oneshot::Sender<()>,
        host_task: JoinHandle<Result<()>>,
        bg_tasks: Vec<JoinHandle<pqpn_transport::Result<()>>>,
    }

    impl TestCluster {
        async fn start(
            host_label: &str,
            allow_shadowing: bool,
            profile_name: &str,
            profile: ProfileConfig,
            viewer_peers: &[(PeerId, &str)],
            fleet_seal_name: Option<(&str, [u8; 16])>,
        ) -> Self {
            let gw_id = IdentityKeyPair::generate(TEST_SUITE.sig()).expect("gw id");
            let gw_kem = KemKeyPair::generate(TEST_SUITE.kem()).expect("gw kem");
            let gw_peer = gw_id.peer_id();
            let host_id = IdentityKeyPair::generate(TEST_SUITE.sig()).expect("host id");
            let host_peer = host_id.peer_id();
            let host_kem = KemKeyPair::generate(TEST_SUITE.kem()).expect("host kem");

            let mut ss_cfg = ScreenshareConfig {
                enabled: true,
                allow_shadowing,
                ..ScreenshareConfig::default()
            };
            ss_cfg.host_peers.insert(host_peer);
            let gateway = Arc::new(Gateway::with_config(
                gw_id,
                gw_kem,
                PeerAllowlist::AllowAny,
                GatewayConfig {
                    screenshare: ss_cfg,
                    ..GatewayConfig::default()
                },
            ));
            let mut labels = HashMap::from([(host_peer, host_label.to_owned())]);
            let mut owners = HashMap::from([(host_peer, "alice@IPA.TEST".to_owned())]);
            for &(vp, lbl) in viewer_peers {
                labels.insert(vp, lbl.to_owned());
                owners.insert(vp, "alice@IPA.TEST".to_owned());
            }
            gateway.reload_peer_labels(labels);
            gateway.reload_peer_owners(owners);

            let (host_mux, h_srv) = connect_test_mux(gw_peer, &host_id, Arc::clone(&gateway)).await;

            let (fleet_signer, trusted_seals) = match fleet_seal_name {
                Some((name, seal_bytes)) => {
                    let seal_id = SealId::from_bytes(seal_bytes);
                    let key = IdentityKeyPair::generate(TEST_SUITE.sig()).expect("fleet key");
                    let seal = TrustedFleetSeal {
                        name: name.to_owned(),
                        seal_id,
                        pubkey_or_peer_id: key.peer_id().to_string(),
                    };
                    (Some(FleetAttestSigner { seal_id, key }), vec![seal])
                }
                None => (None, Vec::new()),
            };

            let mut host_cfg = HostConfig {
                allow_peers: viewer_peers.iter().map(|(p, _)| *p).collect(),
                max_shadow_viewers: if allow_shadowing { 2 } else { 0 },
                clipboard: pqpn_transport::ClipboardPolicy::Bidirectional,
                ..HostConfig::default()
            };
            host_cfg.profiles.insert(profile_name.to_owned(), profile);
            let agent =
                Arc::new(HostAgent::new(host_cfg, host_id, host_kem, fleet_signer).expect("agent"));
            let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
            let host_task = tokio::spawn(Arc::clone(&agent).run(
                host_mux,
                Box::pin(async move {
                    let _ = stop_rx.await;
                }),
            ));

            Self {
                gateway,
                gw_peer,
                host_peer,
                trusted_seals,
                stop_tx,
                host_task,
                bg_tasks: vec![h_srv],
            }
        }

        async fn connect_viewer(&mut self, id: &IdentityKeyPair) -> TunnelMux {
            let (mux, srv) = connect_test_mux(self.gw_peer, id, Arc::clone(&self.gateway)).await;
            self.bg_tasks.push(srv);
            for _ in 0..50 {
                let list = mgmt_call(&mux, "screenshare.list", serde_json::json!({}))
                    .await
                    .expect("list");
                if list["hosts"].as_array().is_some_and(|a| !a.is_empty()) {
                    return mux;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            panic!("host did not register in time");
        }

        async fn teardown(self) {
            let _ = self.stop_tx.send(());
            let _ = self.host_task.await;
            for task in self.bg_tasks {
                task.abort();
            }
        }
    }

    #[tokio::test]
    async fn end_to_end_nested_pqc_screenshare_with_kuipa_fleet_seal_and_mock_rdp() {
        let viewer_id = IdentityKeyPair::generate(TEST_SUITE.sig()).expect("viewer id");
        let mock_rdp = TcpListener::bind("127.0.0.1:0").await.expect("mock rdp");
        let mock_rdp_addr = mock_rdp.local_addr().expect("mock addr");
        let rdp_server = tokio::spawn(async move {
            let (mut sock, _) = mock_rdp.accept().await.expect("accept mock rdp");
            let mut buf = [0u8; 32];
            let n = sock.read(&mut buf).await.expect("read rdp");
            assert_eq!(&buf[..n], b"X224-CONN-REQ");
            sock.write_all(b"X224-CONN-CFM").await.expect("write rdp");
        });

        let profile = ProfileConfig {
            mode: ProfileMode::Local,
            backend: DisplayBackend::Rdp,
            persistent: false,
            local_target: Some(mock_rdp_addr.to_string()),
            rdp_tls_sha256: Some("deadbeef".repeat(8).parse().expect("pin")),
            ..ProfileConfig::default()
        };
        let mut cluster = TestCluster::start(
            "gw-sandbox",
            false,
            "desktop",
            profile,
            &[(viewer_id.peer_id(), "laptop")],
            Some(("corp-screenshare-hosts", [0x5a; 16])),
        )
        .await;
        let viewer_mux = cluster.connect_viewer(&viewer_id).await;

        let start_val = mgmt_call(
            &viewer_mux,
            "screenshare.start",
            serde_json::json!({ "host": "gw-sandbox", "profile": "desktop" }),
        )
        .await
        .expect("start");
        let start_reply: SessionStartReply = serde_json::from_value(start_val).expect("parse");

        let trust_dir = std::env::temp_dir().join(format!("pqpn-ss-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&trust_dir);
        let store = KnownHostStore::new(trust_dir.join("known_hosts"));

        let verified = connect_and_verify(
            &viewer_mux,
            ConnectParams {
                suite: TEST_SUITE,
                client_identity: &viewer_id,
                expected_host_name: Some("workstation"),
                trust: HostTrustPolicy::kuipa_seal(
                    &cluster.trusted_seals,
                    Some((&store, cluster.gw_peer)),
                ),
                start_reply,
            },
        )
        .await
        .expect("E2E connect and fleet seal verify");

        assert_eq!(
            verified.trust(),
            &TrustOutcome::FleetSeal {
                seal_name: "corp-screenshare-hosts".to_owned()
            }
        );
        assert_eq!(
            verified
                .handoff()
                .transport
                .cert_sha256()
                .map(|p| p.to_string())
                .as_deref(),
            Some("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
        );

        let (addr_tx, addr_rx) = tokio::sync::oneshot::channel();
        let bridge = tokio::spawn(verified.serve_one_loopback(
            "127.0.0.1:0".parse().expect("loopback addr"),
            move |bound, _| {
                let _ = addr_tx.send(bound);
            },
        ));
        let mut rdp_client = TcpStream::connect(addr_rx.await.expect("addr"))
            .await
            .expect("connect viewer bridge");
        rdp_client.write_all(b"X224-CONN-REQ").await.expect("write");
        let mut reply = [0u8; 13];
        rdp_client.read_exact(&mut reply).await.expect("read");
        assert_eq!(&reply, b"X224-CONN-CFM");
        drop(rdp_client);

        bridge.await.expect("bridge join").expect("bridge ok");
        rdp_server.await.expect("mock rdp join");
        cluster.teardown().await;
        let _ = std::fs::remove_dir_all(&trust_dir);
    }

    #[tokio::test]
    async fn console_mode_requires_consent_and_pins_cert() {
        // Public-only P-256 test certificate (no private key) for PEM -> DER SHA-256 pinning.
        const TEST_CONSOLE_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBdzCCAR6gAwIBAgIUa3cpKf86ypx7I7NfGP01TfSyDNMwCgYIKoZIzj0EAwIw\n\
FzEVMBMGA1UEAwwMcHFwbi10ZXN0LWNhMB4XDTI2MTIxNjEyMTIyM1oXDTM2MTIx\n\
MzEyMTIyM1owFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZI\n\
zj0DAQcDQgAEyHKBU4Jvk6Lv7Yi8xzgHKW6/K+dsrv/5mdoJzdOBIAyZGwXryjqy\n\
CBHzo+KgsGASXpnnAJcZWFHF9iyvOL3z3qNLMEkwDAYDVR0TAQH/BAIwADAOBgNV\n\
HQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwFAYDVR0RBA0wC4IJbG9j\n\
YWxob3N0MAoGCCqGSM49BAMCA0cAMEQCIDW7AG4MFTMe80fcjYZ0UzUorSxxM/LW\n\
l+LyQ66SP5XDAiBJWSqD7RGCmxDPAhwi5WVJ1kHYCeqcs+Ro2P0kx/oa5Q==\n\
-----END CERTIFICATE-----\n";

        let dir = std::env::temp_dir().join(format!("pqpn-ss-console-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let cert = dir.join("rdp-tls.crt");
        let key = dir.join("rdp-tls.key");
        std::fs::write(&cert, TEST_CONSOLE_CERT_PEM).expect("write cert");
        std::fs::write(&key, "console-test-secret\n").expect("write secret");

        let denied = ProfileConfig {
            mode: ProfileMode::Console,
            local_target: Some("127.0.0.1:13389".to_owned()),
            console_prompt: Some(true),
            console_prompt_command: Some(vec!["/bin/false".to_owned()]),
            grd_cert_path: Some(cert.clone()),
            ..ProfileConfig::default()
        };
        let s1: ScreenshareSessionId = "s1".parse().unwrap();
        let s2: ScreenshareSessionId = "s2".parse().unwrap();
        let s3: ScreenshareSessionId = "s3".parse().unwrap();
        assert!(
            RunningBackend::start(&s1, &denied, None, &dir, Some("alice"))
                .await
                .is_err()
        );

        let non_loopback = ProfileConfig {
            mode: ProfileMode::Console,
            local_target: Some("192.0.2.10:3389".to_owned()),
            console_prompt: Some(true),
            console_prompt_command: Some(vec!["/bin/true".to_owned()]),
            ..ProfileConfig::default()
        };
        assert!(
            RunningBackend::start(&s2, &non_loopback, None, &dir, Some("alice"))
                .await
                .is_err()
        );

        let allowed = ProfileConfig {
            mode: ProfileMode::Console,
            local_target: Some("127.0.0.1:13389".to_owned()),
            console_prompt: Some(true),
            console_prompt_command: Some(vec![
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                "test \"$PQPN_SCREENSHARE_VIEWER\" = 'alice (abcd)'".to_owned(),
            ]),
            grd_cert_path: Some(cert.clone()),
            rdp_username: Some("alice".to_owned()),
            rdp_secret_file: Some(key.clone()),
            ..ProfileConfig::default()
        };
        let running = RunningBackend::start(&s3, &allowed, None, &dir, Some("alice (abcd)"))
            .await
            .expect("approved console backend");
        assert!(running.target().cert_sha256().is_some());
        running.stop().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn connect_pinned(
        mux: &TunnelMux,
        viewer_id: &IdentityKeyPair,
        host_peer: PeerId,
        start_reply: SessionStartReply,
    ) -> VerifiedViewerSession {
        connect_and_verify(
            mux,
            ConnectParams {
                suite: TEST_SUITE,
                client_identity: viewer_id,
                expected_host_name: None,
                trust: HostTrustPolicy::Tofu(TofuBackend::in_memory(Some(host_peer), |_, _| {
                    TofuDecision::Reject
                })),
                start_reply,
            },
        )
        .await
        .expect("connect pinned")
    }

    #[tokio::test]
    async fn multi_viewer_shadowing_enforces_view_only_and_isolation() {
        let owner_id = IdentityKeyPair::generate(TEST_SUITE.sig()).expect("owner id");
        let shadow_id = IdentityKeyPair::generate(TEST_SUITE.sig()).expect("shadow id");

        let profile = ProfileConfig {
            mode: ProfileMode::IronRdp,
            backend: DisplayBackend::IronRdp,
            persistent: false,
            ..ProfileConfig::default()
        };
        let mut cluster = TestCluster::start(
            "workstation",
            true,
            "desktop",
            profile,
            &[
                (owner_id.peer_id(), "alice-laptop"),
                (shadow_id.peer_id(), "bob-helpdesk"),
            ],
            None,
        )
        .await;
        let owner_mux = cluster.connect_viewer(&owner_id).await;
        let shadow_mux = cluster.connect_viewer(&shadow_id).await;

        let start_val = mgmt_call(
            &owner_mux,
            "screenshare.start",
            serde_json::json!({ "host": "workstation", "profile": "desktop", "geometry": "640x360" }),
        )
        .await
        .expect("start");
        let start_reply: SessionStartReply = serde_json::from_value(start_val).expect("parse");
        let session_id = start_reply.session_id.clone();

        let owner_sess =
            connect_pinned(&owner_mux, &owner_id, cluster.host_peer, start_reply).await;
        assert!(!owner_sess.handoff().caps.view_only);
        let mut owner_viewer = EmbeddedRdpViewer::connect_session(owner_sess, 640, 360)
            .await
            .expect("owner connect");
        let owner_frame = owner_viewer
            .capture_complete_frame()
            .await
            .expect("owner frame");
        assert_eq!((owner_frame.width, owner_frame.height), (640, 360));

        assert!(
            mgmt_call(
                &shadow_mux,
                "screenshare.attach",
                serde_json::json!({ "session_id": session_id, "takeover": "true" }),
            )
            .await
            .is_err()
        );

        let shadow_val = mgmt_call(
            &shadow_mux,
            "screenshare.attach",
            serde_json::json!({ "session_id": session_id, "shadow": "true" }),
        )
        .await
        .expect("shadow attach");
        let shadow_reply: SessionStartReply =
            serde_json::from_value(shadow_val).expect("parse shadow");
        let shadow_sess =
            connect_pinned(&shadow_mux, &shadow_id, cluster.host_peer, shadow_reply).await;
        assert!(shadow_sess.handoff().caps.view_only);
        assert_eq!(
            shadow_sess.handoff().clipboard_policy(),
            pqpn_transport::ClipboardPolicy::Disabled
        );

        let mut shadow_viewer = EmbeddedRdpViewer::connect_session(shadow_sess, 640, 360)
            .await
            .expect("shadow connect");
        let shadow_frame = shadow_viewer
            .capture_complete_frame()
            .await
            .expect("shadow frame");
        assert_eq!((shadow_frame.width, shadow_frame.height), (640, 360));
        shadow_viewer.shutdown().await.expect("shadow shutdown");

        // Owner session stays alive after shadow viewer disconnects.
        owner_viewer
            .send_input([ironrdp_input::Operation::MouseMove(
                ironrdp_input::MousePosition { x: 100, y: 100 },
            )])
            .await
            .expect("owner still alive");
        owner_viewer.shutdown().await.expect("owner shutdown");

        cluster.teardown().await;
    }

    #[tokio::test]
    async fn end_to_end_native_ironrdp_host_and_embedded_viewer_over_gateway_splice() {
        let viewer_id = IdentityKeyPair::generate(TEST_SUITE.sig()).expect("viewer id");
        let profile = ProfileConfig {
            mode: ProfileMode::IronRdp,
            backend: DisplayBackend::Rdp,
            persistent: false,
            ..ProfileConfig::default()
        };
        let mut cluster = TestCluster::start(
            "ironrdp-host",
            false,
            "native",
            profile,
            &[(viewer_id.peer_id(), "embedded-client")],
            Some(("ironrdp-fleet", [0x99; 16])),
        )
        .await;
        let viewer_mux = cluster.connect_viewer(&viewer_id).await;

        let start_val = mgmt_call(
            &viewer_mux,
            "screenshare.start",
            serde_json::json!({
                "host": "ironrdp-host",
                "profile": "native",
                "geometry": "640x360"
            }),
        )
        .await
        .expect("start");
        let start_reply: SessionStartReply = serde_json::from_value(start_val).expect("parse");

        let verified = connect_and_verify(
            &viewer_mux,
            ConnectParams {
                suite: TEST_SUITE,
                client_identity: &viewer_id,
                expected_host_name: None,
                trust: HostTrustPolicy::kuipa_seal(&cluster.trusted_seals, None),
                start_reply,
            },
        )
        .await
        .expect("E2E verified");
        assert!(verified.handoff().transport.is_plain_in_e2e());

        let mut viewer = EmbeddedRdpViewer::connect_session(verified, 640, 360)
            .await
            .expect("embedded viewer connect");
        let frame = viewer
            .capture_complete_frame()
            .await
            .expect("capture complete frame");
        assert_eq!((frame.width, frame.height), (640, 360));
        assert_eq!(frame.pixel(10, 10), Some([0x22, 0x77, 0xdd, 0xff]));
        assert_eq!(frame.pixel(200, 10), Some([0x44, 0xbb, 0x44, 0xff]));
        assert_eq!(frame.pixel(400, 10), Some([0xdd, 0x44, 0x33, 0xff]));
        viewer.shutdown().await.expect("shutdown");

        cluster.teardown().await;
    }

    #[tokio::test]
    async fn splice_token_bound_to_outer_session_rejects_same_peer_other_connection() {
        let viewer_id = IdentityKeyPair::generate(TEST_SUITE.sig()).expect("viewer id");
        let profile = ProfileConfig {
            mode: ProfileMode::IronRdp,
            backend: DisplayBackend::IronRdp,
            persistent: false,
            ..ProfileConfig::default()
        };
        let mut cluster = TestCluster::start(
            "ironrdp-host",
            false,
            "native",
            profile,
            &[(viewer_id.peer_id(), "laptop")],
            Some(("ironrdp-fleet", [0x77; 16])),
        )
        .await;

        // Open TWO distinct outer pqpn/v1 sessions using the EXACT SAME viewer PeerId.
        let viewer_mux_a = cluster.connect_viewer(&viewer_id).await;
        let viewer_mux_b = cluster.connect_viewer(&viewer_id).await;
        assert_ne!(viewer_mux_a.session_id(), viewer_mux_b.session_id());

        let start_val = mgmt_call(
            &viewer_mux_a,
            "screenshare.start",
            serde_json::json!({ "host": "ironrdp-host", "profile": "native" }),
        )
        .await
        .expect("start on mux A");
        let start_reply: SessionStartReply = serde_json::from_value(start_val).expect("parse");

        // Attempting to redeem mux A's viewer_token on mux B (same PeerId,
        // different outer SessionId) must fail closed AND burn the pending splice.
        let stolen = connect_and_verify(
            &viewer_mux_b,
            ConnectParams {
                suite: TEST_SUITE,
                client_identity: &viewer_id,
                expected_host_name: None,
                trust: HostTrustPolicy::kuipa_seal(&cluster.trusted_seals, None),
                start_reply: start_reply.clone(),
            },
        )
        .await;
        assert!(stolen.is_err(), "other outer connection must be rejected");

        // The burned splice slot must also refuse subsequent redemption on mux A.
        let burned = connect_and_verify(
            &viewer_mux_a,
            ConnectParams {
                suite: TEST_SUITE,
                client_identity: &viewer_id,
                expected_host_name: None,
                trust: HostTrustPolicy::kuipa_seal(&cluster.trusted_seals, None),
                start_reply,
            },
        )
        .await;
        assert!(burned.is_err(), "burned splice token must not be reusable");

        cluster.teardown().await;
    }

    #[tokio::test]
    async fn e2e_handoff_binding_rejects_cross_profile_or_session_swap() {
        let viewer_id = IdentityKeyPair::generate(TEST_SUITE.sig()).expect("viewer id");
        let profile = ProfileConfig {
            mode: ProfileMode::IronRdp,
            backend: DisplayBackend::IronRdp,
            persistent: false,
            ..ProfileConfig::default()
        };
        let mut cluster = TestCluster::start(
            "ironrdp-host",
            false,
            "native",
            profile,
            &[(viewer_id.peer_id(), "laptop")],
            Some(("ironrdp-fleet", [0x88; 16])),
        )
        .await;
        let viewer_mux = cluster.connect_viewer(&viewer_id).await;

        let start_val = mgmt_call(
            &viewer_mux,
            "screenshare.start",
            serde_json::json!({ "host": "ironrdp-host", "profile": "native" }),
        )
        .await
        .expect("start");
        let mut tampered_reply: SessionStartReply =
            serde_json::from_value(start_val).expect("parse");
        // Simulate a malicious gateway cross-wiring the viewer onto a different profile.
        tampered_reply.profile = "wrong-profile".to_owned();

        let err = connect_and_verify(
            &viewer_mux,
            ConnectParams {
                suite: TEST_SUITE,
                client_identity: &viewer_id,
                expected_host_name: None,
                trust: HostTrustPolicy::kuipa_seal(&cluster.trusted_seals, None),
                start_reply: tampered_reply,
            },
        )
        .await
        .err()
        .expect("mismatched profile in E2eHandoff must fail closed");
        assert!(
            matches!(err, Error::Trust(_)),
            "expected Error::Trust binding mismatch, got: {err}"
        );

        cluster.teardown().await;
    }
}
