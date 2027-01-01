//! Standalone end-to-end encrypted peer-to-peer file drop (`pqpn send` / `pqpn receive`).
//!
//! Built directly on top of the shared `pqpn-file-transfer/v1` engine
//! ([`run_file_transfer_over_stream`](crate::run_file_transfer_over_stream)),
//! nested post-quantum E2E [`E2eChannel`](crate::E2eChannel), and
//! [`HostTrustPolicy`](crate::HostTrustPolicy) (`kuipa` fleet seal or TOFU).
//!
//! Wire flow:
//! 1. Receiver connects to `@pqpn-file-host` (`FILE_DROP_HOST_TARGET`) and registers.
//! 2. Sender calls `filedrop.start` on `@pqpn-mgmt` targeting receiver's name or `PeerId`.
//! 3. Gateway checks `[file_transfer]` / `[access.file_transfer]`, notifies receiver via
//!    `drop.incoming`, and mints single-use `PeerId`+`SessionId`-bound splice tokens.
//! 4. Receiver opens `@pqpn-file-splice/<token>`, Sender opens `@pqpn-file-connect/<token>`.
//! 5. Both run nested `pqpn/v1` + mutual [`E2eSessionBinding`] (`profile = "file-drop"`)
//!    + receiver trust verification (`kuipa` fleet seal / TOFU bound to user-requested target).
//! 6. Both run [`run_file_transfer_over_stream`] over the E2E duplex stream.

use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use pqpn_crypto::{CipherSuite, IdentityKeyPair, KemKeyPair, PeerId};
use pqpn_proto::PeerAuthorizer;
use pqpn_transport::{
    ClipboardPolicy, FILE_DROP_CONNECT_PREFIX, FILE_DROP_HOST_TARGET, FILE_DROP_SPLICE_PREFIX,
    FileTransferPolicy, ScreenshareCaps, TunnelMux,
};
use serde::Deserialize;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

use crate::attest::sign_fleet_attestation;
use crate::e2e::{E2eChannel, E2eHandoff, E2eViewerConfirm};
use crate::error::{Error, Result};
use crate::file_transfer::{
    ActiveFileTransferPolicy, FileTransferCommand, FileTransferDestination, FileTransferEvent,
    FileTransferSource, SanitizedFileName, TransferLimits, TransferRole,
    run_file_transfer_over_stream,
};
use crate::host::FleetAttestSigner;
use crate::trust::{HostTrustIdentity, HostTrustPolicy, TrustOutcome, verify_host_trust};
use crate::types::{DisplayBackend, E2eSessionBinding, RdpTransportMode, ScreenshareSessionId};
use crate::viewer::mgmt_call;

const FILE_DROP_PROFILE: &str = "file-drop";
const MAX_CTRL_LINE: usize = 16 * 1024;
const MAX_CTRL_BUF: usize = MAX_CTRL_LINE * 4;
const E2E_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Receiver entry returned by `filedrop.list`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FileDropReceiverInfo {
    /// Device display label (or short fingerprint if unlabeled).
    pub name: String,
    /// Full 64-hex ML-DSA `PeerId`.
    pub peer_id: String,
    /// Optional owner principal.
    #[serde(default)]
    pub owner: Option<String>,
    /// Effective max single-file byte limit advertised for this receiver.
    #[serde(default)]
    pub max_file_bytes: u64,
    /// Number of currently active file transfers on this receiver.
    #[serde(default)]
    pub active_transfers: u64,
}

/// Snapshot returned by [`list_file_drop_receivers`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FileDropListReply {
    /// Whether standalone file transfer is enabled on the gateway.
    #[serde(default)]
    pub enabled: bool,
    /// Online receivers the caller is authorized to send files to.
    #[serde(default)]
    pub receivers: Vec<FileDropReceiverInfo>,
}

/// Reply returned by `filedrop.start` on `@pqpn-mgmt`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FileDropStartReply {
    /// Unique transfer session identifier bound into the E2E handoff.
    pub transfer_session_id: String,
    /// Target receiver 64-hex `PeerId`.
    pub receiver_peer_id: String,
    /// Target receiver display name.
    pub receiver_name: String,
    /// Single-use 64-hex sender rendezvous token (`@pqpn-file-connect/<token>`).
    pub connect_token: String,
    /// Effective max single-file byte limit negotiated by gateway + receiver.
    pub max_file_bytes: u64,
    /// Unix timestamp after which the gateway terminates the splice.
    pub expires_unix: u64,
}

/// Local policy and storage settings for [`FileDropReceiverAgent`].
#[derive(Debug, Clone)]
pub struct FileDropReceiverConfig {
    /// Directory where incoming verified files are committed atomically.
    pub destination_dir: PathBuf,
    /// Allow any sender admitted by the gateway's `[file_transfer]` / `[access.file_transfer]` policy.
    pub allow_any_gateway_sender: bool,
    /// Explicit local allowlist of sender `PeerId`s (checked when `allow_any_gateway_sender` is false).
    pub allow_peers: Vec<PeerId>,
    /// Transfer size and window limits enforced locally.
    pub limits: TransferLimits,
}

/// Metadata presented to a [`FileDropConsentHook`] when a verified sender offers a file.
#[derive(Debug, Clone)]
pub struct IncomingFileDropOffer {
    /// Transfer session ID bound to the E2E channel.
    pub transfer_session_id: String,
    /// Verified ML-DSA `PeerId` of the remote sender.
    pub sender_peer_id: PeerId,
    /// Optional human-readable sender label from the gateway.
    pub sender_label: Option<String>,
    /// Per-session transfer identifier.
    pub transfer_id: u32,
    /// Sanitized base filename offered by the sender.
    pub file_name: SanitizedFileName,
    /// Advertised file size in bytes.
    pub size_bytes: u64,
}

/// Async consent hook invoked by [`FileDropReceiverAgent`] for each incoming file offer.
pub trait FileDropConsentHook: Send + Sync {
    /// Return `true` to accept and save the file, or `false` to reject it.
    fn approve<'a>(
        &'a self,
        offer: &'a IncomingFileDropOffer,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>>;
}

/// Consent hook that automatically accepts all incoming offers from authorized senders.
#[derive(Debug, Default, Clone, Copy)]
pub struct AutoAcceptConsent;

impl FileDropConsentHook for AutoAcceptConsent {
    fn approve<'a>(
        &'a self,
        _offer: &'a IncomingFileDropOffer,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async { true })
    }
}

/// Receiver-side lifecycle notification emitted by [`FileDropReceiverAgent`].
#[derive(Debug, Clone)]
pub enum FileDropReceiveEvent {
    /// Registered and listening on `@pqpn-file-host`.
    Online,
    /// File transfer completed and passed SHA-256 verification.
    FileSaved {
        /// Verified remote sender `PeerId`.
        sender_peer_id: PeerId,
        /// Optional sender label.
        sender_label: Option<String>,
        /// Sanitized base filename.
        name: SanitizedFileName,
        /// Final committed filesystem path.
        saved_path: PathBuf,
        /// Verified byte count.
        size_bytes: u64,
    },
    /// Transfer failed or was declined.
    TransferFailed {
        /// Remote sender `PeerId`.
        sender_peer_id: PeerId,
        /// Human-readable error reason.
        reason: String,
    },
}

#[derive(Deserialize)]
struct IncomingCtrlMsg {
    #[serde(default)]
    id: u64,
    #[serde(default)]
    ok: Option<bool>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    method: String,
    #[serde(default)]
    params: Option<IncomingDropParams>,
}

#[derive(Deserialize)]
struct IncomingDropParams {
    transfer_session_id: String,
    sender_peer_id: String,
    #[serde(default)]
    sender_label: Option<String>,
    splice_token: String,
    max_file_bytes: u64,
}

struct ExactPeerAuthorizer(PeerId);

impl PeerAuthorizer for ExactPeerAuthorizer {
    fn is_authorized(&self, peer_id: PeerId) -> bool {
        peer_id == self.0
    }
}

/// Long-running receiver agent (`pqpn receive`) listening on `@pqpn-file-host`.
pub struct FileDropReceiverAgent {
    config: FileDropReceiverConfig,
    identity: Arc<IdentityKeyPair>,
    kem: Arc<KemKeyPair>,
    fleet_signer: Option<Arc<FleetAttestSigner>>,
    consent: Arc<dyn FileDropConsentHook>,
    event_tx: Option<mpsc::Sender<FileDropReceiveEvent>>,
    concurrency: Arc<Semaphore>,
}

impl std::fmt::Debug for FileDropReceiverAgent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileDropReceiverAgent")
            .field("destination_dir", &self.config.destination_dir)
            .finish_non_exhaustive()
    }
}

impl FileDropReceiverAgent {
    /// Create a new receiver agent with local policy, identity, and consent hook.
    #[must_use]
    pub fn new(
        config: FileDropReceiverConfig,
        identity: Arc<IdentityKeyPair>,
        kem: KemKeyPair,
        fleet_signer: Option<FleetAttestSigner>,
        consent: Arc<dyn FileDropConsentHook>,
    ) -> Self {
        let slots = config.limits.max_concurrent.max(1);
        Self {
            config,
            identity,
            kem: Arc::new(kem),
            fleet_signer: fleet_signer.map(Arc::new),
            consent,
            event_tx: None,
            concurrency: Arc::new(Semaphore::new(slots)),
        }
    }

    /// Attach an optional channel for receiving structured save/failure notifications.
    #[must_use]
    pub fn with_events(mut self, event_tx: mpsc::Sender<FileDropReceiveEvent>) -> Self {
        self.event_tx = Some(event_tx);
        self
    }

    fn sender_allowed_locally(&self, sender: PeerId) -> bool {
        self.config.allow_any_gateway_sender || self.config.allow_peers.contains(&sender)
    }

    /// Connect to `@pqpn-file-host`, wait for gateway registration ack, and serve
    /// incoming E2E file drops until `stop` resolves.
    ///
    /// # Errors
    ///
    /// Returns an error if opening `@pqpn-file-host` fails or gateway registration
    /// is rejected.
    pub async fn run(
        self: Arc<Self>,
        mux: TunnelMux,
        mut stop: Pin<Box<dyn Future<Output = ()> + Send>>,
    ) -> Result<()> {
        let (stream_id, mut rx) = mux.open_tcp_stream(FILE_DROP_HOST_TARGET).await?;
        let reg_line = format!(
            "{{\"id\":1,\"method\":\"receiver.register\",\"params\":{{\"max_file_bytes\":{}}}}}\n",
            self.config.limits.max_file_bytes
        );
        mux.send_tcp_data(stream_id, reg_line.into_bytes()).await?;

        let mut registered = false;
        let mut line_buf = Vec::<u8>::new();
        loop {
            let chunk = tokio::select! {
                () = &mut stop => break,
                c = rx.recv() => c,
            };
            let Some(bytes) = chunk else {
                break;
            };
            if line_buf.len() + bytes.len() > MAX_CTRL_BUF {
                mux.close_tcp_stream(stream_id).await;
                return Err(Error::Protocol(
                    "gateway file-drop control buffer exceeded limit".to_owned(),
                ));
            }
            line_buf.extend_from_slice(&bytes);
            while let Some(pos) = line_buf.iter().position(|&b| b == b'\n') {
                if pos > MAX_CTRL_LINE {
                    mux.close_tcp_stream(stream_id).await;
                    return Err(Error::Protocol(
                        "gateway file-drop control line exceeded limit".to_owned(),
                    ));
                }
                let raw: Vec<u8> = line_buf.drain(..=pos).collect();
                let Ok(text) = std::str::from_utf8(&raw) else {
                    continue;
                };
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(msg) = serde_json::from_str::<IncomingCtrlMsg>(trimmed) else {
                    continue;
                };
                if !registered && msg.id == 1 && msg.ok.is_some() {
                    if msg.ok == Some(true) {
                        registered = true;
                        if let Some(tx) = &self.event_tx {
                            let _ = tx.send(FileDropReceiveEvent::Online).await;
                        }
                    } else {
                        mux.close_tcp_stream(stream_id).await;
                        return Err(Error::Protocol(format!(
                            "gateway rejected file-drop registration: {}",
                            msg.error.unwrap_or_else(|| "unknown error".to_owned())
                        )));
                    }
                    continue;
                }
                if registered
                    && msg.method == "drop.incoming"
                    && let Some(params) = msg.params
                {
                    self.handle_incoming_drop(&mux, stream_id, params).await;
                }
            }
            if line_buf.len() > MAX_CTRL_LINE {
                mux.close_tcp_stream(stream_id).await;
                return Err(Error::Protocol(
                    "gateway file-drop control line exceeded limit".to_owned(),
                ));
            }
        }

        mux.close_tcp_stream(stream_id).await;
        Ok(())
    }

    async fn handle_incoming_drop(
        self: &Arc<Self>,
        mux: &TunnelMux,
        ctrl_stream_id: u32,
        params: IncomingDropParams,
    ) {
        let Ok(sender_peer_id) = params.sender_peer_id.parse::<PeerId>() else {
            let _ = send_drop_failed(
                mux,
                ctrl_stream_id,
                &params.transfer_session_id,
                "invalid sender_peer_id",
            )
            .await;
            return;
        };

        if !self.sender_allowed_locally(sender_peer_id) {
            let _ = send_drop_failed(
                mux,
                ctrl_stream_id,
                &params.transfer_session_id,
                "sender not allowed by local receiver policy",
            )
            .await;
            return;
        }

        let Ok(permit) = Arc::clone(&self.concurrency).try_acquire_owned() else {
            let _ = send_drop_failed(
                mux,
                ctrl_stream_id,
                &params.transfer_session_id,
                "receiver busy: too many concurrent transfers",
            )
            .await;
            return;
        };

        let agent = Arc::clone(self);
        let splice_mux = mux.clone();
        let tsid = params.transfer_session_id.clone();

        let ready = serde_json::json!({
            "method": "drop.ready",
            "params": { "transfer_session_id": tsid }
        });
        let mut ready_line = ready.to_string();
        ready_line.push('\n');
        if mux
            .send_tcp_data(ctrl_stream_id, ready_line.into_bytes())
            .await
            .is_err()
        {
            return;
        }

        tokio::spawn(async move {
            let _permit: OwnedSemaphorePermit = permit;
            if let Err(err) = agent
                .serve_drop_splice(splice_mux, sender_peer_id, params)
                .await
            {
                tracing::warn!(%sender_peer_id, error = %err, "file-drop receive session failed");
                if let Some(tx) = &agent.event_tx {
                    let _ = tx
                        .send(FileDropReceiveEvent::TransferFailed {
                            sender_peer_id,
                            reason: err.to_string(),
                        })
                        .await;
                }
            }
        });
    }

    async fn accept_drop_e2e(
        &self,
        mux: &TunnelMux,
        sender_peer_id: PeerId,
        params: &IncomingDropParams,
    ) -> Result<E2eChannel<pqpn_proto::Server, crate::e2e::Ready>> {
        let target = format!("{FILE_DROP_SPLICE_PREFIX}{}", params.splice_token);
        let fut = async {
            let (stream_id, rx) = mux.open_tcp_stream(&target).await?;

            let authorizer = ExactPeerAuthorizer(sender_peer_id);
            let e2e_awaiting = E2eChannel::accept_host(
                mux.clone(),
                stream_id,
                rx,
                &self.identity,
                &self.kem,
                &authorizer,
            )
            .await?;

            let session_id: ScreenshareSessionId = params.transfer_session_id.parse()?;
            let binding = E2eSessionBinding::try_new(session_id, FILE_DROP_PROFILE, mux.peer_id())?;
            let fleet_attestation = match &self.fleet_signer {
                Some(signer) => Some(sign_fleet_attestation(
                    &signer.key,
                    signer.seal_id,
                    self.identity.peer_id(),
                    e2e_awaiting.handshake_hash(),
                )?),
                None => None,
            };
            let handoff = E2eHandoff::new(
                binding.clone(),
                DisplayBackend::IronRdp,
                RdpTransportMode::PlainInE2e,
                ScreenshareCaps {
                    view_only: true,
                    clipboard: ClipboardPolicy::Disabled,
                    audio: false,
                    file_transfer: FileTransferPolicy::ToHost,
                    max_session_secs: 3600,
                },
                fleet_attestation,
            );
            let e2e_confirm = e2e_awaiting.send_handoff(&handoff).await?;
            let (e2e, confirm) = e2e_confirm.recv_viewer_confirm().await?;
            if confirm.binding != binding {
                e2e.close().await;
                return Err(Error::Trust(
                    "sender E2E confirmation did not match transfer session or gateway".to_owned(),
                ));
            }
            Ok(e2e)
        };
        tokio::time::timeout(E2E_HANDSHAKE_TIMEOUT, fut)
            .await
            .map_err(|_| Error::Protocol("timed out during E2E file-drop handshake".to_owned()))?
    }

    async fn serve_drop_splice(
        &self,
        mux: TunnelMux,
        sender_peer_id: PeerId,
        params: IncomingDropParams,
    ) -> Result<()> {
        let e2e = self.accept_drop_e2e(&mux, sender_peer_id, &params).await?;

        let mut limits = self.config.limits;
        if params.max_file_bytes > 0 {
            limits.max_file_bytes = limits.max_file_bytes.min(params.max_file_bytes);
        }
        limits.max_session_bytes = limits.max_session_bytes.max(limits.max_file_bytes);

        let (cmd_tx, cmd_rx) = mpsc::channel::<FileTransferCommand>(32);
        let (ev_tx, mut ev_rx) = mpsc::channel::<FileTransferEvent>(64);
        let duplex = e2e.into_duplex();

        // Enforce receive-only direction on the receiver side (ToHost + Host role).
        let io_task = tokio::spawn(run_file_transfer_over_stream(
            duplex,
            TransferRole::Host,
            ActiveFileTransferPolicy::ToHost,
            limits,
            cmd_rx,
            ev_tx,
        ));

        while let Some(ev) = ev_rx.recv().await {
            match ev {
                FileTransferEvent::IncomingOffer {
                    transfer_id,
                    name,
                    size_bytes,
                } => {
                    let offer = IncomingFileDropOffer {
                        transfer_session_id: params.transfer_session_id.clone(),
                        sender_peer_id,
                        sender_label: params.sender_label.clone(),
                        transfer_id,
                        file_name: name,
                        size_bytes,
                    };
                    if self.consent.approve(&offer).await {
                        let _ = cmd_tx
                            .send(FileTransferCommand::Accept {
                                transfer_id,
                                destination: FileTransferDestination::Directory(
                                    self.config.destination_dir.clone(),
                                ),
                            })
                            .await;
                    } else {
                        let _ = cmd_tx
                            .send(FileTransferCommand::Reject {
                                transfer_id,
                                reason: "declined by recipient".to_owned(),
                            })
                            .await;
                    }
                }
                FileTransferEvent::Completed {
                    outbound: false,
                    name,
                    size_bytes,
                    saved_path: Some(saved_path),
                    ..
                } => {
                    if let Some(tx) = &self.event_tx {
                        let _ = tx
                            .send(FileDropReceiveEvent::FileSaved {
                                sender_peer_id,
                                sender_label: params.sender_label.clone(),
                                name,
                                saved_path,
                                size_bytes,
                            })
                            .await;
                    }
                }
                FileTransferEvent::Failed { reason, .. } => {
                    if let Some(tx) = &self.event_tx {
                        let _ = tx
                            .send(FileDropReceiveEvent::TransferFailed {
                                sender_peer_id,
                                reason,
                            })
                            .await;
                    }
                }
                _ => {}
            }
        }

        drop(cmd_tx);
        match io_task.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(e),
            Err(e) => Err(Error::Protocol(format!("file-drop task panicked: {e}"))),
        }
    }
}

async fn send_drop_failed(
    mux: &TunnelMux,
    stream_id: u32,
    transfer_session_id: &str,
    error: &str,
) -> Result<()> {
    let msg = serde_json::json!({
        "method": "drop.failed",
        "params": {
            "transfer_session_id": transfer_session_id,
            "error": error,
        }
    });
    let mut line = msg.to_string();
    line.push('\n');
    mux.send_tcp_data(stream_id, line.into_bytes()).await?;
    Ok(())
}

/// Query `filedrop.list` on `@pqpn-mgmt`.
///
/// # Errors
///
/// Returns an error if the management RPC fails or returns malformed JSON.
pub async fn list_file_drop_receivers(mux: &TunnelMux) -> Result<FileDropListReply> {
    let val = mgmt_call(mux, "filedrop.list", serde_json::json!({})).await?;
    Ok(serde_json::from_value(val)?)
}

/// One file queued for sending via [`send_files_e2e`].
#[derive(Debug, Clone)]
pub struct FileDropOutboundItem {
    /// Sanitized base filename presented to the recipient.
    pub name: SanitizedFileName,
    /// Data source (streaming file path or in-memory bytes).
    pub source: FileTransferSource,
}

/// Outcome of a completed [`send_files_e2e`] batch.
#[derive(Debug, Clone)]
pub struct FileDropSendReport {
    /// Target receiver display name.
    pub receiver_name: String,
    /// Verified target receiver ML-DSA `PeerId`.
    pub receiver_peer_id: PeerId,
    /// How the receiver's identity was verified (`kuipa` fleet seal or TOFU).
    pub trust_outcome: TrustOutcome,
    /// Files verified as completed by the receiver (`(name, bytes)`).
    pub sent_files: Vec<(SanitizedFileName, u64)>,
}

/// Parameters for [`send_files_e2e`].
pub struct SendFilesParams<'a, F>
where
    F: FnOnce(&str, PeerId) -> crate::trust::TofuDecision,
{
    /// Post-quantum cipher suite for the nested E2E `pqpn/v1` handshake.
    pub suite: CipherSuite,
    /// Sender's ML-DSA identity key pair.
    pub sender_identity: &'a IdentityKeyPair,
    /// Target receiver device name or peer-ID prefix requested by the user.
    pub target: &'a str,
    /// Trust verification policy for the receiver's ML-DSA identity.
    pub trust: HostTrustPolicy<'a, F>,
    /// Files to transmit in order over the verified E2E channel.
    pub items: Vec<FileDropOutboundItem>,
    /// Optional progress/event observer channel.
    pub progress_tx: Option<mpsc::Sender<FileTransferEvent>>,
}

async fn connect_drop_e2e<F>(
    mux: &TunnelMux,
    requested_target: &str,
    start: &FileDropStartReply,
    suite: CipherSuite,
    sender_identity: &IdentityKeyPair,
    trust: HostTrustPolicy<'_, F>,
) -> Result<(
    E2eChannel<pqpn_proto::Client, crate::e2e::Ready>,
    PeerId,
    TrustOutcome,
)>
where
    F: FnOnce(&str, PeerId) -> crate::trust::TofuDecision,
{
    let receiver_peer_id: PeerId = start.receiver_peer_id.parse().map_err(|_| {
        Error::Protocol(format!(
            "gateway returned invalid receiver_peer_id `{}`",
            start.receiver_peer_id
        ))
    })?;

    // If the user requested a hex PeerId (or >=8-char hex prefix), enforce that
    // the gateway's reply matches it before starting the handshake.
    let target_trimmed = requested_target.trim();
    if target_trimmed.len() >= 8
        && target_trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        && !receiver_peer_id
            .to_string()
            .starts_with(&target_trimmed.to_ascii_lowercase())
    {
        return Err(Error::Trust(format!(
            "gateway returned receiver peer_id {} that does not match requested target `{target_trimmed}`",
            receiver_peer_id.short_fingerprint()
        )));
    }

    let connect_target = format!("{FILE_DROP_CONNECT_PREFIX}{}", start.connect_token);
    let fut = async {
        let (stream_id, rx) = mux.open_tcp_stream(&connect_target).await?;

        let e2e_awaiting = E2eChannel::connect_client(
            mux.clone(),
            stream_id,
            rx,
            suite,
            sender_identity,
            receiver_peer_id,
        )
        .await?;
        let handshake_hash = e2e_awaiting.handshake_hash().to_vec();
        let (e2e_confirm, handoff) = e2e_awaiting.recv_handoff().await?;

        let expected_session_id: ScreenshareSessionId = start.transfer_session_id.parse()?;
        let expected_binding =
            E2eSessionBinding::try_new(expected_session_id, FILE_DROP_PROFILE, mux.peer_id())?;
        if handoff.binding != expected_binding {
            e2e_confirm.close().await;
            return Err(Error::Trust(
                "receiver E2E handoff binding did not match transfer session or gateway".to_owned(),
            ));
        }

        // Bind TOFU verification strictly to the user-requested target name so a
        // compromised gateway cannot bypass an existing pin by renaming receiver_name.
        let trust_host_name = if target_trimmed.is_empty() {
            start.receiver_name.as_str()
        } else {
            target_trimmed
        };
        let trust_outcome = match verify_host_trust(
            &HostTrustIdentity {
                host_name: trust_host_name,
                host_peer_id: receiver_peer_id,
                suite,
                handshake_hash: &handshake_hash,
                attestation: handoff.fleet_attestation.as_ref(),
            },
            trust,
        ) {
            Ok(outcome) => outcome,
            Err(err) => {
                e2e_confirm.close().await;
                return Err(err);
            }
        };

        let e2e = e2e_confirm
            .send_viewer_confirm(&E2eViewerConfirm::new(expected_binding))
            .await?;
        Ok((e2e, receiver_peer_id, trust_outcome))
    };
    tokio::time::timeout(E2E_HANDSHAKE_TIMEOUT, fut)
        .await
        .map_err(|_| Error::Protocol("timed out during E2E file-drop handshake".to_owned()))?
}

async fn drive_outbound_batch(
    items: Vec<FileDropOutboundItem>,
    max_concurrent: usize,
    cmd_tx: mpsc::Sender<FileTransferCommand>,
    mut ev_rx: mpsc::Receiver<FileTransferEvent>,
    progress_tx: Option<mpsc::Sender<FileTransferEvent>>,
) -> Result<Vec<(SanitizedFileName, u64)>> {
    let total_files = items.len();
    let mut queued: VecDeque<(u32, FileDropOutboundItem)> = items
        .into_iter()
        .enumerate()
        .map(|(idx, item)| {
            let tid = u32::try_from(idx + 1)
                .map_err(|_| Error::Protocol("too many files in batch".to_owned()))?;
            Ok((tid, item))
        })
        .collect::<Result<_>>()?;
    let mut in_flight = HashSet::new();
    let mut sent_files = Vec::with_capacity(total_files);
    let mut failure: Option<String> = None;

    let max_conc = max_concurrent.max(1);
    while !queued.is_empty() || !in_flight.is_empty() {
        while in_flight.len() < max_conc
            && let Some((tid, item)) = queued.pop_front()
        {
            in_flight.insert(tid);
            cmd_tx
                .send(FileTransferCommand::SendFile {
                    transfer_id: tid,
                    name: item.name,
                    source: item.source,
                })
                .await
                .map_err(|_| Error::Protocol("file transfer engine closed early".to_owned()))?;
        }

        let Some(ev) = ev_rx.recv().await else {
            failure = Some("file transfer stream closed before completion".to_owned());
            break;
        };
        if let Some(ptx) = &progress_tx {
            let _ = ptx.try_send(ev.clone());
        }
        match ev {
            FileTransferEvent::Completed {
                transfer_id,
                outbound: true,
                name,
                size_bytes,
                ..
            } => {
                in_flight.remove(&transfer_id);
                sent_files.push((name, size_bytes));
            }
            FileTransferEvent::Failed {
                transfer_id,
                outbound: true,
                reason,
            } => {
                in_flight.remove(&transfer_id);
                failure = Some(reason);
                break;
            }
            _ => {}
        }
    }

    drop(cmd_tx);
    if let Some(reason) = failure {
        return Err(Error::Protocol(format!("file transfer failed: {reason}")));
    }
    Ok(sent_files)
}

/// Request a gateway file-drop splice, verify the receiver's identity via nested
/// E2E `pqpn/v1` + `HostTrustPolicy`, and send every file in `params.items`.
///
/// # Errors
///
/// Returns an error if authorization, E2E trust verification, or any file transfer
/// fails or is declined by the recipient.
pub async fn send_files_e2e<F>(
    mux: &TunnelMux,
    params: SendFilesParams<'_, F>,
) -> Result<FileDropSendReport>
where
    F: FnOnce(&str, PeerId) -> crate::trust::TofuDecision,
{
    if params.items.is_empty() {
        return Err(Error::Protocol("no files specified to send".to_owned()));
    }
    let reply_val = mgmt_call(
        mux,
        "filedrop.start",
        serde_json::json!({ "target": params.target }),
    )
    .await?;
    let start: FileDropStartReply = serde_json::from_value(reply_val)?;
    let (e2e, receiver_peer_id, trust_outcome) = connect_drop_e2e(
        mux,
        params.target,
        &start,
        params.suite,
        params.sender_identity,
        params.trust,
    )
    .await?;

    let max_file_bytes = if start.max_file_bytes > 0 {
        start.max_file_bytes
    } else {
        TransferLimits::default().max_file_bytes
    };
    let limits = TransferLimits {
        max_file_bytes,
        max_session_bytes: TransferLimits::default()
            .max_session_bytes
            .max(max_file_bytes),
        ..TransferLimits::default()
    };

    let (cmd_tx, cmd_rx) = mpsc::channel::<FileTransferCommand>(32);
    let (ev_tx, ev_rx) = mpsc::channel::<FileTransferEvent>(64);
    let duplex = e2e.into_duplex();

    // Enforce send-only direction on the sender side (Viewer + ToHost) so a
    // malicious receiver cannot inject unsolicited IncomingOffer frames.
    let io_task = tokio::spawn(run_file_transfer_over_stream(
        duplex,
        TransferRole::Viewer,
        ActiveFileTransferPolicy::ToHost,
        limits,
        cmd_rx,
        ev_tx,
    ));

    let res = drive_outbound_batch(
        params.items,
        limits.max_concurrent,
        cmd_tx,
        ev_rx,
        params.progress_tx,
    )
    .await;
    let _ = io_task.await;
    let sent_files = res?;

    Ok(FileDropSendReport {
        receiver_name: start.receiver_name,
        receiver_peer_id,
        trust_outcome,
        sent_files,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::Duration;

    use pqpn_transport::{FileDropConfig, Gateway, GatewayConfig, PeerAllowlist, Tunnel};

    use super::*;
    use crate::attest::TrustedFleetSeal;
    use crate::trust::{HostTrustMode, TofuBackend, TofuDecision};
    use crate::types::SealId;

    const SUITE: CipherSuite = CipherSuite::MlKem768MlDsa65Aes256Gcm;

    async fn connect_mux(
        gw_peer: PeerId,
        id: &IdentityKeyPair,
        gw: Arc<Gateway>,
    ) -> (
        TunnelMux,
        tokio::task::JoinHandle<pqpn_transport::Result<()>>,
    ) {
        let (c, s) = tokio::io::duplex(262_144);
        let task = tokio::spawn(gw.serve_h2_io(s));
        let mut mux = Tunnel::new()
            .connect_over_io(c, "gw.test")
            .await
            .unwrap()
            .handshake(SUITE, id, gw_peer)
            .await
            .unwrap()
            .into_multiplexed();
        mux.wait_route_config().await.unwrap();
        (mux, task)
    }

    /// Gateway with file drop on, where Alice owns both the desktop and the laptop.
    fn alice_gateway(gw_id: IdentityKeyPair, desktop: PeerId, laptop: PeerId) -> Arc<Gateway> {
        let gateway = Arc::new(Gateway::with_config(
            gw_id,
            KemKeyPair::generate(SUITE.kem()).unwrap(),
            PeerAllowlist::AllowAny,
            GatewayConfig {
                file_drop: FileDropConfig {
                    enabled: true,
                    allow_any_receiver: true,
                    ..FileDropConfig::default()
                },
                ..GatewayConfig::default()
            },
        ));
        gateway.reload_peer_labels(HashMap::from([
            (desktop, "alice-desktop".to_owned()),
            (laptop, "alice-laptop".to_owned()),
        ]));
        gateway.reload_peer_owners(HashMap::from([
            (desktop, "alice@IPA.TEST".to_owned()),
            (laptop, "alice@IPA.TEST".to_owned()),
        ]));
        gateway
    }

    fn private_temp_dir(peer: PeerId) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pqpn-filedrop-test-{}-{}",
            std::process::id(),
            peer.short_fingerprint()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    /// Six files of different sizes and contents.
    fn batch_files() -> Vec<(String, Vec<u8>)> {
        (0..6u8)
            .map(|idx| {
                let data = (0..251)
                    .cycle()
                    .skip(usize::from(idx))
                    .take(16_384 + usize::from(idx) * 1024)
                    .collect();
                (format!("batch-{idx}.bin"), data)
            })
            .collect()
    }

    #[tokio::test]
    async fn standalone_file_drop_transfers_six_files_e2e_through_gateway() {
        let gw_id = IdentityKeyPair::generate(SUITE.sig()).unwrap();
        let gw_peer = gw_id.peer_id();

        let recv_id = Arc::new(IdentityKeyPair::generate(SUITE.sig()).unwrap());
        let recv_peer = recv_id.peer_id();
        let recv_kem = KemKeyPair::generate(SUITE.kem()).unwrap();

        let send_id = IdentityKeyPair::generate(SUITE.sig()).unwrap();
        let send_peer = send_id.peer_id();

        let fleet_key = IdentityKeyPair::generate(SUITE.sig()).unwrap();
        let fleet_peer = fleet_key.peer_id();
        let seal_id = SealId::from_bytes([0x5a; 16]);

        let gateway = alice_gateway(gw_id, recv_peer, send_peer);

        let (recv_mux, t1) = connect_mux(gw_peer, &recv_id, Arc::clone(&gateway)).await;
        let (send_mux, t2) = connect_mux(gw_peer, &send_id, Arc::clone(&gateway)).await;

        let tmp_dir = private_temp_dir(recv_peer);

        let (recv_ev_tx, mut recv_ev_rx) = mpsc::channel(16);
        let agent = Arc::new(
            FileDropReceiverAgent::new(
                FileDropReceiverConfig {
                    destination_dir: tmp_dir.clone(),
                    allow_any_gateway_sender: true,
                    allow_peers: Vec::new(),
                    limits: TransferLimits::default(),
                },
                Arc::clone(&recv_id),
                recv_kem,
                Some(FleetAttestSigner {
                    seal_id,
                    key: fleet_key,
                }),
                Arc::new(AutoAcceptConsent),
            )
            .with_events(recv_ev_tx),
        );

        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let recv_task = tokio::spawn(agent.run(
            recv_mux,
            Box::pin(async move {
                let _ = stop_rx.await;
            }),
        ));

        // Wait until receiver registers on @pqpn-file-host and gets gateway ack.
        let ev = tokio::time::timeout(Duration::from_secs(5), recv_ev_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(ev, FileDropReceiveEvent::Online));

        // Sender discovers receiver via filedrop.list.
        let list = list_file_drop_receivers(&send_mux).await.unwrap();
        assert!(list.enabled);
        assert_eq!(list.receivers.len(), 1);
        assert_eq!(list.receivers[0].name, "alice-desktop");

        // Send 6 files (> max_concurrent = 4) to exercise batching + streaming.
        let expected = batch_files();
        let items = expected
            .iter()
            .map(|(name, data)| FileDropOutboundItem {
                name: SanitizedFileName::try_new(name).unwrap(),
                source: FileTransferSource::Bytes(data.clone()),
            })
            .collect();

        let seals = vec![TrustedFleetSeal {
            name: "corp-devices".to_owned(),
            seal_id,
            pubkey_or_peer_id: fleet_peer.to_string(),
        }];
        let policy = HostTrustPolicy::from_mode(
            HostTrustMode::KuipaSeal,
            &seals,
            TofuBackend::in_memory(None, |_, _| TofuDecision::Reject),
        );

        let report = send_files_e2e(
            &send_mux,
            SendFilesParams {
                suite: SUITE,
                sender_identity: &send_id,
                target: "alice-desktop",
                trust: policy,
                items,
                progress_tx: None,
            },
        )
        .await
        .unwrap();

        assert_eq!(report.receiver_name, "alice-desktop");
        assert_eq!(report.receiver_peer_id, recv_peer);
        assert_eq!(
            report.trust_outcome,
            TrustOutcome::FleetSeal {
                seal_name: "corp-devices".to_owned(),
            }
        );
        assert_eq!(report.sent_files.len(), 6);

        for (name, payload) in &expected {
            assert_eq!(&std::fs::read(tmp_dir.join(name)).unwrap(), payload);
        }

        let _ = stop_tx.send(());
        let _ = recv_task.await;
        t1.abort();
        t2.abort();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn connect_drop_e2e_rejects_gateway_name_spoof_and_hex_prefix_mismatch() {
        let gw_id = IdentityKeyPair::generate(SUITE.sig()).unwrap();
        let gw_kem = KemKeyPair::generate(SUITE.kem()).unwrap();
        let gw_peer = gw_id.peer_id();
        let send_id = IdentityKeyPair::generate(SUITE.sig()).unwrap();
        let real_recv_peer = IdentityKeyPair::generate(SUITE.sig()).unwrap().peer_id();
        let spoofed_recv_peer = IdentityKeyPair::generate(SUITE.sig()).unwrap().peer_id();

        let gateway = Arc::new(Gateway::with_config(
            gw_id,
            gw_kem,
            PeerAllowlist::AllowAny,
            GatewayConfig::default(),
        ));
        let (send_mux, t_gw) = connect_mux(gw_peer, &send_id, Arc::clone(&gateway)).await;

        // Hex prefix target must match receiver_peer_id BEFORE connecting (H1).
        let hex_prefix = format!("{real_recv_peer}")[..12].to_owned();
        let bad_reply = FileDropStartReply {
            transfer_session_id: "ft-bad".to_owned(),
            receiver_peer_id: spoofed_recv_peer.to_string(),
            receiver_name: "attacker-renamed".to_owned(),
            connect_token: "a".repeat(64),
            expires_unix: 0,
            max_file_bytes: 1024,
        };
        let policy = HostTrustPolicy::from_mode(
            HostTrustMode::Tofu,
            &[],
            TofuBackend::in_memory(Some(real_recv_peer), |_, _| TofuDecision::AcceptAndPin),
        );
        let err = connect_drop_e2e(&send_mux, &hex_prefix, &bad_reply, SUITE, &send_id, policy)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("does not match requested target"),
            "unexpected error: {err}"
        );

        t_gw.abort();
    }
}
