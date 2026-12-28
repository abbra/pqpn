//! `pqpn send` and `pqpn receive`: standalone end-to-end encrypted P2P file drop.

use std::future::Future;
use std::io::{self, IsTerminal as _, Write as _};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use clap::Args;
use pqpn_crypto::{KemKeyPair, PeerId};
use pqpn_screenshare::{
    AutoAcceptConsent, FileDropConsentHook, FileDropOutboundItem, FileDropReceiveEvent,
    FileDropReceiverAgent, FileDropReceiverConfig, FileTransferEvent, FileTransferSource,
    FleetAttestSigner, HostTrustMode, HostTrustPolicy, IncomingFileDropOffer, KnownHostStore,
    SanitizedFileName, SealId, SendFilesParams, TofuBackend, TofuDecision, TransferLimits,
    TrustOutcome, default_host_transfer_dir, list_file_drop_receivers, send_files_e2e,
};
use tokio::sync::{Mutex, mpsc};

use crate::config::CliError;
use crate::mgmt_cli::{self, DirectoryArgs};
use crate::screenshare_cli::{known_hosts_path, load_saved_seals, parse_trust_mode};

/// Strip ASCII/Unicode control characters and `BiDi` override/isolate code points
/// before displaying untrusted remote strings in a terminal.
fn sanitize_terminal_text(raw: &str) -> String {
    raw.chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{200E}'
                        | '\u{200F}'
                        | '\u{061C}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{FEFF}'
                )
        })
        .take(256)
        .collect()
}

/// Arguments of `pqpn send`.
#[derive(Debug, Args)]
pub(crate) struct SendArgs {
    /// List online file-drop receivers on the gateway and exit.
    #[arg(long)]
    list: bool,
    /// Target device name or peer-ID prefix (see `pqpn send --list`).
    #[arg(required_unless_present = "list")]
    target: Option<String>,
    /// One or more local files to send over nested E2E `pqpn/v1`.
    #[arg(required_unless_present = "list")]
    files: Vec<PathBuf>,
    /// Receiver identity trust mode (`kuipa-seal-or-tofu`, `kuipa-seal`, or `tofu`).
    #[arg(long, value_parser = parse_trust_mode)]
    trust: Option<HostTrustMode>,
    /// Accept and pin a previously unseen receiver under TOFU without an interactive prompt.
    #[arg(long)]
    accept_new: bool,
    #[command(flatten)]
    dir: DirectoryArgs,
}

/// Arguments of `pqpn receive`.
#[derive(Debug, Args)]
pub(crate) struct ReceiveArgs {
    /// Directory where incoming verified files are saved atomically.
    #[arg(long = "dir", value_name = "PATH")]
    dir_out: Option<PathBuf>,
    /// Accept incoming files from authorized senders without per-file interactive confirmation.
    #[arg(long)]
    auto_accept: bool,
    /// Explicitly restrict allowed senders to these 64-hex peer IDs (repeat for several).
    #[arg(long = "allow-peer")]
    allow_peers: Vec<PeerId>,
    /// Maximum single-file size accepted locally, in MiB (default: 256 MiB).
    #[arg(long)]
    max_file_mb: Option<u64>,
    /// Path to ML-DSA fleet attestation key (`identity.json` or `.sealed`) for shared `kuipa` seal proof.
    #[arg(long)]
    fleet_attest_key: Option<PathBuf>,
    /// 32-hex `kuipa` `SealId` matching `--fleet-attest-key`.
    #[arg(long)]
    fleet_seal_id: Option<SealId>,
    #[command(flatten)]
    dir: DirectoryArgs,
}

struct TerminalConsentHook {
    dest_dir: PathBuf,
    prompt_lock: Arc<Mutex<()>>,
}

impl FileDropConsentHook for TerminalConsentHook {
    fn approve<'a>(
        &'a self,
        offer: &'a IncomingFileDropOffer,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        let sender_name = sanitize_terminal_text(
            offer
                .sender_label
                .as_deref()
                .unwrap_or(&offer.sender_peer_id.short_fingerprint()),
        );
        let sender_fp = offer.sender_peer_id.short_fingerprint();
        let file_name = sanitize_terminal_text(offer.file_name.as_str());
        let size_bytes = offer.size_bytes;
        let dest_dir = self.dest_dir.display().to_string();
        let lock = Arc::clone(&self.prompt_lock);
        Box::pin(async move {
            let _guard = lock.lock().await;
            tokio::task::spawn_blocking(move || {
                if !io::stdin().is_terminal() {
                    eprintln!(
                        "Refusing interactive prompt for `{file_name}` without a TTY (pass --auto-accept for non-interactive mode)."
                    );
                    return false;
                }
                let mut stderr = io::stderr().lock();
                let _ = write!(
                    stderr,
                    "Incoming file `{file_name}` ({size_bytes} bytes) from {sender_name} ({sender_fp}). Save to {dest_dir}? [y/N]: "
                );
                let _ = stderr.flush();
                drop(stderr);
                let mut line = String::new();
                if io::stdin().read_line(&mut line).is_err() {
                    return false;
                }
                matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
            })
            .await
            .unwrap_or(false)
        })
    }
}

async fn print_receivers_list(
    mux: &pqpn_transport::TunnelMux,
    as_json: bool,
) -> Result<(), CliError> {
    if as_json {
        let raw = pqpn_screenshare::mgmt_call(mux, "filedrop.list", serde_json::json!({})).await?;
        println!("{}", serde_json::to_string_pretty(&raw)?);
        return Ok(());
    }
    let reply = list_file_drop_receivers(mux).await?;
    if !reply.enabled {
        println!("Standalone file transfer is disabled on this gateway.");
        return Ok(());
    }
    if reply.receivers.is_empty() {
        println!("No online file-transfer receivers (start `pqpn receive` on a device).");
        return Ok(());
    }
    for r in &reply.receivers {
        let owner = sanitize_terminal_text(r.owner.as_deref().unwrap_or("-"));
        let name = sanitize_terminal_text(&r.name);
        let max_mb = r.max_file_bytes / (1024 * 1024);
        println!(
            "{name:<20}  {}  owner={owner}  max={max_mb}MiB  active={}",
            &r.peer_id[..12.min(r.peer_id.len())],
            r.active_transfers
        );
    }
    Ok(())
}

fn collect_send_items(files: &[PathBuf]) -> Result<Vec<FileDropOutboundItem>, CliError> {
    let mut items = Vec::with_capacity(files.len());
    for path in files {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| format!("cannot access {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "{} must be a regular file (not a symlink or special file)",
                path.display()
            )
            .into());
        }
        let name = SanitizedFileName::from_path(path)
            .map_err(|e| format!("invalid filename {}: {e}", path.display()))?;
        items.push(FileDropOutboundItem {
            name,
            source: FileTransferSource::Path(path.clone()),
        });
    }
    Ok(items)
}

fn prompt_tofu_receiver(host_name: &str, peer_id: PeerId, accept_new: bool) -> TofuDecision {
    if accept_new {
        return TofuDecision::AcceptAndPin;
    }
    tokio::task::block_in_place(|| {
        if !io::stdin().is_terminal() {
            eprintln!(
                "Cannot prompt to trust new receiver without a TTY (pass --accept-new or configure a kuipa fleet seal)."
            );
            return TofuDecision::Reject;
        }
        let safe_host = sanitize_terminal_text(host_name);
        let mut stderr = io::stderr().lock();
        let _ = write!(
            stderr,
            "Trust new receiver `{safe_host}` ({} / {peer_id})? [y/N]: ",
            peer_id.short_fingerprint()
        );
        let _ = stderr.flush();
        drop(stderr);
        let mut answer = String::new();
        if io::stdin().read_line(&mut answer).is_ok()
            && matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
        {
            TofuDecision::AcceptAndPin
        } else {
            TofuDecision::Reject
        }
    })
}

pub(crate) async fn run_send(args: SendArgs) -> Result<(), CliError> {
    let link = mgmt_cli::open_screenshare_link(&args.dir, None).await?;
    if args.list {
        return print_receivers_list(&link.mux, args.dir.json).await;
    }

    let target = args
        .target
        .as_deref()
        .ok_or("missing target device name or peer ID")?;
    let items = collect_send_items(&args.files)?;

    let trust_mode = match args.trust {
        Some(m) => m,
        None => match &link.client_trust_mode {
            Some(s) => s.parse()?,
            None => HostTrustMode::KuipaSealOrTofu,
        },
    };
    let mut seals = load_saved_seals()?;
    seals.extend(link.client_trusted_seals.clone());
    let store = KnownHostStore::new(known_hosts_path());
    let accept_new = args.accept_new;
    let trust = HostTrustPolicy::from_mode(
        trust_mode,
        &seals,
        TofuBackend::file_store(&store, link.mux.peer_id(), move |host_name, peer_id| {
            prompt_tofu_receiver(host_name, peer_id, accept_new)
        }),
    );

    let (prog_tx, mut prog_rx) = mpsc::channel::<FileTransferEvent>(64);
    let prog_task = tokio::spawn(async move {
        while let Some(ev) = prog_rx.recv().await {
            if let FileTransferEvent::Progress {
                transferred_bytes,
                total_bytes,
                ..
            } = ev
            {
                let pct = transferred_bytes
                    .saturating_mul(100)
                    .checked_div(total_bytes)
                    .map_or(100, |p| p.min(100));
                eprint!("\rTransferring... {pct}% ({transferred_bytes}/{total_bytes} bytes)");
                let _ = io::stderr().flush();
            }
        }
        eprintln!();
    });

    let report = send_files_e2e(
        &link.mux,
        SendFilesParams {
            suite: link.suite,
            sender_identity: &link.identity,
            target,
            trust,
            items,
            progress_tx: Some(prog_tx),
        },
    )
    .await?;
    let _ = prog_task.await;

    let trust_note = match &report.trust_outcome {
        TrustOutcome::FleetSeal { seal_name } => format!("kuipa fleet seal `{seal_name}`"),
        TrustOutcome::Pinned => "TOFU pinned".to_owned(),
        TrustOutcome::PinnedNew => "TOFU newly pinned".to_owned(),
        _ => "verified".to_owned(),
    };
    let safe_recv = sanitize_terminal_text(&report.receiver_name);
    for (name, bytes) in &report.sent_files {
        println!("Sent `{name}` ({bytes} bytes) to {safe_recv} ({trust_note}, SHA-256 verified).");
    }
    Ok(())
}

fn prepare_receive_dir(dest_dir: &std::path::Path) -> Result<(), CliError> {
    match std::fs::symlink_metadata(dest_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "{} must be a real directory (not a symlink)",
                    dest_dir.display()
                )
                .into());
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            builder
                .create(dest_dir)
                .map_err(|err| format!("cannot create {}: {err}", dest_dir.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(dest_dir, std::fs::Permissions::from_mode(0o700))
                    .map_err(|err| format!("cannot chmod {}: {err}", dest_dir.display()))?;
            }
        }
        Err(e) => return Err(format!("cannot inspect {}: {e}", dest_dir.display()).into()),
    }
    Ok(())
}

pub(crate) async fn run_receive(args: ReceiveArgs) -> Result<(), CliError> {
    let attest_cfg = match (&args.fleet_attest_key, args.fleet_seal_id) {
        (Some(path), Some(seal_id)) => Some((path.as_path(), seal_id)),
        (None, None) => None,
        _ => {
            return Err(
                "specify both --fleet-attest-key and --fleet-seal-id together (or neither)".into(),
            );
        }
    };
    let link = mgmt_cli::open_screenshare_link(&args.dir, attest_cfg.map(|(p, _)| p)).await?;
    let fleet_signer = match (link.extra_key, attest_cfg) {
        (Some(key), Some((_, seal_id))) => Some(FleetAttestSigner { seal_id, key }),
        (None, None) => None,
        _ => return Err("failed to unlock --fleet-attest-key".into()),
    };

    let dest_dir = args.dir_out.unwrap_or_else(default_host_transfer_dir);
    prepare_receive_dir(&dest_dir)?;

    let mut limits = TransferLimits::default();
    if let Some(mb) = args.max_file_mb {
        let bytes = mb
            .checked_mul(1024 * 1024)
            .filter(|&b| b > 0)
            .ok_or("--max-file-mb must be a positive integer")?;
        limits.max_file_bytes = bytes;
        limits.max_session_bytes = limits.max_session_bytes.max(bytes);
    }

    let consent: Arc<dyn FileDropConsentHook> = if args.auto_accept {
        Arc::new(AutoAcceptConsent)
    } else {
        Arc::new(TerminalConsentHook {
            dest_dir: dest_dir.clone(),
            prompt_lock: Arc::new(Mutex::new(())),
        })
    };

    let kem = KemKeyPair::generate(link.suite.kem())?;
    let peer_fp = link.identity.peer_id().short_fingerprint();
    let (ev_tx, mut ev_rx) = mpsc::channel::<FileDropReceiveEvent>(32);

    let agent = Arc::new(
        FileDropReceiverAgent::new(
            FileDropReceiverConfig {
                destination_dir: dest_dir.clone(),
                allow_any_gateway_sender: args.allow_peers.is_empty(),
                allow_peers: args.allow_peers,
                limits,
            },
            Arc::new(link.identity),
            kem,
            fleet_signer,
            consent,
        )
        .with_events(ev_tx),
    );

    let ev_task = tokio::spawn(async move {
        while let Some(ev) = ev_rx.recv().await {
            match ev {
                FileDropReceiveEvent::Online => {
                    println!(
                        "Listening for E2E file drops ({peer_fp}) -> {} (Ctrl-C to stop).",
                        dest_dir.display()
                    );
                }
                FileDropReceiveEvent::FileSaved {
                    sender_peer_id,
                    sender_label,
                    name,
                    saved_path,
                    size_bytes,
                } => {
                    let who = sanitize_terminal_text(
                        sender_label
                            .as_deref()
                            .unwrap_or(&sender_peer_id.short_fingerprint()),
                    );
                    println!(
                        "Saved `{name}` ({size_bytes} bytes) from {who} -> {} (SHA-256 verified).",
                        saved_path.display()
                    );
                }
                FileDropReceiveEvent::TransferFailed {
                    sender_peer_id,
                    reason,
                } => {
                    eprintln!(
                        "Transfer from {} failed: {}",
                        sender_peer_id.short_fingerprint(),
                        sanitize_terminal_text(&reason)
                    );
                }
            }
        }
    });

    let stop = Box::pin(async {
        let _ = tokio::signal::ctrl_c().await;
    });
    agent.run(link.mux, stop).await?;
    let _ = ev_task.await;
    println!("File-drop receiver stopped cleanly.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    #[test]
    fn cli_send_and_receive_clap_definitions_pass_debug_assert() {
        crate::Cli::command().debug_assert();
    }
}
