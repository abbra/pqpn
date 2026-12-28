//! Display backends managed by the screenshare host agent.
//!
//! Supported host modes:
//! - **Rootless Podman RDP sandbox** (`mode = "container"`): runs a hardened
//!   `--read-only --cap-drop=ALL --security-opt=no-new-privileges` container
//!   (`contrib/screenshare/Containerfile`) exposing Weston or native `IronRDP`
//!   strictly on a bind-mounted `0600` Unix domain socket (or `podman exec -i`
//!   stdio when running inside a `podman machine` VM).
//! - **Local RDP bridge** (`mode = "local"`): bridges to an existing local
//!   RDP server on loopback or Unix socket.
//! - **Console attach** (`mode = "console"`): shares the active logged-in
//!   desktop after mandatory local user consent.
//! - **Native in-process `IronRDP`** (`mode = "ironrdp"`): serves `plain-in-e2e`
//!   directly over the E2E duplex channel with zero local ports.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::task::{Context, Poll};
use std::time::Duration;

use pqpn_transport::{ClipboardPolicy, FileTransferPolicy};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpStream, UnixStream};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

use crate::desktop_bridge::DesktopCaptureTarget;
use crate::error::{Error, Result};
use crate::types::{
    DisplayBackend, FrameDimensions, LoopbackSocketAddr, PodmanConnection, ProfileMode,
    RdpTransportMode, ScreenshareSessionId, Sha256Pin, WestonShell,
};

/// One Podman VM reported by `podman machine list --format json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodmanMachineInfo {
    /// Machine / connection name (e.g. `"podman-machine-default"`).
    pub name: String,
    /// Whether the VM is currently running.
    pub running: bool,
    /// Whether this VM is marked as Podman's default machine.
    pub default: bool,
    /// Hypervisor backend (e.g. `"applehv"`, `"libkrun"`, `"qemu"`).
    pub vm_type: String,
}

/// Whether the host runs Podman natively on Linux or requires a `podman machine` VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PodmanHostPlatform {
    /// Native Linux host with local rootless Podman.
    NativeLinux,
    /// Non-Linux host (e.g. macOS) requiring a `podman machine` VM connection.
    RemoteVm,
}

impl PodmanHostPlatform {
    /// Platform classification for the compiled host target.
    #[must_use]
    pub const fn current() -> Self {
        if cfg!(target_os = "linux") {
            Self::NativeLinux
        } else {
            Self::RemoteVm
        }
    }
}

/// External IPC/socket endpoint exposed by a container or local display server.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExternalEndpoint {
    /// Private `0600` Unix domain socket (native Linux rootless Podman or local server).
    Unix(PathBuf),
    /// Validated loopback TCP address (used by `gnome-remote-desktop` / `krdp`).
    Tcp(LoopbackSocketAddr),
    /// Container inside a `podman machine` VM bridged over `podman exec -i`
    /// stdio (zero host TCP ports, `--network=none`).
    PodmanExec {
        /// Running container ID inside the Podman VM.
        container_id: String,
        /// Podman `--connection` name (e.g. `"podman-machine-default"`).
        connection: Option<String>,
        /// Unix socket path inside the container (default `"/run/pqpn-ipc/rdp.sock"`).
        socket_path: String,
    },
}

/// Resolved runtime display target of a running screenshare backend.
///
/// Couples each transport kind strictly with the credentials/pins that are
/// meaningful for it (`EmbeddedIronRdp` and `PlainIronRdp` can never carry
/// RDP TLS pins or NLA secrets).
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BackendTarget {
    /// Native in-process `IronRDP` server (`plain-in-e2e`).
    EmbeddedIronRdp {
        /// Initial framebuffer dimensions.
        dimensions: FrameDimensions,
        /// Optional live desktop capture target (`None` = deterministic test pattern).
        capture: Option<DesktopCaptureTarget>,
    },
    /// External socket or `podman exec` speaking `plain-in-e2e` `IronRDP`.
    PlainIronRdp(ExternalEndpoint),
    /// External socket or `podman exec` speaking `rdp-tls` (`PROTOCOL_SSL`).
    RdpTls {
        /// Local socket or container exec bridge.
        endpoint: ExternalEndpoint,
        /// Ephemeral or configured SHA-256 certificate pin.
        cert_sha256: Option<Sha256Pin>,
        /// Optional RDP username delivered inside E2E handoff.
        username: Option<String>,
        /// Optional ephemeral single-use RDP secret delivered inside E2E handoff.
        secret: Option<String>,
    },
}

impl BackendTarget {
    /// Build the [`RdpTransportMode`] advertised inside `E2eHandoff`.
    #[must_use]
    pub fn to_rdp_transport(&self) -> RdpTransportMode {
        match self {
            Self::EmbeddedIronRdp { .. } | Self::PlainIronRdp(_) => RdpTransportMode::PlainInE2e,
            Self::RdpTls {
                cert_sha256,
                username,
                secret,
                ..
            } => RdpTransportMode::RdpTls {
                cert_sha256: *cert_sha256,
                username: username.clone(),
                secret: secret.clone(),
            },
        }
    }

    /// Whether this target supports concurrent read-only shadow viewers with
    /// host-enforced DLP (`plain-in-e2e` `IronRDP` backends).
    #[must_use]
    pub const fn supports_shadowing(&self) -> bool {
        matches!(self, Self::EmbeddedIronRdp { .. } | Self::PlainIronRdp(_))
    }

    /// Borrow the pinned RDP TLS certificate SHA-256, if any.
    #[must_use]
    pub const fn cert_sha256(&self) -> Option<Sha256Pin> {
        match self {
            Self::RdpTls { cert_sha256, .. } => *cert_sha256,
            Self::EmbeddedIronRdp { .. } | Self::PlainIronRdp(_) => None,
        }
    }
}

impl std::fmt::Debug for BackendTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmbeddedIronRdp {
                dimensions,
                capture,
            } => f
                .debug_struct("EmbeddedIronRdp")
                .field("dimensions", dimensions)
                .field("capture", capture)
                .finish(),
            Self::PlainIronRdp(ep) => f.debug_tuple("PlainIronRdp").field(ep).finish(),
            Self::RdpTls {
                endpoint,
                cert_sha256,
                username,
                secret,
            } => f
                .debug_struct("RdpTls")
                .field("endpoint", endpoint)
                .field("cert_sha256", cert_sha256)
                .field("username", username)
                .field("secret", &secret.as_ref().map(|_| "[REDACTED]"))
                .finish(),
        }
    }
}

/// Configuration for one advertised host profile in `host.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileConfig {
    /// Execution mode (`container`, `local`, `console`, or `ironrdp`).
    #[serde(default)]
    pub mode: ProfileMode,
    /// Display protocol (`rdp` or `ironrdp`).
    #[serde(default)]
    pub backend: DisplayBackend,
    /// Keep session alive across viewer disconnects up to `idle_timeout_secs`.
    #[serde(default)]
    pub persistent: bool,
    /// Idle timeout in seconds once detached.
    pub idle_timeout_secs: Option<u64>,
    /// Container image name (required when `mode = "container"`).
    pub image: Option<String>,
    /// Application command inside the container (e.g. `["firefox", "--kiosk", "..."]`).
    #[serde(default)]
    pub command: Vec<String>,
    /// Weston shell inside the container (`kiosk` or `desktop`).
    #[serde(default)]
    pub shell: WestonShell,
    /// Podman network mode (defaults to `"none"` for strict isolation).
    #[serde(default = "default_network")]
    pub network: String,
    /// Container memory limit (default `"2g"`).
    #[serde(default = "default_memory")]
    pub memory: String,
    /// Container CPU quota (default `"2"`).
    #[serde(default = "default_cpus")]
    pub cpus: String,
    /// Container PID limit (default `256`).
    #[serde(default = "default_pids")]
    pub pids_limit: u32,
    /// Expose `/dev/dri/renderD128` into the container (default `false`).
    #[serde(default)]
    pub gpu: bool,
    /// Local RDP target address (`127.0.0.1:3389` or `unix:/path/to.sock`) when `mode = "local"`.
    pub local_target: Option<String>,
    /// Optional pinned SHA-256 cert fingerprint for `mode = "local"` / `"console"`.
    pub rdp_tls_sha256: Option<Sha256Pin>,
    /// Optional static username for `mode = "local"` (avoid plaintext secrets in config; prefer ephemeral).
    pub rdp_username: Option<String>,
    /// Optional path to a `0600` file holding the local RDP secret.
    pub rdp_secret_file: Option<PathBuf>,
    /// Per-profile clipboard ceiling (`disabled`, `to-host`, `from-host`, `bidirectional`).
    #[serde(default, with = "crate::types::serde_opt_clipboard_policy")]
    pub clipboard: Option<ClipboardPolicy>,
    /// Per-profile file transfer ceiling (`disabled`, `to-host`, `from-host`, `bidirectional`).
    #[serde(default, with = "crate::types::serde_opt_file_transfer_policy")]
    pub file_transfer: Option<FileTransferPolicy>,
    /// Per-profile maximum single file size in bytes (falls back to host default).
    pub max_file_bytes: Option<u64>,
    /// Per-profile staging directory for incoming/outgoing file transfers.
    pub transfer_dir: Option<PathBuf>,
    /// Per-profile audio flag.
    pub audio: Option<bool>,
    /// Per-profile view-only lock.
    pub view_only: Option<bool>,
    /// For `mode = "console"`, require local desktop user consent before
    /// attaching (defaults to `true`, fail-closed).
    pub console_prompt: Option<bool>,
    /// Optional custom consent command for `mode = "console"` (exit 0 = allow).
    pub console_prompt_command: Option<Vec<String>>,
    /// Optional path to `gnome-remote-desktop` / `krdp` TLS cert PEM for
    /// automatic SHA-256 pinning in `mode = "console"`.
    pub grd_cert_path: Option<PathBuf>,
    /// Capture source for native `IronRDP` server modes (`"test-pattern"`,
    /// `"mutter"`, or `"virtual"`).
    pub capture: Option<String>,
    /// Optional `podman --connection` / `podman machine` VM name (or `"auto"`)
    /// for `mode = "container"`. Auto-detected on macOS when omitted.
    pub podman_connection: Option<PodmanConnection>,
}

fn default_network() -> String {
    "none".to_owned()
}
fn default_memory() -> String {
    "2g".to_owned()
}
fn default_cpus() -> String {
    "2".to_owned()
}
fn default_pids() -> u32 {
    256
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            mode: ProfileMode::Container,
            backend: DisplayBackend::Rdp,
            persistent: false,
            idle_timeout_secs: None,
            image: Some("localhost/pqpn-sandbox-rdp:dev".to_owned()),
            command: Vec::new(),
            shell: WestonShell::Kiosk,
            network: default_network(),
            memory: default_memory(),
            cpus: default_cpus(),
            pids_limit: default_pids(),
            gpu: false,
            local_target: None,
            rdp_tls_sha256: None,
            rdp_username: None,
            rdp_secret_file: None,
            clipboard: None,
            file_transfer: None,
            max_file_bytes: None,
            transfer_dir: None,
            audio: None,
            view_only: None,
            console_prompt: None,
            console_prompt_command: None,
            grd_cert_path: None,
            capture: None,
            podman_connection: None,
        }
    }
}

#[derive(Debug)]
enum BackendCleanup {
    None,
    PodmanContainer {
        container_id: String,
        podman_connection: Option<String>,
        session_dir: PathBuf,
    },
    GrdEphemeralCreds,
}

/// Running backend session handle owned by the host agent.
#[derive(Debug)]
pub struct RunningBackend {
    target: BackendTarget,
    cleanup: BackendCleanup,
}

impl RunningBackend {
    /// Resolved runtime display target of this backend.
    #[must_use]
    pub const fn target(&self) -> &BackendTarget {
        &self.target
    }

    /// Start a backend instance for `session_id` according to `profile`.
    ///
    /// # Errors
    ///
    /// Returns an error if container startup, certificate generation, local
    /// consent confirmation, or endpoint validation fails.
    pub async fn start(
        session_id: &ScreenshareSessionId,
        profile: &ProfileConfig,
        geometry: Option<FrameDimensions>,
        runtime_root: &Path,
        viewer_summary: Option<&str>,
    ) -> Result<Self> {
        let dimensions = geometry.unwrap_or(FrameDimensions::DEFAULT_HD);
        match profile.mode {
            ProfileMode::Container => {
                start_podman_rdp(session_id, profile, dimensions, runtime_root).await
            }
            ProfileMode::Local => start_local_rdp(profile).await,
            ProfileMode::Console => start_console_rdp(profile, dimensions, viewer_summary).await,
            ProfileMode::IronRdp => {
                let capture = match profile.capture.as_deref() {
                    Some("mutter") => Some(DesktopCaptureTarget::PrimaryMonitor),
                    Some("virtual") => Some(DesktopCaptureTarget::Virtual),
                    Some(mon) if mon != "test-pattern" => {
                        Some(DesktopCaptureTarget::Monitor(mon.to_owned()))
                    }
                    _ => None,
                };
                if capture.is_some() && profile.console_prompt.unwrap_or(true) {
                    confirm_local_console_consent(profile, viewer_summary).await?;
                }
                Ok(Self {
                    target: BackendTarget::EmbeddedIronRdp {
                        dimensions,
                        capture,
                    },
                    cleanup: BackendCleanup::None,
                })
            }
        }
    }

    /// Stop the backend, consuming this handle (removing any Podman container,
    /// clearing ephemeral console credentials, and wiping session files).
    pub async fn stop(self) {
        match self.cleanup {
            BackendCleanup::None => {}
            BackendCleanup::PodmanContainer {
                container_id,
                podman_connection,
                session_dir,
            } => {
                let mut cmd = podman_command(podman_connection.as_deref());
                let _ = cmd
                    .args(["rm", "-f", "-t", "3", &container_id])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .await;
                let _ = tokio::fs::remove_dir_all(session_dir).await;
            }
            BackendCleanup::GrdEphemeralCreds => {
                let _ = Command::new("grdctl")
                    .args(["rdp", "clear-credentials"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .await;
            }
        }
    }
}

fn validate_bind_mount_path(path: &Path) -> Result<()> {
    let s = path.to_string_lossy();
    if s.is_empty() || s.contains(':') || s.contains(',') || s.contains('\n') || s.contains('\0') {
        return Err(Error::Protocol(format!(
            "unsafe characters in Podman bind-mount path `{}`",
            path.display()
        )));
    }
    Ok(())
}

/// Bidirectional stdio wrapper around a spawned `podman exec -i` helper child.
struct ChildStdioDuplex {
    stdin: ChildStdin,
    stdout: ChildStdout,
    _child: Child,
}

impl AsyncRead for ChildStdioDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for ChildStdioDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stdin).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdin).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}

/// Open a bidirectional local async stream to [`ExternalEndpoint`].
///
/// # Errors
///
/// Returns [`Error::Io`] if connecting to the Unix socket or loopback port fails.
pub async fn connect_external_endpoint(
    endpoint: &ExternalEndpoint,
) -> Result<Box<dyn AsyncDuplex + Send + Unpin>> {
    match endpoint {
        ExternalEndpoint::Unix(path) => {
            let s = UnixStream::connect(path).await?;
            Ok(Box::new(s))
        }
        ExternalEndpoint::Tcp(addr) => {
            let s = TcpStream::connect(addr.as_socket_addr()).await?;
            let _ = s.set_nodelay(true);
            Ok(Box::new(s))
        }
        ExternalEndpoint::PodmanExec {
            container_id,
            connection,
            socket_path,
        } => {
            let mut cmd = podman_command(connection.as_deref());
            cmd.args([
                "exec",
                "-i",
                container_id,
                "sh",
                "-c",
                "for b in /usr/local/bin/pqpn /usr/bin/pqpn; do \
                   [ -x \"$b\" ] && exec \"$b\" screenshare bridge-unix --socket \"$1\"; \
                 done; \
                 exec socat STDIO \"UNIX-CONNECT:$1\"",
                "_",
                socket_path,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
            let mut child = cmd.spawn()?;
            let stdin = child
                .stdin
                .take()
                .ok_or_else(|| Error::Protocol("podman exec stdin unavailable".to_owned()))?;
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| Error::Protocol("podman exec stdout unavailable".to_owned()))?;
            Ok(Box::new(ChildStdioDuplex {
                stdin,
                stdout,
                _child: child,
            }))
        }
    }
}

/// Marker supertrait for `AsyncRead + AsyncWrite` used by [`connect_external_endpoint`].
pub trait AsyncDuplex: tokio::io::AsyncRead + tokio::io::AsyncWrite {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + ?Sized> AsyncDuplex for T {}

fn parse_external_endpoint(target: &str) -> Result<ExternalEndpoint> {
    if let Some(path) = target.strip_prefix("unix:") {
        Ok(ExternalEndpoint::Unix(PathBuf::from(path)))
    } else {
        let addr: LoopbackSocketAddr = target.parse().map_err(|_| {
            Error::Protocol(format!(
                "invalid or non-loopback local_target `{target}` (expected loopback IP:port or unix:/path)"
            ))
        })?;
        Ok(ExternalEndpoint::Tcp(addr))
    }
}

async fn start_local_rdp(profile: &ProfileConfig) -> Result<RunningBackend> {
    let target = profile
        .local_target
        .as_deref()
        .ok_or_else(|| Error::Protocol("local profile requires `local_target`".to_owned()))?;
    let endpoint = parse_external_endpoint(target)?;
    let secret = match &profile.rdp_secret_file {
        Some(p) => Some(tokio::fs::read_to_string(p).await?.trim().to_owned()),
        None => None,
    };
    Ok(RunningBackend {
        target: BackendTarget::RdpTls {
            endpoint,
            cert_sha256: profile.rdp_tls_sha256,
            username: profile.rdp_username.clone(),
            secret,
        },
        cleanup: BackendCleanup::None,
    })
}

async fn start_console_rdp(
    profile: &ProfileConfig,
    dimensions: FrameDimensions,
    viewer_summary: Option<&str>,
) -> Result<RunningBackend> {
    if profile.console_prompt.unwrap_or(true) {
        confirm_local_console_consent(profile, viewer_summary).await?;
    }
    if profile.backend == DisplayBackend::IronRdp {
        let capture = match profile.capture.as_deref() {
            Some("virtual") => DesktopCaptureTarget::Virtual,
            Some(mon) if mon != "mutter" => DesktopCaptureTarget::Monitor(mon.to_owned()),
            _ => DesktopCaptureTarget::PrimaryMonitor,
        };
        return Ok(RunningBackend {
            target: BackendTarget::EmbeddedIronRdp {
                dimensions,
                capture: Some(capture),
            },
            cleanup: BackendCleanup::None,
        });
    }
    let target = profile.local_target.as_deref().unwrap_or("127.0.0.1:3389");
    let endpoint = parse_external_endpoint(target)?;

    let cert_sha256 = if let Some(pin) = profile.rdp_tls_sha256 {
        Some(pin)
    } else {
        let cert_path = profile.grd_cert_path.clone().or_else(default_grd_cert_path);
        match cert_path {
            Some(p) if tokio::fs::metadata(&p).await.is_ok() => Some(cert_pem_sha256(&p).await?),
            _ => None,
        }
    };

    let (username, secret, cleanup) = match &profile.rdp_secret_file {
        Some(p) => (
            profile.rdp_username.clone(),
            Some(tokio::fs::read_to_string(p).await?.trim().to_owned()),
            BackendCleanup::None,
        ),
        None => provision_ephemeral_grd_creds(profile.rdp_username.as_deref()).await,
    };

    Ok(RunningBackend {
        target: BackendTarget::RdpTls {
            endpoint,
            cert_sha256,
            username,
            secret,
        },
        cleanup,
    })
}

fn sanitize_viewer_display(input: &str) -> String {
    input
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{200E}'
                        | '\u{200F}'
                )
        })
        .take(160)
        .collect()
}

pub(crate) async fn confirm_local_console_consent(
    profile: &ProfileConfig,
    viewer_summary: Option<&str>,
) -> Result<()> {
    let raw_viewer = viewer_summary.unwrap_or("a remote PQPN viewer");
    let viewer = sanitize_viewer_display(raw_viewer);
    let viewer = if viewer.is_empty() {
        "a remote PQPN viewer".to_owned()
    } else {
        viewer
    };
    let ft_notice = match profile.file_transfer {
        Some(pqpn_transport::FileTransferPolicy::ToHost) => " (file uploads to host enabled)",
        Some(pqpn_transport::FileTransferPolicy::FromHost) => " (file downloads from host enabled)",
        Some(pqpn_transport::FileTransferPolicy::Bidirectional) => {
            " (bidirectional file transfer enabled)"
        }
        _ => "",
    };
    let prompt_text = format!("Allow {viewer} to attach to your desktop session?{ft_notice}");
    let mut cmd = if let Some(custom) = &profile.console_prompt_command {
        let (bin, args) = custom.split_first().ok_or_else(|| {
            Error::Protocol("console_prompt_command must not be empty".to_owned())
        })?;
        let mut c = Command::new(bin);
        c.args(args).env("PQPN_SCREENSHARE_VIEWER", &viewer);
        c
    } else if has_program("zenity").await {
        let mut c = Command::new("zenity");
        c.args([
            "--question",
            "--no-markup",
            "--timeout=30",
            "--title=PQPN Remote Desktop Request",
            "--ok-label=Allow",
            "--cancel-label=Deny",
            "--text",
            &prompt_text,
        ]);
        c
    } else if has_program("kdialog").await {
        let mut c = Command::new("kdialog");
        c.args([
            "--title",
            "PQPN Remote Desktop Request",
            "--yesno",
            &prompt_text,
        ]);
        c
    } else if has_osascript().await {
        let script = "on run argv\n\
             set msg to item 1 of argv\n\
             set res to display dialog msg with title \"PQPN Remote Desktop Request\" \
             buttons {\"Deny\", \"Allow\"} default button \"Deny\" cancel button \"Deny\" \
             giving up after 30\n\
             if gave up of res then error number -128\n\
             if button returned of res is not \"Allow\" then error number -128\n\
             end run";
        let mut c = Command::new("osascript");
        c.args(["-e", script, "--", &prompt_text]);
        c
    } else {
        return Err(Error::Protocol(
            "console consent prompt required, but none of zenity, kdialog, osascript, or console_prompt_command is available".to_owned(),
        ));
    };

    let status = tokio::time::timeout(
        Duration::from_secs(35),
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .status(),
    )
    .await
    .map_err(|_| Error::Protocol("local desktop consent prompt timed out".to_owned()))??;

    if !status.success() {
        return Err(Error::Protocol(
            "local desktop user declined console attachment".to_owned(),
        ));
    }
    Ok(())
}

async fn provision_ephemeral_grd_creds(
    configured_user: Option<&str>,
) -> (Option<String>, Option<String>, BackendCleanup) {
    if !has_program("grdctl").await {
        return (
            configured_user.map(ToOwned::to_owned),
            None,
            BackendCleanup::None,
        );
    }
    let user = configured_user.unwrap_or("pqpn-console").to_owned();
    let mut raw = [0u8; 16];
    if pqpn_crypto::kdf::fill_random(&mut raw).is_err() {
        return (Some(user), None, BackendCleanup::None);
    }
    let mut secret = String::with_capacity(32);
    for b in raw {
        let _ = write!(secret, "{b:02x}");
    }
    let ok = Command::new("grdctl")
        .args(["rdp", "set-credentials", &user, &secret])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success());
    if ok {
        (Some(user), Some(secret), BackendCleanup::GrdEphemeralCreds)
    } else {
        (Some(user), None, BackendCleanup::None)
    }
}

fn default_grd_cert_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
        return Some(PathBuf::from(xdg).join("gnome-remote-desktop/rdp-tls.crt"));
    }
    std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".local/share/gnome-remote-desktop/rdp-tls.crt"))
}

async fn has_program(bin: &str) -> bool {
    Command::new(bin)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok()
}

async fn has_osascript() -> bool {
    Command::new("osascript")
        .args(["-e", "return 1"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success())
}

fn podman_command(connection: Option<&str>) -> Command {
    let mut cmd = Command::new("podman");
    if let Some(conn) = connection.filter(|c| !c.is_empty()) {
        cmd.args(["--connection", conn]);
    }
    cmd
}

/// Parse the JSON array returned by `podman machine list --format json`.
#[must_use]
pub fn parse_podman_machine_list(json: &str) -> Vec<PodmanMachineInfo> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(json) else {
        return Vec::new();
    };
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| {
            let raw_name = item.get("Name").and_then(serde_json::Value::as_str)?;
            let name = raw_name.trim().trim_end_matches('*').to_owned();
            if name.is_empty() {
                return None;
            }
            let running = item
                .get("Running")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let default = item
                .get("Default")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or_else(|| raw_name.ends_with('*'));
            let vm_type = item
                .get("VMType")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown")
                .to_owned();
            Some(PodmanMachineInfo {
                name,
                running,
                default,
                vm_type,
            })
        })
        .collect()
}

/// Discover configured `podman machine` VMs on the host (macOS / Linux).
pub async fn detect_podman_machines() -> Vec<PodmanMachineInfo> {
    let Ok(out) = Command::new("podman")
        .args(["machine", "list", "--format", "json"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .await
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_podman_machine_list(&String::from_utf8_lossy(&out.stdout))
}

/// Resolve which `podman --connection` name (if any) should run container
/// sandboxes.
///
/// - On [`PodmanHostPlatform::NativeLinux`], returns `Ok(None)` unless
///   `configured` explicitly asks for a machine name or [`PodmanConnection::Auto`].
/// - On [`PodmanHostPlatform::RemoteVm`] (e.g. macOS) or when
///   `configured == Some(&PodmanConnection::Auto)`, prefers the running
///   default `podman machine` VM, falling back to the first running VM.
///
/// # Errors
///
/// Returns [`Error::Protocol`] when a Podman VM is required but none is
/// running.
pub fn select_podman_connection(
    configured: Option<&PodmanConnection>,
    machines: &[PodmanMachineInfo],
    platform: PodmanHostPlatform,
) -> Result<Option<String>> {
    let need_auto = match configured {
        Some(PodmanConnection::Auto) => true,
        Some(PodmanConnection::Named(explicit)) => return Ok(Some(explicit.clone())),
        None => platform == PodmanHostPlatform::RemoteVm,
    };
    if !need_auto {
        return Ok(None);
    }
    if let Some(m) = machines.iter().find(|m| m.running && m.default) {
        return Ok(Some(m.name.clone()));
    }
    if let Some(m) = machines.iter().find(|m| m.running) {
        return Ok(Some(m.name.clone()));
    }
    if machines.is_empty() {
        return Err(Error::Protocol(
            "no podman machine VM found; initialize and start one with `podman machine init && podman machine start`".to_owned(),
        ));
    }
    let names: Vec<&str> = machines.iter().map(|m| m.name.as_str()).collect();
    Err(Error::Protocol(format!(
        "podman machine VM(s) exist ({}) but none are running; run `podman machine start`",
        names.join(", ")
    )))
}

enum StagedPodmanAssets {
    PlainIronRdp {
        pqpn_bin: Option<PathBuf>,
    },
    RdpTls {
        cert_sha256: Sha256Pin,
        username: Option<String>,
        secret: Option<String>,
    },
}

impl StagedPodmanAssets {
    fn pqpn_bin(&self) -> Option<&Path> {
        match self {
            Self::PlainIronRdp { pqpn_bin } => pqpn_bin.as_deref(),
            Self::RdpTls { .. } => None,
        }
    }

    fn username(&self) -> Option<&str> {
        match self {
            Self::RdpTls { username, .. } => username.as_deref(),
            Self::PlainIronRdp { .. } => None,
        }
    }
}

async fn stage_podman_session_assets(
    profile: &ProfileConfig,
    session_dir: &Path,
    tls_dir: &Path,
    use_vm: bool,
) -> Result<StagedPodmanAssets> {
    match profile.backend {
        DisplayBackend::IronRdp => {
            let pqpn_bin = if cfg!(target_os = "linux") && !use_vm {
                let exe = std::env::current_exe().map_err(|e| {
                    Error::Protocol(format!(
                        "cannot locate pqpn binary for IronRDP sandbox: {e}"
                    ))
                })?;
                // Copy into the per-session 0700 directory so Podman's `:ro,Z` relabels
                // only the temporary copy and never touches host `/usr/bin/pqpn` under SELinux.
                let copy = session_dir.join("pqpn");
                tokio::fs::copy(&exe, &copy).await?;
                tokio::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o755)).await?;
                Some(copy)
            } else {
                // When targeting a `podman machine` VM (e.g. from macOS), never mount a
                // host binary into the Linux container; use the image's built-in `pqpn`.
                None
            };
            Ok(StagedPodmanAssets::PlainIronRdp { pqpn_bin })
        }
        DisplayBackend::Rdp => {
            let cert_path = tls_dir.join("tls.crt");
            let key_path = tls_dir.join("tls.key");
            let cert_sha256 = generate_ephemeral_rdp_cert(&cert_path, &key_path).await?;
            let (username, secret) = prepare_ephemeral_nla_creds(profile, tls_dir).await?;
            Ok(StagedPodmanAssets::RdpTls {
                cert_sha256,
                username,
                secret,
            })
        }
    }
}

async fn await_podman_endpoint(
    cid: &str,
    podman_conn: Option<&str>,
    ipc_dir: &Path,
    session_dir: &Path,
) -> Result<ExternalEndpoint> {
    if let Some(conn) = podman_conn {
        let container_sock = "/run/pqpn-ipc/rdp.sock";
        if !wait_for_container_socket(Some(conn), cid, container_sock).await {
            let mut rm = podman_command(Some(conn));
            let _ = rm.args(["rm", "-f", cid]).status().await;
            let _ = tokio::fs::remove_dir_all(session_dir).await;
            return Err(Error::Protocol(format!(
                "timed out waiting for sandbox RDP socket {container_sock} in podman machine container {cid}"
            )));
        }
        return Ok(ExternalEndpoint::PodmanExec {
            container_id: cid.to_owned(),
            connection: Some(conn.to_owned()),
            socket_path: container_sock.to_owned(),
        });
    }
    let sock_path = ipc_dir.join("rdp.sock");
    if !wait_for_socket(&sock_path).await {
        let mut rm = podman_command(None);
        let _ = rm.args(["rm", "-f", cid]).status().await;
        let _ = tokio::fs::remove_dir_all(session_dir).await;
        return Err(Error::Protocol(format!(
            "timed out waiting for sandbox RDP socket {}",
            sock_path.display()
        )));
    }
    Ok(ExternalEndpoint::Unix(sock_path))
}

async fn start_podman_rdp(
    session_id: &ScreenshareSessionId,
    profile: &ProfileConfig,
    dimensions: FrameDimensions,
    runtime_root: &Path,
) -> Result<RunningBackend> {
    let image = profile
        .image
        .as_deref()
        .ok_or_else(|| Error::Protocol("container profile requires `image`".to_owned()))?;
    let platform = PodmanHostPlatform::current();
    let machines =
        if profile.podman_connection.is_some() || platform == PodmanHostPlatform::RemoteVm {
            detect_podman_machines().await
        } else {
            Vec::new()
        };
    let podman_conn =
        select_podman_connection(profile.podman_connection.as_ref(), &machines, platform)?;

    let session_dir = runtime_root.join(session_id.as_str());
    let tls_dir = session_dir.join("tls");
    let ipc_dir = session_dir.join("ipc");
    validate_bind_mount_path(&tls_dir)?;
    validate_bind_mount_path(&ipc_dir)?;
    {
        use std::os::unix::fs::DirBuilderExt as _;
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(&tls_dir)?;
        builder.create(&ipc_dir)?;
    }
    tokio::fs::set_permissions(&session_dir, std::fs::Permissions::from_mode(0o700)).await?;
    tokio::fs::set_permissions(&tls_dir, std::fs::Permissions::from_mode(0o700)).await?;
    tokio::fs::set_permissions(&ipc_dir, std::fs::Permissions::from_mode(0o700)).await?;

    let assets =
        match stage_podman_session_assets(profile, &session_dir, &tls_dir, podman_conn.is_some())
            .await
        {
            Ok(a) => a,
            Err(e) => {
                let _ = tokio::fs::remove_dir_all(&session_dir).await;
                return Err(e);
            }
        };
    if let Some(bin) = assets.pqpn_bin()
        && let Err(e) = validate_bind_mount_path(bin)
    {
        let _ = tokio::fs::remove_dir_all(&session_dir).await;
        return Err(e);
    }
    let mut cmd = build_podman_run_command(&PodmanRunSpec {
        profile,
        image,
        dimensions,
        tls_dir: &tls_dir,
        ipc_dir: &ipc_dir,
        pqpn_bin: assets.pqpn_bin(),
        rdp_username: assets.username(),
        podman_connection: podman_conn.as_deref(),
    });

    let out = match cmd.output().await {
        Ok(o) => o,
        Err(e) => {
            let _ = tokio::fs::remove_dir_all(&session_dir).await;
            return Err(Error::Io(e));
        }
    };
    if !out.status.success() {
        let _ = tokio::fs::remove_dir_all(&session_dir).await;
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(Error::Protocol(format!(
            "podman run failed for `{image}`: {}",
            stderr.trim()
        )));
    }
    let cid = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let endpoint =
        await_podman_endpoint(&cid, podman_conn.as_deref(), &ipc_dir, &session_dir).await?;
    let target = match assets {
        StagedPodmanAssets::PlainIronRdp { .. } => BackendTarget::PlainIronRdp(endpoint),
        StagedPodmanAssets::RdpTls {
            cert_sha256,
            username,
            secret,
        } => BackendTarget::RdpTls {
            endpoint,
            cert_sha256: Some(cert_sha256),
            username,
            secret,
        },
    };

    Ok(RunningBackend {
        target,
        cleanup: BackendCleanup::PodmanContainer {
            container_id: cid,
            podman_connection: podman_conn,
            session_dir,
        },
    })
}

struct PodmanRunSpec<'a> {
    profile: &'a ProfileConfig,
    image: &'a str,
    dimensions: FrameDimensions,
    tls_dir: &'a Path,
    ipc_dir: &'a Path,
    pqpn_bin: Option<&'a Path>,
    rdp_username: Option<&'a str>,
    podman_connection: Option<&'a str>,
}

fn build_podman_run_args(spec: &PodmanRunSpec<'_>) -> Vec<String> {
    let profile = spec.profile;
    let use_vm = spec.podman_connection.is_some();
    let mut args = Vec::new();
    if let Some(conn) = spec.podman_connection.filter(|c| !c.is_empty()) {
        args.push("--connection".to_owned());
        args.push(conn.to_owned());
    }
    args.extend(
        [
            "run",
            "-d",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--userns=keep-id:uid=1000,gid=1000",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=512m",
            "--tmpfs",
            "/home/sandbox:rw,nosuid,nodev,size=512m,U",
            "--shm-size=256m",
        ]
        .into_iter()
        .map(ToOwned::to_owned),
    );
    args.push(format!("--pids-limit={}", profile.pids_limit));
    args.push(format!("--memory={}", profile.memory));
    args.push(format!("--cpus={}", profile.cpus));
    args.push(format!("--network={}", profile.network));
    if profile.gpu && !use_vm {
        args.push("--device".to_owned());
        args.push("/dev/dri/renderD128".to_owned());
    }
    let mount_opts = if use_vm { "ro" } else { "ro,Z" };
    args.push("-v".to_owned());
    args.push(format!(
        "{}:/run/pqpn-tls:{mount_opts}",
        spec.tls_dir.display()
    ));
    if use_vm {
        // Inside a `podman machine` VM, Unix sockets cannot traverse virtiofs,
        // so keep `/run/pqpn-ipc` on container tmpfs and bridge via `podman exec -i`.
        args.push("--tmpfs".to_owned());
        args.push("/run/pqpn-ipc:rw,nosuid,nodev,size=16m,U".to_owned());
    } else {
        args.push("-v".to_owned());
        args.push(format!("{}:/run/pqpn-ipc:Z", spec.ipc_dir.display()));
    }
    if let Some(pqpn_bin) = spec.pqpn_bin {
        args.push("-v".to_owned());
        args.push(format!("{}:/usr/local/bin/pqpn:ro,Z", pqpn_bin.display()));
    }
    if profile.backend == DisplayBackend::IronRdp {
        args.push("-e".to_owned());
        args.push("PQPN_BACKEND=ironrdp".to_owned());
        args.push("-e".to_owned());
        args.push(format!(
            "PQPN_AUDIO={}",
            u8::from(profile.audio.unwrap_or(true))
        ));
    }
    args.push("-e".to_owned());
    args.push(format!("PQPN_WIDTH={}", spec.dimensions.width()));
    args.push("-e".to_owned());
    args.push(format!("PQPN_HEIGHT={}", spec.dimensions.height()));
    args.push("-e".to_owned());
    args.push(format!("PQPN_SHELL={}", profile.shell));
    args.push("-e".to_owned());
    args.push(format!("PQPN_PERSISTENT={}", u8::from(profile.persistent)));
    if let Some(user) = spec.rdp_username {
        args.push("-e".to_owned());
        args.push(format!("PQPN_RDP_USER={user}"));
    }
    args.push(spec.image.to_owned());
    args.extend(profile.command.iter().cloned());
    args
}

fn build_podman_run_command(spec: &PodmanRunSpec<'_>) -> Command {
    let mut cmd = Command::new("podman");
    cmd.args(build_podman_run_args(spec));
    cmd
}

async fn wait_for_socket(sock_path: &Path) -> bool {
    for _ in 0..100 {
        if tokio::fs::metadata(sock_path).await.is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

async fn wait_for_container_socket(
    connection: Option<&str>,
    cid: &str,
    container_sock: &str,
) -> bool {
    for _ in 0..100 {
        let mut cmd = podman_command(connection);
        let ready = cmd
            .args(["exec", cid, "test", "-S", container_sock])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .is_ok_and(|s| s.success());
        if ready {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    false
}

async fn prepare_ephemeral_nla_creds(
    profile: &ProfileConfig,
    tls_dir: &Path,
) -> Result<(Option<String>, Option<String>)> {
    let Some(user) = &profile.rdp_username else {
        return Ok((None, None));
    };
    let mut raw = [0u8; 16];
    pqpn_crypto::kdf::fill_random(&mut raw)
        .map_err(|e| Error::Protocol(format!("rng failed: {e}")))?;
    let mut secret = String::with_capacity(32);
    for b in raw {
        let _ = write!(secret, "{b:02x}");
    }
    let pass_path = tls_dir.join("rdp.pass");
    {
        use tokio::io::AsyncWriteExt as _;
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create_new(true).mode(0o600);
        let mut file = opts.open(&pass_path).await?;
        file.write_all(format!("{secret}\n").as_bytes()).await?;
        file.flush().await?;
    }
    Ok((Some(user.clone()), Some(secret)))
}

async fn generate_ephemeral_rdp_cert(cert_path: &Path, key_path: &Path) -> Result<Sha256Pin> {
    let status = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=pqpn-sandbox",
            "-keyout",
        ])
        .arg(key_path)
        .arg("-out")
        .arg(cert_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .await?;
    if !status.status.success() {
        return Err(Error::Protocol(format!(
            "openssl cert generation failed: {}",
            String::from_utf8_lossy(&status.stderr).trim()
        )));
    }
    std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600))?;
    std::fs::set_permissions(cert_path, std::fs::Permissions::from_mode(0o644))?;

    cert_pem_sha256(cert_path).await
}

async fn cert_pem_sha256(cert_path: &Path) -> Result<Sha256Pin> {
    let pem = tokio::fs::read(cert_path).await?;
    let ders = pqpn_crypto::pem_certs_to_der(&pem)
        .map_err(|e| Error::Protocol(format!("invalid PEM certificate: {e}")))?;
    let leaf = ders
        .first()
        .ok_or_else(|| Error::Protocol("PEM file contains no certificates".to_owned()))?;
    let digest = pqpn_transport::cert_der_sha256(leaf)?;
    Ok(Sha256Pin::from_bytes(digest))
}

/// Diagnostic check results for `pqpn screenshare host --check`.
#[derive(Debug, Clone)]
pub struct HostCheckReport {
    /// Whether `podman` is available in `$PATH`.
    pub podman_ok: bool,
    /// Whether `openssl` is available in `$PATH`.
    pub openssl_ok: bool,
    /// Discovered `podman machine` VMs (populated on macOS or Linux hosts with Podman VMs).
    pub podman_machines: Vec<PodmanMachineInfo>,
    /// Per-profile readiness notes (`profile_name -> Ok/Err message`).
    pub profiles: BTreeMap<String, std::result::Result<String, String>>,
}

/// Check host readiness for all configured profiles.
pub async fn check_host_readiness(profiles: &BTreeMap<String, ProfileConfig>) -> HostCheckReport {
    let podman_ok = Command::new("podman")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success());
    let openssl_ok = Command::new("openssl")
        .arg("version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success());
    let podman_machines = if podman_ok {
        detect_podman_machines().await
    } else {
        Vec::new()
    };
    let mut results = BTreeMap::new();
    for (name, prof) in profiles {
        let res = check_profile_readiness(prof, podman_ok, openssl_ok, &podman_machines).await;
        results.insert(name.clone(), res);
    }
    HostCheckReport {
        podman_ok,
        openssl_ok,
        podman_machines,
        profiles: results,
    }
}

async fn check_profile_readiness(
    prof: &ProfileConfig,
    podman_ok: bool,
    openssl_ok: bool,
    podman_machines: &[PodmanMachineInfo],
) -> std::result::Result<String, String> {
    match prof.mode {
        ProfileMode::Container => {
            if !podman_ok {
                return Err("podman binary not found".to_owned());
            }
            if prof.backend != DisplayBackend::IronRdp && !openssl_ok {
                return Err("openssl binary not found".to_owned());
            }
            let conn = select_podman_connection(
                prof.podman_connection.as_ref(),
                podman_machines,
                PodmanHostPlatform::current(),
            )
            .map_err(|e| e.to_string())?;
            let Some(img) = &prof.image else {
                return Err("missing `image` field".to_owned());
            };
            let mut cmd = podman_command(conn.as_deref());
            let exists = cmd
                .args(["image", "exists", img])
                .status()
                .await
                .is_ok_and(|s| s.success());
            if !exists {
                return Err(match conn {
                    Some(c) => {
                        format!("container image `{img}` not pulled/built in podman machine `{c}`")
                    }
                    None => format!("container image `{img}` not pulled/built locally"),
                });
            }
            Ok(match conn {
                Some(c) => format!("container image `{img}` present in podman machine `{c}`"),
                None => format!("container image `{img}` present"),
            })
        }
        ProfileMode::Local => match &prof.local_target {
            Some(t) => Ok(format!("local RDP bridge -> {t}")),
            None => Err("missing `local_target` field".to_owned()),
        },
        ProfileMode::Console => {
            let target = prof.local_target.as_deref().unwrap_or("127.0.0.1:3389");
            if prof.backend != DisplayBackend::IronRdp
                && let Err(e) = parse_external_endpoint(target)
            {
                return Err(e.to_string());
            }
            if prof.console_prompt.unwrap_or(true)
                && prof.console_prompt_command.is_none()
                && !has_program("zenity").await
                && !has_program("kdialog").await
                && !has_osascript().await
            {
                return Err(
                    "console_prompt enabled, but none of zenity, kdialog, or osascript is installed"
                        .to_owned(),
                );
            }
            let consent = if prof.console_prompt.unwrap_or(true) {
                "consent required"
            } else {
                "no prompt"
            };
            if prof.backend == DisplayBackend::IronRdp {
                Ok(format!("console native IronRDP ({consent})"))
            } else {
                Ok(format!("console RDP attach -> {target} ({consent})"))
            }
        }
        ProfileMode::IronRdp => Ok("embedded native IronRDP server (plain-in-e2e)".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_select_podman_machine_connections() {
        let json = r#"[
            {"Name":"podman-machine-default*","Running":true,"Default":true,"VMType":"applehv"},
            {"Name":"fedora-gpu","Running":false,"Default":false,"VMType":"libkrun"}
        ]"#;
        let machines = parse_podman_machine_list(json);
        assert_eq!(machines.len(), 2);
        assert_eq!(machines[0].name, "podman-machine-default");
        assert!(machines[0].running && machines[0].default);
        assert_eq!(machines[0].vm_type, "applehv");
        assert_eq!(machines[1].name, "fedora-gpu");
        assert!(!machines[1].running);

        // Native Linux defaults to local Podman (None) unless explicitly asked.
        assert_eq!(
            select_podman_connection(None, &machines, PodmanHostPlatform::NativeLinux).unwrap(),
            None
        );
        assert_eq!(
            select_podman_connection(
                Some(&PodmanConnection::Auto),
                &machines,
                PodmanHostPlatform::NativeLinux
            )
            .unwrap(),
            Some("podman-machine-default".to_owned())
        );
        // macOS (RemoteVm) auto-selects the running default machine.
        assert_eq!(
            select_podman_connection(None, &machines, PodmanHostPlatform::RemoteVm).unwrap(),
            Some("podman-machine-default".to_owned())
        );
        // Explicit machine name is preserved verbatim.
        assert_eq!(
            select_podman_connection(
                Some(&PodmanConnection::Named("fedora-gpu".to_owned())),
                &machines,
                PodmanHostPlatform::RemoteVm
            )
            .unwrap(),
            Some("fedora-gpu".to_owned())
        );
        // Stopped machines only -> actionable error on macOS / auto.
        let stopped = vec![machines[1].clone()];
        let err =
            select_podman_connection(None, &stopped, PodmanHostPlatform::RemoteVm).unwrap_err();
        assert!(err.to_string().contains("none are running"));
    }

    #[test]
    fn build_podman_run_args_adapts_for_podman_machine_vm() {
        let prof = ProfileConfig {
            mode: ProfileMode::Container,
            backend: DisplayBackend::IronRdp,
            gpu: true,
            ..ProfileConfig::default()
        };
        let tls = PathBuf::from("/Users/alice/.cache/pqpn-screenshare/s1/tls");
        let ipc = PathBuf::from("/Users/alice/.cache/pqpn-screenshare/s1/ipc");
        let vm_args = build_podman_run_args(&PodmanRunSpec {
            profile: &prof,
            image: "localhost/pqpn-sandbox-gnome:dev",
            dimensions: FrameDimensions::DEFAULT_HD,
            tls_dir: &tls,
            ipc_dir: &ipc,
            pqpn_bin: None,
            rdp_username: None,
            podman_connection: Some("podman-machine-default"),
        });
        assert_eq!(&vm_args[..2], &["--connection", "podman-machine-default"]);
        assert!(vm_args.iter().any(|a| a == "--network=none"));
        assert!(
            vm_args
                .iter()
                .any(|a| a == "/run/pqpn-ipc:rw,nosuid,nodev,size=16m,U")
        );
        assert!(vm_args.iter().any(|a| a == "PQPN_BACKEND=ironrdp"));
        assert!(!vm_args.iter().any(|a| a == "/dev/dri/renderD128"));
        assert!(!vm_args.iter().any(|a| a.contains("/usr/local/bin/pqpn")));

        let local_args = build_podman_run_args(&PodmanRunSpec {
            profile: &prof,
            image: "localhost/pqpn-sandbox-gnome:dev",
            dimensions: FrameDimensions::DEFAULT_HD,
            tls_dir: &tls,
            ipc_dir: &ipc,
            pqpn_bin: Some(Path::new("/run/pqpn/s1/pqpn")),
            rdp_username: None,
            podman_connection: None,
        });
        assert!(!local_args.iter().any(|a| a == "--connection"));
        assert!(local_args.iter().any(|a| a.ends_with(":/run/pqpn-ipc:Z")));
        assert!(local_args.iter().any(|a| a == "/dev/dri/renderD128"));
        assert!(
            local_args
                .iter()
                .any(|a| a.ends_with(":/usr/local/bin/pqpn:ro,Z"))
        );
    }

    #[test]
    fn sanitize_and_validate_reject_control_chars_and_path_traversal() {
        assert_eq!(
            sanitize_viewer_display("alice\n\x07\u{202E}bob"),
            "alicebob"
        );
        assert!("abc-123_XYZ".parse::<ScreenshareSessionId>().is_ok());
        assert!("../etc".parse::<ScreenshareSessionId>().is_err());
        assert!("/tmp/x".parse::<ScreenshareSessionId>().is_err());
        assert!("a:b".parse::<ScreenshareSessionId>().is_err());
        assert!(validate_bind_mount_path(Path::new("/run/pqpn/s1/tls")).is_ok());
        assert!(validate_bind_mount_path(Path::new("/run/pqpn/a:b")).is_err());
    }

    #[test]
    fn profile_config_rejects_unknown_backend_and_clipboard_in_toml() {
        let bad_backend = r#"
mode = "container"
backend = "vnc"
"#;
        assert!(toml::from_str::<ProfileConfig>(bad_backend).is_err());

        let bad_clipboard = r#"
mode = "container"
clipboard = "everywhere"
"#;
        assert!(toml::from_str::<ProfileConfig>(bad_clipboard).is_err());

        let ok_toml = r#"
mode = "container"
backend = "ironrdp"
shell = "desktop"
clipboard = "to-host"
podman_connection = "auto"
"#;
        let parsed: ProfileConfig = toml::from_str(ok_toml).expect("valid profile");
        assert_eq!(parsed.mode, ProfileMode::Container);
        assert_eq!(parsed.backend, DisplayBackend::IronRdp);
        assert_eq!(parsed.shell, WestonShell::Desktop);
        assert_eq!(parsed.clipboard, Some(ClipboardPolicy::ToHost));
        assert_eq!(parsed.podman_connection, Some(PodmanConnection::Auto));
    }
}
