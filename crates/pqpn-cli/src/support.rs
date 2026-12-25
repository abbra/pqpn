//! Preview and export an allowlisted, redacted local support snapshot.

#[cfg(unix)]
use std::fs::OpenOptions;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use clap::Args;
use serde::Serialize;

use crate::config::CliError;
use crate::status::{self, ClientStatus};

/// Preview a redacted support snapshot and optionally save it after confirmation.
#[derive(Debug, Args)]
pub(crate) struct SupportArgs {
    /// New destination file; the preview is always shown before confirmation.
    #[arg(long)]
    output: Option<PathBuf>,
}

#[derive(Serialize)]
struct Bundle {
    format_version: u8,
    pqpn_version: &'static str,
    os: &'static str,
    architecture: &'static str,
    active_clients: Vec<ClientSummary>,
}

#[derive(Serialize)]
struct ClientSummary {
    mode: &'static str,
    mtu: u16,
    shards: u8,
    exit_node: bool,
    latency_ms: Option<u64>,
    tx_bytes: Option<u64>,
    rx_bytes: Option<u64>,
    last_reconnect: Option<status::ReconnectInfo>,
}

fn bundle(clients: &[ClientStatus]) -> Bundle {
    Bundle {
        format_version: 1,
        pqpn_version: env!("CARGO_PKG_VERSION"),
        os: std::env::consts::OS,
        architecture: std::env::consts::ARCH,
        active_clients: clients
            .iter()
            .map(|client| ClientSummary {
                // Status files can contain arbitrary strings, even in apparently safe fields.
                mode: match client.mode.as_str() {
                    "proxy" => "proxy",
                    "netns" => "netns",
                    "tun" => "tun",
                    _ => "unknown",
                },
                mtu: client.mtu,
                shards: client.shards,
                exit_node: client.exit_node,
                latency_ms: client.latency_ms,
                tx_bytes: client.tx_bytes,
                rx_bytes: client.rx_bytes,
                last_reconnect: client.last_reconnect.clone(),
            })
            .collect(),
    }
}

/// Show the exact bundle and require an explicit yes before creating a file.
pub(crate) fn run_support(args: &SupportArgs) -> Result<(), CliError> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    preview_and_save(
        &status::active_clients(),
        args.output.as_deref(),
        &mut stdin.lock(),
        &mut stdout.lock(),
    )
}

fn preview_and_save(
    clients: &[ClientStatus],
    output: Option<&Path>,
    input: &mut impl BufRead,
    display: &mut impl Write,
) -> Result<(), CliError> {
    let mut json = serde_json::to_vec_pretty(&bundle(clients))?;
    json.push(b'\n');
    writeln!(display, "Redacted support bundle preview:")?;
    display.write_all(&json)?;
    let Some(path) = output else {
        writeln!(display, "Preview only; no file written.")?;
        return Ok(());
    };
    write!(
        display,
        "Create a new support bundle at {}? Type yes to confirm: ",
        path.display()
    )?;
    display.flush()?;
    let mut answer = String::new();
    if input.read_line(&mut answer)? == 0 || answer.trim() != "yes" {
        writeln!(display, "Not saved.")?;
        return Ok(());
    }
    save_new(path, &json)?;
    writeln!(display, "Support bundle saved.")?;
    Ok(())
}

#[cfg(unix)]
fn save_new(path: &Path, contents: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents)
}

#[cfg(not(unix))]
fn save_new(_path: &Path, _contents: &[u8]) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "secure support bundle permissions are not supported on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn hostile_status() -> ClientStatus {
        let secret = "pqpn://join?token=SECRET -----BEGIN PRIVATE KEY----- password=SECRET";
        ClientStatus {
            pid: 123,
            server: secret.into(),
            gateway_peer_id: secret.into(),
            gateway_fingerprint: secret.into(),
            session_id: secret.into(),
            suite: secret.into(),
            mode: secret.into(),
            ifname: secret.into(),
            assigned_ipv4: Some(secret.into()),
            assigned_ipv6: Some(secret.into()),
            mtu: 1380,
            shards: 1,
            exit_node: false,
            started_at_unix: 1,
            routes: vec![secret.into()],
            gateway_routes: Some(vec![secret.into()]),
            local_routes: Some(vec![secret.into()]),
            exclude_routes: Some(vec![secret.into()]),
            dns_servers: Some(vec![secret.into()]),
            gateway_dns: None,
            dns_domains: None,
            latency_ms: Some(23),
            tx_bytes: Some(100),
            rx_bytes: Some(200),
            last_reconnect: None,
            shares: Some(vec![secret.into()]),
            profile: None,
        }
    }

    fn path() -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "pqpn-support-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn preview_never_copies_status_strings() {
        let mut output = Vec::new();
        preview_and_save(
            &[hostile_status()],
            None,
            &mut Cursor::new(b""),
            &mut output,
        )
        .unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(!text.contains("SECRET"));
        assert!(!text.contains("pqpn://"));
        assert!(!text.contains("PRIVATE KEY"));
        assert!(text.contains("\"mode\": \"unknown\""));
        assert!(text.contains("\"latency_ms\": 23"));
    }

    #[test]
    fn preview_includes_only_allowlisted_reconnect_reason() {
        let mut client = hostile_status();
        client.last_reconnect = Some(serde_json::from_str(
            r#"{"reason":"SECRET","disconnected_at_unix":10,"reconnected_at_unix":30,"last_attempt_failed_at_unix":20}"#,
        ).unwrap());
        let json = serde_json::to_string(&bundle(&[client])).unwrap();
        assert!(!json.contains("SECRET"));
        assert!(json.contains(r#""reason":"unknown""#));
        assert!(json.contains(r#""disconnected_at_unix":10"#));
        assert!(json.contains(r#""reconnected_at_unix":30"#));
        assert!(json.contains(r#""last_attempt_failed_at_unix":20"#));
    }

    #[test]
    fn preview_preserves_observed_reconnect_reason() {
        let mut client = hostile_status();
        client.last_reconnect = Some(status::ReconnectInfo {
            reason: status::ReconnectReason::GatewayTimeout,
            disconnected_at_unix: 10,
            reconnected_at_unix: 30,
            last_attempt_failed_at_unix: None,
        });
        let json = serde_json::to_string(&bundle(&[client])).unwrap();
        assert!(json.contains(r#""reason":"gateway_timeout""#));
        assert!(!json.contains("SECRET"));
    }

    #[test]
    fn declining_or_eof_never_creates_a_file() {
        for answer in [&b"no\n"[..], &b""[..], &b"YES\n"[..]] {
            let dest = path();
            preview_and_save(&[], Some(&dest), &mut Cursor::new(answer), &mut Vec::new()).unwrap();
            assert!(!dest.exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn confirmation_writes_exact_preview_privately_without_overwriting() {
        use std::os::unix::fs::PermissionsExt;

        let dest = path();
        let mut output = Vec::new();
        preview_and_save(
            &[hostile_status()],
            Some(&dest),
            &mut Cursor::new(b"yes\n"),
            &mut output,
        )
        .unwrap();
        let saved = std::fs::read(&dest).unwrap();
        assert!(output.windows(saved.len()).any(|part| part == saved));
        assert_eq!(
            std::fs::metadata(&dest).unwrap().permissions().mode() & 0o077,
            0
        );
        assert!(!String::from_utf8_lossy(&saved).contains("SECRET"));
        assert!(
            preview_and_save(
                &[],
                Some(&dest),
                &mut Cursor::new(b"yes\n"),
                &mut Vec::new()
            )
            .is_err()
        );
        assert_eq!(std::fs::read(&dest).unwrap(), saved);
        std::fs::remove_file(dest).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_destination() {
        let target = path();
        let link = path();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(
            preview_and_save(
                &[],
                Some(&link),
                &mut Cursor::new(b"yes\n"),
                &mut Vec::new()
            )
            .is_err()
        );
        assert!(!target.exists());
        std::fs::remove_file(link).unwrap();
    }
}
