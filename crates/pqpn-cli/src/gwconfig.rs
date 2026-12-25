//! `pqpn gateway-config`: preview what a gateway config will do, and back up
//! or restore the files it depends on.
//!
//! The archive is a plain tar written with the system `tar`, holding the
//! config and every state file it references by absolute path (identity and
//! TLS keys included, so it is created readable by its owner only).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::config::{self, CliError};

/// Arguments of `pqpn gateway-config`.
#[derive(Debug, clap::Args)]
pub struct GwConfigArgs {
    #[command(subcommand)]
    command: GwConfigCommand,
}

#[derive(Debug, clap::Subcommand)]
enum GwConfigCommand {
    /// Validate a server config and show what it enables, without starting the gateway.
    Preview {
        /// Server config (default: the first existing server.toml).
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Write the config, keys and state files it references to a private tar archive.
    Backup {
        /// Archive to create (refuses to overwrite).
        output: PathBuf,
        /// Server config (default: the first existing server.toml).
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Leave out private keys and the browser token file (back those up separately).
        #[arg(long)]
        no_secrets: bool,
    },
    /// Restore an archive to its original paths. Stop the gateway first.
    Restore {
        /// Archive made by `gateway-config backup`.
        archive: PathBuf,
        /// Overwrite files that already exist.
        #[arg(long)]
        force: bool,
        /// List what would be restored and what exists, change nothing.
        #[arg(long)]
        dry_run: bool,
    },
}

/// `pqpn gateway-config`.
pub fn run(args: &GwConfigArgs) -> Result<(), CliError> {
    match &args.command {
        GwConfigCommand::Preview { config } => {
            let (path, cfg) = load(config.as_deref())?;
            print!("{}", preview(&path, &cfg));
            Ok(())
        }
        GwConfigCommand::Backup {
            output,
            config,
            no_secrets,
        } => {
            let (path, cfg) = load(config.as_deref())?;
            let (files, missing) = backup_set(&path, &cfg, *no_secrets);
            backup(output, &files)?;
            println!(
                "Backed up {} path(s) to {} {}",
                files.len(),
                output.display(),
                if *no_secrets {
                    "(private keys and browser tokens left out)."
                } else {
                    "(contains private keys; keep it secret)."
                }
            );
            for m in missing {
                println!("  skipped, does not exist: {}", m.display());
            }
            Ok(())
        }
        GwConfigCommand::Restore {
            archive,
            force,
            dry_run,
        } => restore(archive, *force, *dry_run),
    }
}

fn load(config: Option<&Path>) -> Result<(PathBuf, config::ServerFile), CliError> {
    let path = match config {
        Some(c) => c.to_path_buf(),
        None => config::first_existing(&config::server_config_candidates())
            .ok_or("no server config found; pass --config <server.toml>")?,
    };
    let path = path.canonicalize().unwrap_or(path);
    let cfg = config::load(&path)?;
    Ok((path, cfg))
}

/// Existing and missing paths a backup must carry.
fn backup_set(
    cfg_path: &Path,
    cfg: &config::ServerFile,
    no_secrets: bool,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut all: BTreeSet<PathBuf> = BTreeSet::from([cfg_path.to_path_buf()]);
    let secrets = [
        &cfg.identity,
        &cfg.kem,
        &cfg.tls_key,
        &cfg.browser_proxy_tokens_file,
    ];
    for p in secrets
        .into_iter()
        .filter(|_| !no_secrets)
        .chain([
            &cfg.tls_cert,
            &cfg.allow_peers_file,
            &cfg.join_dir,
            &cfg.client_ca,
            &cfg.client_crl,
            &cfg.suspended_file,
            &cfg.revoked_file,
            &cfg.directory_file,
            &cfg.events_file,
        ])
        .flatten()
        .chain(cfg.kuipa.as_ref().and_then(|k| k.ca_cert.as_ref()))
    {
        all.insert(p.clone());
    }
    all.into_iter().partition(|p| p.exists())
}

fn backup(output: &Path, files: &[PathBuf]) -> Result<(), CliError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    // create_new: never clobber an earlier backup, and 0600 before any key lands in it.
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(output)
        .map_err(|e| format!("cannot create {}: {e}", output.display()))?;
    let out = output.canonicalize()?;
    let status = Command::new("tar")
        .arg("-cf")
        .arg(&out)
        .args(["-C", "/", "--"])
        .args(files.iter().map(|f| f.strip_prefix("/").unwrap_or(f)))
        .status();
    if !matches!(status, Ok(s) if s.success()) {
        let _ = std::fs::remove_file(&out);
        return Err("tar failed; no backup was written (files must be readable by you)".into());
    }
    Ok(())
}

fn archive_members(archive: &Path) -> Result<Vec<String>, CliError> {
    let out = Command::new("tar")
        .arg("-tf")
        .arg(archive)
        .output()
        .map_err(|e| format!("cannot run tar: {e}"))?;
    if !out.status.success() {
        return Err(format!("{} is not a readable tar archive", archive.display()).into());
    }
    let names: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    // Only paths a backup could have written: relative, no traversal.
    if let Some(bad) = names
        .iter()
        .find(|n| n.starts_with('/') || n.split('/').any(|c| c == ".."))
    {
        return Err(format!("refusing archive with unsafe member `{bad}`").into());
    }
    Ok(names)
}

fn restore(archive: &Path, force: bool, dry_run: bool) -> Result<(), CliError> {
    let members = archive_members(archive)?;
    let files: Vec<&String> = members.iter().filter(|m| !m.ends_with('/')).collect();
    let existing: Vec<&&String> = files
        .iter()
        .filter(|m| Path::new("/").join(m).exists())
        .collect();
    for m in &files {
        let note = if Path::new("/").join(m).exists() {
            "  (exists)"
        } else {
            ""
        };
        println!("/{m}{note}");
    }
    if dry_run {
        println!("{} file(s), {} already exist.", files.len(), existing.len());
        return Ok(());
    }
    if !existing.is_empty() && !force {
        return Err(format!(
            "{} file(s) already exist; use --dry-run to see them, --force to overwrite",
            existing.len()
        )
        .into());
    }
    let status = Command::new("tar")
        .arg("-xpf")
        .arg(archive)
        .args(["-C", "/"])
        .status();
    if !matches!(status, Ok(s) if s.success()) {
        return Err("tar failed while restoring; some files may be partly restored".into());
    }
    println!("Restored {} file(s). Start the gateway again.", files.len());
    Ok(())
}

fn file_state(p: Option<&PathBuf>) -> String {
    match p {
        None => "not set".to_owned(),
        Some(p) if p.exists() => p.display().to_string(),
        Some(p) => format!("{} (MISSING)", p.display()),
    }
}

fn preview_who(out: &mut String, cfg: &config::ServerFile, warn: &mut Vec<String>) {
    out.push_str("\nWho may connect\n");
    if cfg.allow_any {
        warn.push("allow_any is set: any valid identity is accepted (development only)".into());
        out.push_str("  allow_any: yes\n");
    }
    let mut devices = cfg.allow_peers.len();
    if let Some(file) = &cfg.allow_peers_file {
        match config::read_peers_file_entries(file) {
            Ok(entries) => {
                let limited = entries
                    .iter()
                    .filter(|e| !e.policy.allow_cidrs.is_empty() || !e.policy.deny_cidrs.is_empty())
                    .count();
                let expiring = entries
                    .iter()
                    .filter(|e| e.policy.expires_at.is_some())
                    .count();
                devices += entries.len();
                let _ = writeln!(
                    out,
                    "  {} device(s) in allow_peers_file, {limited} with destination limits, {expiring} time-limited",
                    entries.len()
                );
            }
            Err(e) if file.exists() => warn.push(format!("allow_peers_file: {e}")),
            Err(_) => {}
        }
    }
    let _ = writeln!(
        out,
        "  {} inline peer(s); {devices} device(s) in total",
        cfg.allow_peers.len()
    );
    let _ = writeln!(
        out,
        "  invites: {}{}",
        if cfg.join_dir.is_some() {
            "enabled"
        } else {
            "disabled"
        },
        if cfg.join_approval.unwrap_or(false) {
            ", with admin approval"
        } else {
            ""
        }
    );
    let _ = writeln!(
        out,
        "  client certificates: {}",
        if cfg.client_ca.is_some() {
            "accepted (client_ca)"
        } else {
            "off"
        }
    );
    let _ = writeln!(
        out,
        "  browser tokens: {} inline (values not shown), file {}",
        cfg.browser_proxy_tokens.len(),
        file_state(cfg.browser_proxy_tokens_file.as_ref())
    );
    let _ = writeln!(
        out,
        "  management: {} admin, {} observer, {} member",
        cfg.admin_peers.len(),
        cfg.observer_peers.len(),
        cfg.member_peers.len()
    );
    if cfg.admin_peers.is_empty() {
        warn.push("no admin_peers: remote management is unavailable".into());
    }
}

fn preview_net(out: &mut String, cfg: &config::ServerFile) {
    out.push_str("\nNetwork\n");
    let _ = writeln!(
        out,
        "  subnet {}, ipv6 {}, mtu {}",
        cfg.subnet.map_or("(default)".to_owned(), |s| s.to_string()),
        cfg.ipv6_subnet.map_or("off".to_owned(), |s| s.to_string()),
        cfg.mtu.map_or("(default)".to_owned(), |m| m.to_string())
    );
    let _ = writeln!(out, "  pushed routes: {}", cfg.push_routes.len());
    let _ = writeln!(out, "  pushed DNS: {}", cfg.dns.len());
    let _ = writeln!(
        out,
        "  private DNS: suffix {}, {} alias(es), stub {}, {} zone(s)",
        cfg.dns_suffix.as_deref().unwrap_or("-"),
        cfg.service_aliases.len(),
        if cfg.dns_stub.unwrap_or(false) {
            "on"
        } else {
            "off"
        },
        cfg.dns_zones.len()
    );
    let _ = writeln!(
        out,
        "  egress ACL: {} extra deny, {} allow",
        cfg.deny_cidrs.len(),
        cfg.allow_cidrs.len()
    );
    if cfg.tun_ifname.is_some() {
        out.push_str("  forwards non-VPN traffic through a gateway TUN device\n");
    }
}

fn preview_acc(out: &mut String, cfg: &config::ServerFile, warn: &mut Vec<String>) {
    out.push_str("\nAccess rules\n");
    match cfg.access.validate() {
        Ok(()) => {
            let _ = writeln!(
                out,
                "  {} resource(s), {} group(s); valid\n  a device in no group may reach {}",
                cfg.access.resources.len(),
                cfg.access.groups.len(),
                if cfg.access.default_allow() {
                    "everything"
                } else {
                    "nothing"
                }
            );
            for group in cfg.access.groups_without_rules() {
                warn.push(format!(
                    "access.groups.{group} has no access.allow entry: its members reach nothing"
                ));
            }
        }
        Err(e) => warn.push(format!("access rules: {e}")),
    }
}

fn preview_mon(out: &mut String, cfg: &config::ServerFile, warn: &mut Vec<String>) {
    out.push_str("\nMonitoring\n");
    let _ = writeln!(
        out,
        "  events file: {}",
        file_state(cfg.events_file.as_ref())
    );
    let _ = writeln!(
        out,
        "  metrics: {}",
        cfg.metrics_listen
            .map_or("off".to_owned(), |a| format!("http://{a}/metrics"))
    );
    if cfg.metrics_listen.is_some_and(|a| !a.ip().is_loopback()) {
        warn.push("metrics_listen is not loopback; the gateway will refuse to start".into());
    }
}

/// Human-readable summary of what `cfg` enables. Never prints secrets.
fn preview(path: &Path, cfg: &config::ServerFile) -> String {
    let mut out = String::new();
    let mut warn: Vec<String> = Vec::new();
    let _ = writeln!(
        out,
        "Config {} parses and has no unknown keys.",
        path.display()
    );
    let _ = writeln!(
        out,
        "\nListen:      {}",
        cfg.listen.as_deref().unwrap_or("(default)")
    );
    let _ = writeln!(out, "Identity:    {}", file_state(cfg.identity.as_ref()));
    let _ = writeln!(out, "KEM key:     {}", file_state(cfg.kem.as_ref()));
    let _ = writeln!(out, "TLS cert:    {}", file_state(cfg.tls_cert.as_ref()));
    let _ = writeln!(out, "TLS key:     {}", file_state(cfg.tls_key.as_ref()));
    for (name, p) in [
        ("identity", &cfg.identity),
        ("tls_cert", &cfg.tls_cert),
        ("tls_key", &cfg.tls_key),
        ("allow_peers_file", &cfg.allow_peers_file),
        ("join_dir", &cfg.join_dir),
        ("client_ca", &cfg.client_ca),
        ("browser_proxy_tokens_file", &cfg.browser_proxy_tokens_file),
    ] {
        if p.as_ref().is_some_and(|p| !p.exists()) {
            warn.push(format!("{name} points at a missing path"));
        }
    }

    preview_who(&mut out, cfg, &mut warn);
    preview_net(&mut out, cfg);
    preview_acc(&mut out, cfg, &mut warn);
    preview_mon(&mut out, cfg, &mut warn);

    if warn.is_empty() {
        out.push_str("\nNo problems found.\n");
    } else {
        out.push_str("\nProblems\n");
        for w in warn {
            let _ = writeln!(out, "  ! {w}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pqpn-gwcfg-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn backup_round_trips_and_restore_refuses_to_clobber() {
        let d = tmp("rt");
        std::fs::write(d.join("id.json"), "secret").unwrap();
        std::fs::create_dir(d.join("join")).unwrap();
        std::fs::write(d.join("join/peers"), "abc\n").unwrap();
        let cfg_path = d.join("server.toml");
        std::fs::write(
            &cfg_path,
            "identity = \"id.json\"\njoin_dir = \"join\"\nkem = \"gone.json\"\n",
        )
        .unwrap();
        let (path, cfg) = load(Some(&cfg_path)).unwrap();
        let (files, missing) = backup_set(&path, &cfg, false);
        assert_eq!(files.len(), 3, "{files:?}");
        assert_eq!(missing.len(), 1);
        let (public, _) = backup_set(&path, &cfg, true);
        assert!(
            !public.contains(&d.canonicalize().unwrap().join("id.json")),
            "{public:?}"
        );
        let arc = d.join("b.tar");
        backup(&arc, &files).unwrap();
        assert!(backup(&arc, &files).is_err(), "must not overwrite a backup");
        let members = archive_members(&arc).unwrap();
        assert!(
            members.iter().any(|m| m.ends_with("join/peers")),
            "{members:?}"
        );

        // Files exist, so a plain restore refuses; --force brings the old content back.
        assert!(restore(&arc, false, false).is_err());
        std::fs::write(d.join("id.json"), "changed").unwrap();
        restore(&arc, true, false).unwrap();
        assert_eq!(
            std::fs::read_to_string(d.join("id.json")).unwrap(),
            "secret"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn preview_flags_missing_files_and_bad_access_rules_without_leaking_tokens() {
        let d = tmp("pv");
        let text = "identity = \"nope.json\"\nbrowser_proxy_tokens = [\"hunter2-token\"]\n\
                    [access.allow]\nghosts = [\"nothing\"]\n";
        std::fs::write(d.join("server.toml"), text).unwrap();
        let (path, cfg) = load(Some(&d.join("server.toml"))).unwrap();
        let out = preview(&path, &cfg);
        assert!(out.contains("identity points at a missing path"), "{out}");
        assert!(out.contains("access rules:"), "{out}");
        assert!(out.contains("no admin_peers"), "{out}");
        assert!(!out.contains("hunter2"), "{out}");
        let _ = std::fs::remove_dir_all(&d);
    }
}
