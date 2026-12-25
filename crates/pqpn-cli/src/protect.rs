//! `pqpn protect`: put a profile's identity key under a `kuipa` seal.
//!
//! The plain key is deleted only after the gateway accepted a connection made
//! with the sealed copy, and the profile names that copy. Any failure before
//! that leaves the profile and its key as they were.

use std::fs;
use std::io::{IsTerminal as _, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use pqpn_crypto::{IdentityKeyPair, PeerId};
use pqpn_transport::H2Connection;
use serde_json::{Value, json};

use crate::config::{self, CliError, ClientFile};
use crate::init::write_secret_file;
use crate::kuipa_shim::{self, KuipaClientOptions, TempSecretFile};
use crate::mgmt_cli::{self, MgmtSettings};
use crate::read_secret_file;

/// Seal used when the user has none for PQPN yet.
const DEFAULT_SEAL: &str = "pqpn";
const GATEWAY_WAIT: Duration = Duration::from_secs(20);
/// `kuipa`: the realm did not answer, try again later.
const EXIT_RETRY_LATER: i32 = 75;

/// What opens the key on this computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum Unlock {
    /// This computer's TPM; nothing to type or touch.
    Tpm,
    /// A FIDO2 security key, touched at every connection.
    SecurityKey,
    /// A passphrase, typed at every connection.
    Passphrase,
}

/// Protect a profile's identity key with a `kuipa` seal, then delete the plain key.
#[derive(Debug, clap::Args)]
pub(crate) struct ProtectArgs {
    /// Profile name or path to a client config file.
    #[arg(default_value = "client")]
    profile: String,
    /// What opens the key [default: the device key `kuipa` already has here, else the TPM].
    #[arg(long, value_enum)]
    with: Option<Unlock>,
    /// Seal to use, created if you have none of that name [default: your seal
    /// whose name starts with `pqpn`, else `pqpn`].
    #[arg(long)]
    seal: Option<String>,
    /// Read the passphrase or the security key's PIN from standard input.
    #[arg(long)]
    secret_stdin: bool,
    /// Only report whether the key can be protected; changes nothing.
    #[arg(long, conflicts_with_all = ["with", "seal", "secret_stdin"])]
    check: bool,
    /// With `--check`: print JSON.
    #[arg(long, requires = "check")]
    json: bool,
}

/// Why a key cannot be protected now. `code` is for the desktop editors.
#[derive(Debug)]
struct Problem {
    code: &'static str,
    text: String,
}

impl Problem {
    fn new(code: &'static str, text: impl Into<String>) -> Self {
        Self {
            code,
            text: text.into(),
        }
    }
}

/// The user's seals and this computer's device key.
#[derive(Debug, Default)]
struct Kuipa {
    /// Names of the user's own enabled seals.
    seals: Vec<String>,
    /// What protects the device key already here, if there is one.
    device: Option<&'static str>,
}

impl Kuipa {
    fn default_seal(&self) -> &str {
        self.seals
            .iter()
            .find(|n| n.as_str() == DEFAULT_SEAL)
            .or_else(|| self.seals.iter().find(|n| n.starts_with(DEFAULT_SEAL)))
            .map_or(DEFAULT_SEAL, String::as_str)
    }
}

/// The profile to change and the key it names.
struct Target {
    /// The profile itself, never a link to it.
    profile: PathBuf,
    text: String,
    /// `identity` as the profile spells it.
    identity: String,
    settings: MgmtSettings,
}

impl Target {
    fn load(profile: &str) -> Result<Self, CliError> {
        let path = config::client_profile_path(profile);
        let settings = mgmt_cli::settings_of_profile(&path)?;
        let profile = path.canonicalize()?;
        let text = fs::read_to_string(&profile)?;
        let identity = text
            .parse::<toml::Table>()?
            .get("identity")
            .and_then(toml::Value::as_str)
            .ok_or("the profile names no `identity`")?
            .to_owned();
        Ok(Self {
            profile,
            text,
            identity,
            settings,
        })
    }

    fn is_protected(&self) -> bool {
        kuipa_shim::is_sealed_identity(&self.settings.identity)
    }

    /// Other profiles next to this one that use the same key.
    fn shared_with(&self) -> Vec<String> {
        let key = self.settings.identity.canonicalize().ok();
        let Some(entries) = self.profile.parent().and_then(|d| fs::read_dir(d).ok()) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "toml") && *p != self.profile)
            .filter(|p| {
                config::load::<ClientFile>(p)
                    .ok()
                    .and_then(|f| f.identity)
                    .is_some_and(|i| i.canonicalize().ok() == key)
            })
            .filter_map(|p| Some(p.file_stem()?.to_string_lossy().into_owned()))
            .collect();
        names.sort_unstable();
        names
    }

    /// A free name for the sealed copy: as the profile spells it, and its path.
    fn sealed_name(&self) -> (String, PathBuf) {
        let base = self.profile.parent().unwrap_or(Path::new("."));
        (1..=u32::MAX)
            .map(|n| {
                let name = if n == 1 {
                    format!("{}.sealed", self.identity)
                } else {
                    format!("{}.{n}.sealed", self.identity)
                };
                let path = config::resolve_path(Path::new(&name), base);
                (name, path)
            })
            .find(|(_, p)| p.symlink_metadata().is_err())
            .expect("some name is free")
    }
}

/// Where the peer ID of a sealed key is kept: it is public, and reading it
/// from the key would mean opening the seal.
fn peer_id_file(sealed: &Path) -> PathBuf {
    let mut name = sealed.as_os_str().to_owned();
    name.push(".peer-id");
    name.into()
}

/// The peer ID of an identity file, sealed or not.
pub(crate) fn peer_id_of(identity: &Path) -> Result<PeerId, CliError> {
    if kuipa_shim::is_sealed_identity(identity) {
        let file = peer_id_file(identity);
        let text = fs::read_to_string(&file).map_err(|_| {
            format!(
                "{} is sealed, and its peer ID was not recorded in {}",
                identity.display(),
                file.display()
            )
        })?;
        return config::parse_peer(&text, &file.display().to_string());
    }
    let bytes =
        fs::read(identity).map_err(|e| format!("cannot read {}: {e}", identity.display()))?;
    Ok(IdentityKeyPair::from_key_bytes(&bytes)?.peer_id())
}

/// Run `kuipa`, returning its standard output. Its messages go to the terminal
/// when it may have to ask something there, else into the error.
fn kuipa(bin: &str, args: &[&str], ask: bool) -> Result<Vec<u8>, (Option<i32>, String)> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(if ask { Stdio::inherit() } else { Stdio::null() });
    if ask {
        cmd.stderr(Stdio::inherit());
    }
    let out = cmd
        .output()
        .map_err(|e| (None, format!("cannot run {bin}: {e}")))?;
    if out.status.success() {
        return Ok(out.stdout);
    }
    let said = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    let text = if said.is_empty() {
        format!("kuipa failed ({})", out.status)
    } else {
        said
    };
    Err((out.status.code(), text))
}

/// The principal of the user's ticket.
fn principal() -> Option<String> {
    let out = Command::new("klist")
        .env("LC_ALL", "C")
        .stderr(Stdio::null())
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("Default principal: "))
        .map(|p| p.trim().to_owned())
}

/// What wraps `kuipa`'s device key on this computer. Of each kind there is at
/// most one key per user and computer, so it decides how a sealed file opens.
fn device_kind(dir: &Path) -> Option<&'static str> {
    if dir.join("device.pkcs11").exists() {
        return Some("token");
    }
    let mut head = [0u8; 6];
    let mut file = match fs::File::open(dir.join("device.key")) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => return Some("other"),
    };
    // `IPDK`, format version, key derivation.
    Some(match file.read_exact(&mut head).map(|()| &head) {
        Ok(b"IPDK\x01\x01") => "passphrase",
        Ok(b"IPDK\x01\x02") => "security-key",
        Ok(b"IPDK\x01\x03") => "tpm",
        _ => "other",
    })
}

fn kuipa_data_dir() -> PathBuf {
    let env = |name| std::env::var_os(name).map(PathBuf::from);
    env("KUIPA_USER_DIR")
        .or_else(|| env("XDG_DATA_HOME").map(|d| d.join("kuipa")))
        .unwrap_or_else(|| config::home_dir().join(".local/share/kuipa"))
}

/// Names of the enabled seals owned by `me` in `kuipa seal list --json`.
fn own_seals(list: &Value, me: Option<&str>) -> Vec<String> {
    list["seals"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| s["state"] == "enabled" && me.is_none_or(|me| s["owner"] == me))
        .filter_map(|s| s["name"].as_str().map(str::to_owned))
        .collect()
}

/// Ask `kuipa` for the user's seals. This needs an enrolled computer, a ticket
/// and a server of the realm, as creating a seal does. `kuipa status` would not
/// do: it reads root's files and tells anyone else the host is not enrolled.
fn look_at_kuipa(bin: &str) -> Result<Kuipa, Problem> {
    let out = kuipa(bin, &["seal", "list", "--json"], false).map_err(|(code, text)| {
        let lower = text.to_lowercase();
        if code.is_none() {
            Problem::new("no-kuipa", text)
        } else if lower.contains("not enrolled") {
            Problem::new("not-enrolled", text)
        } else if code == Some(EXIT_RETRY_LATER) {
            Problem::new("realm-unreachable", text)
        } else if lower.contains("credential") || lower.contains("ticket") {
            Problem::new("no-ticket", text)
        } else {
            Problem::new("kuipa-failed", text)
        }
    })?;
    let list: Value = serde_json::from_slice(&out)
        .map_err(|e| Problem::new("kuipa-failed", format!("kuipa seal list: {e}")))?;
    Ok(Kuipa {
        seals: own_seals(&list, principal().as_deref()),
        device: device_kind(&kuipa_data_dir()),
    })
}

fn has_tpm() -> bool {
    Command::new("systemd-analyze")
        .arg("has-tpm2")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Whether the gateway passes unlock requests on to the realm's servers.
async fn check_relay(settings: &MgmtSettings) -> Result<(), Problem> {
    let ask = async {
        let session = mgmt_cli::connect_only(settings)
            .await
            .map_err(|e| Problem::new("gateway", e.to_string()))?;
        kuipa_shim::resolve_enroll_servers(session.state().connection(), None)
            .await
            .map(drop)
            .map_err(|_| Problem::new("no-relay", "the gateway offers no kuipa servers"))
    };
    tokio::time::timeout(GATEWAY_WAIT, ask)
        .await
        .unwrap_or_else(|_| Err(Problem::new("gateway", "the gateway timed out")))
}

async fn find_problem(target: &Target) -> Result<Kuipa, Problem> {
    let shared = target.shared_with();
    if !shared.is_empty() {
        return Err(Problem::new(
            "shared-key",
            format!("this key is also used by: {}", shared.join(", ")),
        ));
    }
    let found = look_at_kuipa(&target.settings.kuipa.bin)?;
    check_relay(&target.settings).await?;
    Ok(found)
}

async fn check(target: &Target, as_json: bool) {
    let protected = target.is_protected();
    let (found, problem) = if protected {
        (Kuipa::default(), None)
    } else {
        match find_problem(target).await {
            Ok(found) => (found, None),
            Err(p) => (Kuipa::default(), Some(p)),
        }
    };
    if as_json {
        let out = json!({
            "protected": protected,
            "problem": problem.map(|p| json!({ "code": p.code, "text": p.text })),
            "device": found.device,
            "tpm": has_tpm(),
            "seals": found.seals,
            "seal": found.default_seal(),
        });
        println!("{out}");
    } else if protected {
        println!("The key is protected already.");
    } else if let Some(p) = problem {
        println!("The key cannot be protected now: {}", p.text);
    } else {
        println!(
            "The key can be protected with the seal `{}`.",
            found.default_seal()
        );
    }
}

/// How to register this computer in a seal: arguments for `kuipa seal device add`.
fn device_arguments(
    wanted: Option<Unlock>,
    existing: Option<&str>,
    tpm: bool,
) -> Result<Option<&'static str>, CliError> {
    let Some(existing) = existing else {
        return match wanted {
            Some(Unlock::SecurityKey) => Ok(Some("--passkey")),
            Some(Unlock::Passphrase) => Ok(None),
            Some(Unlock::Tpm) => Ok(Some("--tpm")),
            None if tpm => Ok(Some("--tpm")),
            None => Err(
                "this computer has no usable TPM: choose --with security-key or --with passphrase"
                    .into(),
            ),
        };
    };
    let same = match wanted {
        None => true,
        Some(Unlock::Tpm) => existing == "tpm",
        Some(Unlock::SecurityKey) => existing == "security-key",
        Some(Unlock::Passphrase) => existing == "passphrase",
    };
    if same {
        Ok(None)
    } else {
        Err(format!(
            "kuipa has one device key per computer, and yours is opened by: {existing}. Use that one"
        )
        .into())
    }
}

/// Opens the sealed copy as a connection does, and insists on the same key.
struct SealedCopy<'a> {
    path: &'a Path,
    kuipa: &'a KuipaClientOptions,
    expected: PeerId,
}

impl pqpn_client::IdentitySource for SealedCopy<'_> {
    async fn identity(&self, h2: &H2Connection) -> Result<IdentityKeyPair, pqpn_client::BoxError> {
        let key = kuipa_shim::unlock_sealed_identity(h2, self.path, self.kuipa).await?;
        if key.peer_id() != self.expected {
            return Err("the sealed copy holds a different key".into());
        }
        Ok(key)
    }
}

/// `text` with the top-level `identity` set to `new`, everything else as it is.
fn with_identity(text: &str, new: &str) -> Result<String, CliError> {
    let value = toml::Value::String(new.to_owned());
    let mut done = false;
    let mut in_root = true;
    let out: String = text
        .split_inclusive('\n')
        .map(|line| {
            in_root &= !line.trim_start().starts_with('[');
            let is_key = line
                .trim_start()
                .strip_prefix("identity")
                .is_some_and(|rest| rest.trim_start().starts_with('='));
            if in_root && is_key && !done {
                done = true;
                format!("identity = {value}\n")
            } else {
                line.to_owned()
            }
        })
        .collect();
    let mut expected: toml::Table = text.parse()?;
    expected.insert("identity".into(), value);
    if out.parse::<toml::Table>().ok() != Some(expected) {
        return Err("cannot change `identity` in this profile; edit it by hand".into());
    }
    Ok(out)
}

/// Replace `path` in one step, keeping its permissions.
fn replace_file(path: &Path, text: &str) -> Result<(), CliError> {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(format!(".new-{}", std::process::id()));
    let new = path.with_file_name(name);
    let write = || -> Result<(), CliError> {
        write_secret_file(&new, text.as_bytes())?;
        fs::set_permissions(&new, fs::metadata(path)?.permissions())?;
        fs::rename(&new, path)?;
        if let Some(dir) = path.parent() {
            fs::File::open(dir)?.sync_all()?;
        }
        Ok(())
    };
    write().map_err(|e| {
        let _ = fs::remove_file(&new);
        format!("cannot write {}: {e}", path.display()).into()
    })
}

/// Overwrite and delete a plain key, and the link to it if `path` is one.
fn destroy(path: &Path) -> std::io::Result<()> {
    let real = path.canonicalize()?;
    let mut file = fs::OpenOptions::new().write(true).open(&real)?;
    let len = usize::try_from(file.metadata()?.len()).unwrap_or(0);
    file.write_all(&vec![0u8; len])?;
    file.sync_all()?;
    fs::remove_file(&real)?;
    if path.symlink_metadata().is_ok() {
        fs::remove_file(path)?;
    }
    Ok(())
}

/// Files to delete again unless everything worked.
struct Undo(Vec<PathBuf>);

impl Drop for Undo {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

pub(crate) async fn run(args: ProtectArgs) -> Result<(), CliError> {
    let mut target = Target::load(&args.profile)?;
    if args.check {
        check(&target, args.json).await;
        return Ok(());
    }
    if target.is_protected() {
        println!("The key is protected already.");
        return Ok(());
    }
    let secret = if args.secret_stdin {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        Some(line.trim_end_matches(['\r', '\n']).to_owned()).filter(|s| !s.is_empty())
    } else {
        None
    };
    let found = find_problem(&target).await.map_err(|p| p.text)?;
    let kind = device_arguments(args.with, found.device, has_tpm())?;
    let seal = args.seal.unwrap_or_else(|| found.default_seal().to_owned());

    if let Some(secret) = secret {
        target.settings.kuipa.passphrase_file = None;
        target.settings.kuipa.passphrase_secret = Some(secret);
    }
    protect(&target, &found, &seal, kind).await
}

async fn protect(
    target: &Target,
    found: &Kuipa,
    seal: &str,
    kind: Option<&str>,
) -> Result<(), CliError> {
    let opts = &target.settings.kuipa;
    let plain = &target.settings.identity;
    let peer_id = IdentityKeyPair::from_key_bytes(&read_secret_file(plain)?)?.peer_id();
    let (name, sealed) = target.sealed_name();
    let new_profile = with_identity(&target.text, &name)?;
    let ask = std::io::stdin().is_terminal() && opts.passphrase_secret.is_none();
    let failed = |what: &str, text: String| -> CliError {
        format!("{what}: {text}\nThe profile and its key were not changed.").into()
    };

    if found.seals.iter().any(|s| s == seal) {
        println!("Using your seal `{seal}`.");
    } else {
        kuipa(
            &opts.bin,
            &["seal", "create", "--require", "device", "--json", seal],
            false,
        )
        .map_err(|(_, e)| failed("cannot create the seal", e))?;
        println!("Created the seal `{seal}`.");
    }

    register_device(opts, found, seal, kind, ask)
        .map_err(|e| failed("cannot register this computer in the seal", e))?;

    let mut undo = Undo(vec![sealed.clone()]);
    let (sealed_arg, plain_arg) = (sealed.to_string_lossy(), plain.to_string_lossy());
    kuipa(
        &opts.bin,
        &[
            "seal",
            "file",
            "--json",
            "--out",
            &sealed_arg,
            seal,
            &plain_arg,
        ],
        false,
    )
    .map_err(|(_, e)| failed("cannot seal the key", e))?;

    println!("Connecting with the sealed key to check it…");
    let copy = SealedCopy {
        path: &sealed,
        kuipa: opts,
        expected: peer_id,
    };
    mgmt_cli::open_mgmt_mux_as(&target.settings, &copy)
        .await
        .map_err(|e| {
            failed(
                "the gateway did not accept the sealed key",
                format!(
                    "{e}
If it wants a fresh unlock for each connection, its administrator has to \
                     name your account: pqpn authorize {peer_id} --principal {}",
                    principal().unwrap_or_else(|| "USER@REALM".into())
                ),
            )
        })?;

    let id_file = peer_id_file(&sealed);
    undo.0.push(id_file.clone());
    let _ = fs::remove_file(&id_file);
    write_secret_file(&id_file, format!("{peer_id}\n").as_bytes())
        // On the disk before the plain key goes away.
        .and_then(|()| Ok(fs::File::open(&sealed)?.sync_all()?))
        .and_then(|()| replace_file(&target.profile, &new_profile))
        .map_err(|e| failed("cannot switch to the sealed key", e.to_string()))?;
    undo.0.clear();

    // Before printing, which fails if whoever started us is gone.
    if let Err(e) = destroy(plain) {
        return Err(format!(
            "the profile uses the sealed key, but the plain one could not be deleted ({e}). Delete it yourself: {}",
            plain.display()
        )
        .into());
    }
    println!("Protected. The key is now {}.", sealed.display());
    Ok(())
}

/// Make this computer's device key if there is none, and add it to `seal`.
fn register_device(
    opts: &KuipaClientOptions,
    found: &Kuipa,
    seal: &str,
    kind: Option<&str>,
    ask: bool,
) -> Result<(), String> {
    let secret = opts
        .passphrase_secret
        .as_deref()
        .map(|s| TempSecretFile::create(s, None))
        .transpose()
        .map_err(|e| e.to_string())?;
    let file = secret
        .as_ref()
        .map(TempSecretFile::path)
        .or(opts.passphrase_file.as_deref())
        .map(Path::to_string_lossy);
    let mut args = vec!["seal", "device", "add", "--json"];
    args.extend(kind);
    if let Some(file) = &file {
        args.extend(["--passphrase-file", file]);
    }
    args.push(seal);
    if kind == Some("--passkey") || found.device == Some("security-key") {
        println!("Touch your security key whenever it blinks.");
    }
    match kuipa(&opts.bin, &args, ask) {
        // A device key that was here before may be in the seal already. If this
        // failed for another reason, opening the sealed copy finds out.
        Err((_, e)) if found.device.is_some() && found.seals.iter().any(|s| s == seal) => {
            tracing::debug!(error = %e, "device not added to the seal");
            Ok(())
        }
        other => other.map(drop).map_err(|(_, e)| e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_replaced_and_the_rest_kept() {
        let text = "# mine\nserver = \"a:1\"\n  identity=\"work/identity.json\" # key\nidentity_x = 1\n[t]\nidentity = \"other\"\n";
        let new = with_identity(text, "work/identity.json.sealed").unwrap();
        assert_eq!(
            new,
            "# mine\nserver = \"a:1\"\nidentity = \"work/identity.json.sealed\"\nidentity_x = 1\n[t]\nidentity = \"other\"\n"
        );
        // Written in a way this does not understand: refuse, do not guess.
        assert!(with_identity("\"identity\" = \"a\"\n", "b").is_err());
        assert!(
            with_identity(
                "x = \"\"\"\nidentity = \"a\"\n\"\"\"\nidentity = \"a\"\n",
                "b"
            )
            .is_err()
        );
    }

    #[test]
    fn own_enabled_seals_are_offered_and_one_for_pqpn_preferred() {
        let list = json!({"seals": [
            {"name": "backup", "owner": "a@R", "state": "enabled"},
            {"name": "pqpn-old", "owner": "a@R", "state": "disabled"},
            {"name": "pqpn", "owner": "b@R", "state": "enabled"},
            {"name": "pqpn-access", "owner": "a@R", "state": "enabled"},
        ]});
        let mut found = Kuipa {
            seals: own_seals(&list, Some("a@R")),
            device: None,
        };
        assert_eq!(found.seals, ["backup", "pqpn-access"]);
        assert_eq!(found.default_seal(), "pqpn-access");
        found.seals.pop();
        assert_eq!(found.default_seal(), "pqpn");
    }

    #[test]
    fn an_existing_device_key_decides_how_the_seal_opens() {
        assert_eq!(device_arguments(None, None, true).unwrap(), Some("--tpm"));
        assert!(device_arguments(None, None, false).is_err());
        assert_eq!(
            device_arguments(Some(Unlock::SecurityKey), None, true).unwrap(),
            Some("--passkey")
        );
        assert_eq!(device_arguments(None, Some("token"), true).unwrap(), None);
        assert!(device_arguments(Some(Unlock::Passphrase), Some("tpm"), true).is_err());
    }
}
