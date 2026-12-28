//! Client-side `kuipa seal` unlock shim using an ephemeral loopback
//! `KUIPA_ENDPOINTS` HTTP/1.1 proxy backed by the gateway's HTTPS/2 relay.
//!
//! Flow when a client profile points to an `identity.json.sealed` file:
//!
//! 1. Parse the sealed file's header (`IPUF`/`IPUS`) via
//!    [`pqpn_proto::inspect_sealed_file`] to extract its embedded IPA server
//!    names (no manual server list needed on the client).
//! 2. For online sealed files (`IPUF`), bind an ephemeral `127.0.0.1:0`
//!    listener and build `KUIPA_ENDPOINTS=srv0=http://127.0.0.1:P/s/0,...`.
//!    Any `POST /s/{i}/ipa/ku/rec/{kid}` or `GET /s/{i}/ipa/ku/adv` from
//!    `kuipa` is forwarded over the *already-open* [`H2Connection`] to the
//!    gateway's `/pqpn/v1/kuipa/{srv}/...` relay.
//! 3. Run `kuipa seal open <sealed> --out -` with `stdout` piped (and `stdin`/
//!    `stderr` inherited for interactive passphrase/FIDO2 touch prompts).
//! 4. Parse the decrypted `identity.json` straight from memory into an
//!    [`IdentityKeyPair`] and wipe the temporary byte buffer immediately.

use std::fmt;
use std::fs;
#[cfg(target_os = "linux")]
use std::future::Future;
use std::io::{IsTerminal, Write as _};
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::pin::Pin;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use http::Method;
use pqpn_crypto::IdentityKeyPair;
use pqpn_proto::{
    MAX_KUIPA_REQUEST_LEN, SealedFileMeta, inspect_enrollment_string, inspect_sealed_file,
};
use pqpn_transport::H2Connection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::config::CliError;

/// Interactive callback used when `kuipa` runs without a controlling terminal
/// (for example inside `nm-pqpn-service` for GNOME / KDE / `nmcli --ask`).
#[cfg(target_os = "linux")]
pub trait KuipaPrompter: Send + Sync {
    /// Request a secret or factor response from the user (passphrase, FIDO2
    /// passkey PIN, KDC OTP / RADIUS / `IdP` challenge).
    fn prompt_secret<'a>(
        &'a self,
        message: &'a str,
        secret_key: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String, CliError>> + Send + 'a>>;

    /// Deliver a non-blocking status or physical-interaction notice (such as
    /// `"Touch your security key"` or `"Waiting for approval"`).
    fn notify(&self, message: &str) {
        tracing::info!(notice = %message, "kuipa status");
    }
}

/// A user to run `kuipa` as, when the service itself is root.
///
/// `nm-pqpn-service` runs as root, but the device key and user-scoped TPM
/// credential of a `kuipa`-sealed identity are the owning user's: `kuipa` must
/// see that user's home and runtime directory, not root's.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
pub struct RunAs {
    uid: u32,
    gid: u32,
    name: String,
    home: PathBuf,
    /// Supplementary group IDs of the owner, so the child keeps group-based
    /// access (e.g. `video` for a camera) without inheriting root's groups.
    groups: Vec<u32>,
}

#[cfg(target_os = "linux")]
impl RunAs {
    /// The user with this ID.
    ///
    /// # Errors
    ///
    /// Fails when there is no such user, or the lookup does not finish in time.
    /// It runs off the async executor, so a slow NSS/SSSD backend cannot stall activation.
    pub async fn for_uid(uid: u32) -> Result<Self, CliError> {
        Self::look_up(move || lookup_user(uid))
            .await?
            .ok_or_else(|| format!("no passwd entry for uid {uid}").into())
    }

    /// The user called `name`.
    ///
    /// # Errors
    ///
    /// Fails when there is no such user, or the lookup does not finish in time.
    pub async fn for_user(name: &str) -> Result<Self, CliError> {
        let wanted = name.to_owned();
        Self::look_up(move || lookup_user_by_name(&wanted))
            .await?
            .ok_or_else(|| format!("no user `{name}`").into())
    }

    async fn look_up(
        find: impl FnOnce() -> Option<PasswdEntry> + Send + 'static,
    ) -> Result<Option<Self>, CliError> {
        Ok(tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tokio::task::spawn_blocking(move || {
                find().map(|(name, uid, gid, home)| Self {
                    groups: lookup_groups(&name, gid),
                    uid,
                    gid,
                    name,
                    home,
                })
            }),
        )
        .await
        .map_err(|_| "timed out looking up a user (NSS/SSSD slow?)")?
        .map_err(|e| format!("user lookup failed: {e}"))?)
    }

    /// The user's login name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Turn this whole process into that user for good, so that the kernel
    /// checks every file it opens and program it runs against their permissions.
    ///
    /// # Errors
    ///
    /// Fails when this process is neither root nor that user already.
    pub fn become_permanently(&self) -> Result<(), CliError> {
        if pqpn_tun::effective_uid() == self.uid {
            return Ok(());
        }
        pqpn_tun::become_user(self.uid, self.gid, &self.groups)
            .map_err(|e| format!("cannot continue as user {}: {e}", self.name).into())
    }

    fn apply(&self, cmd: &mut Command) {
        let runtime = PathBuf::from(format!("/run/user/{}", self.uid));
        // Nothing to drop (nor any right to) after `become_permanently`.
        if pqpn_tun::effective_uid() != self.uid {
            pqpn_tun::run_as(cmd, self.uid, self.gid, self.groups.clone());
        }
        cmd.env("HOME", &self.home)
            .env("USER", &self.name)
            .env("LOGNAME", &self.name)
            .env("XDG_RUNTIME_DIR", &runtime)
            .env_remove("XDG_DATA_HOME")
            .env_remove("KUIPA_USER_DIR")
            .env_remove("KUIPA_RUNTIME_DIR")
            // The service's own session bus must not leak into the child: the
            // owner's `kuipa` should talk to its own session, if any.
            .env_remove("DBUS_SESSION_BUS_ADDRESS");
    }
}

/// Name, user ID, primary group ID and home directory.
#[cfg(target_os = "linux")]
pub(crate) type PasswdEntry = (String, u32, u32, PathBuf);

/// Resolve `uid` through the system's NSS configuration.
#[cfg(target_os = "linux")]
pub(crate) fn lookup_user(uid: u32) -> Option<PasswdEntry> {
    // SAFETY: `lookup_passwd` passes pointers that are valid for the call.
    lookup_passwd(|entry, buf, len, result| unsafe {
        libc::getpwuid_r(uid, entry, buf, len, result)
    })
}

/// Resolve the user `name` through the system's NSS configuration.
#[cfg(target_os = "linux")]
fn lookup_user_by_name(name: &str) -> Option<PasswdEntry> {
    let name = std::ffi::CString::new(name).ok()?;
    // SAFETY: as above; `name` is NUL-terminated and outlives the call.
    lookup_passwd(|entry, buf, len, result| unsafe {
        libc::getpwnam_r(name.as_ptr(), entry, buf, len, result)
    })
}

#[cfg(target_os = "linux")]
fn lookup_passwd(
    query: impl FnOnce(
        *mut libc::passwd,
        *mut libc::c_char,
        libc::size_t,
        *mut *mut libc::passwd,
    ) -> libc::c_int,
) -> Option<PasswdEntry> {
    use std::{ffi::CStr, mem::MaybeUninit, os::unix::ffi::OsStringExt};

    let mut buffer = vec![0_u8; 16 * 1024];
    let mut entry = MaybeUninit::<libc::passwd>::uninit();
    let mut result = std::ptr::null_mut();
    let status = query(
        entry.as_mut_ptr(),
        buffer.as_mut_ptr().cast(),
        buffer.len(),
        &raw mut result,
    );
    if status != 0 || result.is_null() {
        return None;
    }

    // SAFETY: a successful query initialized entry and returned non-null strings.
    let entry = unsafe { entry.assume_init() };
    // SAFETY: NSS supplies NUL-terminated strings for a successful passwd entry.
    let name = unsafe { CStr::from_ptr(entry.pw_name) }
        .to_string_lossy()
        .into_owned();
    // SAFETY: NSS supplies NUL-terminated strings for a successful passwd entry.
    let home = unsafe { CStr::from_ptr(entry.pw_dir) };
    Some((
        name,
        entry.pw_uid,
        entry.pw_gid,
        PathBuf::from(std::ffi::OsString::from_vec(home.to_bytes().to_vec())),
    ))
}

/// Supplementary group IDs for `name`, resolved through the system's NSS configuration.
#[cfg(target_os = "linux")]
fn lookup_groups(name: &str, primary_gid: u32) -> Vec<u32> {
    use std::ffi::CString;

    let Ok(name) = CString::new(name) else {
        return Vec::new();
    };
    let mut groups = vec![0; 16];
    loop {
        let Ok(mut count) = libc::c_int::try_from(groups.len()) else {
            return Vec::new();
        };
        // SAFETY: name is NUL-terminated; groups points to `count` writable gid slots.
        let status = unsafe {
            libc::getgrouplist(
                name.as_ptr(),
                primary_gid,
                groups.as_mut_ptr(),
                &raw mut count,
            )
        };
        if status >= 0 {
            let Ok(count) = usize::try_from(count) else {
                return Vec::new();
            };
            groups.truncate(count);
            return groups;
        }
        let Ok(required) = usize::try_from(count) else {
            return Vec::new();
        };
        if required <= groups.len() {
            return Vec::new();
        }
        groups.resize(required, 0);
    }
}

/// Options controlling how `pqpn connect` invokes the `kuipa` binary.
#[derive(Clone, Default)]
pub struct KuipaClientOptions {
    /// Path or name of the `kuipa` CLI binary (default `"kuipa"`).
    pub bin: String,
    /// Optional `--passphrase-file` forwarded to `kuipa seal open`.
    pub passphrase_file: Option<PathBuf>,
    /// Optional in-memory passphrase (e.g. from `NetworkManager` `vpn.secrets`);
    /// written to a `0600` temporary file and removed immediately after open.
    pub passphrase_secret: Option<String>,
    /// Optional `--passkey-pin-file` forwarded to `kuipa seal open`.
    pub passkey_pin_file: Option<PathBuf>,
    /// Optional in-memory FIDO2 passkey PIN (e.g. from `NetworkManager`
    /// `vpn.secrets`); written to a `0600` temporary file and wiped on drop.
    pub passkey_pin_secret: Option<String>,
    /// Optional `--request <ID>` for approval-gated seals.
    pub request: Option<String>,
    /// Optional interactive prompter for headless/GUI environments (`nm-pqpn-service`).
    #[cfg(target_os = "linux")]
    pub prompter: Option<Arc<dyn KuipaPrompter>>,
    /// Run `kuipa` as this user instead of as ourselves (root service only).
    #[cfg(target_os = "linux")]
    pub run_as: Option<RunAs>,
    /// Host keytab to take a ticket from for `kuipa seal open`: this host,
    /// not a user, is the member of the shared seal.
    pub host_keytab: Option<PathBuf>,
}

impl fmt::Debug for KuipaClientOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("KuipaClientOptions");
        s.field("bin", &self.bin)
            .field("passphrase_file", &self.passphrase_file)
            .field("has_passphrase_secret", &self.passphrase_secret.is_some())
            .field("passkey_pin_file", &self.passkey_pin_file)
            .field("has_passkey_pin_secret", &self.passkey_pin_secret.is_some())
            .field("request", &self.request);
        #[cfg(target_os = "linux")]
        s.field("has_prompter", &self.prompter.is_some())
            .field("run_as", &self.run_as.as_ref().map(|r| &r.name));
        s.field("host_keytab", &self.host_keytab).finish()
    }
}

/// Options controlling how `pqpn connect` bootstraps an unenrolled IPA host
/// using a `kuipa` enrollment string (`ipa-ku1:` / `ipa-ku2:`) over the
/// gateway's pre-authentication relay.
#[derive(Clone, Default)]
pub struct KuipaEnrollmentOptions {
    /// Path or name of the `kuipa` CLI binary (default `"kuipa"`).
    pub bin: String,
    /// Path to a file containing the `kuipa` enrollment string.
    pub enrollment_file: PathBuf,
    /// Allowlisted IPA server name on the gateway (defaults to `"_default"`,
    /// which resolves automatically when the gateway has a single `kuipad`).
    pub server: Option<String>,
    /// Optional host FQDN override passed to `kuipa enroll --hostname`.
    pub hostname: Option<String>,
    /// Optional ML-DSA enrollment voucher file (`--voucher-file`); when unset,
    /// `--ldap-otp` is used with the secret embedded in the enrollment string.
    pub voucher_file: Option<PathBuf>,
    /// Optional ephemeral key (`--ephemeral-key`) for a voucher issued with `--binding`.
    pub ephemeral_key: Option<PathBuf>,
    /// Optional interactive prompter for headless/GUI environments.
    #[cfg(target_os = "linux")]
    pub prompter: Option<Arc<dyn KuipaPrompter>>,
}

impl fmt::Debug for KuipaEnrollmentOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("KuipaEnrollmentOptions");
        s.field("bin", &self.bin)
            .field("enrollment_file", &self.enrollment_file)
            .field("server", &self.server)
            .field("hostname", &self.hostname)
            .field("voucher_file", &self.voucher_file)
            .field("ephemeral_key", &self.ephemeral_key);
        #[cfg(target_os = "linux")]
        s.field("has_prompter", &self.prompter.is_some());
        s.finish()
    }
}

/// Returns `true` if `path` looks like a `kuipa`-sealed file (`.sealed` suffix
/// or starts with the `IPUF`/`IPUS` magic bytes).
pub fn is_sealed_identity(path: &Path) -> bool {
    if path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("sealed"))
    {
        return true;
    }
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    std::io::Read::read_exact(&mut f, &mut magic).is_ok()
        && (magic == pqpn_proto::KUIPA_SEALED_FILE_MAGIC
            || magic == pqpn_proto::KUIPA_OFFLINE_FILE_MAGIC)
}

/// A private Kerberos credential cache holding this host's ticket, removed on
/// drop. The ticket comes from the host keytab (`kinit -k`), so a shared seal
/// can name hosts as members without any user being logged in.
///
/// The cache lives in a private `0700` directory so a local user cannot
/// pre-create a predictable path in a shared temp location and redirect
/// `kinit`'s ticket write to an attacker-readable file.
struct HostTicket {
    dir: PathBuf,
    cc: PathBuf,
}

impl HostTicket {
    fn obtain(keytab: &Path) -> Result<Self, CliError> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|d| !d.is_empty())
            .map_or_else(std::env::temp_dir, PathBuf::from);
        let dir = base.join(format!("pqpn-kuipa-cc-{}-{n}", std::process::id()));
        private_dir(&dir)?;
        let cc = dir.join("krb5cc");
        let guard = Self { dir, cc };
        let out = Command::new("kinit")
            .arg("-k")
            .arg("-t")
            .arg(keytab)
            .arg("-c")
            .arg(guard.name())
            .output()
            .map_err(|e| format!("cannot run kinit: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "kinit -k -t {} failed: {}",
                keytab.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            )
            .into());
        }
        Ok(guard)
    }

    /// The `KRB5CCNAME` value.
    fn name(&self) -> String {
        format!("FILE:{}", self.cc.display())
    }
}

impl Drop for HostTicket {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.cc);
        let _ = fs::remove_dir(&self.dir);
    }
}

/// Create a private `0700` directory so a shared, world-writable temp location
/// cannot be raced by another local user (symlink pre-creation or early reads
/// of the secret it will hold).
fn private_dir(path: &Path) -> Result<(), CliError> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .map_err(|e| format!("cannot create private directory {}: {e}", path.display()).into())
}

/// Temporary `0600` secret file that wipes and deletes itself on drop.
///
/// The file lives in a private `0700` directory the root service creates, so a
/// local user cannot pre-create a predictable path in a shared temp location
/// and redirect the ownership change or an early read. When an `owner` is
/// given, the directory and the file are handed to that user through their open
/// descriptors (`fchown`), so the dropped-privilege child can still traverse
/// the directory and read the secret.
pub(crate) struct TempSecretFile {
    dir: PathBuf,
    path: PathBuf,
}

impl TempSecretFile {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn create(secret: &str) -> Result<Self, CliError> {
        #[cfg(target_os = "linux")]
        {
            Self::create_for(secret, None)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self::create_inner(secret)
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn create_for(secret: &str, owner: Option<&RunAs>) -> Result<Self, CliError> {
        let created = Self::create_inner(secret)?;
        if let Some(r) = owner {
            // The child runs as that user and must be able to traverse the
            // directory and read the secret. Change ownership through the open
            // descriptors, not the replaceable paths.
            use std::os::unix::io::AsRawFd;
            let dir_file = fs::File::open(&created.dir)?;
            let sec_file = fs::File::open(&created.path)?;
            fchown(dir_file.as_raw_fd(), r.uid, r.gid)?;
            fchown(sec_file.as_raw_fd(), r.uid, r.gid)?;
        }
        Ok(created)
    }

    fn create_inner(secret: &str) -> Result<Self, CliError> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|d| !d.is_empty())
            .map_or_else(std::env::temp_dir, PathBuf::from);
        let dir = base.join(format!("pqpn-kuipa-pw-{}-{n}", std::process::id()));
        private_dir(&dir)?;
        let path = dir.join("secret");
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path)?;
        file.write_all(secret.as_bytes())?;
        file.write_all(b"\n")?;
        file.flush()?;
        Ok(Self { dir, path })
    }
}

impl Drop for TempSecretFile {
    fn drop(&mut self) {
        if let Ok(meta) = fs::metadata(&self.path) {
            let zeros = vec![0u8; usize::try_from(meta.len()).unwrap_or(0).min(4096)];
            let _ = fs::write(&self.path, &zeros);
        }
        let _ = fs::remove_file(&self.path);
        let _ = fs::remove_dir(&self.dir);
    }
}

fn inspect_sealed_identity(path: &Path) -> Result<SealedFileMeta, CliError> {
    let raw = fs::read(path)
        .map_err(|e| format!("cannot read sealed identity {}: {e}", path.display()))?;
    let meta = inspect_sealed_file(&raw)
        .map_err(|e| format!("{} is not a valid kuipa sealed file: {e}", path.display()))?;
    tracing::info!(
        principal = %meta.principal,
        offline = meta.offline,
        servers = ?meta.servers,
        "unlocking kuipa-sealed client identity"
    );
    Ok(meta)
}

async fn start_unlock_shim(
    h2: &H2Connection,
    meta: SealedFileMeta,
) -> Result<(Option<tokio::task::JoinHandle<()>>, Option<String>), CliError> {
    if meta.offline || meta.servers.is_empty() {
        return Ok((None, None));
    }

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let endpoints = meta
        .servers
        .iter()
        .enumerate()
        .map(|(i, srv)| format!("{srv}=http://127.0.0.1:{port}/s/{i}"))
        .collect::<Vec<_>>()
        .join(",");
    let task = tokio::spawn(run_loopback_shim(
        listener,
        Arc::new(meta.servers),
        h2.clone(),
    ));
    Ok((Some(task), Some(endpoints)))
}

/// Change the ownership of an open file descriptor. Unlike a path-based
/// `chown`, this cannot be redirected by swapping the path for a symlink.
#[cfg(target_os = "linux")]
fn fchown(fd: std::os::unix::io::RawFd, uid: u32, gid: u32) -> Result<(), CliError> {
    // SAFETY: `fchown` has no preconditions beyond a valid fd and user/group ids.
    let rc = unsafe { libc::fchown(fd, uid, gid) };
    if rc != 0 {
        return Err(format!("fchown failed: {}", std::io::Error::last_os_error()).into());
    }
    Ok(())
}

/// The host's ticket when `opts` asks for one.
async fn host_ticket_for(opts: &KuipaClientOptions) -> Result<Option<HostTicket>, CliError> {
    let Some(keytab) = opts.host_keytab.clone() else {
        return Ok(None);
    };
    #[cfg(target_os = "linux")]
    if opts.run_as.is_some() {
        return Err(
            "kuipa_host_keytab needs a root-owned identity: the host keytab is not a user's".into(),
        );
    }
    // The keytab must be root-owned: a profile editor could otherwise point
    // `kuipa_host_keytab` at a keytab they control and mint the host-shared
    // seal's client identity. `require_file` only checks existence.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let meta = fs::metadata(&keytab)
            .map_err(|e| format!("cannot stat host keytab {}: {e}", keytab.display()))?;
        if meta.uid() != 0 {
            return Err(format!("host keytab {} must be owned by root", keytab.display()).into());
        }
    }
    let ticket = tokio::task::spawn_blocking(move || HostTicket::obtain(&keytab))
        .await
        .map_err(|e| format!("kinit task failed: {e}"))??;
    Ok(Some(ticket))
}

/// Stage the secret the `kuipa` child will read. A configured file is copied
/// into a private temp file the child can read (even when the original is
/// root-readable only); an inline secret is written to a fresh private file.
/// When `owner` is set, the temp file is owned by that user so the
/// dropped-privilege child can read it.
fn stage_secret(
    label: &str,
    configured: Option<&Path>,
    inline: Option<&str>,
    #[cfg(target_os = "linux")] owner: Option<&RunAs>,
) -> Result<Option<TempSecretFile>, CliError> {
    match (configured, inline) {
        (Some(path), _) => {
            let text = fs::read_to_string(path)
                .map_err(|e| format!("cannot read {label} file {}: {e}", path.display()))?;
            #[cfg(target_os = "linux")]
            {
                TempSecretFile::create_for(&text, owner).map(Some)
            }
            #[cfg(not(target_os = "linux"))]
            {
                TempSecretFile::create(&text).map(Some)
            }
        }
        (None, Some(secret)) => {
            #[cfg(target_os = "linux")]
            {
                TempSecretFile::create_for(secret, owner).map(Some)
            }
            #[cfg(not(target_os = "linux"))]
            {
                TempSecretFile::create(secret).map(Some)
            }
        }
        (None, None) => Ok(None),
    }
}

/// Unlock a `kuipa`-sealed `identity.json.sealed` through the gateway's
/// pre-authentication HTTPS/2 relay and parse it into an [`IdentityKeyPair`]
/// without writing the plaintext key to disk.
pub async fn unlock_sealed_identity(
    h2: &H2Connection,
    sealed_path: &Path,
    opts: &KuipaClientOptions,
) -> Result<IdentityKeyPair, CliError> {
    let meta = inspect_sealed_identity(sealed_path)?;

    // Stage both secrets so the dropped-privilege child can read them.
    let temp_pw = stage_secret(
        "passphrase",
        opts.passphrase_file.as_deref(),
        opts.passphrase_secret.as_deref(),
        #[cfg(target_os = "linux")]
        opts.run_as.as_ref(),
    )?;
    let temp_pin = stage_secret(
        "passkey PIN",
        opts.passkey_pin_file.as_deref(),
        opts.passkey_pin_secret.as_deref(),
        #[cfg(target_os = "linux")]
        opts.run_as.as_ref(),
    )?;
    let pw_file = temp_pw.as_ref().map(|t| t.path.clone());
    let pin_file = temp_pin.as_ref().map(|t| t.path.clone());

    // Offline seals need neither a gateway relay nor a Kerberos ticket.
    let host_ticket = if meta.offline {
        None
    } else {
        host_ticket_for(opts).await?
    };
    let (shim_task, endpoints_env) = start_unlock_shim(h2, meta).await?;

    let bin = if opts.bin.is_empty() {
        "kuipa".to_owned()
    } else {
        opts.bin.clone()
    };
    let mut cmd = Command::new(bin);
    cmd.args(["seal", "open"])
        .arg(sealed_path)
        .args(["--out", "-"]);
    if let Some(pw) = &pw_file {
        cmd.arg("--passphrase-file").arg(pw);
    }
    if let Some(pin) = &pin_file {
        cmd.arg("--passkey-pin-file").arg(pin);
    }
    if let Some(req) = &opts.request {
        cmd.arg("--request").arg(req);
    }
    #[cfg(target_os = "linux")]
    if let Some(run_as) = &opts.run_as {
        run_as.apply(&mut cmd);
    }
    if let Some(ticket) = &host_ticket {
        cmd.env("KRB5CCNAME", ticket.name());
    }
    if let Some(endpoints) = &endpoints_env {
        cmd.env("KUIPA_ENDPOINTS", endpoints);
        // Keep ambient proxies from hijacking the local loopback shim.
        cmd.env("NO_PROXY", "127.0.0.1,localhost");
        cmd.env("no_proxy", "127.0.0.1,localhost");
    }

    let result = run_kuipa_cmd(
        cmd,
        true,
        #[cfg(target_os = "linux")]
        opts.prompter.as_deref(),
    )
    .await;
    if let Some(task) = shim_task {
        task.abort();
    }
    drop(temp_pw);
    drop(temp_pin);
    drop(host_ticket);

    let (status, mut stdout) = result?;
    if !status.success() {
        stdout.fill(0);
        return Err(format!(
            "kuipa seal open failed (exit {status}) — check passphrase, passkey, or gateway kuipa relay"
        )
        .into());
    }

    let parsed = IdentityKeyPair::from_key_bytes(&stdout)
        .map_err(|e| format!("unlocked kuipa file is not a valid pqpn identity.json: {e}"));
    // Wipe plaintext seed bytes before returning.
    stdout.fill(0);
    Ok(parsed?)
}

pub(crate) async fn resolve_enroll_servers(
    h2: &H2Connection,
    explicit: Option<&str>,
) -> Result<Vec<String>, CliError> {
    if let Some(srv) = explicit {
        return Ok(vec![srv.to_owned()]);
    }
    let (status, _, body) = h2
        .relay_kuipa(Method::GET, "servers", "", Vec::new())
        .await
        .map_err(|e| format!("failed to query gateway kuipa servers: {e}"))?;
    if status != http::StatusCode::OK {
        return Err(format!(
            "gateway did not advertise kuipa servers (HTTP {status}); pass --kuipa-enroll-server"
        )
        .into());
    }
    let list: Vec<String> = String::from_utf8_lossy(&body)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if list.is_empty() {
        return Err("gateway has no kuipa servers configured for enrollment".into());
    }
    Ok(list)
}

/// Enroll an unenrolled IPA host through the gateway's pre-authentication
/// `kuipa` relay (`GET /ipa/ku/adv`, `POST /ipa/ku/join/{kid}`) on the open
/// [`H2Connection`].
///
/// When `kuipad` returns `200 OK`, the gateway records the fresh enrollment on
/// this same HTTPS/2 connection so the immediately-following `/pqpn/v1/tunnel`
/// handshake is dynamically admitted under `allow_enrollment_realms`.
pub async fn enroll_via_gateway(
    h2: &H2Connection,
    opts: &KuipaEnrollmentOptions,
) -> Result<(), CliError> {
    let raw = fs::read_to_string(&opts.enrollment_file).map_err(|e| {
        format!(
            "cannot read kuipa enrollment file {}: {e}",
            opts.enrollment_file.display()
        )
    })?;
    let meta = inspect_enrollment_string(&raw).map_err(|e| {
        format!(
            "{} is not a valid kuipa enrollment string: {e}",
            opts.enrollment_file.display()
        )
    })?;
    if opts.voucher_file.is_none() && !meta.has_secret {
        return Err(
            "enrollment string has no OTP secret and no --kuipa-voucher-file was given".into(),
        );
    }
    let server_list = resolve_enroll_servers(h2, opts.server.as_deref()).await?;
    tracing::info!(
        realm = %meta.realm,
        has_head = meta.has_head,
        servers = ?server_list,
        voucher = opts.voucher_file.is_some(),
        "bootstrapping IPA host enrollment via gateway kuipa relay"
    );

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let endpoints_env: String = server_list
        .iter()
        .enumerate()
        .map(|(i, srv)| format!("{srv}=http://127.0.0.1:{port}/s/{i}"))
        .collect::<Vec<_>>()
        .join(",");
    let servers = Arc::new(server_list.clone());
    let h2_clone = h2.clone();
    let shim_task = tokio::spawn(async move {
        run_loopback_shim(listener, servers, h2_clone).await;
    });

    let bin = if opts.bin.is_empty() {
        "kuipa".to_owned()
    } else {
        opts.bin.clone()
    };
    let mut cmd = Command::new(&bin);
    cmd.arg("enroll");
    for srv in &server_list {
        cmd.args(["--server", srv]);
    }
    cmd.arg("--enrollment-file").arg(&opts.enrollment_file);
    if let Some(host) = &opts.hostname {
        cmd.args(["--hostname", host]);
    }
    if let Some(voucher) = &opts.voucher_file {
        cmd.arg("--voucher-file").arg(voucher);
        if let Some(key) = &opts.ephemeral_key {
            cmd.arg("--ephemeral-key").arg(key);
        }
    } else {
        cmd.arg("--ldap-otp");
    }
    cmd.env("KUIPA_ENDPOINTS", &endpoints_env);
    cmd.env("NO_PROXY", "127.0.0.1,localhost");
    cmd.env("no_proxy", "127.0.0.1,localhost");

    let result = run_kuipa_cmd(
        cmd,
        false,
        #[cfg(target_os = "linux")]
        opts.prompter.as_deref(),
    )
    .await;

    shim_task.abort();

    let (status, _) = result?;
    if !status.success() {
        return Err(format!(
            "kuipa enroll failed (exit {status}) — check enrollment string, hostname, or gateway kuipa relay"
        )
        .into());
    }
    Ok(())
}

/// Map a `kuipa` prompt string (e.g. `"Passkey PIN"`, `"Passphrase"`) to the
/// corresponding `NetworkManager` `vpn.secrets` key.
#[cfg(target_os = "linux")]
#[must_use]
pub fn classify_prompt_key(prompt: &str) -> &'static str {
    let lower = prompt.to_ascii_lowercase();
    if lower.contains("pin") {
        "kuipa-passkey-pin"
    } else if lower.contains("passphrase") {
        "kuipa-passphrase"
    } else if lower.contains("password") {
        "kuipa-password"
    } else {
        "kuipa-response"
    }
}

/// Run a `kuipa` command, either attached directly to the user's terminal
/// (when `prompter` is `None`) or attached to a POSIX PTY driven by `prompter`
/// (for `nm-pqpn-service` / headless GUI environments).
async fn run_kuipa_cmd(
    mut cmd: Command,
    capture_stdout: bool,
    #[cfg(target_os = "linux")] prompter: Option<&dyn KuipaPrompter>,
) -> Result<(ExitStatus, Vec<u8>), CliError> {
    #[cfg(target_os = "linux")]
    if let Some(prompter) = prompter {
        return run_kuipa_cmd_pty(cmd, capture_stdout, prompter).await;
    }
    if std::io::stdin().is_terminal() {
        cmd.stdin(Stdio::inherit());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stderr(Stdio::inherit());
    if capture_stdout {
        cmd.stdout(Stdio::piped());
    } else {
        cmd.stdout(Stdio::inherit());
    }
    tokio::task::spawn_blocking(move || {
        let out = cmd
            .output()
            .map_err(|e| format!("failed to run kuipa: {e}"))?;
        Ok::<_, CliError>((out.status, out.stdout))
    })
    .await
    .map_err(|e| format!("kuipa task failed: {e}"))?
}

#[cfg(target_os = "linux")]
async fn run_kuipa_cmd_pty(
    mut cmd: Command,
    capture_stdout: bool,
    prompter: &dyn KuipaPrompter,
) -> Result<(ExitStatus, Vec<u8>), CliError> {
    use std::io::Read as _;

    let pty = pqpn_tun::open_pty().map_err(|e| format!("cannot open PTY for kuipa: {e}"))?;
    let slave_in = fs::File::from(pty.slave);
    let slave_err = slave_in
        .try_clone()
        .map_err(|e| format!("cannot clone PTY slave: {e}"))?;
    cmd.stdin(Stdio::from(slave_in))
        .stderr(Stdio::from(slave_err));
    if capture_stdout {
        cmd.stdout(Stdio::piped());
    } else {
        cmd.stdout(Stdio::null());
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn kuipa: {e}"))?;
    // Parent closes its copy of the slave fds (moved into `cmd`, dropped on spawn)
    // so reading `master` receives EOF/EIO when `kuipa` exits.
    drop(cmd);

    let stdout_handle = child.stdout.take().map(|mut out| {
        tokio::task::spawn_blocking(move || {
            let mut buf = Vec::new();
            let _ = out.read_to_end(&mut buf);
            buf
        })
    });

    let master_read = fs::File::from(pty.master);
    let mut master_write = master_read
        .try_clone()
        .map_err(|e| format!("cannot clone PTY master: {e}"))?;

    let (chunk_tx, chunk_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let reader_task = tokio::task::spawn_blocking(move || {
        let mut f = master_read;
        let mut buf = [0u8; 1024];
        while let Ok(n) = f.read(&mut buf) {
            if n == 0 || chunk_tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });

    if let Err(err) = drive_pty_prompts(chunk_rx, &mut master_write, prompter).await {
        let _ = child.kill();
        reader_task.abort();
        return Err(err);
    }

    let _ = reader_task.await;
    let status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .map_err(|e| format!("kuipa wait failed: {e}"))?
        .map_err(|e| format!("kuipa wait error: {e}"))?;
    let stdout = match stdout_handle {
        Some(h) => h.await.unwrap_or_default(),
        None => Vec::new(),
    };
    Ok((status, stdout))
}

#[cfg(target_os = "linux")]
async fn drive_pty_prompts(
    mut chunk_rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    master_write: &mut fs::File,
    prompter: &dyn KuipaPrompter,
) -> Result<(), CliError> {
    use std::time::Duration;

    let mut pending = String::new();
    loop {
        let next = if pending.trim().ends_with(':') {
            match tokio::time::timeout(Duration::from_millis(40), chunk_rx.recv()).await {
                Ok(Some(bytes)) => Some(bytes),
                Ok(None) => None,
                Err(_) => {
                    let prompt_text = pending.trim().trim_end_matches(':').trim().to_owned();
                    pending.clear();
                    let key = classify_prompt_key(&prompt_text);
                    let answer = prompter.prompt_secret(&prompt_text, key).await?;
                    let mut line = Vec::with_capacity(answer.len() + 1);
                    line.extend_from_slice(answer.as_bytes());
                    line.push(b'\n');
                    let write_res = master_write.write_all(&line);
                    line.fill(0);
                    drop(unsafe_free_wipe(answer));
                    if write_res.is_err() {
                        break;
                    }
                    continue;
                }
            }
        } else {
            chunk_rx.recv().await
        };

        let Some(bytes) = next else {
            break;
        };
        pending.push_str(&String::from_utf8_lossy(&bytes));
        while let Some(nl) = pending.find('\n') {
            let line = pending[..nl].trim().to_owned();
            pending.drain(..=nl);
            if !line.is_empty() {
                prompter.notify(&line);
            }
        }
    }
    if !pending.trim().is_empty() {
        prompter.notify(pending.trim());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn unsafe_free_wipe(s: String) -> Vec<u8> {
    let mut b = s.into_bytes();
    b.fill(0);
    b
}

async fn run_loopback_shim(listener: TcpListener, servers: Arc<Vec<String>>, h2: H2Connection) {
    while let Ok((stream, _)) = listener.accept().await {
        let servers = Arc::clone(&servers);
        let h2 = h2.clone();
        tokio::spawn(async move {
            let _ = handle_loopback_conn(stream, &servers, &h2).await;
        });
    }
}

async fn handle_loopback_conn(
    mut stream: TcpStream,
    servers: &[String],
    h2: &H2Connection,
) -> Result<(), CliError> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() > 16 * 1024 {
            write_http1(&mut stream, 431, None, &[]).await?;
            return Ok(());
        }
    };

    let head =
        std::str::from_utf8(&raw[..header_end]).map_err(|_| "non-UTF8 HTTP request from kuipa")?;
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method_str = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    let mut content_length: usize = 0;
    let mut expect_continue = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("expect") && v.eq_ignore_ascii_case("100-continue") {
                expect_continue = true;
            }
        }
    }

    if content_length > MAX_KUIPA_REQUEST_LEN {
        write_http1(&mut stream, 413, None, &[]).await?;
        return Ok(());
    }
    if expect_continue {
        stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
    }

    let mut body = raw[header_end + 4..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let need = (content_length - body.len()).min(n);
        body.extend_from_slice(&buf[..need]);
    }
    body.truncate(content_length);

    // Expect `/s/{idx}/ipa/ku/{subpath}` (e.g. `rec/{kid}` or `adv`).
    let Some((server_name, subpath)) = parse_shim_target(target, servers) else {
        write_http1(&mut stream, 404, None, &[]).await?;
        return Ok(());
    };
    let Ok(method) = method_str.parse::<Method>() else {
        write_http1(&mut stream, 400, None, &[]).await?;
        return Ok(());
    };

    match h2.relay_kuipa(method, server_name, subpath, body).await {
        Ok((status, content_type, resp_body)) => {
            write_http1(
                &mut stream,
                status.as_u16(),
                content_type.as_deref(),
                &resp_body,
            )
            .await?;
        }
        Err(err) => {
            tracing::warn!(error = %err, "failed to relay kuipa request over gateway H2");
            write_http1(&mut stream, 502, None, &[]).await?;
        }
    }
    Ok(())
}

fn parse_shim_target<'a>(target: &'a str, servers: &'a [String]) -> Option<(&'a str, &'a str)> {
    let rest = target.strip_prefix("/s/")?;
    let (idx_str, after_idx) = rest.split_once('/')?;
    let idx: usize = idx_str.parse().ok()?;
    let server = servers.get(idx)?.as_str();
    let subpath = after_idx.strip_prefix("ipa/ku/")?;
    Some((server, subpath))
}

async fn write_http1(
    stream: &mut TcpStream,
    status: u16,
    content_type: Option<&str>,
    body: &[u8],
) -> std::io::Result<()> {
    let reason = http::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("Status");
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(ct) = content_type {
        use std::fmt::Write as _;
        let _ = write!(head, "Content-Type: {ct}\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.shutdown().await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    #[test]
    fn lookup_user_resolves_current_uid_through_nss() {
        // SAFETY: getuid has no preconditions or pointer arguments.
        let uid = unsafe { libc::getuid() };
        let entry = lookup_user(uid).expect("current uid should resolve through NSS");
        assert_ne!(entry.0, "");
        assert_eq!(entry.1, uid);
        assert_eq!(lookup_user_by_name(&entry.0), Some(entry));
        assert_eq!(lookup_user_by_name("no such user"), None);
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn lookup_groups_resolves_current_user_through_nss() {
        // SAFETY: getuid has no preconditions or pointer arguments.
        let uid = unsafe { libc::getuid() };
        let (name, _, gid, _) = lookup_user(uid).expect("current uid should resolve through NSS");
        assert!(lookup_groups(&name, gid).contains(&gid));
    }

    #[test]
    fn shim_target_parsing() {
        let srvs = vec!["ipa1.corp.example".into(), "ipa2.corp.example".into()];
        assert_eq!(
            parse_shim_target("/s/0/ipa/ku/rec/abc123", &srvs),
            Some(("ipa1.corp.example", "rec/abc123"))
        );
        assert_eq!(
            parse_shim_target("/s/1/ipa/ku/adv", &srvs),
            Some(("ipa2.corp.example", "adv"))
        );
        assert_eq!(parse_shim_target("/s/9/ipa/ku/adv", &srvs), None);
        assert_eq!(parse_shim_target("/ipa/ku/adv", &srvs), None);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn interactive_pty_prompter_answers_kuipa_prompts() {
        use std::sync::Mutex;

        struct MockPrompter {
            seen_prompts: Mutex<Vec<(String, String)>>,
            seen_notices: Mutex<Vec<String>>,
        }

        impl KuipaPrompter for MockPrompter {
            fn prompt_secret<'a>(
                &'a self,
                message: &'a str,
                secret_key: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<String, CliError>> + Send + 'a>> {
                self.seen_prompts
                    .lock()
                    .unwrap()
                    .push((message.to_owned(), secret_key.to_owned()));
                let reply = match secret_key {
                    "kuipa-passphrase" => "my-passphrase",
                    "kuipa-passkey-pin" => "123456",
                    _ => "otp-999",
                }
                .to_owned();
                Box::pin(async move { Ok(reply) })
            }

            fn notify(&self, message: &str) {
                self.seen_notices.lock().unwrap().push(message.to_owned());
            }
        }

        let prompter = MockPrompter {
            seen_prompts: Mutex::new(Vec::new()),
            seen_notices: Mutex::new(Vec::new()),
        };
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "printf 'Passphrase: ' >&2; read p; \
             printf 'Passkey PIN: ' >&2; read pin; \
             printf 'Touch your security key\\n' >&2; \
             printf '%s|%s' \"$p\" \"$pin\"",
        ]);

        let (status, stdout) = run_kuipa_cmd(cmd, true, Some(&prompter))
            .await
            .expect("pty run");
        assert!(status.success());
        assert_eq!(stdout, b"my-passphrase|123456");

        let prompts = prompter.seen_prompts.lock().unwrap().clone();
        assert_eq!(
            prompts,
            vec![
                ("Passphrase".to_owned(), "kuipa-passphrase".to_owned()),
                ("Passkey PIN".to_owned(), "kuipa-passkey-pin".to_owned()),
            ]
        );
        let notices = prompter.seen_notices.lock().unwrap().clone();
        assert!(
            notices
                .iter()
                .any(|n| n.contains("Touch your security key")),
            "expected touch notice, got {notices:?}"
        );
    }
}
