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

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use http::Method;
use pqpn_crypto::IdentityKeyPair;
use pqpn_proto::{MAX_KUIPA_REQUEST_LEN, inspect_sealed_file};
use pqpn_transport::H2Connection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::config::CliError;

/// Options controlling how `pqpn connect` invokes the `kuipa` binary.
#[derive(Debug, Clone, Default)]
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
    /// Optional `--request <ID>` for approval-gated seals.
    pub request: Option<String>,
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

/// Temporary `0600` secret file that wipes and deletes itself on drop.
struct TempSecretFile(PathBuf);

impl TempSecretFile {
    fn create(secret: &str) -> Result<Self, CliError> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|d| !d.is_empty())
            .map_or_else(std::env::temp_dir, PathBuf::from);
        let path = base.join(format!("pqpn-kuipa-pw-{}-{n}", std::process::id()));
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
        Ok(Self(path))
    }
}

impl Drop for TempSecretFile {
    fn drop(&mut self) {
        if let Ok(meta) = fs::metadata(&self.0) {
            let zeros = vec![0u8; usize::try_from(meta.len()).unwrap_or(0).min(4096)];
            let _ = fs::write(&self.0, &zeros);
        }
        let _ = fs::remove_file(&self.0);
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
    let raw = fs::read(sealed_path)
        .map_err(|e| format!("cannot read sealed identity {}: {e}", sealed_path.display()))?;
    let meta = inspect_sealed_file(&raw).map_err(|e| {
        format!(
            "{} is not a valid kuipa sealed file: {e}",
            sealed_path.display()
        )
    })?;
    tracing::info!(
        principal = %meta.principal,
        offline = meta.offline,
        servers = ?meta.servers,
        "unlocking kuipa-sealed client identity"
    );

    // Start the ephemeral loopback relay only for online (`IPUF`) sealed files.
    let (shim_task, endpoints_env) = if !meta.offline && !meta.servers.is_empty() {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let endpoints: Vec<String> = meta
            .servers
            .iter()
            .enumerate()
            .map(|(i, srv)| format!("{srv}=http://127.0.0.1:{port}/s/{i}"))
            .collect();
        let env_val = endpoints.join(",");
        let servers = Arc::new(meta.servers);
        let h2_clone = h2.clone();
        let task = tokio::spawn(async move {
            run_loopback_shim(listener, servers, h2_clone).await;
        });
        (Some(task), Some(env_val))
    } else {
        (None, None)
    };

    let temp_pw = match (&opts.passphrase_file, &opts.passphrase_secret) {
        (None, Some(secret)) => Some(TempSecretFile::create(secret)?),
        _ => None,
    };
    let pw_file = opts
        .passphrase_file
        .clone()
        .or_else(|| temp_pw.as_ref().map(|t| t.0.clone()));
    let bin = if opts.bin.is_empty() {
        "kuipa".to_owned()
    } else {
        opts.bin.clone()
    };
    let sealed_owned = sealed_path.to_path_buf();
    let pin_file = opts.passkey_pin_file.clone();
    let request = opts.request.clone();

    let output = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(&bin);
        cmd.args(["seal", "open"])
            .arg(&sealed_owned)
            .args(["--out", "-"])
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        if let Some(pw) = &pw_file {
            cmd.arg("--passphrase-file").arg(pw);
            cmd.stdin(Stdio::null());
        } else {
            cmd.stdin(Stdio::inherit());
        }
        if let Some(pin) = &pin_file {
            cmd.arg("--passkey-pin-file").arg(pin);
        }
        if let Some(req) = &request {
            cmd.arg("--request").arg(req);
        }
        if let Some(ep) = &endpoints_env {
            cmd.env("KUIPA_ENDPOINTS", ep);
            // Never let ambient HTTP_PROXY hijack the local loopback shim.
            cmd.env("NO_PROXY", "127.0.0.1,localhost");
            cmd.env("no_proxy", "127.0.0.1,localhost");
        }
        cmd.output()
            .map_err(|e| format!("failed to run `{bin} seal open`: {e}"))
    })
    .await
    .map_err(|e| format!("kuipa task failed: {e}"))?;

    if let Some(task) = shim_task {
        task.abort();
    }
    drop(temp_pw);

    let mut out = output?;
    if !out.status.success() {
        out.stdout.fill(0);
        return Err(format!(
            "kuipa seal open failed (exit {}) — check passphrase, passkey, or gateway kuipa relay",
            out.status
        )
        .into());
    }

    let parsed = IdentityKeyPair::from_seed_json(&out.stdout)
        .map_err(|e| format!("unlocked kuipa file is not a valid pqpn identity.json: {e}"));
    // Wipe plaintext seed bytes from the temporary Vec before returning.
    out.stdout.fill(0);
    Ok(parsed?)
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
}
