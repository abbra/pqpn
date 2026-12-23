//! Invites: everything a new device needs to enroll, in one string.
//!
//! ```text
//! pqpn://join?server=vpn.example.com:8444&peer=<server peer id>&token=<token>[&sni=<name>][&ca=<cert>[,<cert>...]]
//! ```
//!
//! Each `cert` is one CA certificate's DER as unpadded base64url: the PEM
//! body with `-`/`_` for `+`/`/`, which keeps the QR code small.
//!
//! The gateway operator mints one with `pqpn invite`; the device scans or
//! opens it, sends its own peer ID with the token to the gateway
//! ([`join`]) and from then on connects like any authorized client.
//!
//! The join request is not protected by the post-quantum handshake, so it
//! only goes over a TLS connection that verifies: against `ca` when the
//! invite carries one, else the system roots. There is no pin-only fallback;
//! a gateway with a self-signed certificate must embed it with `ca`.

use std::fmt;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use pqpn_crypto::{PeerId, cert_der_to_pem, kdf, pem_certs_to_der};
use pqpn_transport::{H2Connection, JoinOutcome, JoinScope, SocketHook, TlsCertPolicy};

use crate::Error;

const SCHEME: &str = "pqpn://join?";

/// A parsed, validated invite.
#[derive(Clone, PartialEq, Eq)]
pub struct Invite {
    server: String,
    server_peer_id: PeerId,
    token: String,
    sni: Option<String>,
    ca_pem: Option<Vec<u8>>,
    ca_sha256: Option<[u8; 32]>,
}

/// Why an invite string was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteError(&'static str);

impl fmt::Display for InviteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid invite: {}", self.0)
    }
}

impl std::error::Error for InviteError {}

/// Characters allowed in `server` and `sni`: enough for names, IPv4/IPv6
/// literals and ports, and none that are special in a query string.
fn is_host_text(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'[' | b']')
        })
}

impl Invite {
    /// Build an invite.
    ///
    /// # Errors
    ///
    /// [`InviteError`] if `server`/`sni` contain characters outside host
    /// syntax, `server` lacks a port, `token` is empty or not alphanumeric, or
    /// `ca_pem` is not a PEM bundle of certificates.
    pub fn new(
        server: &str,
        server_peer_id: PeerId,
        token: &str,
        sni: Option<&str>,
        ca_pem: Option<Vec<u8>>,
    ) -> Result<Self, InviteError> {
        // An IPv6 literal must be bracketed, or its last group reads as a port.
        let host_port = server.rsplit_once(':').filter(|(h, p)| {
            p.parse::<u16>().is_ok()
                && (!h.contains(':') || (h.starts_with('[') && h.ends_with(']')))
        });
        if !is_host_text(server) || host_port.is_none() {
            return Err(InviteError("server must be host:port"));
        }
        if sni.is_some_and(|s| !is_host_text(s)) {
            return Err(InviteError("bad sni"));
        }
        if token.is_empty()
            || token.len() > 128
            || !token.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(InviteError("bad token"));
        }
        // Normalized, so an invite equals its own re-parse.
        let ca_pem = ca_pem
            .map(|pem| {
                pem_to_param(&pem)
                    .and_then(|p| param_to_pem(&p))
                    .ok_or(InviteError("bad ca"))
            })
            .transpose()?;
        Ok(Self {
            server: server.to_owned(),
            server_peer_id,
            token: token.to_owned(),
            sni: sni.map(str::to_owned),
            ca_pem,
            ca_sha256: None,
        })
    }

    /// Build an invite pinning a gateway CA certificate by its 32-byte SHA-256
    /// DER digest (`ca_sha256`), keeping QR codes compact even for large
    /// post-quantum ML-DSA CAs.
    ///
    /// # Errors
    ///
    /// [`InviteError`] if `server`/`sni`/`token` fail validation.
    pub fn with_ca_sha256(
        server: &str,
        server_peer_id: PeerId,
        token: &str,
        sni: Option<&str>,
        ca_sha256: [u8; 32],
    ) -> Result<Self, InviteError> {
        let mut invite = Self::new(server, server_peer_id, token, sni, None)?;
        invite.ca_sha256 = Some(ca_sha256);
        Ok(invite)
    }

    /// Compute the SHA-256 digest of the first certificate's DER in `pem`.
    #[must_use]
    pub fn ca_der_sha256(pem: &[u8]) -> Option<[u8; 32]> {
        let ders = pem_certs_to_der(pem).ok()?;
        let first = ders.first()?;
        kdf::sha256(&[first.as_ref()]).ok()
    }

    /// Gateway `host:port`.
    #[must_use]
    pub fn server(&self) -> &str {
        &self.server
    }

    /// Pinned gateway identity.
    #[must_use]
    pub fn server_peer_id(&self) -> PeerId {
        self.server_peer_id
    }

    /// One-time token.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// TLS server name, when it differs from the host in [`server`](Self::server).
    #[must_use]
    pub fn sni(&self) -> Option<&str> {
        self.sni.as_deref()
    }

    /// PEM CA bundle verifying the gateway's TLS certificate.
    #[must_use]
    pub fn ca_pem(&self) -> Option<&[u8]> {
        self.ca_pem.as_deref()
    }

    /// Pinned SHA-256 digest of the gateway's CA certificate DER, if set.
    #[must_use]
    pub const fn ca_sha256(&self) -> Option<[u8; 32]> {
        self.ca_sha256
    }

    /// TLS server name to use.
    #[must_use]
    pub fn server_name(&self) -> &str {
        self.sni.as_deref().unwrap_or_else(|| host_of(&self.server))
    }
}

/// PEM bundle -> comma-separated unpadded base64url DER certificates.
fn pem_to_param(pem: &[u8]) -> Option<String> {
    let ders = pem_certs_to_der(pem).ok()?;
    Some(
        ders.iter()
            .map(|d| URL_SAFE_NO_PAD.encode(d))
            .collect::<Vec<_>>()
            .join(","),
    )
}

/// Inverse of [`pem_to_param`].
fn param_to_pem(param: &str) -> Option<Vec<u8>> {
    let mut pem = Vec::new();
    for cert in param.split(',') {
        let der = URL_SAFE_NO_PAD.decode(cert).ok()?;
        pem.extend(cert_der_to_pem(&der).ok()?);
    }
    Some(pem)
}

fn host_of(addr: &str) -> &str {
    let host = addr.rsplit_once(':').map_or(addr, |(h, _)| h);
    host.trim_start_matches('[').trim_end_matches(']')
}

impl fmt::Debug for Invite {
    // The token is a credential.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invite")
            .field("server", &self.server)
            .field("server_peer_id", &self.server_peer_id)
            .field("token", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl fmt::Display for Invite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{SCHEME}server={}&peer={}&token={}",
            self.server, self.server_peer_id, self.token
        )?;
        if let Some(sni) = &self.sni {
            write!(f, "&sni={sni}")?;
        }
        if let Some(ca) = self.ca_pem.as_deref().and_then(pem_to_param) {
            write!(f, "&ca={ca}")?;
        }
        if let Some(hash) = &self.ca_sha256 {
            write!(f, "&ca_sha256={}", URL_SAFE_NO_PAD.encode(hash))?;
        }
        Ok(())
    }
}

fn parse_ca_sha256(raw: &str) -> Option<[u8; 32]> {
    if raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16).ok()?;
        }
        return Some(out);
    }
    let decoded = URL_SAFE_NO_PAD.decode(raw).ok()?;
    decoded.try_into().ok()
}

impl FromStr for Invite {
    type Err = InviteError;

    fn from_str(s: &str) -> Result<Self, InviteError> {
        let query = s
            .trim()
            .strip_prefix(SCHEME)
            .ok_or(InviteError("not a pqpn://join link"))?;
        let (mut server, mut peer, mut token, mut sni, mut ca, mut ca_sha256) =
            (None, None, None, None, None, None);
        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').ok_or(InviteError("malformed query"))?;
            let slot = match k {
                "server" => &mut server,
                "peer" => &mut peer,
                "token" => &mut token,
                "sni" => &mut sni,
                "ca" => &mut ca,
                "ca_sha256" => &mut ca_sha256,
                _ => continue, // forward compatible
            };
            if slot.replace(v).is_some() {
                return Err(InviteError("repeated field"));
            }
        }
        if ca.is_some() && ca_sha256.is_some() {
            return Err(InviteError("cannot set both ca and ca_sha256"));
        }
        let missing = InviteError("missing server, peer or token");
        let peer = peer
            .ok_or(missing.clone())?
            .parse::<PeerId>()
            .map_err(|_| InviteError("bad peer id"))?;
        let server = server.ok_or(missing.clone())?;
        let token = token.ok_or(missing)?;
        if let Some(raw_hash) = ca_sha256 {
            let hash = parse_ca_sha256(raw_hash).ok_or(InviteError("bad ca_sha256"))?;
            return Self::with_ca_sha256(server, peer, token, sni, hash);
        }
        let ca = ca
            .map(|p| param_to_pem(p).ok_or(InviteError("bad ca")))
            .transpose()?;
        Self::new(server, peer, token, sni, ca)
    }
}

/// Redeem `invite`, authorizing `my_id` on its gateway.
///
/// # Errors
///
/// [`Error::Transport`] if the gateway is unreachable, its certificate does
/// not verify, or it refuses the token.
pub async fn join(
    invite: &Invite,
    my_id: PeerId,
    hook: Option<&SocketHook>,
    approve: impl FnOnce(&JoinScope) -> bool,
) -> Result<(), Error> {
    join_and_resolve_ca(invite, my_id, hook, approve)
        .await
        .map(|_| ())
}

/// Redeem `invite` and return the verified CA PEM bundle (if the invite pinned
/// one via `ca` or `ca_sha256`).
///
/// When `ca_sha256` is used, the client first fetches `GET /pqpn/v1/ca.pem`
/// without sending the invite token, verifies the SHA-256 digest of the
/// certificate DER against the out-of-band pin, and only then opens a fresh
/// CA-verified TLS connection to send `POST /pqpn/v1/join`.
///
/// # Errors
///
/// [`Error::Transport`] if the gateway is unreachable, the CA digest does not
/// match, its certificate does not verify, it cannot prove the invite's
/// gateway identity, `approve` refuses its scope, or it refuses the token.
///
/// Before the token is sent, the gateway signs a fresh challenge with the key
/// whose peer ID the invite names and states the routes it pushes. `approve`
/// sees that authenticated scope; returning `false` aborts with nothing sent.
pub async fn join_and_resolve_ca(
    invite: &Invite,
    my_id: PeerId,
    hook: Option<&SocketHook>,
    approve: impl FnOnce(&JoinScope) -> bool,
) -> Result<Joined, Error> {
    let (conn, ca) = connect_verified(invite, hook).await?;
    approve_scope(&conn, invite, approve).await?;
    let outcome = conn.join(&invite.token, my_id).await?;
    match outcome {
        JoinOutcome::Admitted { retired } => Ok(Joined::Admitted { ca, retired }),
        JoinOutcome::Pending => Ok(Joined::Pending { ca }),
    }
}

/// The result of redeeming an invite. The variants are exhaustive, so callers
/// cannot mistake a pending approval for an admission: `Pending` carries no
/// `retired` identity and must be matched explicitly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Joined {
    /// The device is authorized. `retired` is the device it replaced, which
    /// no longer is.
    Admitted {
        /// The verified CA PEM bundle, when the invite pinned one.
        ca: Option<Vec<u8>>,
        /// Identity retired by a replacement invite.
        retired: Option<PeerId>,
    },
    /// The invite is spent but an administrator must approve this device
    /// before it can connect.
    Pending {
        /// The verified CA PEM bundle, when the invite pinned one.
        ca: Option<Vec<u8>>,
    },
}

impl Joined {
    /// The verified CA PEM bundle, when the invite pinned one.
    #[must_use]
    pub fn ca(&self) -> Option<&Vec<u8>> {
        match self {
            Self::Admitted { ca, .. } | Self::Pending { ca } => ca.as_ref(),
        }
    }
}

/// Fetch the gateway-signed routing scope of `invite` without sending the
/// invite token, so a UI can show it before asking for approval.
///
/// # Errors
///
/// As [`join_and_resolve_ca`], minus the token and approval steps.
pub async fn fetch_scope(invite: &Invite, hook: Option<&SocketHook>) -> Result<JoinScope, Error> {
    let (conn, _) = connect_verified(invite, hook).await?;
    Ok(conn.join_scope(invite.server_peer_id).await?)
}

/// Open a connection whose TLS certificate the invite vouches for, and the
/// verified CA PEM (if the invite pinned one via `ca` or `ca_sha256`).
async fn connect_verified(
    invite: &Invite,
    hook: Option<&SocketHook>,
) -> Result<(H2Connection, Option<Vec<u8>>), Error> {
    if let Some(expected) = invite.ca_sha256 {
        let bootstrap = H2Connection::connect_https_with(
            &invite.server,
            invite.server_name(),
            &TlsCertPolicy::InnerPinOnly,
            hook,
        )
        .await?;
        let pem = bootstrap.fetch_ca_pem().await?;
        drop(bootstrap);

        let ders = pem_certs_to_der(&pem).map_err(|_| {
            Error::Transport(pqpn_transport::Error::Protocol(
                "invalid CA certificate PEM from gateway",
            ))
        })?;
        let matched = ders
            .iter()
            .any(|d| kdf::sha256(&[d.as_ref()]).is_ok_and(|h| h == expected));
        if !matched {
            return Err(Error::Transport(pqpn_transport::Error::Protocol(
                "gateway CA certificate SHA-256 mismatch",
            )));
        }
        let policy = TlsCertPolicy::CaRootsPem(pem.clone());
        let conn =
            H2Connection::connect_https_with(&invite.server, invite.server_name(), &policy, hook)
                .await?;
        return Ok((conn, Some(pem)));
    }

    let policy = invite
        .ca_pem
        .as_ref()
        .map_or(TlsCertPolicy::SystemRoots, |pem| {
            TlsCertPolicy::CaRootsPem(pem.clone())
        });
    let conn =
        H2Connection::connect_https_with(&invite.server, invite.server_name(), &policy, hook)
            .await?;
    Ok((conn, invite.ca_pem.clone()))
}

async fn approve_scope(
    conn: &H2Connection,
    invite: &Invite,
    approve: impl FnOnce(&JoinScope) -> bool,
) -> Result<(), Error> {
    let scope = conn.join_scope(invite.server_peer_id).await?;
    if approve(&scope) {
        Ok(())
    } else {
        Err(Error::Transport(pqpn_transport::Error::Protocol(
            "join declined: the gateway's routing scope was not approved",
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBTTCB9KADAgECAhRXmuWAgg7hwcM6OqVb8qxP/PfM/DAKBggqhkjOPQQDAjAM
MQowCAYDVQQDDAF0MCAXDTI2MTIxNzIyMTc1MFoYDzIxMjYxMTIzMjIxNzUwWjAM
MQowCAYDVQQDDAF0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAECIT5r6Taxb84
+R7up3iOqgcOBYGhj8dHhCGL3BrCGn8Y48/qZu5nHa9U3RkGTPhDeyNuiSyPGUmF
oGoQ4LHMq6MyMDAwHQYDVR0OBBYEFM3YPfnXCpfpYtw+e6SNqLvSLNYaMA8GA1Ud
EwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIhAOTjQemitnAak9WH/0v8fd6+
AlhF9w0JBqEq4fsLj87RAiBnlTKwEEJCu1kMakfPlREtIdoXJwCSvybGH/Em4Wsd
Jg==
-----END CERTIFICATE-----
";

    fn peer() -> PeerId {
        "cd".repeat(32).parse().unwrap()
    }

    #[test]
    fn invite_round_trips_through_its_uri() {
        let full = Invite::new(
            "[::1]:8444",
            peer(),
            "Ab12",
            Some("vpn.test"),
            Some(PEM.as_bytes().to_vec()),
        )
        .unwrap();
        assert_eq!(full.to_string().parse::<Invite>().unwrap(), full);
        assert_eq!(full.server_name(), "vpn.test");
        assert!(full.to_string().contains("&ca=MII"));
        let bare = Invite::new("vpn.test:8444", peer(), "Ab12", None, None).unwrap();
        assert_eq!(bare.to_string().parse::<Invite>().unwrap(), bare);
        assert_eq!(bare.server_name(), "vpn.test");
        assert_eq!(
            full.to_string().parse::<Invite>().unwrap().server(),
            "[::1]:8444"
        );

        let hash = Invite::ca_der_sha256(PEM.as_bytes()).unwrap();
        let pinned =
            Invite::with_ca_sha256("vpn.test:443", peer(), "Ab12", Some("vpn.test"), hash).unwrap();
        let uri = pinned.to_string();
        assert!(uri.contains("&ca_sha256="), "{uri}");
        assert!(uri.len() < 260, "compact QR URI: {}", uri.len());
        assert_eq!(uri.parse::<Invite>().unwrap(), pinned);

        let hex_uri = format!(
            "pqpn://join?server=vpn.test:443&peer={}&token=Ab12&ca_sha256={}",
            peer(),
            "11".repeat(32)
        );
        assert_eq!(
            hex_uri.parse::<Invite>().unwrap().ca_sha256(),
            Some([0x11; 32])
        );
        assert!(
            format!("{full}&ca_sha256={}", "11".repeat(32))
                .parse::<Invite>()
                .is_err()
        );
    }

    #[test]
    fn malformed_invites_are_refused() {
        let ok = Invite::new("h.test:1", peer(), "t", None, None)
            .unwrap()
            .to_string();
        assert!(ok.parse::<Invite>().is_ok());
        assert!(
            ok.replacen("pqpn://", "https://", 1)
                .parse::<Invite>()
                .is_err()
        );
        assert!(
            ok.replace("server=h.test:1", "server=h.test")
                .parse::<Invite>()
                .is_err()
        );
        assert!(ok.replace("token=t", "token=").parse::<Invite>().is_err());
        assert!(format!("{ok}&token=u").parse::<Invite>().is_err());
        assert!(format!("{ok}&ca=z+z").parse::<Invite>().is_err());
        assert!(format!("{ok}&ca=").parse::<Invite>().is_err());
        assert!(Invite::new("h.test:1", peer(), "t", None, Some(b"junk".to_vec())).is_err());
        assert!(Invite::new("h.test:1", peer(), "a&b", None, None).is_err());
        // An unbracketed IPv6 literal has no port: its last group is not one.
        assert!(Invite::new("::1", peer(), "t", None, None).is_err());
        assert!(Invite::new("fe80::1:8444", peer(), "t", None, None).is_err());
        assert!(
            !format!(
                "{:?}",
                Invite::new("h.test:1", peer(), "secret", None, None).unwrap()
            )
            .contains("secret")
        );
    }
}
