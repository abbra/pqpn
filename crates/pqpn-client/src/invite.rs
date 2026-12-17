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

use pqpn_crypto::PeerId;
use pqpn_transport::{H2Connection, SocketHook, TlsCertPolicy};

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
        })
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

    /// TLS server name to use.
    #[must_use]
    pub fn server_name(&self) -> &str {
        self.sni.as_deref().unwrap_or_else(|| host_of(&self.server))
    }
}

/// PEM bundle -> comma-separated unpadded base64url certificate bodies.
fn pem_to_param(pem: &[u8]) -> Option<String> {
    let (mut certs, mut cur): (Vec<String>, Option<String>) = (Vec::new(), None);
    for line in std::str::from_utf8(pem).ok()?.lines().map(str::trim) {
        match (line, &mut cur) {
            ("-----BEGIN CERTIFICATE-----", None) => cur = Some(String::new()),
            ("-----END CERTIFICATE-----", Some(_)) => certs.push(cur.take()?),
            ("", _) => {}
            (l, Some(body))
                if l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')) =>
            {
                body.extend(l.chars().filter(|c| *c != '=').map(|c| match c {
                    '+' => '-',
                    '/' => '_',
                    c => c,
                }));
            }
            _ => return None,
        }
    }
    (cur.is_none() && !certs.is_empty() && certs.iter().all(|c| !c.is_empty()))
        .then(|| certs.join(","))
}

/// Inverse of [`pem_to_param`].
fn param_to_pem(param: &str) -> Option<Vec<u8>> {
    let mut pem = String::new();
    for cert in param.split(',') {
        let mut b64: String = cert
            .chars()
            .map(|c| match c {
                '-' => Some('+'),
                '_' => Some('/'),
                c if c.is_ascii_alphanumeric() => Some(c),
                _ => None,
            })
            .collect::<Option<_>>()?;
        if b64.is_empty() || b64.len() % 4 == 1 {
            return None;
        }
        while b64.len() % 4 != 0 {
            b64.push('=');
        }
        pem.push_str("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).ok()?);
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
    }
    Some(pem.into_bytes())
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
        Ok(())
    }
}

impl FromStr for Invite {
    type Err = InviteError;

    fn from_str(s: &str) -> Result<Self, InviteError> {
        let query = s
            .trim()
            .strip_prefix(SCHEME)
            .ok_or(InviteError("not a pqpn://join link"))?;
        let (mut server, mut peer, mut token, mut sni, mut ca) = (None, None, None, None, None);
        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').ok_or(InviteError("malformed query"))?;
            let slot = match k {
                "server" => &mut server,
                "peer" => &mut peer,
                "token" => &mut token,
                "sni" => &mut sni,
                "ca" => &mut ca,
                _ => continue, // forward compatible
            };
            if slot.replace(v).is_some() {
                return Err(InviteError("repeated field"));
            }
        }
        let missing = InviteError("missing server, peer or token");
        let peer = peer
            .ok_or(missing.clone())?
            .parse::<PeerId>()
            .map_err(|_| InviteError("bad peer id"))?;
        let ca = ca
            .map(|p| param_to_pem(p).ok_or(InviteError("bad ca")))
            .transpose()?;
        Self::new(
            server.ok_or(missing.clone())?,
            peer,
            token.ok_or(missing)?,
            sni,
            ca,
        )
    }
}

/// Redeem `invite`, authorizing `my_id` on its gateway.
///
/// # Errors
///
/// [`Error::Transport`] if the gateway is unreachable, its certificate does
/// not verify, or it refuses the token.
pub async fn join(invite: &Invite, my_id: PeerId, hook: Option<&SocketHook>) -> Result<(), Error> {
    let policy = invite
        .ca_pem
        .as_ref()
        .map_or(TlsCertPolicy::SystemRoots, |pem| {
            TlsCertPolicy::CaRootsPem(pem.clone())
        });
    let conn =
        H2Connection::connect_https_with(&invite.server, invite.server_name(), &policy, hook)
            .await?;
    Ok(conn.join(&invite.token, my_id).await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEM: &str =
        "-----BEGIN CERTIFICATE-----\nMIIBkTCB+wIJAL/+8Q==\n-----END CERTIFICATE-----\n";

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
        assert!(full.to_string().contains("&ca=MIIBkTCB-wIJAL_-8Q"));
        let bare = Invite::new("vpn.test:8444", peer(), "Ab12", None, None).unwrap();
        assert_eq!(bare.to_string().parse::<Invite>().unwrap(), bare);
        assert_eq!(bare.server_name(), "vpn.test");
        assert_eq!(
            full.to_string().parse::<Invite>().unwrap().server(),
            "[::1]:8444"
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
