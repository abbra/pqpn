//! OpenSSL X.509 client certificate chain verification for ML-DSA identities.
//!
//! Enables zero-restart automatic authorization of `FreeIPA`-enrolled hosts and
//! users presenting ML-DSA-65/87 X.509 certificates signed by the realm CA
//! (e.g. `/etc/ipa/ca.crt`).

use native_ossl::pkey::Pkey;
use native_ossl::pkey_params;
use native_ossl::x509::{GeneralName, X509, X509Store, X509StoreCtx};

use crate::alg::SigAlg;
use crate::error::{Error, Result};

/// Maximum number of certificates accepted in a presented client chain.
pub const MAX_CERT_CHAIN_LEN: usize = 8;

/// Verified identity attributes extracted from an X.509 client certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedClientCert {
    /// Subject Common Name (`CN`), if present.
    pub subject_cn: Option<String>,
    /// DNS `SubjectAltName` entries (lowercased).
    pub dns_names: Vec<String>,
    /// RFC 822 email `SubjectAltName` entries (lowercased).
    pub emails: Vec<String>,
}

impl VerifiedClientCert {
    /// Returns `true` if any DNS SAN or the Subject CN matches `suffix`
    /// (case-insensitive).
    ///
    /// A suffix starting with `.` (e.g. `".ipa.test"`) matches any subdomain
    /// ending in that suffix; a bare suffix (e.g. `"client1.ipa.test"`)
    /// requires an exact match.
    #[must_use]
    pub fn matches_san_suffix(&self, suffix: &str) -> bool {
        let want = suffix.trim().to_ascii_lowercase();
        if want.is_empty() {
            return false;
        }
        let matches_one = |candidate: &str| {
            let c = candidate.to_ascii_lowercase();
            if want.starts_with('.') {
                c.ends_with(&want) && c.len() > want.len()
            } else {
                c == want
            }
        };
        self.dns_names.iter().any(|d| matches_one(d))
            || self.subject_cn.as_deref().is_some_and(matches_one)
    }

    /// Returns `true` if this certificate's SAN/CN corresponds to a Kerberos
    /// `principal` (e.g. `host/client2.ipa.test@IPA.TEST` or `alice@IPA.TEST`).
    #[must_use]
    pub fn matches_principal(&self, principal: &str) -> bool {
        let p = principal.trim();
        let (local, _realm) = p.split_once('@').unwrap_or((p, ""));
        if let Some(host) = local.strip_prefix("host/") {
            return self.matches_san_suffix(host);
        }
        let lower_full = p.to_ascii_lowercase();
        let lower_local = local.to_ascii_lowercase();
        self.emails.iter().any(|e| e == &lower_full)
            || self
                .subject_cn
                .as_deref()
                .is_some_and(|cn| cn.eq_ignore_ascii_case(&lower_local) || cn.eq_ignore_ascii_case(&lower_full))
            || self
                .dns_names
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&lower_local))
    }
}

/// Split a PEM bundle containing one or more `CERTIFICATE` blocks into DER byte
/// vectors.
///
/// # Errors
///
/// Returns [`Error::Malformed`] if no valid certificate blocks are found or the
/// chain exceeds [`MAX_CERT_CHAIN_LEN`].
pub fn pem_certs_to_der(pem: &[u8]) -> Result<Vec<Vec<u8>>> {
    let text = std::str::from_utf8(pem).map_err(|_| Error::Malformed("certificate PEM UTF-8"))?;
    let mut ders = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after_start = &rest[start..];
        let Some(end_rel) = after_start.find("-----END CERTIFICATE-----") else {
            return Err(Error::Malformed("unterminated PEM certificate block"));
        };
        let end = end_rel + "-----END CERTIFICATE-----".len();
        let block = &after_start[..end];
        let cert = X509::from_pem(block.as_bytes())?;
        ders.push(cert.to_der()?);
        if ders.len() > MAX_CERT_CHAIN_LEN {
            return Err(Error::Malformed("certificate chain exceeds maximum length"));
        }
        rest = &after_start[end..];
    }
    if ders.is_empty() {
        return Err(Error::Malformed("no PEM certificates found"));
    }
    Ok(ders)
}

/// Verifier for client ML-DSA X.509 certificate chains backed by an OpenSSL
/// [`X509Store`].
pub struct ClientCertVerifier {
    store: X509Store,
}

impl std::fmt::Debug for ClientCertVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientCertVerifier").finish_non_exhaustive()
    }
}

impl ClientCertVerifier {
    /// Build a verifier trusting all CA certificates in `ca_pem`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] or [`Error::OpenSsl`] if no valid CA certs
    /// are present.
    pub fn from_ca_pem(ca_pem: &[u8]) -> Result<Self> {
        let ders = pem_certs_to_der(ca_pem)?;
        let mut store = X509Store::new()?;
        for der in &ders {
            let cert = X509::from_der(der)?;
            store.add_cert(&cert)?;
        }
        Ok(Self { store })
    }

    /// Verify a DER client certificate chain (leaf first) against the trusted
    /// CA store and assert that the leaf certificate's public key equals
    /// `expected_pk` for `alg`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`], [`Error::UnsupportedKey`], or
    /// [`Error::InvalidSignature`] if the chain is invalid, expired, untrusted,
    /// or does not bind `expected_pk`.
    pub fn verify_chain(
        &self,
        alg: SigAlg,
        expected_pk: &[u8],
        chain_der: &[Vec<u8>],
    ) -> Result<VerifiedClientCert> {
        if chain_der.is_empty() || chain_der.len() > MAX_CERT_CHAIN_LEN {
            return Err(Error::Malformed("invalid client certificate chain length"));
        }
        let leaf = X509::from_der(&chain_der[0])?;
        let mut intermediates = Vec::with_capacity(chain_der.len().saturating_sub(1));
        for der in &chain_der[1..] {
            intermediates.push(X509::from_der(der)?);
        }

        // Bind leaf certificate's ML-DSA public key to the handshake identity key.
        let pkey: Pkey<native_ossl::pkey::Public> = leaf.public_key()?;
        let exported = pkey.export()?;
        let raw_pk = exported.get_octet_string(pkey_params::PUB_KEY)?;
        if raw_pk.len() != alg.public_key_len() || raw_pk != expected_pk {
            return Err(Error::InvalidSignature);
        }

        // Verify X.509 signature chain and validity period against trusted CAs.
        let mut ctx = X509StoreCtx::new()?;
        ctx.init_with_chain(&self.store, &leaf, &intermediates)?;
        if !ctx.verify()? {
            return Err(Error::InvalidSignature);
        }

        let subject_cn = extract_cn(&leaf);
        let mut dns_names = Vec::new();
        let mut emails = Vec::new();
        if let Ok(sans) = leaf.subject_alt_names() {
            for san in sans {
                match san {
                    GeneralName::Dns(d) => dns_names.push(d.to_ascii_lowercase()),
                    GeneralName::Email(e) => emails.push(e.to_ascii_lowercase()),
                    _ => {}
                }
            }
        }

        Ok(VerifiedClientCert {
            subject_cn,
            dns_names,
            emails,
        })
    }
}

fn extract_cn(cert: &X509) -> Option<String> {
    let oneline = cert.subject_name().to_oneline()?;
    for part in oneline.split('/') {
        if let Some(cn) = part.strip_prefix("CN=") {
            let trimmed = cn.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn san_suffix_and_principal_matching() {
        let host_cert = VerifiedClientCert {
            subject_cn: Some("client2.ipa.test".to_owned()),
            dns_names: vec!["client2.ipa.test".to_owned()],
            emails: Vec::new(),
        };
        assert!(host_cert.matches_san_suffix(".ipa.test"));
        assert!(host_cert.matches_san_suffix("client2.ipa.test"));
        assert!(!host_cert.matches_san_suffix(".other.test"));
        assert!(host_cert.matches_principal("host/client2.ipa.test@IPA.TEST"));
        assert!(!host_cert.matches_principal("host/evil.ipa.test@IPA.TEST"));

        let user_cert = VerifiedClientCert {
            subject_cn: Some("alice".to_owned()),
            dns_names: Vec::new(),
            emails: vec!["alice@ipa.test".to_owned()],
        };
        assert!(user_cert.matches_principal("alice@IPA.TEST"));
        assert!(!user_cert.matches_principal("bob@IPA.TEST"));
    }
}
