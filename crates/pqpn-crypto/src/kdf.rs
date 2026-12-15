//! Domain-separated HKDF, cryptographic digests, and OpenSSL DRBG helpers.

use std::ffi::CStr;

use native_ossl::digest::DigestAlg;
use native_ossl::kdf::HkdfBuilder;
use native_ossl::rand::Rand;
use native_ossl::util::SecretBuf;

use crate::error::Result;

/// OpenSSL name for SHA-256.
pub const SHA256: &CStr = c"SHA2-256";

/// OpenSSL name for SHA-384.
pub const SHA384: &CStr = c"SHA2-384";

/// SHA-256 digest length in bytes.
pub const SHA256_LEN: usize = 32;

/// Protocol domain separation label for HKDF derivations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Domain(&'static str);

impl Domain {
    /// Primary PQPN v1 protocol domain.
    pub const PQPN_V1: Self = Self("pqpn/v1");

    /// Create a custom protocol domain label.
    #[must_use]
    pub const fn new(label: &'static str) -> Self {
        Self(label)
    }

    /// The raw label string.
    #[must_use]
    pub const fn label(self) -> &'static str {
        self.0
    }

    /// Derive key material with `HKDF-<hash>(salt = domain, ikm = ||ikm, info = domain || " " || purpose || ||info)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OpenSsl`](crate::Error::OpenSsl) if OpenSSL fails.
    pub fn hkdf(
        self,
        hash: &CStr,
        ikm: &[&[u8]],
        purpose: &str,
        info: &[&[u8]],
        out: &mut [u8],
    ) -> Result<()> {
        let total_ikm: usize = ikm.iter().map(|p| p.len()).sum();
        let mut key = SecretBuf::with_len(total_ikm);
        let mut offset = 0;
        for part in ikm {
            key.as_mut_slice()[offset..offset + part.len()].copy_from_slice(part);
            offset += part.len();
        }

        let mut full_info = Vec::with_capacity(self.0.len() + 1 + purpose.len() + 64);
        full_info.extend_from_slice(self.0.as_bytes());
        full_info.push(b' ');
        full_info.extend_from_slice(purpose.as_bytes());
        for part in info {
            full_info.extend_from_slice(part);
        }

        let md = DigestAlg::fetch(hash, None)?;
        HkdfBuilder::new(&md)
            .key(key.as_ref())
            .salt(self.0.as_bytes())
            .info(&full_info)
            .derive(out)?;
        Ok(())
    }

    /// Derive a 32-byte key in a wiping [`SecretBuf`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::OpenSsl`](crate::Error::OpenSsl) if OpenSSL fails.
    pub fn derive_key(
        self,
        hash: &CStr,
        ikm: &[&[u8]],
        purpose: &str,
        info: &[&[u8]],
    ) -> Result<SecretBuf> {
        let mut out = SecretBuf::with_len(32);
        self.hkdf(hash, ikm, purpose, info, out.as_mut_slice())?;
        Ok(out)
    }
}

/// Compute `hash` over the concatenation of `parts`.
///
/// # Errors
///
/// Returns [`Error::OpenSsl`](crate::Error::OpenSsl) if OpenSSL fails.
pub fn digest(hash: &CStr, parts: &[&[u8]]) -> Result<Vec<u8>> {
    let alg = DigestAlg::fetch(hash, None)?;
    let mut ctx = alg.new_context()?;
    for part in parts {
        ctx.update(part)?;
    }
    let mut out = vec![0u8; alg.output_len()];
    let n = ctx.finish(&mut out)?;
    out.truncate(n);
    Ok(out)
}

/// Compute SHA-256 over the concatenation of `parts`.
///
/// # Errors
///
/// Returns [`Error::OpenSsl`](crate::Error::OpenSsl) if OpenSSL fails.
pub fn sha256(parts: &[&[u8]]) -> Result<[u8; SHA256_LEN]> {
    let mut out = [0u8; SHA256_LEN];
    out.copy_from_slice(&digest(SHA256, parts)?);
    Ok(out)
}

/// Fill `buf` with cryptographically secure random bytes from OpenSSL's DRBG.
///
/// # Errors
///
/// Returns [`Error::OpenSsl`](crate::Error::OpenSsl) if OpenSSL fails.
pub fn fill_random(buf: &mut [u8]) -> Result<()> {
    Rand::fill_private(buf)?;
    Ok(())
}

/// Generate `n` random bytes into a wiping [`SecretBuf`].
///
/// # Errors
///
/// Returns [`Error::OpenSsl`](crate::Error::OpenSsl) if OpenSSL fails.
pub fn random_secret(n: usize) -> Result<SecretBuf> {
    let mut buf = SecretBuf::with_len(n);
    Rand::fill_private(buf.as_mut_slice())?;
    Ok(buf)
}
